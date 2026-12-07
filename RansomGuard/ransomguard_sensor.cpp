// ============================================================================
//  RansomGuard - C++ Sensor Component
//  CIS4365 project - Nicolas Gerber
//
//  What this program does
//  ----------------------
//   1. Watches one or more directory trees in real time with
//      ReadDirectoryChangesW (overlapped I/O on an I/O completion port).
//   2. Uses ETW (Microsoft-Windows-Kernel-File provider) to attribute each
//      file operation to the process (PID) that performed it, since
//      ReadDirectoryChangesW does not report the PID.
//   3. Builds a baseline Shannon entropy for every file at startup, keyed
//      by path. It samples the first 64 KB and skips files under 4 KB.
//      On each write it re-measures the file and compares the result with
//      the baseline.
//   4. Treats decoy "canary" files as tripwires.
//   5. Sends newline-terminated JSON records to the Python response
//      controller over the named pipe \\.\pipe\ransomguard, and writes
//      every record to a separate timestamped JSONL log for the incident
//      report.
//
//  Division of labour (matches the proposal)
//  -----------------------------------------
//   The SENSOR measures and reports facts: entropy, baseline, delta, the
//   per-file "suspicious" flag, the confidence tier, the PID and the
//   process image. The CONTROLLER owns the decisions: burst counting
//   (10 suspicious files in 5 s), canary => contain, single write => log
//   only, and the kill/isolate actions. All thresholds the sensor uses
//   are command-line options, so you can tune them from your WannaCry
//   runs without recompiling.
//
//  Build (Visual Studio Developer Command Prompt, x64)
//  ----------------------------------------------------
//   cl /std:c++17 /EHsc /O2 /W4 /DUNICODE /D_UNICODE ransomguard_sensor.cpp ^
//      /link tdh.lib advapi32.lib user32.lib
//
//  Run (elevated / Administrator - ETW kernel-file tracing requires it)
//  --------------------------------------------------------------------
//   ransomguard_sensor.exe --watch C:\Users\victim\Documents ^
//                          --watch C:\Users\victim\Desktop ^
//                          --canaries C:\RansomGuard\canaries.txt ^
//                          --log C:\RansomGuard\sensor_log.jsonl
//
//   Run with --help to see every option.
//
//  Output record types (field "type")
//  ----------------------------------
//   sensor_start, baseline_complete, heartbeat, controller_connected,
//   canary, canary_open, file_write, file_rename, file_delete,
//   overflow, error, shutdown
//   (See the summary document for the full field list.)
// ============================================================================

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00   // Windows 10
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <wmistr.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif

#ifndef INVALID_PROCESSTRACE_HANDLE
#define INVALID_PROCESSTRACE_HANDLE ((TRACEHANDLE)INVALID_HANDLE_VALUE)
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif

// ----------------------------------------------------------------------------
//  Time units (FILETIME = 100 ns ticks since 1601-01-01 UTC)
// ----------------------------------------------------------------------------
static constexpr ULONGLONG kMs  = 10000ULL;
static constexpr ULONGLONG kSec = 1000ULL * kMs;

// ----------------------------------------------------------------------------
//  Configuration
// ----------------------------------------------------------------------------
struct Config {
    std::vector<std::wstring> watchDirs;
    std::vector<std::wstring> canaries;
    std::wstring canaryFile;
    std::wstring logPath  = L"ransomguard_sensor.jsonl";
    std::wstring pipeName = L"\\\\.\\pipe\\ransomguard";

    // Entropy rules (see "Gaps to resolve", section 3)
    double entropyMin  = 7.5;   // new entropy must be >= this ...
    double entropyRise = 1.5;   // ... and must have risen by >= this many bits
    double entropyHigh = 7.9;   // above this (with the rise) => "high" confidence

    DWORD sampleBytes = 64 * 1024;  // sample the first 64 KB of each file
    DWORD minSize     = 4 * 1024;   // skip files under 4 KB (unreliable entropy)

    // How long to hold an event while waiting for ETW to deliver the PID.
    // ETW real-time delivery lags by up to ~1 s (FlushTimer = 1 s).
    DWORD attribWaitMs       = 1500;  // normal file events
    DWORD canaryAttribWaitMs = 750;   // canaries: speed matters more
    DWORD openGraceMs        = 400;   // accept an "open-only" match after this long
    DWORD busyRetryMs        = 2000;  // retry a locked file this long

    DWORD heartbeatMs = 5000;
    bool  useEtw  = true;
    bool  verbose = false;  // emit every measured write, not only interesting ones
    bool  quiet   = false;  // do not mirror records to the console
};

static Config g_cfg;
static std::atomic<bool> g_stop{false};
static std::atomic<unsigned long long> g_seq{0};
static std::atomic<unsigned long long> g_etwEvents{0};
static std::atomic<bool> g_pipeConnected{false};
static std::atomic<bool> g_pipeStop{false};
static HANDLE g_pipeStopEvent = nullptr;
static HANDLE g_iocp = nullptr;
static DWORD  g_selfPid = 0;
static std::wstring g_logLower;
static constexpr ULONG_PTR kStopKey = static_cast<ULONG_PTR>(-1);

// ----------------------------------------------------------------------------
//  Small string / time helpers
// ----------------------------------------------------------------------------
static std::wstring Lower(std::wstring s) {
    if (!s.empty()) CharLowerBuffW(&s[0], static_cast<DWORD>(s.size()));
    return s;
}

static bool StartsWith(const std::wstring& s, const std::wstring& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

static std::string Utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring FromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

static ULONGLONG NowFt() {
    FILETIME f;
    GetSystemTimePreciseAsFileTime(&f);
    return (static_cast<ULONGLONG>(f.dwHighDateTime) << 32) | f.dwLowDateTime;
}

static std::string IsoTime(ULONGLONG ft) {
    FILETIME f;
    f.dwLowDateTime  = static_cast<DWORD>(ft & 0xFFFFFFFFULL);
    f.dwHighDateTime = static_cast<DWORD>(ft >> 32);
    SYSTEMTIME st{};
    FileTimeToSystemTime(&f, &st);
    char b[40];
    snprintf(b, sizeof(b), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             st.wMilliseconds);
    return b;
}

// Absolute path with no trailing separator (except for a drive root such as "C:\").
static std::wstring FullPath(const std::wstring& p) {
    DWORD n = GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (n == 0) return p;
    std::wstring out(n, L'\0');
    DWORD m = GetFullPathNameW(p.c_str(), n, &out[0], nullptr);
    out.resize(m);
    while (out.size() > 3 && (out.back() == L'\\' || out.back() == L'/')) out.pop_back();
    return out;
}

static std::wstring Join(const std::wstring& dir, const std::wstring& name) {
    if (!dir.empty() && dir.back() == L'\\') return dir + name;
    return dir + L"\\" + name;
}

static std::wstring BaseName(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return i == std::wstring::npos ? p : p.substr(i + 1);
}

static std::wstring Extension(const std::wstring& p) {
    std::wstring b = BaseName(p);
    size_t i = b.find_last_of(L'.');
    return (i == std::wstring::npos || i == 0) ? std::wstring() : Lower(b.substr(i));
}

// ----------------------------------------------------------------------------
//  Minimal JSON builder (one record = one line)
// ----------------------------------------------------------------------------
static std::string JsonEscape(const std::string& in) {
    std::string o;
    o.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if (c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04x", c);
                    o += b;
                } else {
                    o += static_cast<char>(c);
                }
        }
    }
    return o;
}

class Json {
public:
    explicit Json(const char* type) {
        s_ = "{\"ts\":\"" + IsoTime(NowFt()) + "\",\"seq\":" + std::to_string(++g_seq) +
             ",\"type\":\"" + type + "\"";
    }
    Json& Str(const char* k, const std::wstring& v) { return Str(k, Utf8(v)); }
    Json& Str(const char* k, const std::string& v) {
        Key(k); s_ += '"'; s_ += JsonEscape(v); s_ += '"'; return *this;
    }
    Json& Str(const char* k, const char* v) { return Str(k, std::string(v)); }
    Json& Num(const char* k, double v) {
        Key(k);
        if (std::isfinite(v)) { char b[32]; snprintf(b, sizeof(b), "%.4f", v); s_ += b; }
        else s_ += "null";
        return *this;
    }
    Json& Int(const char* k, long long v) { Key(k); s_ += std::to_string(v); return *this; }
    Json& UInt(const char* k, unsigned long long v) { Key(k); s_ += std::to_string(v); return *this; }
    Json& Bool(const char* k, bool v) { Key(k); s_ += v ? "true" : "false"; return *this; }
    Json& Null(const char* k) { Key(k); s_ += "null"; return *this; }
    Json& Raw(const char* k, const std::string& raw) { Key(k); s_ += raw; return *this; }
    std::string Done() const { return s_ + "}"; }

private:
    void Key(const char* k) { s_ += ",\""; s_ += k; s_ += "\":"; }
    std::string s_;
};

// ----------------------------------------------------------------------------
//  Emitter: writes every record to the incident log (and console), and
//  queues it for the named-pipe writer thread.
// ----------------------------------------------------------------------------
class Emitter {
public:
    bool OpenLog(const std::wstring& path) {
        log_ = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        return log_ != INVALID_HANDLE_VALUE;
    }
    void CloseLog() {
        if (log_ != INVALID_HANDLE_VALUE) { CloseHandle(log_); log_ = INVALID_HANDLE_VALUE; }
    }

    void Emit(const Json& j) {
        std::string line = j.Done();
        line += '\n';
        {
            std::lock_guard<std::mutex> lk(m_);
            if (log_ != INVALID_HANDLE_VALUE) {
                DWORD w = 0;
                WriteFile(log_, line.data(), static_cast<DWORD>(line.size()), &w, nullptr);
            }
            if (!g_cfg.quiet) { fputs(line.c_str(), stdout); fflush(stdout); }
            q_.push_back(std::move(line));
            if (q_.size() > kMaxQueue) { q_.pop_front(); ++dropped_; }
        }
        cv_.notify_one();
    }

    bool Pop(std::string& out, DWORD waitMs) {
        std::unique_lock<std::mutex> lk(m_);
        if (!cv_.wait_for(lk, std::chrono::milliseconds(waitMs), [&] { return !q_.empty(); }))
            return false;
        out = std::move(q_.front());
        q_.pop_front();
        return true;
    }
    void PushFront(std::string line) {
        std::lock_guard<std::mutex> lk(m_);
        q_.push_front(std::move(line));
    }
    size_t QueueDepth() { std::lock_guard<std::mutex> lk(m_); return q_.size(); }
    unsigned long long Dropped() { std::lock_guard<std::mutex> lk(m_); return dropped_; }

private:
    static constexpr size_t kMaxQueue = 5000;  // bounded backlog while no controller
    std::mutex m_;
    std::condition_variable cv_;
    std::deque<std::string> q_;
    unsigned long long dropped_ = 0;
    HANDLE log_ = INVALID_HANDLE_VALUE;
};
static Emitter g_emit;

static void EmitError(const char* where, DWORD code, const std::wstring& detail = L"") {
    Json j("error");
    j.Str("where", where).UInt("win32_error", code);
    if (!detail.empty()) j.Str("detail", detail);
    g_emit.Emit(j);
}

// ----------------------------------------------------------------------------
//  Named-pipe server thread  (\\.\pipe\ransomguard)
//
//  - Outbound only; the controller reads, the sensor writes.
//  - Each record is one WriteFile of a complete "...}\n" line. A named pipe
//    has no user-mode buffering, so once WriteFile completes the bytes are
//    in the pipe and the controller can read them (this is the "flush after
//    each line" step). The controller should read with readline() so it only
//    ever parses complete records.
//  - DACL restricts the pipe to SYSTEM and Administrators; remote clients are
//    rejected; FILE_FLAG_FIRST_PIPE_INSTANCE fails if another process already
//    owns the name (prevents a squatter pretending to be the sensor).
//  - If the controller disconnects, records queue up (bounded) and are sent
//    when it reconnects.
// ----------------------------------------------------------------------------
static void PipeThread() {
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.lpSecurityDescriptor = sd;
    }

    HANDLE pipe = CreateNamedPipeW(
        g_cfg.pipeName.c_str(),
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 64 * 1024, 0, 0, sd ? &sa : nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        EmitError("CreateNamedPipe", GetLastError(), g_cfg.pipeName);
        if (sd) LocalFree(sd);
        return;
    }

    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE waits[2] = {ev, g_pipeStopEvent};

    while (!g_pipeStop) {
        OVERLAPPED ov{};
        ov.hEvent = ev;
        ResetEvent(ev);
        bool connected = false;
        DWORD xfer = 0;

        if (ConnectNamedPipe(pipe, &ov)) {
            connected = true;
        } else {
            DWORD e = GetLastError();
            if (e == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (e == ERROR_IO_PENDING) {
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0) {
                    connected = GetOverlappedResult(pipe, &ov, &xfer, FALSE) != FALSE;
                } else {
                    CancelIoEx(pipe, &ov);
                    GetOverlappedResult(pipe, &ov, &xfer, TRUE);
                    break;
                }
            } else {
                // e.g. ERROR_NO_DATA: client connected and left before we noticed.
                DisconnectNamedPipe(pipe);
                if (WaitForSingleObject(g_pipeStopEvent, 250) == WAIT_OBJECT_0) break;
                continue;
            }
        }
        if (!connected) { DisconnectNamedPipe(pipe); continue; }

        g_pipeConnected = true;
        g_emit.Emit(Json("controller_connected"));

        std::string line;
        bool stopNow = false;
        while (!g_pipeStop) {
            if (!g_emit.Pop(line, 200)) continue;
            OVERLAPPED wov{};
            wov.hEvent = ev;
            ResetEvent(ev);
            DWORD written = 0;
            BOOL ok = WriteFile(pipe, line.data(), static_cast<DWORD>(line.size()), &written, &wov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0) {
                    CancelIoEx(pipe, &wov);
                    GetOverlappedResult(pipe, &wov, &written, TRUE);
                    stopNow = true;
                    break;
                }
                ok = GetOverlappedResult(pipe, &wov, &written, FALSE);
            }
            if (!ok || written != line.size()) {
                // Controller went away. Requeue so it is delivered after reconnect.
                if (written == 0) g_emit.PushFront(std::move(line));
                break;
            }
        }
        g_pipeConnected = false;
        DisconnectNamedPipe(pipe);
        if (stopNow) break;
    }

    CloseHandle(ev);
    CloseHandle(pipe);
    if (sd) LocalFree(sd);
}

// ----------------------------------------------------------------------------
//  Process image lookup + "never attribute to" list
//
//  Defender and the Search indexer open files right after they change. If we
//  attributed a write to them, the controller might kill a security process.
//  We only trust the names below when the image is in its expected system
//  folder, so a malware sample cannot hide by naming itself "MsMpEng.exe".
// ----------------------------------------------------------------------------
class ProcessInfo {
public:
    void Init() {
        wchar_t buf[MAX_PATH];
        auto add = [&](const wchar_t* envPath) {
            if (ExpandEnvironmentStringsW(envPath, buf, MAX_PATH))
                trustedDirs_.push_back(Lower(std::wstring(buf)));
        };
        add(L"%SystemRoot%\\System32\\");
        add(L"%ProgramData%\\Microsoft\\Windows Defender\\");
        add(L"%ProgramFiles%\\Windows Defender\\");
        noise_ = {L"msmpeng.exe", L"nissrv.exe", L"mpdefendercoreservice.exe",
                  L"searchindexer.exe", L"searchprotocolhost.exe", L"searchfilterhost.exe"};
    }

    std::wstring Image(DWORD pid) {
        if (pid == 0) return L"Idle";
        if (pid == 4) return L"System";
        ULONGLONG now = NowFt();
        {
            std::lock_guard<std::mutex> lk(m_);
            auto it = cache_.find(pid);
            if (it != cache_.end() && now - it->second.t < 60 * kSec) return it->second.image;
        }
        std::wstring image;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (h) {
            wchar_t buf[MAX_PATH * 2];
            DWORD n = static_cast<DWORD>(sizeof(buf) / sizeof(buf[0]));
            if (QueryFullProcessImageNameW(h, 0, buf, &n)) image.assign(buf, n);
            CloseHandle(h);
        }
        std::lock_guard<std::mutex> lk(m_);
        cache_[pid] = {image, now};
        return image;
    }

    // True for PIDs we must never blame: idle, System, ourselves, and trusted
    // scanners/indexers located in their genuine install folders.
    bool IsIgnored(DWORD pid) {
        if (pid == 0 || pid == 4 || pid == g_selfPid) return true;
        std::wstring img = Lower(Image(pid));
        if (img.empty()) return false;
        if (!noise_.count(BaseName(img))) return false;
        for (const auto& d : trustedDirs_)
            if (StartsWith(img, d)) return true;
        return false;
    }

    void Prune() {
        ULONGLONG now = NowFt();
        std::lock_guard<std::mutex> lk(m_);
        for (auto it = cache_.begin(); it != cache_.end();)
            it = (now - it->second.t > 5 * 60 * kSec) ? cache_.erase(it) : std::next(it);
    }

private:
    struct Entry { std::wstring image; ULONGLONG t; };
    std::mutex m_;
    std::unordered_map<DWORD, Entry> cache_;
    std::vector<std::wstring> trustedDirs_;
    std::unordered_set<std::wstring> noise_;
};
static ProcessInfo g_proc;

// ----------------------------------------------------------------------------
//  NT device path  ->  DOS path   ("\Device\HarddiskVolume3\x" -> "C:\x")
//  ETW reports NT paths; ReadDirectoryChangesW and the user use DOS paths.
// ----------------------------------------------------------------------------
class DevicePaths {
public:
    void Build() {
        map_.clear();
        DWORD mask = GetLogicalDrives();
        for (int i = 0; i < 26; ++i) {
            if (!(mask & (1u << i))) continue;
            wchar_t drive[3] = {static_cast<wchar_t>(L'A' + i), L':', 0};
            wchar_t target[1024];
            if (QueryDosDeviceW(drive, target, 1024))
                map_.push_back({Lower(std::wstring(target)), std::wstring(drive)});
        }
    }
    bool ToDos(const std::wstring& nt, std::wstring& out) const {
        if (StartsWith(nt, L"\\??\\")) { out = nt.substr(4); return true; }
        std::wstring low = Lower(nt);
        for (const auto& m : map_) {
            if (StartsWith(low, m.first) &&
                (low.size() == m.first.size() || low[m.first.size()] == L'\\')) {
                out = m.second + nt.substr(m.first.size());
                return true;
            }
        }
        return false;
    }
private:
    std::vector<std::pair<std::wstring, std::wstring>> map_;
};
static DevicePaths g_devPaths;

// ----------------------------------------------------------------------------
//  Watch roots + canary set (both lower-case, shared read-only after startup)
// ----------------------------------------------------------------------------
static std::vector<std::wstring> g_watchLower;     // "c:\users\v\documents"
static std::unordered_set<std::wstring> g_canarySet;

static bool IsUnderWatch(const std::wstring& low) {
    for (const auto& r : g_watchLower) {
        if (low == r) return true;
        if (StartsWith(low, r) && (r.back() == L'\\' || low[r.size()] == L'\\')) return true;
    }
    return false;
}
static bool IsCanary(const std::wstring& low) { return g_canarySet.count(low) != 0; }

// ----------------------------------------------------------------------------
//  Attribution store (filled by the ETW thread, read by the main thread)
//
//  For each path we keep the last few accesses: {pid, time, wrote}.
//  "wrote" is true for Write, Delete and Rename events; plain opens are false.
//  Resolve() prefers the most recent WRITER at or just before the change,
//  falls back to the most recent OPENER, and returns all candidate PIDs so
//  the controller and incident report can see any ambiguity.
// ----------------------------------------------------------------------------
class AttributionStore {
public:
    struct Result {
        DWORD pid = 0;
        const char* method = "none";   // "etw_write" | "etw_open" | "none" | "unavailable"
        std::vector<DWORD> candidates;
    };

    void Record(const std::wstring& low, DWORD pid, ULONGLONG t, bool wrote) {
        std::lock_guard<std::mutex> lk(m_);
        auto& v = byPath_[low];
        v.push_back({pid, t, wrote});
        if (v.size() > 16) v.erase(v.begin());
    }

    void MapFileObject(ULONGLONG fo, const std::wstring& low, ULONGLONG t) {
        std::lock_guard<std::mutex> lk(m_);
        fileObj_[fo] = {low, t};
    }

    bool LookupFileObject(ULONGLONG fo, std::wstring& low) {
        std::lock_guard<std::mutex> lk(m_);
        auto it = fileObj_.find(fo);
        if (it == fileObj_.end()) return false;
        low = it->second.low;
        return true;
    }

    Result Resolve(const std::vector<std::wstring>& lows, ULONGLONG eventTime) {
        Result r;
        const ULONGLONG lo = eventTime > 5 * kSec ? eventTime - 5 * kSec : 0;
        const ULONGLONG hi = eventTime + 500 * kMs;   // ETW stamps <= the actual op
        const Access* bestW = nullptr;
        const Access* bestO = nullptr;
        std::lock_guard<std::mutex> lk(m_);
        for (const auto& low : lows) {
            auto it = byPath_.find(low);
            if (it == byPath_.end()) continue;
            for (const auto& a : it->second) {
                if (a.t < lo) continue;
                if (std::find(r.candidates.begin(), r.candidates.end(), a.pid) == r.candidates.end())
                    r.candidates.push_back(a.pid);
                if (a.t > hi) continue;
                if (a.wrote) { if (!bestW || a.t > bestW->t) bestW = &a; }
                else         { if (!bestO || a.t > bestO->t) bestO = &a; }
            }
        }
        if (bestW)      { r.pid = bestW->pid; r.method = "etw_write"; }
        else if (bestO) { r.pid = bestO->pid; r.method = "etw_open"; }
        return r;
    }

    void Prune(ULONGLONG now) {
        std::lock_guard<std::mutex> lk(m_);
        for (auto it = byPath_.begin(); it != byPath_.end();) {
            auto& v = it->second;
            v.erase(std::remove_if(v.begin(), v.end(),
                                   [&](const Access& a) { return now - a.t > 30 * kSec; }),
                    v.end());
            it = v.empty() ? byPath_.erase(it) : std::next(it);
        }
        // FileObject addresses get reused; drop mappings older than 2 minutes.
        for (auto it = fileObj_.begin(); it != fileObj_.end();)
            it = (now - it->second.t > 120 * kSec) ? fileObj_.erase(it) : std::next(it);
    }

    size_t PathCount() { std::lock_guard<std::mutex> lk(m_); return byPath_.size(); }

private:
    struct Access { DWORD pid; ULONGLONG t; bool wrote; };
    struct FoEntry { std::wstring low; ULONGLONG t; };
    std::mutex m_;
    std::unordered_map<std::wstring, std::vector<Access>> byPath_;
    std::unordered_map<ULONGLONG, FoEntry> fileObj_;
};
static AttributionStore g_attrib;

// ----------------------------------------------------------------------------
//  ETW consumer: Microsoft-Windows-Kernel-File
//  {EDD08927-9CC4-4E65-B970-C2560FB5C289}
//
//  Events used:  12 Create      (FileName, FileObject)  -> opener PID
//                16 Write       (FileObject)            -> writer PID
//                26 DeletePath  (FilePath, FileObject)  -> deleter PID
//                27 RenamePath  (FilePath, FileObject)  -> renamer PID
//  Properties are read by NAME through TDH, so the code does not depend on
//  the binary layout of each event version.
// ----------------------------------------------------------------------------
static const GUID kKernelFileGuid =
    {0xEDD08927, 0x9CC4, 0x4E65, {0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}};
static const wchar_t kEtwSessionName[] = L"RansomGuard-KernelFile";

static constexpr ULONGLONG kKwCreate     = 0x80;
static constexpr ULONGLONG kKwWrite      = 0x200;
static constexpr ULONGLONG kKwDeletePath = 0x400;
static constexpr ULONGLONG kKwRenamePath = 0x800;

static bool TdhBytes(PEVENT_RECORD ev, const wchar_t* name, std::vector<BYTE>& out) {
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = static_cast<ULONGLONG>(reinterpret_cast<ULONG_PTR>(name));
    d.ArrayIndex = ULONG_MAX;
    ULONG sz = 0;
    if (TdhGetPropertySize(ev, 0, nullptr, 1, &d, &sz) != ERROR_SUCCESS || sz == 0) return false;
    out.resize(sz);
    return TdhGetProperty(ev, 0, nullptr, 1, &d, sz, out.data()) == ERROR_SUCCESS;
}

static bool TdhString(PEVENT_RECORD ev, const wchar_t* name, std::wstring& out) {
    static thread_local std::vector<BYTE> buf;
    if (!TdhBytes(ev, name, buf) || buf.size() < sizeof(wchar_t)) return false;
    const wchar_t* p = reinterpret_cast<const wchar_t*>(buf.data());
    size_t n = buf.size() / sizeof(wchar_t);
    size_t len = 0;
    while (len < n && p[len] != L'\0') ++len;
    out.assign(p, len);
    return !out.empty();
}

static bool TdhPointer(PEVENT_RECORD ev, const wchar_t* name, ULONGLONG& out) {
    static thread_local std::vector<BYTE> buf;
    if (!TdhBytes(ev, name, buf)) return false;
    if (buf.size() == 8) { std::memcpy(&out, buf.data(), 8); return true; }
    if (buf.size() == 4) { ULONG v; std::memcpy(&v, buf.data(), 4); out = v; return true; }
    return false;
}

// Converts an ETW NT path to a lower-case DOS path inside a watched tree.
static bool EtwPathToWatched(const std::wstring& nt, std::wstring& dos, std::wstring& low) {
    if (!g_devPaths.ToDos(nt, dos)) return false;
    low = Lower(dos);
    return IsUnderWatch(low);
}

static std::mutex g_canaryOpenMutex;
static std::unordered_map<std::wstring, ULONGLONG> g_canaryOpenLast;  // "path|pid" -> time

static void WINAPI EtwCallback(PEVENT_RECORD ev) {
    if (!IsEqualGUID(ev->EventHeader.ProviderId, kKernelFileGuid)) return;
    ++g_etwEvents;

    const USHORT id  = ev->EventHeader.EventDescriptor.Id;
    const DWORD  pid = ev->EventHeader.ProcessId;
    const ULONGLONG t = static_cast<ULONGLONG>(ev->EventHeader.TimeStamp.QuadPart);
    std::wstring nt, dos, low;

    switch (id) {
    case 12: {  // Create (any open, including for read)
        if (!TdhString(ev, L"FileName", nt) || !EtwPathToWatched(nt, dos, low)) return;
        ULONGLONG fo = 0;
        if (TdhPointer(ev, L"FileObject", fo)) g_attrib.MapFileObject(fo, low, t);
        if (g_proc.IsIgnored(pid)) return;
        g_attrib.Record(low, pid, t, false);

        if (IsCanary(low)) {
            // A canary was opened. RDCW cannot see reads, so this is the only
            // signal for "accessed". De-duplicated per (path, pid) for 2 s.
            std::wstring key = low + L"|" + std::to_wstring(pid);
            {
                std::lock_guard<std::mutex> lk(g_canaryOpenMutex);
                ULONGLONG& last = g_canaryOpenLast[key];
                if (t - last < 2 * kSec) return;
                last = t;
                if (g_canaryOpenLast.size() > 2000) g_canaryOpenLast.clear();
            }
            Json j("canary_open");
            j.Str("path", dos).UInt("pid", pid).Str("image", g_proc.Image(pid))
             .Str("attribution", "etw_open").Str("event_time", IsoTime(t));
            g_emit.Emit(j);
        }
        return;
    }
    case 16: {  // Write
        ULONGLONG fo = 0;
        if (!TdhPointer(ev, L"FileObject", fo) || !g_attrib.LookupFileObject(fo, low)) return;
        if (g_proc.IsIgnored(pid)) return;
        g_attrib.Record(low, pid, t, true);
        return;
    }
    case 26:    // DeletePath
    case 27: {  // RenamePath
        bool have = TdhString(ev, L"FilePath", nt) && EtwPathToWatched(nt, dos, low);
        if (!have) {
            ULONGLONG fo = 0;
            if (!TdhPointer(ev, L"FileObject", fo) || !g_attrib.LookupFileObject(fo, low)) return;
        }
        if (g_proc.IsIgnored(pid)) return;
        g_attrib.Record(low, pid, t, true);
        return;
    }
    default:
        return;
    }
}

class EtwSession {
public:
    ULONG Start() {
        InitProps();
        ULONG st = StartTraceW(&session_, kEtwSessionName, Props());
        if (st == ERROR_ALREADY_EXISTS) {
            // Left over from a previous run that was killed: stop it and retry.
            InitProps();
            ControlTraceW(0, kEtwSessionName, Props(), EVENT_TRACE_CONTROL_STOP);
            InitProps();
            st = StartTraceW(&session_, kEtwSessionName, Props());
        }
        if (st != ERROR_SUCCESS) { session_ = 0; return st; }

        st = EnableTraceEx2(session_, &kKernelFileGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                            TRACE_LEVEL_VERBOSE,
                            kKwCreate | kKwWrite | kKwDeletePath | kKwRenamePath,
                            0, 0, nullptr);
        if (st != ERROR_SUCCESS) { Stop(); return st; }

        EVENT_TRACE_LOGFILEW lf{};
        lf.LoggerName = const_cast<LPWSTR>(kEtwSessionName);
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = EtwCallback;
        trace_ = OpenTraceW(&lf);
        if (trace_ == INVALID_PROCESSTRACE_HANDLE) {
            st = GetLastError();
            Stop();
            return st;
        }
        TRACEHANDLE h = trace_;
        thread_ = std::thread([h]() mutable { ProcessTrace(&h, 1, nullptr, nullptr); });
        return ERROR_SUCCESS;
    }

    void Stop() {
        if (session_) {
            InitProps();
            ControlTraceW(session_, nullptr, Props(), EVENT_TRACE_CONTROL_STOP);
            session_ = 0;
        }
        if (trace_ != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(trace_);
            trace_ = INVALID_PROCESSTRACE_HANDLE;
        }
        if (thread_.joinable()) thread_.join();
    }

private:
    EVENT_TRACE_PROPERTIES* Props() { return reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf_.data()); }
    void InitProps() {
        buf_.assign(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kEtwSessionName), 0);
        auto* p = Props();
        p->Wnode.BufferSize    = static_cast<ULONG>(buf_.size());
        p->Wnode.Flags         = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 1;                 // QPC clock
        p->LogFileMode         = EVENT_TRACE_REAL_TIME_MODE;
        p->FlushTimer          = 1;                 // deliver at least every second
        p->BufferSize          = 64;                // KB
        p->MinimumBuffers      = 16;
        p->MaximumBuffers      = 128;
        p->LoggerNameOffset    = sizeof(EVENT_TRACE_PROPERTIES);
    }
    std::vector<BYTE> buf_;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = INVALID_PROCESSTRACE_HANDLE;
    std::thread thread_;
};

// ----------------------------------------------------------------------------
//  Entropy measurement
// ----------------------------------------------------------------------------
static double ShannonEntropy(const unsigned char* d, size_t n) {
    if (n == 0) return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < n; ++i) ++counts[d[i]];
    double h = 0.0;
    const double inv = 1.0 / static_cast<double>(n);
    for (size_t c : counts) {
        if (!c) continue;
        double p = static_cast<double>(c) * inv;
        h -= p * std::log2(p);
    }
    return h;  // 0.0 .. 8.0 bits per byte
}

enum class MStatus { Ok, TooSmall, Busy, Gone, IsDir, Skipped, Error };

static const char* MStatusName(MStatus s) {
    switch (s) {
        case MStatus::Ok: return "ok";
        case MStatus::TooSmall: return "too_small";
        case MStatus::Busy: return "busy";
        case MStatus::Gone: return "gone";
        case MStatus::IsDir: return "directory";
        case MStatus::Skipped: return "skipped_cloud_placeholder";
        default: return "error";
    }
}

struct Measure {
    MStatus st = MStatus::Error;
    double entropy = 0.0;
    ULONGLONG size = 0;
    DWORD err = 0;
};

static Measure MeasureFile(const std::wstring& path) {
    static std::vector<unsigned char> buf;   // main thread only
    Measure m;

    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        m.err = GetLastError();
        m.st = (m.err == ERROR_SHARING_VIOLATION) ? MStatus::Busy : MStatus::Gone;
        return m;
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) { m.st = MStatus::IsDir; return m; }
    // Do not force OneDrive/cloud placeholders to download.
    if (attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN)) {
        m.st = MStatus::Skipped;
        return m;
    }

    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        m.err = GetLastError();
        switch (m.err) {
            case ERROR_SHARING_VIOLATION:
            case ERROR_LOCK_VIOLATION:
            case ERROR_ACCESS_DENIED:      // also returned for delete-pending files
                m.st = MStatus::Busy; break;
            case ERROR_FILE_NOT_FOUND:
            case ERROR_PATH_NOT_FOUND:
                m.st = MStatus::Gone; break;
            default:
                m.st = MStatus::Error;
        }
        return m;
    }

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz)) { m.err = GetLastError(); CloseHandle(h); return m; }
    m.size = static_cast<ULONGLONG>(sz.QuadPart);
    if (m.size < g_cfg.minSize) { m.st = MStatus::TooSmall; CloseHandle(h); return m; }

    const DWORD want = static_cast<DWORD>(std::min<ULONGLONG>(m.size, g_cfg.sampleBytes));
    buf.resize(want);
    DWORD total = 0;
    while (total < want) {
        DWORD got = 0;
        if (!ReadFile(h, buf.data() + total, want - total, &got, nullptr)) {
            m.err = GetLastError();
            CloseHandle(h);
            m.st = (m.err == ERROR_LOCK_VIOLATION) ? MStatus::Busy : MStatus::Error;
            return m;
        }
        if (got == 0) break;
        total += got;
    }
    CloseHandle(h);
    if (total < g_cfg.minSize) { m.st = MStatus::TooSmall; return m; }
    m.entropy = ShannonEntropy(buf.data(), total);
    m.st = MStatus::Ok;
    return m;
}

// ----------------------------------------------------------------------------
//  Baseline store (main thread only)
//
//  baseline_ : lower-case path -> last known entropy
//  removed_  : recently deleted / replaced files, kept 60 s, so a new file
//              that is the encrypted copy of a deleted original can still be
//              compared against the original's baseline ("lineage").
// ----------------------------------------------------------------------------
struct Removed { double entropy; ULONGLONG t; };
static std::unordered_map<std::wstring, double> g_baseline;
static std::unordered_map<std::wstring, Removed> g_removed;

static const std::unordered_set<std::wstring> kCompressedExt = {
    L".zip", L".7z", L".rar", L".gz", L".bz2", L".xz", L".cab", L".jar", L".apk",
    L".jpg", L".jpeg", L".png", L".gif", L".webp", L".heic",
    L".mp3", L".aac", L".m4a", L".mp4", L".mkv", L".avi", L".mov", L".webm",
    L".docx", L".xlsx", L".pptx", L".odt", L".pdf", L".msi"};

// Many ransomware families write "report.docx" -> "report.docx.WNCRYT" -> ".WNCRY".
// For a brand-new file with no baseline, strip up to two trailing extensions
// and look for an original that we do have a baseline for.
static bool LineageBaseline(const std::wstring& low, double& base, std::wstring& from) {
    std::wstring cand = low;
    for (int i = 0; i < 2; ++i) {
        size_t slash = cand.find_last_of(L'\\');
        size_t dot = cand.find_last_of(L'.');
        if (dot == std::wstring::npos || (slash != std::wstring::npos && dot < slash + 2)) return false;
        cand.resize(dot);
        auto b = g_baseline.find(cand);
        if (b != g_baseline.end()) { base = b->second; from = cand; return true; }
        auto r = g_removed.find(cand);
        if (r != g_removed.end()) { base = r->second.entropy; from = cand; return true; }
    }
    return false;
}

static void BaselineScan(const std::wstring& root, size_t& files, size_t& small,
                         size_t& skipped, size_t& errors) {
    std::vector<std::wstring> stack{root};
    while (!stack.empty() && !g_stop) {
        std::wstring dir = stack.back();
        stack.pop_back();
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileExW(Join(dir, L"*").c_str(), FindExInfoBasic, &fd,
                                    FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (f == INVALID_HANDLE_VALUE) { ++errors; continue; }
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            std::wstring full = Join(dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { ++skipped; continue; }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { stack.push_back(full); continue; }
            ULONGLONG size = (static_cast<ULONGLONG>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            if (size < g_cfg.minSize) { ++small; continue; }
            std::wstring low = Lower(full);
            if (low == g_logLower) continue;
            Measure m = MeasureFile(full);
            if (m.st == MStatus::Ok) { g_baseline[low] = m.entropy; ++files; }
            else if (m.st == MStatus::TooSmall) ++small;
            else if (m.st == MStatus::Skipped) ++skipped;
            else ++errors;
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
}

// ----------------------------------------------------------------------------
//  Pending events
//
//  A change seen by ReadDirectoryChangesW is held briefly while we
//  (a) measure the file (retrying if the writer still has it locked) and
//  (b) wait for ETW to deliver the PID.
//  Repeated notifications for the same path coalesce into one record.
// ----------------------------------------------------------------------------
enum class Kind { Write, Renamed, Removed };

struct Pending {
    Kind kind = Kind::Write;
    bool added = false;          // Write: file was created (FILE_ACTION_ADDED)
    std::wstring path, low;
    std::wstring oldPath, oldLow;  // Renamed
    ULONGLONG seen = 0;          // when RDCW reported it
    ULONGLONG retryUntil = 0;
    bool isCanary = false;

    // Evaluation results
    bool evaluated = false;
    bool interesting = false;
    Measure m;
    bool hasBaseline = false;
    double baseline = 0.0;
    const char* baselineSource = "none";   // "self" | "lineage" | "replaced" | "none"
    std::wstring lineageFrom;
    bool suspicious = false;
    const char* confidence = "none";       // "none" | "flag" | "high"
};

static std::unordered_map<std::wstring, Pending> g_pending;  // key: tag + low

static std::wstring PendingKey(Kind k, const std::wstring& low) {
    return (k == Kind::Write ? L"W|" : k == Kind::Renamed ? L"R|" : L"D|") + low;
}

static void ApplyEntropyRule(Pending& p) {
    if (!p.hasBaseline) return;
    const double delta = p.m.entropy - p.baseline;
    p.suspicious = p.m.entropy >= g_cfg.entropyMin && delta >= g_cfg.entropyRise;
    p.confidence = p.suspicious ? (p.m.entropy > g_cfg.entropyHigh ? "high" : "flag") : "none";
}

// Measures a Write and decides whether it is worth reporting.
// Returns false if it must be retried later (file still locked).
static bool EvaluateWrite(Pending& p, ULONGLONG now) {
    p.m = MeasureFile(p.path);
    if (p.m.st == MStatus::Busy && now < p.retryUntil) return false;
    p.evaluated = true;

    if (p.m.st != MStatus::Ok) {
        p.interesting = p.isCanary || (g_cfg.verbose && p.m.st != MStatus::IsDir);
        if (p.m.st == MStatus::IsDir) p.interesting = false;
        return true;
    }

    auto b = g_baseline.find(p.low);
    if (b != g_baseline.end()) {
        p.hasBaseline = true; p.baseline = b->second; p.baselineSource = "self";
    } else if (g_removed.count(p.low)) {
        // Same path was deleted / replaced moments ago (delete-then-recreate).
        p.hasBaseline = true; p.baseline = g_removed[p.low].entropy; p.baselineSource = "replaced";
    } else if (LineageBaseline(p.low, p.baseline, p.lineageFrom)) {
        p.hasBaseline = true; p.baselineSource = "lineage";
    }
    ApplyEntropyRule(p);

    // A brand-new file is baselined at its first observed entropy (spec).
    // Report it when it is already high-entropy so the controller can count it.
    const bool newHigh = !p.hasBaseline && p.m.entropy >= g_cfg.entropyMin;

    g_baseline[p.low] = p.m.entropy;    // the latest content becomes the new baseline
    p.interesting = p.isCanary || p.suspicious || newHigh || g_cfg.verbose;
    return true;
}

static std::string PidArray(const std::vector<DWORD>& v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) s += ',';
        s += std::to_string(v[i]);
    }
    return s + "]";
}

static void EmitPending(const Pending& p, const AttributionStore::Result& r) {
    const char* type =
        p.isCanary ? "canary"
                   : p.kind == Kind::Write ? "file_write"
                   : p.kind == Kind::Renamed ? "file_rename" : "file_delete";
    const char* action =
        p.kind == Kind::Write ? (p.added ? "added" : "modified")
                              : p.kind == Kind::Renamed ? "renamed" : "removed";

    Json j(type);
    j.Str("action", action).Str("path", p.path);
    if (p.kind == Kind::Renamed) j.Str("old_path", p.oldPath);
    j.Str("ext", Extension(p.path));
    j.UInt("pid", r.pid).Str("image", r.pid ? g_proc.Image(r.pid) : std::wstring())
     .Str("attribution", r.method).Raw("candidate_pids", PidArray(r.candidates));
    j.Str("detected_at", IsoTime(p.seen));

    if (p.m.st == MStatus::Ok) {
        j.UInt("size", p.m.size).Num("entropy", p.m.entropy);
        if (p.hasBaseline) {
            j.Num("baseline", p.baseline).Num("delta", p.m.entropy - p.baseline);
        } else {
            j.Null("baseline").Null("delta");
        }
        j.Str("baseline_source", p.baselineSource);
        if (!p.lineageFrom.empty()) j.Str("lineage_of", p.lineageFrom);
        j.Bool("new_file", !p.hasBaseline)
         .Bool("suspicious", p.suspicious)
         .Str("confidence", p.confidence)
         .Bool("known_compressed_ext", kCompressedExt.count(Extension(p.path)) != 0);
    } else if (p.kind == Kind::Removed && p.hasBaseline) {
        j.Num("baseline", p.baseline);
    } else if (p.kind == Kind::Write) {
        j.Str("measure_status", MStatusName(p.m.st));
        if (p.m.err) j.UInt("win32_error", p.m.err);
    }
    g_emit.Emit(j);
}

// Called every loop tick: measure, wait for attribution, emit.
static void ProcessPending(ULONGLONG now) {
    for (auto it = g_pending.begin(); it != g_pending.end();) {
        Pending& p = it->second;

        if (p.kind == Kind::Write && !p.evaluated) {
            if (!EvaluateWrite(p, now)) { ++it; continue; }  // still locked; retry
        }
        if (!p.interesting) { it = g_pending.erase(it); continue; }

        AttributionStore::Result r;
        if (!g_cfg.useEtw) {
            r.method = "unavailable";
        } else {
            std::vector<std::wstring> lows{p.low};
            if (!p.oldLow.empty()) lows.push_back(p.oldLow);
            if (!p.lineageFrom.empty()) lows.push_back(p.lineageFrom);
            r = g_attrib.Resolve(lows, p.seen);

            const ULONGLONG waited = now - p.seen;
            const ULONGLONG limit = (p.isCanary ? g_cfg.canaryAttribWaitMs : g_cfg.attribWaitMs) * kMs;
            const bool strong = r.pid && std::strcmp(r.method, "etw_write") == 0;
            const bool weakOk = r.pid && waited >= g_cfg.openGraceMs * kMs;
            if (!strong && !weakOk && waited < limit) { ++it; continue; }  // keep waiting
        }
        EmitPending(p, r);
        it = g_pending.erase(it);
    }
}

static void QueueWrite(const std::wstring& full, const std::wstring& low, bool added, ULONGLONG now) {
    std::wstring key = PendingKey(Kind::Write, low);
    auto it = g_pending.find(key);
    if (it != g_pending.end()) {
        Pending& p = it->second;
        p.added = p.added || added;
        // Already measured and flagged, only waiting for its PID: keep that
        // result. Re-measuring now would compare against the baseline we just
        // updated and silently lose the detection.
        if (p.evaluated) return;
        // Not measured yet (file was locked): just extend the retry window.
        p.evaluated = false;
        p.interesting = false;
        p.retryUntil = now + g_cfg.busyRetryMs * kMs;
        return;
    }
    Pending p;
    p.kind = Kind::Write; p.added = added; p.path = full; p.low = low;
    p.seen = now; p.retryUntil = now + g_cfg.busyRetryMs * kMs;
    p.isCanary = IsCanary(low);
    g_pending[key] = std::move(p);
}

static void HandleRemoved(const std::wstring& full, const std::wstring& low, ULONGLONG now) {
    Pending p;
    p.kind = Kind::Removed; p.path = full; p.low = low; p.seen = now; p.evaluated = true;
    p.isCanary = IsCanary(low);

    auto b = g_baseline.find(low);
    if (b != g_baseline.end()) {
        p.hasBaseline = true; p.baseline = b->second; p.baselineSource = "self";
        g_removed[low] = {b->second, now};
        g_baseline.erase(b);
    } else {
        // Possibly a directory: drop baselines of everything beneath it.
        const std::wstring prefix = low + L"\\";
        for (auto i = g_baseline.begin(); i != g_baseline.end();)
            i = StartsWith(i->first, prefix) ? g_baseline.erase(i) : std::next(i);
    }
    // Deleting pre-existing (baselined) files is a ransomware pattern; report those.
    p.interesting = p.isCanary || p.hasBaseline || g_cfg.verbose;
    if (p.interesting) g_pending[PendingKey(Kind::Removed, low)] = std::move(p);
}

static void HandleRenamed(const std::wstring& oldFull, const std::wstring& oldLow,
                          const std::wstring& newFull, const std::wstring& newLow, ULONGLONG now) {
    Pending p;
    p.kind = Kind::Renamed; p.path = newFull; p.low = newLow;
    p.oldPath = oldFull; p.oldLow = oldLow; p.seen = now; p.evaluated = true;
    p.isCanary = IsCanary(oldLow) || IsCanary(newLow);

    // The old name no longer exists, so any pending measurement of it is moot.
    g_pending.erase(PendingKey(Kind::Write, oldLow));

    auto src = g_baseline.find(oldLow);
    auto dst = g_baseline.find(newLow);
    const bool srcKnown = src != g_baseline.end();
    double dstBase = 0.0;
    bool dstKnown = false;
    if (dst != g_baseline.end()) { dstKnown = true; dstBase = dst->second; }
    else if (g_removed.count(newLow)) { dstKnown = true; dstBase = g_removed[newLow].entropy; }

    if (srcKnown && dstKnown) {
        // Rename REPLACED an existing file: the classic "encrypt to a temp file,
        // then rename over the original" pattern. Compare the incoming content
        // with the original's baseline.
        p.hasBaseline = true; p.baseline = dstBase; p.baselineSource = "replaced";
        p.m.st = MStatus::Ok; p.m.entropy = src->second;
        ApplyEntropyRule(p);
        g_removed[newLow] = {dstBase, now};
    } else if (srcKnown) {
        p.hasBaseline = true; p.baseline = src->second; p.baselineSource = "self";
    }

    if (srcKnown) { g_baseline[newLow] = src->second; g_baseline.erase(oldLow); }

    // Directory rename: move all child baselines to the new prefix.
    DWORD attrs = GetFileAttributesW(newFull.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        const std::wstring oldPrefix = oldLow + L"\\";
        std::vector<std::pair<std::wstring, double>> moved;
        for (auto i = g_baseline.begin(); i != g_baseline.end();) {
            if (StartsWith(i->first, oldPrefix)) {
                moved.push_back({newLow + i->first.substr(oldLow.size()), i->second});
                i = g_baseline.erase(i);
            } else {
                ++i;
            }
        }
        for (auto& mv : moved) g_baseline[mv.first] = mv.second;
        p.interesting = p.isCanary || g_cfg.verbose;
    } else {
        p.interesting = p.isCanary || p.hasBaseline || g_cfg.verbose;
        // Source was never measured (e.g. a temp file written and renamed within
        // one notification batch, like X.docx.WNCRYT -> X.docx.WNCRY). Measure the
        // file under its new name; EvaluateWrite compares it with the replaced
        // original's baseline or with its lineage ("X.docx").
        if (!srcKnown) QueueWrite(newFull, newLow, !dstKnown, now);
    }
    if (p.interesting) g_pending[PendingKey(Kind::Renamed, newLow)] = std::move(p);
}

// ----------------------------------------------------------------------------
//  ReadDirectoryChangesW watches
// ----------------------------------------------------------------------------
struct Watch {
    std::wstring root;
    HANDLE h = INVALID_HANDLE_VALUE;
    OVERLAPPED ov{};
    std::vector<DWORD> buf;   // DWORD-aligned, as RDCW requires
    bool armed = false;
};

static constexpr DWORD kNotifyFilter =
    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
    FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_CREATION;
static constexpr DWORD kWatchBufBytes = 64 * 1024;

static bool Arm(Watch& w) {
    ZeroMemory(&w.ov, sizeof(w.ov));
    w.armed = ReadDirectoryChangesW(w.h, w.buf.data(), kWatchBufBytes, TRUE, kNotifyFilter,
                                    nullptr, &w.ov, nullptr) != FALSE;
    if (!w.armed) EmitError("ReadDirectoryChangesW", GetLastError(), w.root);
    return w.armed;
}

static void HandleNotifications(const Watch& w, const BYTE* data, DWORD len, ULONGLONG now) {
    std::wstring oldFull, oldLow;
    size_t off = 0;
    for (;;) {
        if (off + offsetof(FILE_NOTIFY_INFORMATION, FileName) > len) break;
        const auto* fni = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(data + off);
        if (off + offsetof(FILE_NOTIFY_INFORMATION, FileName) + fni->FileNameLength > len) break;

        std::wstring rel(fni->FileName, fni->FileNameLength / sizeof(WCHAR));
        std::wstring full = Join(w.root, rel);
        std::wstring low = Lower(full);

        if (low != g_logLower) {
            switch (fni->Action) {
                case FILE_ACTION_ADDED:    QueueWrite(full, low, true, now);  break;
                case FILE_ACTION_MODIFIED: QueueWrite(full, low, false, now); break;
                case FILE_ACTION_REMOVED:  HandleRemoved(full, low, now);     break;
                case FILE_ACTION_RENAMED_OLD_NAME:
                    oldFull = full; oldLow = low;
                    break;
                case FILE_ACTION_RENAMED_NEW_NAME:
                    if (!oldLow.empty()) HandleRenamed(oldFull, oldLow, full, low, now);
                    else QueueWrite(full, low, true, now);  // moved in from outside
                    oldFull.clear(); oldLow.clear();
                    break;
                default: break;
            }
        }
        if (fni->NextEntryOffset == 0) break;
        off += fni->NextEntryOffset;
    }
}

// ----------------------------------------------------------------------------
//  Startup helpers
// ----------------------------------------------------------------------------
static bool LoadCanaryFile(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::string bytes;
    char chunk[4096];
    DWORD got = 0;
    while (ReadFile(h, chunk, sizeof(chunk), &got, nullptr) && got) bytes.append(chunk, got);
    CloseHandle(h);

    std::wstring text;
    if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xFF &&
        static_cast<unsigned char>(bytes[1]) == 0xFE) {
        text.assign(reinterpret_cast<const wchar_t*>(bytes.data() + 2), (bytes.size() - 2) / 2);
    } else {
        if (bytes.size() >= 3 && bytes.compare(0, 3, "\xEF\xBB\xBF") == 0) bytes.erase(0, 3);
        text = FromUtf8(bytes);
    }

    size_t start = 0;
    while (start <= text.size()) {
        size_t end = text.find_first_of(L"\r\n", start);
        if (end == std::wstring::npos) end = text.size();
        std::wstring line = text.substr(start, end - start);
        size_t a = line.find_first_not_of(L" \t\"");
        size_t b = line.find_last_not_of(L" \t\"");
        if (a != std::wstring::npos) {
            line = line.substr(a, b - a + 1);
            if (!line.empty() && line[0] != L'#') g_cfg.canaries.push_back(line);
        }
        start = end + 1;
    }
    return true;
}

static void PrintUsage() {
    fwprintf(stderr,
        L"RansomGuard sensor\n"
        L"Usage: ransomguard_sensor.exe --watch <dir> [--watch <dir> ...] [options]\n\n"
        L"  --watch <dir>         Directory tree to monitor (repeatable, required)\n"
        L"  --canary <file>       Canary file path (repeatable)\n"
        L"  --canaries <list>     Text file with one canary path per line ('#' = comment)\n"
        L"  --log <file>          Incident log, JSON lines (default ransomguard_sensor.jsonl)\n"
        L"  --pipe <name>         Pipe name (default \\\\.\\pipe\\ransomguard)\n"
        L"  --entropy-min <f>     Suspicious if entropy >= this (default 7.5)\n"
        L"  --entropy-rise <f>    ...and rose by >= this from baseline (default 1.5)\n"
        L"  --entropy-high <f>    High confidence above this (default 7.9)\n"
        L"  --sample-kb <n>       Bytes sampled per file, in KB (default 64)\n"
        L"  --min-size <bytes>    Skip files smaller than this (default 4096)\n"
        L"  --attrib-wait-ms <n>  Max wait for ETW PID on file events (default 1500)\n"
        L"  --canary-wait-ms <n>  Max wait for ETW PID on canary events (default 750)\n"
        L"  --no-etw              Disable PID attribution (not recommended)\n"
        L"  --verbose             Emit every measured change, not only interesting ones\n"
        L"  --quiet               Do not echo records to the console\n");
}

static bool ParseArgs(int argc, wchar_t** argv) {
    auto need = [&](int& i) -> const wchar_t* {
        if (i + 1 >= argc) { fwprintf(stderr, L"Missing value for %ls\n", argv[i]); return nullptr; }
        return argv[++i];
    };
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        const wchar_t* v = nullptr;
        if (a == L"--help" || a == L"-h") { PrintUsage(); return false; }
        else if (a == L"--no-etw")  g_cfg.useEtw = false;
        else if (a == L"--verbose") g_cfg.verbose = true;
        else if (a == L"--quiet")   g_cfg.quiet = true;
        else if (!(v = need(i))) return false;
        else if (a == L"--watch")          g_cfg.watchDirs.push_back(v);
        else if (a == L"--canary")         g_cfg.canaries.push_back(v);
        else if (a == L"--canaries")       g_cfg.canaryFile = v;
        else if (a == L"--log")            g_cfg.logPath = v;
        else if (a == L"--pipe")           g_cfg.pipeName = v;
        else if (a == L"--entropy-min")    g_cfg.entropyMin = _wtof(v);
        else if (a == L"--entropy-rise")   g_cfg.entropyRise = _wtof(v);
        else if (a == L"--entropy-high")   g_cfg.entropyHigh = _wtof(v);
        else if (a == L"--sample-kb")      g_cfg.sampleBytes = static_cast<DWORD>(_wtoi(v)) * 1024;
        else if (a == L"--min-size")       g_cfg.minSize = static_cast<DWORD>(_wtoi(v));
        else if (a == L"--attrib-wait-ms") g_cfg.attribWaitMs = static_cast<DWORD>(_wtoi(v));
        else if (a == L"--canary-wait-ms") g_cfg.canaryAttribWaitMs = static_cast<DWORD>(_wtoi(v));
        else { fwprintf(stderr, L"Unknown option %ls\n", a.c_str()); PrintUsage(); return false; }
    }
    if (g_cfg.watchDirs.empty()) { PrintUsage(); return false; }
    if (g_cfg.sampleBytes < g_cfg.minSize) g_cfg.sampleBytes = g_cfg.minSize;
    return true;
}

static BOOL WINAPI CtrlHandler(DWORD type) {
    switch (type) {
        case CTRL_C_EVENT: case CTRL_BREAK_EVENT: case CTRL_CLOSE_EVENT:
        case CTRL_SHUTDOWN_EVENT: case CTRL_LOGOFF_EVENT:
            g_stop = true;
            if (g_iocp) PostQueuedCompletionStatus(g_iocp, 0, kStopKey, nullptr);
            return TRUE;
        default:
            return FALSE;
    }
}

// ----------------------------------------------------------------------------
//  main
// ----------------------------------------------------------------------------
int wmain(int argc, wchar_t** argv) {
    if (!ParseArgs(argc, argv)) return 2;
    g_selfPid = GetCurrentProcessId();
    g_proc.Init();

    g_cfg.logPath = FullPath(g_cfg.logPath);
    g_logLower = Lower(g_cfg.logPath);
    if (!g_emit.OpenLog(g_cfg.logPath)) {
        fwprintf(stderr, L"Cannot open log %ls (error %lu)\n", g_cfg.logPath.c_str(), GetLastError());
        return 1;
    }

    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
    g_pipeStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_iocp || !g_pipeStopEvent) { EmitError("startup", GetLastError()); return 1; }
    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    std::thread pipeThread(PipeThread);

    // Watch roots
    for (auto& d : g_cfg.watchDirs) {
        d = FullPath(d);
        DWORD a = GetFileAttributesW(d.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
            EmitError("watch_root_not_a_directory", GetLastError(), d);
            continue;
        }
        g_watchLower.push_back(Lower(d));
    }

    // Canaries
    if (!g_cfg.canaryFile.empty() && !LoadCanaryFile(g_cfg.canaryFile))
        EmitError("load_canary_file", GetLastError(), g_cfg.canaryFile);
    for (const auto& c : g_cfg.canaries) {
        std::wstring full = FullPath(c);
        std::wstring low = Lower(full);
        g_canarySet.insert(low);
        if (!IsUnderWatch(low)) EmitError("canary_outside_watched_dirs", 0, full);
        else if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES)
            EmitError("canary_missing", GetLastError(), full);
    }

    {
        std::string dirs = "[";
        for (size_t i = 0; i < g_cfg.watchDirs.size(); ++i) {
            if (i) dirs += ',';
            dirs += "\"" + JsonEscape(Utf8(g_cfg.watchDirs[i])) + "\"";
        }
        dirs += "]";
        Json j("sensor_start");
        j.UInt("sensor_pid", g_selfPid).Raw("watch", dirs)
         .UInt("canaries", g_canarySet.size())
         .Num("entropy_min", g_cfg.entropyMin).Num("entropy_rise", g_cfg.entropyRise)
         .Num("entropy_high", g_cfg.entropyHigh)
         .UInt("sample_bytes", g_cfg.sampleBytes).UInt("min_size", g_cfg.minSize)
         .Str("log", g_cfg.logPath).Str("pipe", g_cfg.pipeName);
        g_emit.Emit(j);
    }

    // ETW (PID attribution)
    EtwSession etw;
    g_devPaths.Build();
    if (g_cfg.useEtw) {
        ULONG st = etw.Start();
        if (st != ERROR_SUCCESS) {
            EmitError(st == ERROR_ACCESS_DENIED ? "etw_start_access_denied_run_as_admin"
                                                : "etw_start", st);
            g_cfg.useEtw = false;   // keep running, but PIDs will be "unavailable"
        }
    }

    // Arm watches BEFORE the baseline scan, so changes made during the scan
    // are still captured (they queue on the completion port).
    std::vector<Watch> watches;
    watches.reserve(g_watchLower.size());
    for (const auto& d : g_cfg.watchDirs) {
        if (std::find(g_watchLower.begin(), g_watchLower.end(), Lower(d)) == g_watchLower.end())
            continue;
        Watch w;
        w.root = d;
        w.buf.resize(kWatchBufBytes / sizeof(DWORD));
        w.h = CreateFileW(d.c_str(), FILE_LIST_DIRECTORY,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
        if (w.h == INVALID_HANDLE_VALUE) { EmitError("open_watch_dir", GetLastError(), d); continue; }
        watches.push_back(std::move(w));
    }
    for (size_t i = 0; i < watches.size(); ++i) {
        CreateIoCompletionPort(watches[i].h, g_iocp, static_cast<ULONG_PTR>(i), 0);
        Arm(watches[i]);
    }
    if (watches.empty()) {
        // Watching nothing would look healthy but detect nothing. Stop loudly.
        EmitError("no_valid_watch_dirs", 0, L"check the --watch paths; sensor is stopping");
        fwprintf(stderr, L"\nERROR: none of the --watch folders exist. Check the paths "
                         L"(e.g. C:\\Users\\<your account>\\Documents). Stopping.\n");
        g_stop = true;
    }

    // Baseline scan
    {
        ULONGLONG t0 = NowFt();
        size_t files = 0, small = 0, skipped = 0, errors = 0;
        for (const auto& w : watches) BaselineScan(w.root, files, small, skipped, errors);
        Json j("baseline_complete");
        j.UInt("files_baselined", files).UInt("skipped_small", small)
         .UInt("skipped_reparse_or_cloud", skipped).UInt("errors", errors)
         .UInt("elapsed_ms", (NowFt() - t0) / kMs).Bool("etw_attribution", g_cfg.useEtw);
        g_emit.Emit(j);
    }

    // Main loop
    std::vector<BYTE> copy(kWatchBufBytes);
    ULONGLONG lastBeat = NowFt();
    while (!g_stop) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = nullptr;
        BOOL ok = GetQueuedCompletionStatus(g_iocp, &bytes, &key, &pov, 50);
        ULONGLONG now = NowFt();

        if (key == kStopKey && pov == nullptr && ok) break;

        if (pov && key < watches.size()) {
            Watch& w = watches[key];
            w.armed = false;
            if (!ok) {
                DWORD e = GetLastError();
                if (e == ERROR_OPERATION_ABORTED) { /* shutting down */ }
                else if (e == ERROR_NOTIFY_ENUM_DIR) {
                    Json j("overflow"); j.Str("root", w.root); g_emit.Emit(j);
                    Arm(w);
                } else {
                    EmitError("watch_failed", e, w.root);   // e.g. directory deleted
                }
            } else if (bytes == 0) {
                // Buffer overflowed: some notifications were lost.
                Json j("overflow"); j.Str("root", w.root); g_emit.Emit(j);
                Arm(w);
            } else {
                // Copy first, re-arm immediately, then parse, to minimise the
                // window in which changes are not being captured.
                std::memcpy(copy.data(), w.buf.data(), bytes);
                Arm(w);
                HandleNotifications(w, copy.data(), bytes, now);
            }
        }

        ProcessPending(now);

        if (now - lastBeat >= g_cfg.heartbeatMs * kMs) {
            lastBeat = now;
            g_attrib.Prune(now);
            g_proc.Prune();
            for (auto it = g_removed.begin(); it != g_removed.end();)
                it = (now - it->second.t > 60 * kSec) ? g_removed.erase(it) : std::next(it);

            Json j("heartbeat");
            j.UInt("tracked_files", g_baseline.size()).UInt("pending", g_pending.size())
             .UInt("queue_depth", g_emit.QueueDepth()).UInt("dropped", g_emit.Dropped())
             .UInt("etw_events", g_etwEvents.load()).UInt("attrib_paths", g_attrib.PathCount())
             .Bool("controller_connected", g_pipeConnected.load())
             .Bool("etw_attribution", g_cfg.useEtw);
            g_emit.Emit(j);
        }
    }

    // Shutdown: flush pending events, stop I/O, stop ETW, drain the pipe.
    ProcessPending(NowFt() + 60 * kSec);
    for (auto& w : watches) {
        if (w.armed) CancelIoEx(w.h, &w.ov);
    }
    for (auto& w : watches) {
        if (w.armed) {
            DWORD b; ULONG_PTR k; LPOVERLAPPED o;
            GetQueuedCompletionStatus(g_iocp, &b, &k, &o, 500);
        }
        CloseHandle(w.h);
    }
    etw.Stop();

    g_emit.Emit(Json("shutdown"));
    for (int i = 0; i < 20 && g_pipeConnected && g_emit.QueueDepth() > 0; ++i) Sleep(50);
    g_pipeStop = true;
    SetEvent(g_pipeStopEvent);
    pipeThread.join();

    g_emit.CloseLog();
    CloseHandle(g_pipeStopEvent);
    CloseHandle(g_iocp);
    return 0;
}
