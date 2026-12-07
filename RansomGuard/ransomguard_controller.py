#!/usr/bin/env python3
"""
RansomGuard - Python Response Controller
CIS4365 project - Nicolas Gerber

Reads detections from the C++ sensor (ransomguard_sensor.exe) over the
named pipe  \\\\.\\pipe\\ransomguard  and decides when to act.

Decision logic (from "Gaps to resolve before coding", section 3)
---------------------------------------------------------------
  * Canary touched (modified / renamed / deleted)  -> contain immediately
  * Single high-entropy write                      -> log only
  * Burst: >= 10 distinct suspicious files in 5 s  -> contain
  * canary_open (a canary was only opened/read)    -> alert by default
    (Explorer previews and backups also open files; use
     --canary-open-action contain to make it a containment trigger)

Containment, in order
---------------------
  1. Log the decision to disk (fsync) BEFORE acting.
  2. Terminate the attributed process tree (taskkill /T /F), after
     re-checking that the PID still belongs to the same image (to guard
     against PID reuse) and that it is not a critical Windows process.
  3. Isolate the host:
       a. Windows Firewall block-all rules (netsh)   - in the guest, instant
       b. Disable network adapters (PowerShell)     - in the guest
       c. Signal the VirtualBox host through a guest property, so the
          host agent pulls the VM's virtual network cable with VBoxManage.
          Malware inside the guest cannot undo that.
  4. Write an incident report (JSON + Markdown) for after-action review.

Where each part runs
--------------------
  GUEST VM (elevated):  ransomguard_sensor.exe ...
                        python ransomguard_controller.py run
  HOST PC:              python ransomguard_controller.py host-agent --vm "Win10-Lab"

Other commands
--------------
  replay <sensor_log.jsonl>   Feed a saved sensor log through the decision
                              logic (no actions taken). Use this to tune the
                              thresholds from your WannaCry runs.
  restore-network             Undo the guest-side isolation after a test.
  host-restore-link           (host) Plug the VM's virtual cable back in.
  reset-vm --snapshot NAME    (host) Power off, restore snapshot, restart.

Standard library only; Python 3.8+.
"""

from __future__ import annotations

import argparse
import collections
import ctypes
import datetime as dt
import json
import ntpath
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

IS_WINDOWS = sys.platform == "win32"

PIPE_DEFAULT = r"\\.\pipe\ransomguard"
FW_RULE_IN = "RansomGuard-Isolate-In"
FW_RULE_OUT = "RansomGuard-Isolate-Out"
GUEST_PROP = "/RansomGuard/Isolate"
GUEST_PROP_ACK = "/RansomGuard/IsolateAck"
# Newer Guest Additions keep VBoxControl.exe in a subfolder ("VBoxGuest" or
# "Bin"); older versions put it in the main folder or System32. We try each.
_GA_DIR = r"C:\Program Files\Oracle\VirtualBox Guest Additions"
VBOXCONTROL_CANDIDATES = [
    os.path.join(_GA_DIR, "VBoxGuest", "VBoxControl.exe"),
    os.path.join(_GA_DIR, "Bin", "VBoxControl.exe"),
    os.path.join(_GA_DIR, "VBoxControl.exe"),
    os.path.join(_GA_DIR, "Tools", "VBoxControl.exe"),
    os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "VBoxControl.exe"),
]
VBOXCONTROL_DEFAULT = ""  # empty = find it automatically


def find_vboxcontrol(override: str = "") -> Optional[str]:
    """Locate VBoxControl.exe: the --vboxcontrol path if given, else the known spots, else PATH."""
    if override:
        return override if os.path.exists(override) else shutil.which(override)
    for c in VBOXCONTROL_CANDIDATES:
        if os.path.exists(c):
            return c
    return shutil.which("VBoxControl.exe") or shutil.which("VBoxControl")
VBOXMANAGE_DEFAULT = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

# Killing these crashes Windows. They are protected only when they run from
# System32, so a sample named "lsass.exe" in a temp folder can still be killed.
CRITICAL_IMAGES = {
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe", "lsaiso.exe",
}

TRUSTED_ATTRIBUTION = {"etw_write", "etw_open"}


# ---------------------------------------------------------------------------
#  Time helpers (the sensor writes UTC ISO-8601 with milliseconds and a Z)
# ---------------------------------------------------------------------------
def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(s: Optional[str]) -> Optional[dt.datetime]:
    if not s:
        return None
    try:
        return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def event_time(ev: Dict[str, Any]) -> dt.datetime:
    """When the sensor saw the change (detected_at), falling back to emit time."""
    return parse_ts(ev.get("detected_at")) or parse_ts(ev.get("ts")) or utcnow()


# ---------------------------------------------------------------------------
#  Controller log (JSON lines; every line is fsync'd before any action)
# ---------------------------------------------------------------------------
class DecisionLog:
    def __init__(self, path: Optional[Path], quiet: bool = False):
        self.path = path
        self.quiet = quiet
        self._fh = None
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(path, "a", encoding="utf-8")

    def write(self, level: str, kind: str, message: str, durable: bool = False, **fields: Any) -> None:
        rec = {"ts": iso(utcnow()), "level": level, "kind": kind, "message": message}
        rec.update(fields)
        if self._fh:
            self._fh.write(json.dumps(rec, default=str) + "\n")
            self._fh.flush()
            if durable:
                os.fsync(self._fh.fileno())
        if not self.quiet or level in ("ALERT", "CONTAIN", "ERROR"):
            print(f"[{rec['ts']}] {level:<7} {kind}: {message}", flush=True)

    def close(self) -> None:
        if self._fh:
            self._fh.close()


# ---------------------------------------------------------------------------
#  Windows process helpers (ctypes, no third-party modules)
# ---------------------------------------------------------------------------
if IS_WINDOWS:
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _CREATE_NO_WINDOW = 0x08000000


def image_for_pid(pid: int) -> Optional[str]:
    """Full image path of a running process, or None if it has exited."""
    if not IS_WINDOWS or pid <= 0:
        return None
    h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        _k32.CloseHandle(h)


def run_cmd(args: List[str], timeout: int = 20) -> Dict[str, Any]:
    """Run a command and return {ok, rc, output}; never raises."""
    try:
        kw: Dict[str, Any] = {}
        if IS_WINDOWS:
            kw["creationflags"] = _CREATE_NO_WINDOW
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kw)
        out = (p.stdout or "") + (p.stderr or "")
        return {"ok": p.returncode == 0, "rc": p.returncode, "output": out.strip()[:2000]}
    except FileNotFoundError:
        return {"ok": False, "rc": None, "output": f"not found: {args[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "rc": None, "output": f"timed out after {timeout}s"}
    except OSError as e:
        return {"ok": False, "rc": None, "output": str(e)}


def powershell(script: str, timeout: int = 30) -> Dict[str, Any]:
    return run_cmd(["powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-Command", script], timeout)


# ---------------------------------------------------------------------------
#  Containment actions (guest side)
# ---------------------------------------------------------------------------
class Actions:
    def __init__(self, cfg: argparse.Namespace, log: DecisionLog):
        self.cfg = cfg
        self.log = log
        self.dry = cfg.dry_run or not IS_WINDOWS
        self.state_file = Path(cfg.report_dir) / "isolation_state.json"
        windir = os.environ.get("SystemRoot", r"C:\Windows")
        self.system32 = os.path.normcase(os.path.join(windir, "System32")) + os.sep

    def _result(self, action: str, target: str, ok: bool, detail: str) -> Dict[str, Any]:
        return {"ts": iso(utcnow()), "action": action, "target": target, "ok": ok,
                "detail": detail, "dry_run": self.dry}

    # -- process termination ------------------------------------------------
    def kill_check(self, pid: int, expected_image: str, protected: set) -> Optional[str]:
        """Return a reason NOT to kill, or None if it is safe."""
        if pid <= 4:
            return "PID 0/4 is the kernel"
        if pid in protected:
            return "PID is RansomGuard itself"
        if self.dry:
            return None
        current = image_for_pid(pid)
        if current is None:
            return "process already exited"
        if expected_image and os.path.normcase(current) != os.path.normcase(expected_image):
            return f"PID reused: now {current}, sensor reported {expected_image}"
        base = os.path.basename(current).lower()
        if base in CRITICAL_IMAGES and os.path.normcase(current).startswith(self.system32):
            return f"critical Windows process ({base})"
        return None

    def terminate(self, pid: int, image: str) -> Dict[str, Any]:
        if self.dry:
            return self._result("terminate", f"{pid} {image}", True, "dry run")
        r = run_cmd(["taskkill", "/PID", str(pid), "/T", "/F"])
        # Confirm it is really gone.
        gone = False
        for _ in range(10):
            if image_for_pid(pid) is None:
                gone = True
                break
            time.sleep(0.1)
        return self._result("terminate", f"{pid} {image}", gone, r["output"])

    # -- network isolation -----------------------------------------------------
    def isolate_firewall(self) -> Dict[str, Any]:
        """Explicit block rules override every allow rule, in and out."""
        if self.dry:
            return self._result("firewall_block", "all profiles", True, "dry run")
        out = []
        ok = True
        run_cmd(["netsh", "advfirewall", "set", "allprofiles", "state", "on"])
        for name, direction in ((FW_RULE_OUT, "out"), (FW_RULE_IN, "in")):
            run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
            r = run_cmd(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}",
                         f"dir={direction}", "action=block", "enable=yes", "profile=any"])
            ok = ok and r["ok"]
            out.append(f"{direction}: {r['output']}")
        return self._result("firewall_block", "all profiles", ok, " | ".join(out))

    def isolate_adapters(self) -> Dict[str, Any]:
        if self.dry:
            return self._result("disable_adapters", "all", True, "dry run")
        script = ("$a = @(Get-NetAdapter | Where-Object { $_.Status -ne 'Disabled' }); "
                  "$a | Disable-NetAdapter -Confirm:$false; "
                  "ConvertTo-Json -Compress @($a | ForEach-Object { $_.Name })")
        r = powershell(script)
        names: List[str] = []
        try:
            parsed = json.loads(r["output"].splitlines()[-1]) if r["output"] else []
            names = parsed if isinstance(parsed, list) else [parsed]
        except (ValueError, IndexError):
            pass
        if names:
            self._save_state({"disabled_adapters": names})
        return self._result("disable_adapters", ", ".join(names) or "none found",
                            r["ok"], r["output"][-500:])

    def signal_host(self, incident_id: str) -> Dict[str, Any]:
        """Ask the VirtualBox host agent to unplug the VM's virtual cable."""
        if self.dry:
            return self._result("vbox_signal_host", GUEST_PROP, True, "dry run")
        exe = find_vboxcontrol(self.cfg.vboxcontrol)
        if not exe:
            return self._result("vbox_signal_host", GUEST_PROP, False,
                                "VBoxControl.exe not found (Guest Additions installed? "
                                "or pass --vboxcontrol <path>)")
        r = run_cmd([exe, "guestproperty", "set", GUEST_PROP, f"{iso(utcnow())} {incident_id}"])
        return self._result("vbox_signal_host", GUEST_PROP, r["ok"], r["output"])

    def isolate(self, incident_id: str) -> List[Dict[str, Any]]:
        results = []
        mode = self.cfg.isolation
        if mode in ("firewall", "both"):
            results.append(self.isolate_firewall())
        if self.cfg.vbox_signal:
            results.append(self.signal_host(incident_id))
        # Adapters last: disabling them can take a second or two.
        if mode in ("adapters", "both"):
            results.append(self.isolate_adapters())
        return results

    # -- restore after a test ---------------------------------------------
    def restore(self) -> List[Dict[str, Any]]:
        results = []
        for name in (FW_RULE_OUT, FW_RULE_IN):
            r = run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
            results.append(self._result("firewall_unblock", name, r["ok"], r["output"]))
        state = self._load_state()
        for name in state.get("disabled_adapters", []):
            safe = name.replace("'", "''")
            r = powershell(f"Enable-NetAdapter -Name '{safe}' -Confirm:$false")
            results.append(self._result("enable_adapter", name, r["ok"], r["output"]))
        vbc = find_vboxcontrol(self.cfg.vboxcontrol)
        if vbc:
            r = run_cmd([vbc, "guestproperty", "set", GUEST_PROP])  # no value = delete
            results.append(self._result("vbox_clear_signal", GUEST_PROP, r["ok"], r["output"]))
        try:
            self.state_file.unlink()
        except OSError:
            pass
        return results

    def _save_state(self, data: Dict[str, Any]) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _load_state(self) -> Dict[str, Any]:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}


# ---------------------------------------------------------------------------
#  Decision engine
# ---------------------------------------------------------------------------
class Controller:
    def __init__(self, cfg: argparse.Namespace, actions: Actions, log: DecisionLog, replay: bool = False):
        self.cfg = cfg
        self.actions = actions
        self.log = log
        self.replay = replay
        self.window: "collections.deque[Dict[str, Any]]" = collections.deque()
        self.timeline: "collections.deque[Dict[str, Any]]" = collections.deque(maxlen=500)
        self.protected_pids = {os.getpid()}
        self.sensor_pid: Optional[int] = None
        self.sensor_log: Optional[str] = None
        self.last_seq: Optional[int] = None
        self.network_isolated = False
        self.killed: set = set()
        self.incidents: List[Dict[str, Any]] = []
        self.counts: "collections.Counter[str]" = collections.Counter()
        # watchdog
        self.connected = False
        self.armed = False             # heartbeats only start after the baseline scan
        self.last_record = time.monotonic()
        self.silence_alerted = False
        self.saw_shutdown = False

    # -- input ---------------------------------------------------------------
    def handle(self, ev: Dict[str, Any]) -> None:
        self.last_record = time.monotonic()
        self.silence_alerted = False
        etype = ev.get("type", "?")
        self.counts[etype] += 1
        self._check_seq(ev)
        if etype != "heartbeat":
            self.timeline.append(self._compact(ev))

        handler = getattr(self, "_on_" + etype, None)
        if handler:
            handler(ev)

    def _check_seq(self, ev: Dict[str, Any]) -> None:
        seq = ev.get("seq")
        if not isinstance(seq, int):
            return
        if ev.get("type") == "sensor_start" or self.last_seq is None:
            self.last_seq = seq
            return
        if seq > self.last_seq + 1:
            self.log.write("WARN", "sequence_gap",
                           f"{seq - self.last_seq - 1} sensor record(s) missing "
                           f"(seq {self.last_seq} -> {seq}); sensor queue may have overflowed")
        self.last_seq = max(self.last_seq, seq)

    def _is_stale(self, ev: Dict[str, Any]) -> bool:
        """Records replayed from the sensor's backlog after a reconnect may be old;
        their PIDs could now belong to a different process. Never act on them."""
        if self.replay:
            return False
        age = (utcnow() - event_time(ev)).total_seconds()
        return age > self.cfg.stale_seconds

    # -- sensor lifecycle ------------------------------------------------------
    def _on_sensor_start(self, ev: Dict[str, Any]) -> None:
        self.sensor_pid = ev.get("sensor_pid")
        if self.sensor_pid:
            self.protected_pids.add(int(self.sensor_pid))
        self.sensor_log = ev.get("log")
        self.saw_shutdown = False
        self.armed = False
        self.log.write("INFO", "sensor_start",
                       f"sensor pid {self.sensor_pid}, watching {ev.get('watch')}, "
                       f"{ev.get('canaries')} canaries",
                       entropy_min=ev.get("entropy_min"), entropy_rise=ev.get("entropy_rise"))

    def _on_baseline_complete(self, ev: Dict[str, Any]) -> None:
        self.armed = True
        self.log.write("INFO", "baseline_complete",
                       f"{ev.get('files_baselined')} files baselined in {ev.get('elapsed_ms')} ms; "
                       f"ETW attribution {'ON' if ev.get('etw_attribution') else 'OFF'}")
        if not ev.get("etw_attribution"):
            self.log.write("ALERT", "no_attribution",
                           "Sensor has no PID attribution (not elevated?). "
                           "Containment will isolate the network but cannot kill a process.")

    def _on_heartbeat(self, ev: Dict[str, Any]) -> None:
        self.armed = True
        if ev.get("dropped"):
            self.log.write("WARN", "sensor_dropped", f"sensor dropped {ev['dropped']} queued records")

    def _on_shutdown(self, ev: Dict[str, Any]) -> None:
        self.saw_shutdown = True
        self.log.write("INFO", "sensor_shutdown", "sensor stopped cleanly")

    # Sensor errors that mean detection is broken or partly blind.
    SERIOUS_SENSOR_ERRORS = {
        "no_valid_watch_dirs", "watch_root_not_a_directory", "open_watch_dir", "watch_failed",
        "canary_outside_watched_dirs", "canary_missing", "load_canary_file",
        "etw_start", "etw_start_access_denied_run_as_admin", "CreateNamedPipe",
    }

    def _on_error(self, ev: Dict[str, Any]) -> None:
        where = ev.get("where")
        level = "ALERT" if where in self.SERIOUS_SENSOR_ERRORS else "WARN"
        self.log.write(level, "sensor_error", f"{where} (win32 {ev.get('win32_error')}) "
                                              f"{ev.get('detail', '')}".strip())
        if where == "no_valid_watch_dirs":
            self.log.write("ALERT", "sensor_blind",
                           "The sensor is watching NO folders, so nothing can be detected. "
                           "Restart it with --watch paths that exist.")

    def _on_overflow(self, ev: Dict[str, Any]) -> None:
        # The watcher's buffer filled up: a huge number of changes at once.
        self.log.write("ALERT", "watch_overflow",
                       f"sensor missed changes under {ev.get('root')} (notification buffer full). "
                       "Mass file activity in progress?")

    # -- detections --------------------------------------------------------
    def _on_canary(self, ev: Dict[str, Any]) -> None:
        if self._is_stale(ev):
            self.log.write("WARN", "stale_ignored", f"old canary record not acted on: {ev.get('path')}")
            return
        self.contain("canary",
                     f"canary {ev.get('action')}: {ev.get('path')}",
                     [ev])

    def _on_canary_open(self, ev: Dict[str, Any]) -> None:
        msg = f"canary opened by pid {ev.get('pid')} ({ev.get('image')}): {ev.get('path')}"
        if self.cfg.canary_open_action == "contain" and not self._is_stale(ev):
            self.contain("canary_open", msg, [ev])
        else:
            self.log.write("ALERT", "canary_open", msg + " (alert only)")

    def _on_file_write(self, ev: Dict[str, Any]) -> None:
        self._consider(ev)

    def _on_file_rename(self, ev: Dict[str, Any]) -> None:
        self._consider(ev)

    def _on_file_delete(self, ev: Dict[str, Any]) -> None:
        if self.cfg.count_deletes:
            self._consider(ev, force=True)

    def _counts_toward_burst(self, ev: Dict[str, Any]) -> bool:
        if ev.get("suspicious"):
            return True
        # New file, no baseline, already high entropy, and not a format that
        # is normally compressed: the encrypted copy of an original we lost track of.
        if (self.cfg.count_new_files and ev.get("new_file") and ev.get("entropy") is not None
                and ev["entropy"] >= self.cfg.entropy_min and not ev.get("known_compressed_ext")):
            return True
        return False

    def _consider(self, ev: Dict[str, Any], force: bool = False) -> None:
        if not force and not self._counts_toward_burst(ev):
            return
        t = event_time(ev)
        if self._is_stale(ev):
            self.log.write("WARN", "stale_ignored", f"old record not counted: {ev.get('path')}")
            return

        self.window.append({"t": t, "path": (ev.get("path") or "").lower(), "ev": ev})
        cutoff = t - dt.timedelta(seconds=self.cfg.burst_window)
        while self.window and self.window[0]["t"] < cutoff:
            self.window.popleft()
        distinct = {w["path"] for w in self.window}

        if len(distinct) >= self.cfg.burst_count:
            evs = [w["ev"] for w in self.window]
            self.window.clear()
            self.contain("burst",
                         f"{len(distinct)} suspicious files in {self.cfg.burst_window:g}s",
                         evs)
        else:
            # Single high-entropy write -> log only.
            self.log.write("ALERT" if ev.get("confidence") == "high" else "INFO",
                           "suspicious_write",
                           f"{ev.get('path')} entropy {ev.get('entropy')} "
                           f"(baseline {ev.get('baseline')}, {ev.get('confidence', 'n/a')}) "
                           f"pid {ev.get('pid')} - log only [{len(distinct)}/{self.cfg.burst_count}]")

    # -- containment -------------------------------------------------------
    def _targets(self, trigger: str, evs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Which PIDs to terminate. Only PIDs the sensor attributed through ETW."""
        hits: "collections.Counter[int]" = collections.Counter()
        info: Dict[int, Dict[str, Any]] = {}
        for ev in evs:
            pid = int(ev.get("pid") or 0)
            if pid <= 4 or ev.get("attribution") not in TRUSTED_ATTRIBUTION:
                continue
            if self.cfg.require_write_attribution and ev.get("attribution") != "etw_write" \
                    and trigger == "burst":
                continue
            hits[pid] += 1
            info.setdefault(pid, {"pid": pid, "image": ev.get("image", ""),
                                  "attribution": ev.get("attribution")})
        if not hits:
            return []
        if trigger != "burst":
            return [dict(info[p], hits=n) for p, n in hits.items()]
        # Burst: the top offender, plus any other process that contributed
        # several files (ransomware often runs more than one process).
        top = hits.most_common(1)[0][0]
        chosen = [p for p, n in hits.items() if p == top or n >= self.cfg.min_pid_hits]
        return [dict(info[p], hits=hits[p]) for p in chosen]

    def contain(self, trigger: str, reason: str, evs: List[Dict[str, Any]]) -> None:
        started = utcnow()
        incident_id = started.strftime("%Y%m%dT%H%M%S") + f"-{len(self.incidents) + 1:03d}"
        all_targets = self._targets(trigger, evs)
        targets = [t for t in all_targets if t["pid"] not in self.killed]

        # 1. Log the decision durably BEFORE acting (spec: log, then terminate).
        self.log.write("CONTAIN", "decision", f"[{incident_id}] {trigger}: {reason}",
                       durable=True, incident=incident_id, targets=targets,
                       isolate=not self.network_isolated)

        results: List[Dict[str, Any]] = []
        # 2. Stop the encryption.
        for t in targets:
            why_not = self.actions.kill_check(t["pid"], t["image"], self.protected_pids)
            if why_not:
                r = self.actions._result("terminate", f"{t['pid']} {t['image']}", False,
                                         f"skipped: {why_not}")
            else:
                r = self.actions.terminate(t["pid"], t["image"])
                if r["ok"]:
                    self.killed.add(t["pid"])
            results.append(r)
            self.log.write("CONTAIN" if r["ok"] else "ERROR", "terminate",
                           f"pid {t['pid']} {t['image']}: "
                           f"{('dry run' if r.get('dry_run') else 'done') if r['ok'] else r['detail']}",
                           incident=incident_id)
        if not targets:
            msg = ("attributed process(es) already terminated in an earlier incident"
                   if all_targets else "no ETW-attributed PID for this trigger")
            self.log.write("WARN", "no_kill_target",
                           msg + ("; network already isolated" if self.network_isolated
                                  else "; isolating network only"),
                           incident=incident_id)

        # 3. Stop the spread.
        if not self.network_isolated and self.cfg.isolation != "none":
            for r in self.actions.isolate(incident_id):
                results.append(r)
                self.log.write("CONTAIN" if r["ok"] else "ERROR", r["action"],
                               f"{r['target']}: "
                               f"{('dry run' if r.get('dry_run') else 'done') if r['ok'] else r['detail']}",
                               incident=incident_id)
            self.network_isolated = True

        # 4. Incident record.
        incident = {
            "incident_id": incident_id,
            "trigger": trigger,
            "reason": reason,
            "decided_at": iso(started),
            "completed_at": iso(utcnow()),
            "first_detection": iso(min(event_time(e) for e in evs)) if evs else None,
            "targets": targets,
            "actions": results,
            "network_isolated": self.network_isolated,
            "dry_run": self.actions.dry,
            "trigger_events": evs[-50:],
            "timeline": list(self.timeline)[-100:],
            "sensor_log": self.sensor_log,
            "thresholds": {"burst_count": self.cfg.burst_count, "burst_window_s": self.cfg.burst_window,
                           "entropy_min": self.cfg.entropy_min},
        }
        self.incidents.append(incident)
        if not self.replay:
            write_report(incident, Path(self.cfg.report_dir))

    # -- watchdog ----------------------------------------------------------
    def on_connected(self) -> None:
        self.connected = True
        self.last_record = time.monotonic()
        self.log.write("INFO", "pipe", f"connected to sensor at {self.cfg.pipe}")

    def on_disconnected(self) -> None:
        was = self.connected
        self.connected = False
        self.armed = False
        if was and not self.saw_shutdown:
            self.log.write("ALERT", "sensor_lost",
                           "pipe closed without a shutdown record - sensor crashed or was killed")
            if self.cfg.contain_on_sensor_loss:
                self.contain("sensor_lost", "sensor disappeared unexpectedly", [])

    def tick(self) -> None:
        if not (self.connected and self.armed) or self.silence_alerted:
            return
        silent = time.monotonic() - self.last_record
        if silent > self.cfg.silence_seconds:
            self.silence_alerted = True
            self.log.write("ALERT", "sensor_silent",
                           f"no record from sensor for {silent:.0f}s (heartbeat is every 5s)")
            if self.cfg.contain_on_sensor_loss:
                self.contain("sensor_silent", f"no heartbeat for {silent:.0f}s", [])

    @staticmethod
    def _compact(ev: Dict[str, Any]) -> Dict[str, Any]:
        keep = ("ts", "seq", "type", "action", "path", "old_path", "pid", "image", "attribution",
                "entropy", "baseline", "delta", "confidence", "suspicious", "baseline_source")
        return {k: ev[k] for k in keep if k in ev}


# ---------------------------------------------------------------------------
#  Incident report (JSON for tooling, Markdown for people)
# ---------------------------------------------------------------------------
def write_report(inc: Dict[str, Any], report_dir: Path) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    base = report_dir / f"incident_{inc['incident_id']}"
    base.with_suffix(".json").write_text(json.dumps(inc, indent=2, default=str), encoding="utf-8")

    L = [f"# RansomGuard Incident {inc['incident_id']}", ""]
    L += ["## Summary", "",
          f"- **Trigger:** {inc['trigger']} - {inc['reason']}",
          f"- **First detection:** {inc['first_detection']}",
          f"- **Containment decided:** {inc['decided_at']}",
          f"- **Containment completed:** {inc['completed_at']}",
          f"- **Network isolated:** {'yes' if inc['network_isolated'] else 'no'}",
          f"- **Dry run:** {'yes' if inc['dry_run'] else 'no'}",
          f"- **Sensor log:** {inc.get('sensor_log') or 'n/a'}", ""]
    L += ["## Attributed processes", ""]
    if inc["targets"]:
        L += ["| PID | Image | Attribution | Files |", "|---|---|---|---|"]
        L += [f"| {t['pid']} | {t['image']} | {t['attribution']} | {t['hits']} |" for t in inc["targets"]]
    else:
        L.append("No process could be attributed (network isolation only).")
    L += ["", "## Actions taken", "", "| Time (UTC) | Action | Target | Result | Detail |",
          "|---|---|---|---|---|"]
    for a in inc["actions"]:
        detail = str(a.get("detail", "")).replace("|", "/").replace("\n", " ")[:120]
        L.append(f"| {a['ts']} | {a['action']} | {a['target']} | "
                 f"{'OK' if a['ok'] else 'FAILED'} | {detail} |")
    L += ["", "## Timeline (most recent sensor records)", "",
          "| Time (UTC) | Type | Path | PID | Entropy | Baseline |", "|---|---|---|---|---|---|"]
    for e in inc["timeline"][-40:]:
        L.append(f"| {e.get('ts', '')} | {e.get('type', '')} {e.get('action', '')} | "
                 f"{e.get('path', '')} | {e.get('pid', '')} | {e.get('entropy', '')} | "
                 f"{e.get('baseline', '')} |")
    L += ["", "## Recovery checklist", "",
          "1. Keep the VM isolated; capture memory/disk if needed for analysis.",
          "2. Review the sensor log and this report for the full list of affected files.",
          "3. Restore the VM from the clean snapshot (`reset-vm` on the host).",
          "4. Run `restore-network` (guest) and `host-restore-link` (host) only after the reset.", ""]
    base.with_suffix(".md").write_text("\n".join(L), encoding="utf-8")


# ---------------------------------------------------------------------------
#  Pipe reader thread
#  Reads complete newline-terminated lines only; a partial line left when the
#  sensor disconnects is discarded, never parsed.
# ---------------------------------------------------------------------------
class PipeReader(threading.Thread):
    def __init__(self, pipe: str, q: "queue.Queue[tuple]"):
        super().__init__(daemon=True)
        self.pipe = pipe
        self.q = q

    def run(self) -> None:
        warned = None
        while True:
            try:
                fh = open(self.pipe, "rb")
            except FileNotFoundError:
                if warned != "missing":
                    self.q.put(("status", "waiting for sensor (pipe not found)"))
                    warned = "missing"
                time.sleep(1)
                continue
            except PermissionError:
                if warned != "denied":
                    self.q.put(("status", "access denied opening pipe - run the controller as Administrator"))
                    warned = "denied"
                time.sleep(2)
                continue
            except OSError as e:  # ERROR_PIPE_BUSY etc.
                if warned != "busy":
                    self.q.put(("status", f"pipe unavailable ({e}); retrying"))
                    warned = "busy"
                time.sleep(0.5)
                continue

            warned = None
            self.q.put(("connected", None))
            try:
                with fh:
                    for raw in fh:
                        if not raw.endswith(b"\n"):
                            break  # partial record at disconnect - drop it
                        self.q.put(("line", raw.decode("utf-8", "replace")))
            except OSError:
                pass
            self.q.put(("disconnected", None))
            time.sleep(0.5)


# ---------------------------------------------------------------------------
#  Commands
# ---------------------------------------------------------------------------
def cmd_run(cfg: argparse.Namespace) -> int:
    if not IS_WINDOWS:
        print("The 'run' command only works on Windows. Use 'replay' elsewhere.", file=sys.stderr)
        return 2
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("WARNING: not elevated. The pipe only admits Administrators, and "
              "process termination / isolation need admin rights.", file=sys.stderr)

    log = DecisionLog(Path(cfg.log), cfg.quiet)
    actions = Actions(cfg, log)
    ctrl = Controller(cfg, actions, log)
    log.write("INFO", "controller_start",
              f"burst {cfg.burst_count} files/{cfg.burst_window:g}s, isolation={cfg.isolation}, "
              f"vbox_signal={cfg.vbox_signal}, dry_run={actions.dry}")

    q: "queue.Queue[tuple]" = queue.Queue()
    PipeReader(cfg.pipe, q).start()
    try:
        while True:
            try:
                kind, payload = q.get(timeout=1.0)
            except queue.Empty:
                ctrl.tick()
                continue
            if kind == "line":
                try:
                    ev = json.loads(payload)
                except ValueError:
                    log.write("WARN", "bad_record", f"unparseable line: {payload[:200]!r}")
                    continue
                ctrl.handle(ev)
            elif kind == "connected":
                ctrl.on_connected()
            elif kind == "disconnected":
                ctrl.on_disconnected()
            elif kind == "status":
                log.write("INFO", "pipe", payload)
            ctrl.tick()
    except KeyboardInterrupt:
        log.write("INFO", "controller_stop", f"stopped; {len(ctrl.incidents)} incident(s) this session")
    finally:
        log.close()
    return 0


def cmd_replay(cfg: argparse.Namespace) -> int:
    """Run a saved sensor log through the decision logic. No actions are taken."""
    cfg.dry_run = True
    log = DecisionLog(None, quiet=cfg.quiet)
    ctrl = Controller(cfg, Actions(cfg, log), log, replay=True)
    bad = 0
    with open(cfg.sensor_log, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ctrl.handle(json.loads(line))
            except ValueError:
                bad += 1
    print("\n=== Replay summary ===")
    print(f"records: {sum(ctrl.counts.values())}  ({dict(ctrl.counts)})  unparseable: {bad}")
    print(f"thresholds: {cfg.burst_count} files in {cfg.burst_window:g}s, entropy >= {cfg.entropy_min}")
    if not ctrl.incidents:
        print("No containment would have been triggered.")
    for inc in ctrl.incidents:
        first = parse_ts(inc["first_detection"]) if inc["first_detection"] else None
        lag = ""
        if first and inc["trigger_events"]:
            last = max(event_time(e) for e in inc["trigger_events"])
            lag = f", {(last - first).total_seconds():.2f}s from first to trigger"
        pids = ", ".join(f"{t['pid']} ({ntpath.basename(t['image'])}, {t['hits']} files)"
                         for t in inc["targets"]) or "none attributed"
        print(f"- {inc['trigger']}: {inc['reason']} | first detection {inc['first_detection']}{lag} | kill: {pids}")
    return 0


def cmd_restore(cfg: argparse.Namespace) -> int:
    if not IS_WINDOWS:
        print("restore-network only works on Windows.", file=sys.stderr)
        return 2
    log = DecisionLog(Path(cfg.log), False)
    for r in Actions(cfg, log).restore():
        log.write("INFO" if r["ok"] else "WARN", r["action"], f"{r['target']}: {r['detail'] or 'ok'}")
    log.close()
    return 0


# -- host side (VirtualBox) ---------------------------------------------------
def _vbox(cfg: argparse.Namespace, *args: str, timeout: int = 60) -> Dict[str, Any]:
    exe = cfg.vboxmanage if os.path.exists(cfg.vboxmanage) else (shutil.which("VBoxManage") or cfg.vboxmanage)
    return run_cmd([exe, *args], timeout)


def _get_guest_prop(cfg: argparse.Namespace, name: str) -> Optional[str]:
    r = _vbox(cfg, "guestproperty", "get", cfg.vm, name, timeout=10)
    out = r["output"]
    if r["ok"] and out.startswith("Value:"):
        return out[len("Value:"):].strip()
    return None


def cmd_host_agent(cfg: argparse.Namespace) -> int:
    """Runs on the HOST. Polls the guest property the controller sets, and
    unplugs the VM's virtual network cable(s) when it changes."""
    print(f"Host agent watching VM '{cfg.vm}' property {GUEST_PROP} (Ctrl+C to stop)")
    last = _get_guest_prop(cfg, GUEST_PROP)
    if last:
        print(f"note: property already set ({last}); waiting for a new value")
    try:
        while True:
            val = _get_guest_prop(cfg, GUEST_PROP)
            if val and val != last:
                print(f"[{iso(utcnow())}] ISOLATE requested by guest: {val}")
                for nic in range(1, cfg.nics + 1):
                    r = _vbox(cfg, "controlvm", cfg.vm, f"setlinkstate{nic}", "off")
                    print(f"  NIC {nic} cable unplugged: {'OK' if r['ok'] else r['output']}")
                _vbox(cfg, "guestproperty", "set", cfg.vm, GUEST_PROP_ACK, iso(utcnow()))
            last = val
            time.sleep(cfg.poll)
    except KeyboardInterrupt:
        return 0


def cmd_host_restore_link(cfg: argparse.Namespace) -> int:
    for nic in range(1, cfg.nics + 1):
        r = _vbox(cfg, "controlvm", cfg.vm, f"setlinkstate{nic}", "on")
        print(f"NIC {nic} cable reconnected: {'OK' if r['ok'] else r['output']}")
    return 0


def cmd_reset_vm(cfg: argparse.Namespace) -> int:
    """Power off, restore the clean snapshot, and start the VM again."""
    print(f"Powering off {cfg.vm} ...")
    _vbox(cfg, "controlvm", cfg.vm, "poweroff")
    time.sleep(3)  # let the session unlock
    r = _vbox(cfg, "snapshot", cfg.vm, "restore", cfg.snapshot, timeout=300)
    print(f"Restore snapshot '{cfg.snapshot}': {'OK' if r['ok'] else r['output']}")
    if not r["ok"]:
        return 1
    if not cfg.no_start:
        r = _vbox(cfg, "startvm", cfg.vm, "--type", cfg.start_type)
        print(f"Start VM: {'OK' if r['ok'] else r['output']}")
    return 0


# ---------------------------------------------------------------------------
#  CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="RansomGuard response controller")
    sub = p.add_subparsers(dest="command", required=True)

    def decision_opts(sp: argparse.ArgumentParser) -> None:
        g = sp.add_argument_group("decision thresholds (tune from your WannaCry runs)")
        g.add_argument("--burst-count", type=int, default=10, help="distinct suspicious files (default 10)")
        g.add_argument("--burst-window", type=float, default=5.0, help="seconds (default 5)")
        g.add_argument("--entropy-min", type=float, default=7.5,
                       help="entropy for counting brand-new files (default 7.5)")
        g.add_argument("--no-count-new-files", dest="count_new_files", action="store_false",
                       help="only count files the sensor marked suspicious")
        g.add_argument("--count-deletes", action="store_true",
                       help="also count deletions of pre-existing files toward the burst")
        g.add_argument("--min-pid-hits", type=int, default=3,
                       help="in a burst, also kill other PIDs with at least this many files (default 3)")
        g.add_argument("--require-write-attribution", action="store_true",
                       help="in a burst, only kill PIDs seen WRITING (not just opening) the files")
        g.add_argument("--canary-open-action", choices=("alert", "contain"), default="alert")
        g.add_argument("--stale-seconds", type=float, default=30.0,
                       help="ignore records older than this (backlog after reconnect)")
        g.add_argument("--report-dir", default=r"C:\RansomGuard\reports")
        g.add_argument("--quiet", action="store_true", help="console shows alerts/containment only")
        g.add_argument("--isolation", choices=("both", "firewall", "adapters", "none"), default="both")
        g.add_argument("--no-vbox-signal", dest="vbox_signal", action="store_false",
                       help="do not signal the VirtualBox host agent")
        g.add_argument("--vboxcontrol", default=VBOXCONTROL_DEFAULT,
                       help="path to VBoxControl.exe (default: found automatically)")

    r = sub.add_parser("run", help="(guest) connect to the sensor and respond")
    r.add_argument("--pipe", default=PIPE_DEFAULT)
    r.add_argument("--log", default=r"C:\RansomGuard\controller_log.jsonl")
    r.add_argument("--dry-run", action="store_true", help="decide and report, but take no action")
    r.add_argument("--silence-seconds", type=float, default=15.0)
    r.add_argument("--contain-on-sensor-loss", action="store_true",
                   help="treat a crashed/killed/silent sensor as an attack")
    decision_opts(r)
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", help="run a saved sensor log through the decision logic")
    rp.add_argument("sensor_log")
    rp.add_argument("--pipe", default=PIPE_DEFAULT)
    decision_opts(rp)
    rp.set_defaults(func=cmd_replay, dry_run=True, silence_seconds=15.0, contain_on_sensor_loss=False)

    rs = sub.add_parser("restore-network", help="(guest) undo firewall/adapter isolation")
    rs.add_argument("--log", default=r"C:\RansomGuard\controller_log.jsonl")
    rs.add_argument("--report-dir", default=r"C:\RansomGuard\reports")
    rs.add_argument("--vboxcontrol", default=VBOXCONTROL_DEFAULT)
    rs.set_defaults(func=cmd_restore, dry_run=False)

    def host_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--vm", required=True, help="VirtualBox VM name or UUID")
        sp.add_argument("--vboxmanage", default=VBOXMANAGE_DEFAULT)
        sp.add_argument("--nics", type=int, default=1, help="number of adapters to unplug (default 1)")

    h = sub.add_parser("host-agent", help="(host) unplug the VM's network when the guest asks")
    host_opts(h)
    h.add_argument("--poll", type=float, default=0.5)
    h.set_defaults(func=cmd_host_agent)

    hl = sub.add_parser("host-restore-link", help="(host) plug the VM's network back in")
    host_opts(hl)
    hl.set_defaults(func=cmd_host_restore_link)

    rv = sub.add_parser("reset-vm", help="(host) power off, restore snapshot, restart")
    host_opts(rv)
    rv.add_argument("--snapshot", required=True)
    rv.add_argument("--start-type", choices=("gui", "headless"), default="gui")
    rv.add_argument("--no-start", action="store_true")
    rv.set_defaults(func=cmd_reset_vm)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    cfg = build_parser().parse_args(argv)
    return cfg.func(cfg)


if __name__ == "__main__":
    sys.exit(main())
