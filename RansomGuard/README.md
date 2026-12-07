# RansomGuard

Real-time ransomware behavior detection and automated host containment for Windows.

RansomGuard is an individual, semester-long security project for CIS4365 (Disaster Prep and Readiness) by Nicolas Gerber. A C++ sensor watches protected folders for the behavior of file-encrypting ransomware, and a Python controller decides when to act: it terminates the offending process, isolates the machine from the network, and writes an incident report.

> **Safety warning.** RansomGuard kills processes and disables networking when it believes an attack is under way. Run it **only inside an isolated virtual machine**, never on a machine you care about. This repository contains **no malware samples**, and none should ever be added.

## How it works

```
 Protected folders ──► C++ sensor ──(named pipe, JSON lines)──► Python controller ──► kill process
 (+ canary files)      ReadDirectoryChangesW                    decision engine       block network
                       ETW process attribution                  incident report       signal host agent
                       entropy vs. baseline                                                  │
                                                                                             ▼
                                                              Host PC: host agent unplugs the VM's virtual network cable
```

| Part | File | Language | Runs on |
|---|---|---|---|
| Sensor | `ransomguard_sensor.cpp` | C++17 | Guest VM (Administrator) |
| Controller | `ransomguard_controller.py` | Python 3.8+ (standard library only) | Guest VM (Administrator) |
| Host agent | `ransomguard_controller.py host-agent` | Python 3.8+ | Host PC |

**Default decision rules** (all thresholds can be changed on the command line):

| Evidence from the sensor | Response |
|---|---|
| Canary file modified, renamed, or deleted | Contain immediately |
| Canary file only opened | Alert only (`--canary-open-action contain` to act) |
| One suspicious (high-entropy) write | Log only |
| 10 or more distinct suspicious files within 5 seconds | Contain |
| Sensor crashes or goes silent | Alert (`--contain-on-sensor-loss` to act) |

**Containment order:** log the decision (flushed to disk) → terminate the attributed process tree → block the network (firewall rules, disable adapters, signal the VirtualBox host) → write the incident report (JSON and Markdown).

## Requirements

- Windows 10 or 11 (x64) guest VM, run as **Administrator** (needed for ETW process attribution and containment)
- Microsoft C++ compiler: [Build Tools for Visual Studio](https://visualstudio.microsoft.com/downloads/) with the "Desktop development with C++" workload
- Python 3.8 or newer. There is nothing to `pip install`; the controller uses only the standard library
- VirtualBox on the host, with **Guest Additions** installed in the guest (needed only for the host-side network isolation)

## Build the sensor

Open the **x64 Native Tools Command Prompt for VS** and run, from the folder containing the source:

```bat
cl /std:c++17 /EHsc /O2 /W4 /DUNICODE /D_UNICODE ransomguard_sensor.cpp /link tdh.lib advapi32.lib user32.lib
```

This produces `ransomguard_sensor.exe`.

## Configure canary files

1. Create a few decoy files (for example, documents with believable names) inside a folder you will protect.
2. Copy `config/canaries.example.txt` to `C:\RansomGuard\canaries.txt` and list one canary path per line. Every canary must be inside a folder passed to `--watch`.

## Run

**In the guest VM, in two elevated terminals:**

```bat
:: Terminal 1 - sensor
ransomguard_sensor.exe --watch C:\Users\victim\Documents ^
                       --canaries C:\RansomGuard\canaries.txt ^
                       --log C:\RansomGuard\sensor_log.jsonl

:: Terminal 2 - controller (add --dry-run to decide and report without acting)
python ransomguard_controller.py run
```

**On the host PC** (replace the VM name with yours):

```bat
python ransomguard_controller.py host-agent --vm "Win10-Lab"
```

Run `ransomguard_sensor.exe --help` and `python ransomguard_controller.py <command> --help` to see every option.

## Other commands

| Command | Where | Purpose |
|---|---|---|
| `replay <sensor_log.jsonl>` | any | Run a saved sensor log through the decision logic with no actions taken, to tune thresholds |
| `restore-network` | guest | Undo the firewall and adapter isolation after a test |
| `host-restore-link --vm NAME` | host | Plug the VM's virtual network cable back in |
| `reset-vm --vm NAME --snapshot SNAP` | host | Power off, restore a clean snapshot, restart |

## Testing safely

- Start with `--dry-run`. The controller logs the decision it *would* make and takes no action.
- Use `replay` on a saved sensor log to check thresholds without repeating risky tests.
- Touching a canary file triggers containment, so only do that in a disposable VM (or with `--dry-run`).
- Any test with real ransomware must be done only in an isolated environment approved by your instructor. Take a VirtualBox snapshot first and restore it afterward.

## Repository contents

```
ransomguard_sensor.cpp        C++ sensor
ransomguard_controller.py     Python controller and host agent
config/canaries.example.txt   Example canary list
docs/                         Screenshots, sample sensor log, sample incident report, demo notes
README.md
```

## Limitations

- User-mode only. Boot-sector attacks (such as Petya) act before Windows loads and are not detected.
- Entropy is measured on the first 64 KB of each file, and files under 4 KB are skipped.
- Some files can be changed before containment; this is a detect-and-contain tool, not a substitute for backups.
- Network isolation from the host requires VirtualBox. Windows only.

## License and use

Coursework project, provided for educational use. Add a `LICENSE` file if you want to allow reuse.
