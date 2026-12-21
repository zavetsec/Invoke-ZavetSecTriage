<div align="center">

# Invoke-ZavetSecTriage

**Live Windows forensics. No setup. No install. Just run.**

[![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell&logoColor=white)](https://github.com/PowerShell/PowerShell)
[![Platform](https://img.shields.io/badge/Platform-Windows%208.1%2B-0078d4?logo=windows)](https://microsoft.com/windows)
[![Requires](https://img.shields.io/badge/Requires-Administrator-critical)](.)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)](.)
[![License](https://img.shields.io/badge/License-MIT-30d158)](LICENSE)
[![Version](https://img.shields.io/badge/Version-1.5-ff6b00)](CHANGELOG.md)
[![lint](https://github.com/zavetsec/Invoke-ZavetSecTriage/actions/workflows/lint.yml/badge.svg)](https://github.com/zavetsec/Invoke-ZavetSecTriage/actions/workflows/lint.yml)

</div>

---

> **TL;DR** — Drop the script on a Windows host, run as Administrator. **3–5 minutes. ~20 MB ZIP. One HTML report. Fast initial decision.** No setup. No internet by default. No dependencies. No persistent footprint.
>
> **New in 1.5:** [ZavetSec-NetworkConnections](https://github.com/zavetsec/ZavetSec-NetworkConnections) and [Invoke-MBHashCheck](https://github.com/zavetsec/Invoke-MBHashCheck) are now part of this script. Every connection gets a risk score with process context, the DNS cache is checked for DGA and tunnelling, and `-HashLookup` checks every collected binary against MalwareBazaar + ThreatFox and matches the C2 it finds against live connections. One run, one report.
>
> *Designed for the first 5 minutes of an incident — not the full investigation.*

---

## About

Built by a DFIR practitioner with hands-on experience across SOC operations, incident response, and threat hunting. Every design decision in this tool comes from real triage work on real hosts — not from a lab.

The goal was simple: a single script that collects everything an analyst needs in the first five minutes of an incident, with zero preconditions. No agents. No servers. No prior setup. Just PowerShell, which is already on the machine.

Tested across enterprise environments (domain-joined and workgroup), live IR engagements, and EDR-gap scenarios where no pre-deployed tooling was available.

*Built for signal over noise in time-constrained investigations.*

---

## The situation

It's 2 AM. You get the call — host is acting weird, possible compromise. You need to know what's running, what's persisting, what's phoning home. **Right now.**

You don't have time to install agents. You can't push an EDR. The SIEM doesn't cover this box.

Drop `Invoke-ZavetSecTriage.ps1`. Run as Admin. Walk away for 3 minutes. Come back to a ZIP with everything you need — running processes with hashes, network connections, autoruns, scheduled tasks, event logs, PowerShell history, browser history, prefetch execution evidence, named pipes. Flagged by severity. Mapped to MITRE ATT&CK.

That's what this tool is for.

**Design priorities:** speed over completeness, breadth over depth, zero friction over configurability. The goal is signal in under 5 minutes on an unknown host — not a replacement for full forensic acquisition.

---

## Who this is for

- **Incident responders** working live compromised hosts with no pre-deployed tooling
- **Consultants** doing rapid onsite triage with no access to client infrastructure
- **Blue teams** with EDR gaps — specific hosts not covered, agent not deployed, legacy systems
- **SOC analysts** who need a shareable evidence package fast — one ZIP, one HTML, done

---

## Quick start

**Easiest:** download `Invoke-ZavetSecTriage-v1.5.zip` from [Releases](https://github.com/zavetsec/Invoke-ZavetSecTriage/releases/latest), unpack — you get one folder with the script and `iocs.json` side by side — and run from an elevated prompt.

```powershell
# Download script + IOC lists, verify hashes, then run — recommended in sensitive environments
$d = "$env:TEMP\ZavetSecTriage"; New-Item -ItemType Directory $d -Force | Out-Null
$base = 'https://raw.githubusercontent.com/zavetsec/Invoke-ZavetSecTriage/main'
iwr "$base/Invoke-ZavetSecTriage.ps1" -OutFile "$d\Invoke-ZavetSecTriage.ps1"
iwr "$base/iocs.json"                 -OutFile "$d\iocs.json"

# Compare with CHECKSUMS.txt in the repo (CI fails if it is out of date)
Get-FileHash "$d\*" -Algorithm SHA256

& "$d\Invoke-ZavetSecTriage.ps1"
```

```powershell
# Run as Administrator — local collection
.\Invoke-ZavetSecTriage.ps1

# Specify output directory
.\Invoke-ZavetSecTriage.ps1 -OutputDir C:\DFIR

# Fast snapshot — skip SHA256 + Authenticode on binaries when speed beats integrity checks
.\Invoke-ZavetSecTriage.ps1 -SkipHashing

# LITE mode — skip raw EVTX copy for a smaller, faster archive
.\Invoke-ZavetSecTriage.ps1 -Mode LITE

# ONLINE enrichment (opt-in): MalwareBazaar + ThreatFox for every binary, GeoIP for remote IPs
$env:ABUSECH_AUTH_KEY = '<free key from auth.abuse.ch>'   # keeps the key out of shell history
.\Invoke-ZavetSecTriage.ps1 -HashLookup -GeoIP

# Remote via PsExec — runs as SYSTEM, no interaction required
psexec \\TARGET -s -d powershell.exe -NonInteractive -WindowStyle Hidden `
    -ExecutionPolicy Bypass -File "\\share\Invoke-ZavetSecTriage.ps1" `
    -OutputDir "\\share\output"
```

> 📄 **Keep `iocs.json` next to the script.** It holds the attacker tool names, offensive PowerShell tools, command-line and named-pipe patterns. Without it the run still works, but name-based checks are off and the banner and report say so in red. Use `-IocFile <path>` for a custom list.

> ⚠️ **Security note:** In regulated or high-sensitivity environments, download the script to an offline staging machine first, verify the SHA256 hash against `CHECKSUMS.txt`, then deploy from an internal share. Do not execute remote scripts directly in environments where living-off-the-land execution is monitored or restricted.

Output: `TRG_<hostname>_<timestamp>.zip` in the specified directory, holding a single `TRG_<hostname>_<timestamp>\` folder.

### Command-line options

| Parameter | Default | Description |
|---|---|---|
| `-OutputDir <path>` | script directory | Where to write the ZIP |
| `-Mode <LITE\|FULL>` | `FULL` | `FULL` copies all raw `.evtx` logs; `LITE` skips them for a smaller, faster archive |
| `-SkipHashing` | off | Skip SHA256 + Authenticode on process/service binaries for an instant snapshot when speed matters more than integrity verification. Disables `-HashLookup` |
| `-HashLookup` | off | **Online.** Send the SHA256 of every collected process/service binary to MalwareBazaar (abuse.ch, HTTPS). Hits are enriched from ThreatFox; their C2 IPs/domains are matched against live connections and the DNS cache. Only hashes leave the host, never files |
| `-ApiKey <key>` | `$env:ABUSECH_AUTH_KEY` | Free abuse.ch Auth-Key for `-HashLookup` ([auth.abuse.ch](https://auth.abuse.ch)). Prefer the environment variable |
| `-IocFile <path>` | `iocs.json` next to the script | IOC lists to use. Edit or extend it without touching the code |
| `-HashLookupLimit <n>` | `300` | Max hashes sent; suspicious binaries go first. abuse.ch is queried at ~1 request per second, so 300 hashes ≈ 5 minutes |
| `-GeoIP` | off | **Online.** Send public remote IPs to ip-api.com (**plain HTTP**, no key) for country / ISP / hosting. A SUSPICIOUS connection to a hosting/VPS network becomes ALERT. Avoid on a host where the attacker may watch the network |

Nothing leaves the host unless you pass `-HashLookup` or `-GeoIP`. The report header (`ONLINE`) and `triage_metadata.json` (`OnlineLookups`) record which of them ran.

<img width="955" height="494" alt="image" src="https://github.com/user-attachments/assets/9768cd2e-62ea-48f3-8f7e-59a3fc7d6302" />

---

## What you get in one run

```
TRG_HOSTNAME_20260319_091103.zip
└── TRG_HOSTNAME_20260319_091103\        ← one folder per host, files never spill out
    ├── triage_report.html              ← open this first
    ├── triage_metadata.json            ← collection summary, risk level, IOC file version, online lookups
    ├── Processes\
    │   └── processes.csv               ← SHA256, signature, Suspicious column
    ├── Network\
    │   ├── tcp_connections.csv         ← Risk + reason, process, publisher, parent, cmdline, Geo*
    │   ├── connections_flagged.csv     ← only ALERT / SUSPICIOUS sockets
    │   ├── udp_endpoints.csv
    │   ├── named_pipes.csv             ← OwnerPID + C2 pattern matches
    │   └── dns_cache.csv               ← entropy + DGA / tunnel verdict
    ├── Persistence\
    │   ├── autoruns.csv                ← Run keys, Winlogon, IFEO, COM…
    │   ├── scheduled_tasks.csv
    │   └── services.csv
    ├── Users\
    │   ├── kerberos_tickets.txt
    │   └── ps_history_<user>.txt
    ├── Logs\
    │   ├── evtx_Security.csv
    │   └── *.evtx                      ← raw copies for Chainsaw / Hayabusa
    ├── Forensics\
    │   ├── triage_highlights.csv       ← CRITICAL/HIGH/MEDIUM findings, MITRE-tagged
    │   ├── hashes.txt / hashes.csv     ← every unique SHA256 with path and source
    │   ├── hash_intel.csv              ← -HashLookup: MalwareBazaar verdict per binary
    │   ├── threatfox_iocs.csv          ← -HashLookup: C2 of the malware found, LiveMatch flag
    │   ├── browser_history_all.csv
    │   ├── shadow_copies.csv
    │   └── prefetch.csv                ← attacker tool names flagged
    └── Config\
        ├── firewall_rules_inbound.csv
        └── ads_scan.csv
```

**19 modules. One pass. One ZIP.**

---

## Triage workflow — where to start

```
1. triage_report.html                  → open in browser, check risk banner
2. Forensics\triage_highlights.csv     → sort Severity DESC — start at CRITICAL
3. Processes\processes.csv             → filter Suspicious = True, check SHA256
4. Forensics\hash_intel.csv            → Verdict = MALICIOUS (with -HashLookup); else hashes.txt → VT / MISP
5. Network\connections_flagged.csv     → Risk = ALERT first, then tcp_connections.csv IsExternal = True
6. Persistence\autoruns.csv            → unknown entries in Temp / AppData
7. Persistence\scheduled_tasks.csv     → non-Microsoft task paths and authors
8. Logs\ (Chainsaw or Hayabusa)        → Sigma rules against raw EVTX
9. Forensics\shadow_copies.csv         → empty = ransomware VSS wipe (T1490)
10. Forensics\prefetch.csv             → filter KnownThreat = True
```

---

## Real IR scenarios

<details>
<summary><strong>Ransomware — patient zero triage</strong></summary>

RDP access, 10 minutes before the cable gets pulled.

```
Forensics\shadow_copies.csv      → empty? vssadmin already ran (T1490)
Forensics\prefetch.csv           → Rclone? Cobalt Strike loader?
Network\connections_flagged.csv → ALERT rows → C2 still active? (-HashLookup: LiveMatch)
Persistence\scheduled_tasks.csv  → dropper persistence before encryption?
Logs\evtx_Security.csv           → EID 4688 process creation timeline
```
</details>

<details>
<summary><strong>Suspicious user / insider threat</strong></summary>

```
Users\kerberos_tickets.txt           → unusual service names, abnormal validity
Users\ps_history_<user>.txt          → net use / copy / xcopy to network paths?
Forensics\lnk_recent.csv             → recently opened files, share paths
Forensics\browser_history_all.csv    → cloud upload, webmail, exfil sites
```
</details>

<details>
<summary><strong>Unknown initial access — alert fired, unclear source</strong></summary>

```
Forensics\triage_highlights.csv  → sort CRITICAL→HIGH, read top 10
Processes\processes.csv          → unsigned binaries in Temp / AppData
Network\named_pipes.csv          → Suspicious = True → C2 framework pipe?
Persistence\autoruns.csv         → entries outside known software vendors
```
</details>

---

## Detection logic

Understanding how findings are generated helps you calibrate what to trust and what to investigate further.

### `Suspicious = True` on processes

A process is flagged when one or more of the following apply:

- Binary path is in a high-risk location: `%TEMP%`, `%APPDATA%`, `%PUBLIC%`, `C:\ProgramData`, `C:\Users\*\Downloads`
- Binary is unsigned or signature validation fails
- Process name matches a known attacker tool list (Mimikatz, Cobalt Strike loader names, common RAT names, recon utilities)
- Parent/child relationship is anomalous (e.g. `Word.exe` → `powershell.exe`, `svchost.exe` spawning from unusual path)

### Severity levels

| Level | Assigned when |
|---|---|
| **CRITICAL** | Known malware name in Prefetch or process list, VSS empty (ransomware indicator), active C2 pipe pattern matched |
| **HIGH** | Unsigned binary in high-risk path, external connection from non-browser process, suspicious scheduled task with encoded command |
| **MEDIUM** | Autorun entry outside known software vendors, unusual named pipe, encoded PowerShell in history |
| **LOW** | Informational findings — non-default firewall rules, ADS present, non-standard service recovery action |

### Network risk score (every TCP socket)

Merged from ZavetSec-NetworkConnections. Each socket gets `Risk` = `ALERT`, `SUSPICIOUS` or `CLEAN`, a human-readable `RiskReason` and a MITRE tag. First rule that matches wins:

| Rule | Risk | MITRE |
|---|---|---|
| LOLBin (`powershell`, `certutil`, `mshta`, `rundll32`, `regsvr32`, `bitsadmin`, `msbuild`… 45 names) talks to a public IP | ALERT | T1218 |
| LOLBin with an internal connection or a listening socket | SUSPICIOUS | T1218 |
| Process runs from `Temp`, `Users\Public`, `$Recycle.Bin`, `Downloads`, `PerfLogs` | ALERT | T1036 |
| Authenticode `HashMismatch` / `NotTrusted` | ALERT | T1036.001 |
| Binary in `AppData\Roaming` or `Desktop`: unsigned → ALERT, signed (Telegram, Zoom…) → SUSPICIOUS | ALERT / SUSP. | T1204.002 |
| Remote Tor port (9001, 9030, 9050, 9051, 9150) | ALERT | T1090.003 |
| Remote C2-typical port (4444, 1337, 31337, 6666-6669, 8888…) | ALERT | T1571 |
| RDP to or from a public IP | ALERT | T1021.001 / T1133 |
| No publisher, outside `Windows` / `Program Files`, has a remote peer | SUSPICIOUS | — |
| `-GeoIP`: SUSPICIOUS + remote network is hosting/VPS | → ALERT | — |

The triage session itself (`$PID`) is never flagged. Highlights are grouped per process + reason, so a beacon with 40 sockets is one finding, not 40.

### DNS cache

Merged from ZavetSec-NetworkConnections, retuned to keep false alarms low on Microsoft / Google / CDN telemetry:

- **DNS tunnel** (HIGH, T1071.004) — a label longer than 40 chars of hex / base32 / base64 alphabet (GUID labels from Azure are skipped)
- **DGA** (MEDIUM, T1568.002) — a registrable name of 12+ chars with more than 80 % consonants/digits, e.g. `xkqjzvtrbhwp.com`. CDN subdomains (`d1q6f0aelx0por.cloudfront.net`) are not scored

Heuristics only: they miss dictionary-based DGAs and slow tunnels.

### Threat intel (`-HashLookup`)

Merged from Invoke-MBHashCheck. For every unique SHA256 collected from processes and services (suspicious ones first):

1. **MalwareBazaar `get_info`** — a hit becomes a **CRITICAL** finding with family, tags and first-seen date
2. **ThreatFox `search_hash`** for each hit — C2 IPs, domains and URLs linked to that sample
3. **Live match** — each ThreatFox IOC is compared with this host's current TCP peers, reverse DNS names and DNS cache. A match is a separate **CRITICAL** finding: *Live connection to AsyncRAT C2: upd.exe → 45.x.x.x:4444*

Safety: bad Auth-Key stops at once; 3 network errors in a row stop the lookups instead of retrying for hours. `NOT_FOUND` only means MalwareBazaar has no sample — it is **not** a clean verdict. For a standalone list of hashes or a folder scan, the original [Invoke-MBHashCheck](https://github.com/zavetsec/Invoke-MBHashCheck) still works.

### IOC lists (`iocs.json`)

All name and pattern indicators are data, not code. Edit the file, re-run, done.

| Section | Matched against | Finding |
|---|---|---|
| `prefetchTools` (72) | Prefetch executable names, regex | CRITICAL — attacker tool executed |
| `psOffensiveTools` (36, each with a MITRE ID) | PowerShell history, process command lines, **4104 script block logs** — whole-word, case-insensitive | CRITICAL — offensive PowerShell tooling typed, running or executed |
| `suspCmdPatterns` (17) | command lines, service paths, task actions, PowerShell history, regex — strong signals (`-enc`, `FromBase64String`, `iex`, `-w hidden`, `net user /add`…) | HIGH |
| `weakCmdPatterns` (7) | same places — common in admin work (`Bypass`, `-NoProfile`, `Invoke-WebRequest`, `DownloadString`…) | MEDIUM in PowerShell history, HIGH in services / tasks |
| `c2PipePatterns` (12) | named pipe names, regex. `PSHost.*` only when the host is **not** powershell / pwsh — i.e. PowerShell loaded inside another process | CRITICAL |
| `netLolbins` (45) | process names with network activity | network risk score |
| `bitsTrustedHosts` (9) | parsed host of BITS download URLs (Windows Update, Edge, Office, Google) | allowlist |

Invalid regexes are skipped with a warning; a missing or broken file switches name-based checks off and is shown in the banner, the report header (`IOCS`) and `triage_metadata.json`.

Why a separate file: easier updates, and Microsoft Defender AMSI no longer mistakes a script full of attacker tool names for an attack tool (`Trojan:PowerShell/PSAttackTool.A`).

### Named pipe C2 detection

Pipe names are matched against known patterns for Cobalt Strike (`postex_*`, `msagent_*`), Sliver, Havoc, and Brute Ratel. Pattern list is static — custom C2 profiles with renamed pipes will not be detected. Extend `c2PipePatterns` in `iocs.json`.

### False positives

Detection is intentionally broad — the goal is triage signal, not precision. Expect noise from:

- Security software (AV, EDR agents) running from non-standard paths
- Developer tools (unsigned build artifacts, test binaries in `%TEMP%`)
- IT management agents with encoded command-line arguments

Every `Suspicious = True` entry is a lead to investigate, not a confirmed finding. The tool surfaces candidates — the analyst makes the call.

---

## Operational considerations

Running this script generates observable telemetry. Know what you're leaving behind.

| Source | What gets logged |
|---|---|
| **PowerShell ScriptBlock Logging** (EID 4103/4104) | Full script content logged if enabled — visible in SIEM and EDR |
| **AMSI** | Script content is scanned by Windows Antimalware Scan Interface on execution |
| **PowerShell Module Logging** (EID 4103) | Module-level activity logged if `LogPipelineExecutionDetails` is set |
| **Process creation** (EID 4688) | `powershell.exe` with script path, command-line arguments |
| **EDR behavioral telemetry** | WMI queries, named pipe enumeration, and hash computation may trigger behavioral alerts |

This is not a covert tool. In environments with mature EDR or SIEM coverage, execution will be visible. That's expected — the intended use case is authorized IR, not red team operations.

---

## Console output

```
  [*] [2/19] Running Processes
  [+] Processes=142 | Suspicious=3
  [*] [3/19] Network State
  [-] GeoIP off (default): no data leaves this host. Add -GeoIP to enrich public IPs.
  [+] TCP=47 (estab=21 listen=18 ext=12) | Flagged=2 | DNS flagged=0 | Pipes=96
...
  [*] [17/19] Hashes & Threat Intel
  [!] HashLookup ON: 118 of 118 SHA256 hashes go to abuse.ch (HTTPS, ~1 per second). Files are not uploaded.
  [!] MalwareBazaar: 118 checked, 1 known malware, 0 errors. ThreatFox: 4 IOCs, 1 seen live on this host.
  [*] [18/19] Metadata & File Manifest
  [+] Files collected: 84 | Total: 18.4 MB
  [+] Highlights: CRITICAL=0 HIGH=2 MEDIUM=5 Total=7
  [+] ZIP: TRG_HOST01_20260318_143022.zip (18.4 MB)
  [+] HTML report: triage_report.html
```

`[*]` phase header cyan · `[+]` ok green · `[!]` warn yellow · `[-]` info gray.

---

## HTML triage report

Self-contained `.html` — opens in any browser, no internet required.

- **Risk banner** — CRITICAL / HIGH / MEDIUM / LOW based on finding count
- **Findings table** — severity, MITRE technique ID, description, remediation hint
- **Network** — external connections sorted by risk with reason, publisher, parent and command line; a *Flagged* tab; a *DNS Cache* tab sorted by verdict and entropy
- **Threat Intel** — known malware, ThreatFox C2 with `LiveMatch`, all lookups; or a clear *Not run* note
- **`ONLINE` in the header** — shows whether GeoIP or hash lookups sent anything off the host
- **Tabbed sections** per collection module — raw data on demand
- **Full-value cells** — long entries (command lines, paths, hashes) show the complete value on hover and expand inline on click, so nothing is lost to truncation
- **Recommended next steps** — investigation workflow built-in
- **Timestamps, hostname, collector** — chain of custody basics in the footer

Hand it to a customer. Drop it in a ticket. Open it on an airgapped analyst machine.

> 📸 **Screenshot — overview and risk banner:**

<img width="1328" height="906" alt="image" src="https://github.com/user-attachments/assets/e33b54d8-e7b8-4f44-9e3a-366e8f2a03b6" />

---

## How it compares

Velociraptor and KAPE are both solid tools — widely used in professional IR engagements for good reason. Velociraptor has an offline collector mode that runs without a server and collects in a few minutes. KAPE is fast, scriptable, and battle-tested. Neither is a bad choice.

But both come with a hidden cost: **you need to know them before the incident hits.** Velociraptor's offline collector requires building a custom collection binary ahead of time — selecting artifacts, generating a config, compiling the executable via the server GUI or CLI. It's not complicated if you've done it before. If you haven't, you'll spend 30–60 minutes reading docs under pressure. KAPE has its own module and target ecosystem, sync logic, and output processing workflow that takes real time to get comfortable with. Both tools reward preparation. Neither forgives showing up cold.

This script has no learning curve. It's PowerShell — built into every Windows machine since 2009. If you can open an elevated prompt, you can run a triage. There's nothing to pre-build, nothing to configure, no documentation to read mid-incident.

| | Invoke-ZavetSecTriage | KAPE | Velociraptor Offline |
|---|---|---|---|
| **What you need on the target** | PowerShell 5.1 (built-in) | Collector binary + targets | Pre-built offline collector binary |
| **Pre-configuration required** | None | Targets/modules selection | Build collector config on another machine first |
| **Offline operation** | ✅ | ✅ | ✅ |
| **Immediate HTML report** | ✅ | ❌ (post-process in KAPE GUI) | ❌ (process via server or Hunt Manager) |
| **PsExec / SYSTEM-compatible** | ✅ | ⚠️ | ⚠️ |
| **Time to first result** | 3–5 min | 10–25 min | 10–20 min |
| **Cost** | Free | Free | Free / Enterprise paid |

Use Velociraptor when you had time to pre-build a collector before the incident. Use KAPE when your binary kit is staged and you know the module layout by heart.

**Use this when neither is staged, the clock is running, and PowerShell is all you have.**

---

## Remote execution via PsExec

Running via PsExec is supported and tested, but be aware of what it leaves behind:

| Artifact | Detail |
|---|---|
| **Windows Event Log** | EID 7045 (service install) on the target — PsExec registers a temporary service |
| **Registry** | `HKLM\SYSTEM\CurrentControlSet\Services\PSEXESVC` — removed after session, but logged |
| **Network share access** | SMB connection from your IP to `ADMIN$` is logged (EID 5140) |
| **Script output** | Written to `-OutputDir` — ensure share permissions allow SYSTEM write access |

If PsExec artifacts are a concern for your engagement, copy the script to the target manually and execute via WMI or a scheduled task instead.

---

## DFIR pipeline — triage → hash check → verdict

Until 1.4 this took two tools and a copy-paste. Since 1.5 it is one command:

```powershell
$env:ABUSECH_AUTH_KEY = '<key>'
.\Invoke-ZavetSecTriage.ps1 -OutputDir C:\IR\HOST01 -HashLookup

# Verdict straight from the ZIP
Expand-Archive C:\IR\HOST01\TRG_*.zip C:\IR\HOST01\x
Import-Csv C:\IR\HOST01\x\Forensics\hash_intel.csv     | Where-Object Verdict -eq 'MALICIOUS'
Import-Csv C:\IR\HOST01\x\Forensics\threatfox_iocs.csv | Where-Object LiveMatch -eq 'True'
```

"Unknown host" → "confirmed malware family + C2 still connected" in one run. On a host that must stay offline, run without `-HashLookup` and check `Forensics\hashes.txt` later from an analyst machine.

---

## MITRE ATT&CK coverage

Findings are automatically tagged and surfaced in `triage_highlights.csv` and the HTML report.

| Tactic | Techniques |
|---|---|
| Persistence | T1053.005, T1547.001, T1547.004, T1547.005, T1546.003, T1546.010, T1546.012, T1546.015 |
| Credential Access | T1003.001, T1552, T1558.001 |
| Defense Evasion | T1036.001, T1036.005, T1197, T1490, T1562.001, T1562.004, T1564.004 |
| Defense Evasion (network) | T1036, T1218 |
| Execution | T1059, T1059.001, T1204.002 |
| C2 / Exfiltration | T1071, T1071.001, T1071.004, T1090.003, T1568.002, T1571 |
| Lateral Movement / Remote Access | T1021.001, T1133, T1219 |

**Example finding from `triage_highlights.csv`:**

```
Severity  : HIGH
Technique : T1053.005
Title     : Suspicious scheduled task — encoded command
Detail    : Task "\Microsoft\Windows\UpdateCheck" runs powershell.exe -EncodedCommand <base64>
            Author: WORKGROUP\SYSTEM | Path outside Windows\System32
Remediation: Decode command, check creation time against breach window, remove if unauthorized
```

---

## When NOT to use this tool

- **Stealth assessments** — WMI queries + named pipe enumeration triggers behavioral EDR alerts. Not a covert tool.
- **Full forensic preservation** — no memory images, no disk images. Use WinPmem / FTK Imager for that.
- **Memory-resident threats** — reflective DLLs and process hollowing without on-disk artifacts are not directly detected.
- **Fleet-scale triage** — one host at a time. For 100+ hosts simultaneously, use Velociraptor.
- **Legal chain of custody** — first-pass triage, not forensically sound acquisition.

---

## Data sensitivity

Collected artifacts may include credentials-adjacent data and personal information. Handle ZIPs accordingly.

| Artifact | Sensitivity |
|---|---|
| `Users\kerberos_tickets.txt` | Contains active Kerberos TGT/TGS — treat as credential material |
| `Users\ps_history_*.txt` | May contain plaintext passwords typed in the console |
| `Forensics\browser_history_all.csv` | Full browsing history including authenticated sessions |
| `Forensics\hashes.txt` | Reveals installed software — handle per engagement NDA |
| `-HashLookup` | Sends SHA256 hashes (not files) to abuse.ch over HTTPS. Hashes of custom in-house software become visible to a third party |
| `-GeoIP` | Sends the host's public peer IPs to ip-api.com over **plain HTTP** — readable by anyone on the path, including an attacker on the network |
| Full ZIP | Treat as sensitive evidence — encrypt in transit, restrict access |

---

## Performance & footprint

| Metric | Typical value |
|---|---|
| Runtime | 1–5 minutes on a modern workstation (`-SkipHashing` cuts the process phase to seconds); `-HashLookup` adds ~1 s per unique binary (≈2–5 min) |
| Peak RAM | < 150 MB |
| Archive size | 15–40 MB (no raw EVTX copy: 3–8 MB) |
| Disk writes | One temp folder in `%TEMP%`, removed on completion |
| Hashing | SHA256 + Authenticode computed once per unique binary path, then cached — no redundant work on hosts running the same image many times |
| System calls | Read-only — no registry writes, no service install, no process injection |

---

## Requirements

| | |
|---|---|
| PowerShell | 5.1+ (built into Windows 8.1 / Server 2012 R2+) |
| Privileges | Local Administrator |
| Internet | Not required. Optional: `-HashLookup` (abuse.ch, HTTPS + free key), `-GeoIP` (ip-api.com, HTTP) |
| Install | None |
| Optional | `sqlite3.exe` alongside script — enables full browser history with titles + timestamps |

---

## Tested environments

| OS | Domain-joined | Workgroup |
|---|---|---|
| Windows 11 Pro 23H2 | ✅ | ✅ |
| Windows 11 Pro 21H2 | ✅ | ✅ |
| Windows 10 Pro 22H2 | ✅ | ✅ |
| Windows 10 LTSC 2019 | ✅ | ✅ |
| Windows Server 2022 (Core + Desktop) | ✅ | ✅ |
| Windows Server 2019 | ✅ | ✅ |
| Windows Server 2016 | ✅ | ✅ |

Modules that depend on features absent on older builds degrade silently — collection continues.

---

## Part of the ZavetSec toolkit

This script is part of a broader open-source SOC and DFIR toolkit built around one philosophy: **zero dependencies, zero setup, immediate output.**

Every tool in the toolkit runs on stock Windows infrastructure — PowerShell 5.1, no agents, no servers, no internet required by default. Each one produces a self-contained dark-themed HTML report you can open anywhere and hand to anyone. All tools are PS 5.1 compatible, PsExec/SYSTEM-friendly, and designed to work standalone or chain into a pipeline.

The toolkit spans the full incident response and security operations workflow: live host triage and artifact collection, bulk threat intelligence enrichment, infrastructure hardening audits, network reconnaissance and asset discovery, lateral movement detection, and passive OSINT collection. Built for field use — not lab demos, not prepared environments.

**[github.com/zavetsec](https://github.com/zavetsec)**

---

## Roadmap

- [x] `LITE` mode — skip raw EVTX for faster, smaller output
- [x] Per-path hash caching + `-SkipHashing` — faster process phase on busy hosts *(v1.4)*
- [x] Connection risk scoring, DNS DGA/tunnel checks, opt-in GeoIP and MalwareBazaar/ThreatFox with live C2 matching — NetworkConnections and MBHashCheck merged in *(v1.5)*
- [ ] Amcache / ShimCache module — additional execution evidence
- [ ] MFT timeline sampling — recent file creations in high-risk directories
- [x] External IOC lists — `iocs.json` for tools, offensive PowerShell, command-line and pipe patterns *(v1.5)*
- [ ] Domain / IP IOC lists in `iocs.json` matched against connections, DNS cache and browser history
- [ ] JSON-only output mode — for SIEM ingestion pipelines

---

## Contributing

Most useful contributions:
- **New attacker tool names** — `prefetchTools` / `psOffensiveTools` in `iocs.json`
- **New C2 named pipe patterns** — `c2PipePatterns` in `iocs.json` (Sliver, Havoc, Brute Ratel)
- **Bug reports** on specific Windows versions or domain configurations
- **False positives** — legitimate software triggering `Suspicious = True`

Keep changes PS 5.1 compatible and zero-dependency. Open an issue or PR.

---

## License

MIT — free to use, modify, distribute.

---

<div align="center">

**[ZavetSec](https://github.com/zavetsec)** — built for field DFIR, not demos

*⭐ Star the repo to help other responders find it.*

</div>
