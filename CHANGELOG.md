# Changelog

## 1.5 — 2026-12-21

Two tools merged in, so one run answers "what is this host talking to, and is any of it known malware?"

### From ZavetSec-NetworkConnections
- Every TCP socket gets `Risk` (ALERT / SUSPICIOUS / CLEAN), `RiskReason` and a MITRE tag: LOLBins on the network, binaries in Temp / Public / Downloads, signature anomalies, unsigned binaries in AppData\Roaming, Tor and C2-typical ports, RDP to or from the internet, no-publisher binaries outside Windows / Program Files.
- Per-connection process context: publisher, parent process, command line.
- DNS cache: entropy per name, DNS-tunnel and DGA verdicts, tuned against common Microsoft / Google / CDN names.
- `-GeoIP` (opt-in, online): country / ISP / AS / hosting from ip-api.com; SUSPICIOUS + hosting network becomes ALERT.
- New files: `Network\connections_flagged.csv`; `tcp_connections.csv`, `udp_endpoints.csv` and `dns_cache.csv` gain risk columns.

### From Invoke-MBHashCheck
- `-HashLookup` (opt-in, online) with `-ApiKey` or `$env:ABUSECH_AUTH_KEY`, `-HashLookupLimit` (default 300).
- MalwareBazaar verdict for every collected SHA256, suspicious binaries first; ThreatFox IOCs for every hit.
- ThreatFox C2 IPs / domains are matched against live TCP peers, reverse DNS and the DNS cache: a match is a CRITICAL finding.
- Stops on a rejected key or after 3 network errors in a row.
- New files: `Forensics\hash_intel.csv`, `Forensics\threatfox_iocs.csv`.

### Other
- Network phase: PID lookup table and reverse-DNS cache instead of a scan per socket.
- `hashes.txt` / `hashes.csv` are written before the manifest, so they are now listed in it.
- Report: Risk column with colour, Flagged and DNS Cache tabs, Threat Intel section, `ONLINE` flag in the header; MITRE links no longer carry a trailing space.
- `triage_metadata.json`: `OnlineLookups` records what left the host.
- Nothing leaves the host by default.

### Fixes from the first real-host run
- Output ZIP now holds one `TRG_<host>_<time>\` folder instead of loose files; the release ZIP likewise unpacks into `Invoke-ZavetSecTriage-v1.5\`.
- Report header: logo is the title text only (diamond icon removed).
- **Risk level and counters were wrong on Windows PowerShell 5.1** (also in 1.4): under StrictMode `.Count` on a single result or on nothing throws, so CRITICAL / MEDIUM totals, per-category badges, the suspicious-process count and tab stayed empty, and a host with a CRITICAL finding was rated HIGH. All such counts now go through `@()`.
- Named pipe `PSHost.<time>.<pid>.<appdomain>.powershell` is created by every PowerShell window and was reported as CRITICAL C2. Now only flagged when the host is not powershell / pwsh / powershell_ise (unmanaged PowerShell inside another process, the real indicator).
- PowerShell history: admin-common patterns (`Bypass`, `-NoProfile`, `Invoke-WebRequest`, `DownloadString`, `DownloadFile`, `schtasks /create`) are now MEDIUM (`weakCmdPatterns`); strong ones stay HIGH. `iex` now also matches `IEX(`.
- BITS: trust is decided on the parsed URL host (`bitsTrustedHosts`), so Edge / Windows Update jobs writing to their own Temp folder are no longer HIGH, and `http://evil.tld/microsoft/...` no longer passes as trusted.
- COM hijack in HKCU: signed DLL (per-user Python, OneDrive, Teams) is MEDIUM with the signer shown; unsigned, broken signature or missing file stays HIGH.

### IOC lists moved to `iocs.json`
- Attacker tool names (Prefetch), command-line patterns, named-pipe patterns and LOLBins are now data in `iocs.json` next to the script (`-IocFile` to override). Update them without touching code.
- New `psOffensiveTools` list (36 entries with MITRE IDs): matched as whole words in PowerShell history, process command lines and 4104 script block logs. Each hit is CRITICAL.
- Missing or broken file: name-based checks off, shown in the banner, the report header and `triage_metadata.json`; invalid regexes are skipped with a warning.
- Side effect: Microsoft Defender AMSI no longer blocks the script as `Trojan:PowerShell/PSAttackTool.A` because of the tool names it searches for.

## 1.4
- Per-path SHA256 / Authenticode caching (large speed-up on busy hosts).
- `-SkipHashing` switch.
- Null-safe event message extraction.
- Binaries too large to hash are reported as findings.
- HTML report: tooltip and click-to-expand for long cells.
