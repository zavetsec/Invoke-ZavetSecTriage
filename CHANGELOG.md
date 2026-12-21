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
- Prefetch tool list: removed entries that can never match a Prefetch file (PowerShell modules PowerView, PowerUp, Invoke-Mimikatz, Invoke-Obfuscation; Linux-only LinPEAS). They also tripped Microsoft Defender AMSI (`Trojan:PowerShell/PSAttackTool.A`) on the whole script.

## 1.4
- Per-path SHA256 / Authenticode caching (large speed-up on busy hosts).
- `-SkipHashing` switch.
- Null-safe event message extraction.
- Binaries too large to hash are reported as findings.
- HTML report: tooltip and click-to-expand for long cells.
