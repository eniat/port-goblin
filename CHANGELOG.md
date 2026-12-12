# Changelog

All notable changes to PortGoblin are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-12

First release.

### Scanning

- Full TCP scan of every port, the top UDP ports and service detection, chunked per /24, with Cautious timing (`-T3`, `--min-rate 100` external, 300 internal), `--rate` and `--max-rate`.
- Built for external tests: no host discovery (`-Pn`) by default; `--internal` adds host discovery for internal networks.
- Scope from IPs, CIDRs, ranges, hostnames and URLs, with `--exclude` and `--exclude-file` passed to nmap as a second guard. Hostnames resolve once at pre-flight, and TLS checks send them as SNI.
- Pre-flight lists every address, the timing, the source address and what will be sent, warns about CDN, WAF, shared hosting and non-public addresses, and asks before any traffic.
- `import` reads nmap XML you already have. Interrupted scans can be listed with `runs` and carried on with `resume`.
- Safe by design: read-only follow-up checks, allowlisted NSE scripts only, no password guessing, writes, file downloads or exploits, and nothing outside the scope.

### Findings

- Every finding has a level (CRITICAL, HIGH, MEDIUM, LOW, INFO) or a status (MANUAL CHECK, OBSERVATION, OK, NOT ASSESSED), the evidence, why it matters, the fix and a reproduce command.
- Follow-up checks for FTP, SSH, SMB, RDP, SNMP, NFS, LDAP, Redis, MongoDB, Elasticsearch, Docker, rsync, VNC, X11, IPMI, clear-text services and TLS. Several problems of one kind on one host and port are grouped into one finding.
- Exposure findings for services that should not face the internet, and an observation for addresses that may belong to a CDN or hosting provider.
- Version intelligence: CVEs from NVD with CVSS, CISA KEV, FIRST EPSS, Exploit-DB and Metasploit, and end-of-life releases from endoflife.date. `--no-intel` turns it off.
- A failed lookup is never shown as a clean result: unknown counts show `?`, cached answers are used and labelled, and searchsploit's local copy is used as an offline fallback, labelled `searchsploit (offline)`.

### Output

- Terminal report with a summary, quick wins, findings, vulnerable versions, hosts and services, and for several hosts one assessment: an overview grid, each finding once with the hosts it affects, and shared infrastructure (same certificate, SSH host key, hostname or service set).
- IDs are numbered across the whole run, so the same ID means the same finding on every host.
- `--save` writes the same layout as plain text; `--keep-raw` keeps nmap's own files as evidence.

### Project

- GitHub Actions CI on Python 3.11, 3.12 and 3.13: ruff, black and pytest.
- Releases are built from version tags by the release workflow.

[Unreleased]: https://github.com/eniat/port-goblin/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/eniat/port-goblin/releases/tag/v0.1.0
