# PortGoblin

[![CI](https://github.com/eniat/port-goblin/actions/workflows/ci.yml/badge.svg)](https://github.com/eniat/port-goblin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eniat/port-goblin)](https://github.com/eniat/port-goblin/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

nmap scanning and triage for authorised infrastructure tests, built for external tests. Give it the client's external IPs and it scans every TCP port and the top UDP ports, identifies services, runs safe read-only follow-up checks and looks up known vulnerable versions. Every finding has a level, the evidence, why it matters, the fix and a command to reproduce it. With several hosts, each finding is shown once with the hosts it affects, and hosts that look like the same box are grouped. It complements Nessus and manual testing; it does not replace them.

> **Authorised use only.** Run PortGoblin only against systems you own or have written permission to test. It runs nmap, NSE scripts and, when present, netexec and smbclient against every address in scope. See [What it sends to client hosts](docs/usage.md#what-it-sends-to-client-hosts) before using it on an engagement, and copy it into the rules of engagement.

![The PortGoblin banner](docs/images/terminal-banner.png)

![Overview of several hosts](docs/images/terminal-overview.png)

![Findings with the hosts they affect, evidence, fix and reproduce commands](docs/images/terminal-findings.png)

Example reports from a lab of four hosts, two of them sharing a certificate and SSH key: [text](docs/sample-report.txt), [JSON](docs/sample-report.json) and [HTML](docs/sample-report.html) (download it and open it in a browser).

## Install on Kali

```bash
sudo apt install nmap exploitdb metasploit-framework netexec smbclient pipx
```

```bash
pipx install git+https://github.com/eniat/port-goblin
```

```bash
portgoblin doctor
```

```bash
portgoblin update
```

- nmap is required. Exploit-DB, Metasploit, netexec and smbclient are used when present; anything missing is reported as `Not assessed` with the install command, never skipped silently.
- `doctor` shows each tool, its version, root status, whether `NVD_API_KEY` is set and the cache dates.
- `update` fetches the CISA KEV feed, endoflife.date data and the latest-release sources, and updates Exploit-DB.
- Kali blocks plain `pip install` into the system Python, so use pipx. If the shell cannot find `portgoblin`, run `pipx ensurepath` and open a new terminal.
- Live scans need root. `~/.local/bin` is not on sudo's path, so call it by full path: `sudo "$(command -v portgoblin)" ...`.
- Python 3.11 or later.

Upgrade:

```bash
pipx upgrade portgoblin
```

```bash
portgoblin update
```

## Quick start

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt
```

```bash
portgoblin import full-tcp.xml --save results.txt --json results.json --html report.html
```

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --exclude-file exclude.txt --max-rate 200 --keep-raw ./evidence
```

- The scope file takes IPs, CIDRs, ranges, hostnames and URLs, one or more per line, with `#` comments.
- Pre-flight lists every address, the timing and what will be sent, warns about CDN, shared hosting and non-public addresses, then asks `Proceed? [y/N]` before any traffic.
- External is the default: no host discovery (`-Pn`), plus findings for services exposed to the internet. `--internal` is for internal networks.
- `import` reads nmap XML you already have; follow-up checks still ask before contacting the hosts.
- `--save` (text), `--json` and `--html` write one file each for the whole run, with the same finding IDs. The JSON has the same layout as ProbeGoblin's, and the HTML report works offline with filters, a By finding view, Copy as Markdown on every table and a ready-made Markdown table on version findings: [Reports](docs/usage.md#reports).
- Every option, scope rules, reading the results, version intelligence and running from a VPS: [docs/usage.md](docs/usage.md).

## Checks

| Area | Prefix | Checks |
|---|---|---|
| Exposure | `EXPOSE` | File sharing, databases, remote administration, container APIs, SNMP and SSH reachable from the internet |
| Scope | `SCOPE` | Addresses that may belong to a CDN or hosting provider |
| TLS | `TLS` | Protocols, cipher suites, expired, self-signed and weak certificates |
| SSH | `SSH` | Weak key exchange, ciphers, MACs and host keys |
| SMB | `SMB` | Signing, SMBv1, null and guest sessions and share access |
| Remote access | `RDP`, `VNC`, `X11` | RDP without NLA, VNC without authentication, open X11 |
| Databases | `REDIS`, `MONGO`, `ES` | Unauthenticated Redis, MongoDB and Elasticsearch |
| Services | `FTP`, `SNMP`, `NFS`, `LDAP`, `RSYNC`, `DOCKER`, `IPMI` | Anonymous FTP, SNMP public, NFS exports, LDAP anonymous search, rsync modules, Docker API, IPMI cipher zero |
| Clear text | `CLEAR` | Telnet, rlogin, rsh, rexec and TFTP |
| Versions | `VER`, `EOL` | CVEs from NVD with CISA KEV, FIRST EPSS, Exploit-DB and Metasploit, and end-of-life releases |

- Read only: no password guessing, no writes, no file downloads, no exploits, and nothing outside the scope.
- Each check's findings, levels and limitations: [docs/checks.md](docs/checks.md).

## Documentation

- [Usage](docs/usage.md): quick start, scope, what it sends, reading the results, version intelligence, options, import, configuration, internal networks, development.
- [Checks](docs/checks.md): what each follow-up check looks at, its levels, and how to add one.
- [Changelog](CHANGELOG.md) and [releases](https://github.com/eniat/port-goblin/releases).
- [Security policy](SECURITY.md): reporting a vulnerability in PortGoblin.

## Licence

MIT. Copyright (c) 2026 Taine (github.com/eniat).

- nmap, Exploit-DB's searchsploit, Metasploit Framework, netexec and smbclient are run as separate programs, not bundled.
- Vulnerability and release data comes from NVD, CISA KEV, FIRST EPSS, endoflife.date and GitHub at run time and is not redistributed.
