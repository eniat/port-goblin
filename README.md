# PortGoblin

[![CI](https://github.com/eniat/port-goblin/actions/workflows/ci.yml/badge.svg)](https://github.com/eniat/port-goblin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eniat/port-goblin)](https://github.com/eniat/port-goblin/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

nmap scanning and triage for authorised infrastructure tests, built for external tests. Give it the client's external IPs and it scans every TCP port and the top UDP ports, identifies services and edge devices, runs safe read-only follow-up checks and looks up known vulnerable versions, with a link to the release that fixes each one. Every finding has a level, the evidence, why it matters, the fix and a command to reproduce it. With several hosts, each finding is shown once with the hosts it affects, and hosts that look like the same box are grouped. It complements Nessus and manual testing; it does not replace them.

> **Authorised use only.** Run PortGoblin only against systems you own or have written permission to test. It runs nmap, NSE scripts and, when present, netexec and smbclient against every address in scope. See [What it sends to client hosts](docs/usage.md#what-it-sends-to-client-hosts) before using it on an engagement, and copy it into the rules of engagement.

![The PortGoblin banner](docs/images/terminal-banner.png)

![Overview of several hosts](docs/images/terminal-overview.png)

![Findings with the hosts they affect, evidence, fix and reproduce commands](docs/images/terminal-findings.png)

Example reports from a lab of four hosts, two of them sharing a certificate and SSH key and one running Ubuntu 16.04 with old Samba, Apache and mail services: [text](docs/sample-report.txt), [JSON](docs/sample-report.json) and [HTML](docs/sample-report.html) (download it and open it in a browser).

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

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --compare last-time.json --web-targets web.txt
```

- The scope file takes IPs, CIDRs, ranges, hostnames and URLs, one or more per line, with `#` comments.
- Pre-flight lists every address, the timing and what will be sent, warns about CDN, shared hosting and non-public addresses, then asks `Proceed? [y/N]` before any traffic.
- External is the default: no host discovery (`-Pn`), plus findings for services exposed to the internet. `--internal` is for internal networks.
- `import` reads nmap XML you already have; follow-up checks still ask before contacting the hosts.
- `--save` (text), `--json` and `--html` write one file each for the whole run, with the same finding IDs. The JSON has the same layout as ProbeGoblin's, and the HTML report works offline with filters, a By finding view, Copy as Markdown on every table and a ready-made Markdown table on version findings: [Reports](docs/usage.md#reports).
- `--compare` takes an earlier `--json` file and shows new, closed and changed ports and new, fixed and still present findings. Anything that did not answer this time is `not checked`, never `fixed`: [Comparing with an earlier scan](docs/usage.md#comparing-with-an-earlier-scan).
- `--web-targets` writes the web services as URLs, ready for `probegoblin scan -f`.
- Every option, scope rules, reading the results, version intelligence and running from a VPS: [docs/usage.md](docs/usage.md).

## Checks

| Area | Prefix | Checks |
|---|---|---|
| Exposure | `EXPOSE` | File sharing, databases, storage, remote administration, management logins, container APIs, message queues, Java RMI and AJP, printers, SNMP and SSH reachable from the internet |
| Edge devices | `EDGE` | VPN gateways, firewalls, Exchange, ESXi and vCenter, with the known exploited CVEs of each product |
| Scope | `SCOPE` | Addresses that may belong to a CDN or hosting provider, certificate names not in the scope, IPv6 addresses not scanned |
| TLS | `TLS` | Protocols, cipher suites, expired, self-signed and weak certificates, on TLS ports and on SMTP, IMAP, POP3 and FTP with STARTTLS |
| Mail | `MAIL` | Logins offered without encryption, VRFY and EXPN |
| SSH | `SSH` | Weak key exchange, ciphers, MACs and host keys |
| SMB | `SMB` | Signing, SMBv1, null and guest sessions and share access |
| Remote access | `RDP`, `VNC`, `X11` | RDP without NLA, VNC without authentication, open X11 |
| Databases | `REDIS`, `MONGO`, `ES`, `MEMCACHED` | Unauthenticated Redis, MongoDB, Elasticsearch and Memcached |
| DNS, NTP, VPN | `DNS`, `NTP`, `IKE` | Open recursion, NTP details, IKE VPN gateways |
| Containers | `DOCKER`, `K8S` | Docker API, and anonymous access to the Kubernetes API, kubelet and etcd |
| Web and Java | `WEB`, `NTLM`, `JAVA` | Basic authentication over plain HTTP, NTLM host and domain names, Java debug, RMI and AJP ports |
| Services | `FTP`, `SNMP`, `NFS`, `LDAP`, `RSYNC`, `IPMI` | Anonymous FTP, SNMP public, NFS exports, LDAP anonymous search, rsync modules, IPMI cipher zero |
| Clear text | `CLEAR` | Telnet, rlogin, rsh, rexec and TFTP |
| Versions | `VER`, `EOL` | CVEs from NVD with CISA KEV, FIRST EPSS, Exploit-DB and Metasploit, end-of-life releases and outdated services, with where to get the fixed release |

- Read only: no password guessing, no writes, no file downloads, no exploits, no mail sent, and nothing outside the scope.
- Tests that would need more than that (zone transfer, open relay, NTP monlist, IKE aggressive mode) are given as a command to run by hand.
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
