# PortGoblin

Knocking on every door.

By Taine ([github.com/eniat](https://github.com/eniat)). MIT licence. Source: [github.com/eniat/port-goblin](https://github.com/eniat/port-goblin).

- Built for external infrastructure tests: give it the client's external IPs and it reports what each one exposes.
- Scans every TCP port and the top UDP ports, identifies services, runs safe read-only follow-up checks and looks up known vulnerable versions.
- With several hosts, every finding is shown once with the hosts it affects, and hosts that look like the same box are grouped.
- Safe by default: no password guessing, no writes, no file downloads, no exploits, and nothing outside the scope file.

## Quick start

1. Put the scope in a file, one or more targets per line. IPs, CIDRs, ranges, hostnames and URLs all work, and `#` starts a comment:

```text
# Client external scope
203.0.113.10
203.0.113.20-25
198.51.100.0/28
vpn.client.example
https://portal.client.example/login
```

2. Check the tools, root and the NVD key:

```bash
portgoblin doctor
```

3. Fetch the KEV feed and endoflife.date data, and update Exploit-DB:

```bash
portgoblin update
```

4. Run a live scan and save the report. Pre-flight lists every address and asks `Proceed? [y/N]` before any traffic:

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt
```

5. Or analyse a full TCP scan you already ran with nmap. nmap cannot read URLs, so give it a file of IPs, CIDRs, ranges and hostnames only (here `ips.txt`). Follow-up checks still contact the hosts, after their own `Proceed? [y/N]`:

```bash
sudo nmap -sS -sV -sC -Pn -p- -iL ips.txt -oA full-tcp
```

```bash
portgoblin import full-tcp.xml --save results.txt
```

6. Keep the raw nmap files as evidence:

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt --keep-raw ./evidence
```

7. If the scan is stopped (Ctrl+C or a dropped session), the results so far are printed. Carry on later:

```bash
portgoblin runs
```

```bash
sudo "$(command -v portgoblin)" resume <run-id>
```

- External is the default mode: no host discovery (`-Pn`), because internet hosts usually drop ICMP. `--internal` is for internal networks (see Internal networks).

## Scope

- **Accepted formats:**
    - IPs: `203.0.113.10`
    - CIDRs: `198.51.100.0/28`. The network and broadcast addresses are skipped, except in /31 and /32.
    - Ranges: `203.0.113.20-25` or `203.0.113.20-203.0.113.25`
    - Hostnames: `vpn.client.example`
    - URLs: `https://portal.client.example/login` becomes `portal.client.example`. The scheme, port and path are dropped.
    - Several per line, comma or space separated, in `-f` files or on the command line.
- **Exclusions:** `--exclude` and `--exclude-file` take the same formats. Excluded addresses are removed from the list and also passed to nmap as `--excludefile`, as a second guard.
- **Hostnames:**
    - Resolved once, at pre-flight, to every IPv4 address they have. Each address is scanned.
    - nmap gets the addresses, never the names, so it cannot resolve them differently later.
    - TLS checks send the hostname as SNI, so you see the certificate the client serves for that name. Web URLs in the report use the hostname.
- **Check that every address is the client's:**
    - CDN, WAF and shared hosting addresses (Cloudflare, Akamai, CloudFront, Fastly, Azure Front Door, Imperva, shared web hosts) belong to the provider, not the client. The client cannot authorise testing them.
    - Pre-flight warns for every hostname, for every address whose reverse DNS looks like one of these providers, and for any private, loopback, CGNAT or reserved address in an external scope.
    - The report adds a SCOPE observation ("Address may belong to a CDN or hosting provider") when reverse DNS, a service banner or an HTTP Server header points at a provider.
- **Limits:** IPv6 is not supported in this version. Scopes over 65,536 addresses are refused (`scan.max_hosts`).

## What it sends to client hosts

This section is written to be copied into rules of engagement.

- **Source:** every packet comes from the machine PortGoblin runs on. Pre-flight shows the local source address. If that address is private, the machine is behind NAT and the client sees its public address instead.
- **Timing:**
    - nmap timing template `-T3` throughout.
    - Full TCP scan at `--min-rate 100` packets per second (`--rate` changes it).
    - `--max-rate N` caps every nmap call, including the follow-up checks, at N packets per second. Use it when the rules of engagement set a maximum rate.
    - Hosts are checked one at a time after the scan.
- **Root:** live scans need root for SYN (`-sS`) and UDP (`-sU`) scans. Imports need root only for the UDP checks (SNMP and IPMI).
- **Scan phases** (external mode):
    1. All TCP ports: `nmap -sS -Pn -p- -T3 --min-rate 100 --max-retries 2`
    2. Service detection on the open TCP ports, per host: `nmap -sS -Pn -sV --script "default and not (brute or dos or exploit or intrusive)" -p <open ports> -T3`
    3. Top 200 UDP ports: `nmap -sU -Pn --top-ports 200 -sV --version-intensity 0 -T3 --max-retries 1`. Runs alongside the TCP phases. `--tcp-only` skips it.
- **Follow-up checks:** one attempt per service, read-only, only anonymous, null, guest or `public` access:

| Service | What is sent |
|---|---|
| FTP | nmap `ftp-anon` (one anonymous login, top-level listing). Usually reused from service detection. |
| SSH | nmap `ssh2-enum-algos` and `ssh-hostkey` (key exchange only, no login) |
| SMB | nmap `smb2-security-mode`, `smb-security-mode`, `smb-protocols`; `netexec smb <host> -u '' -p '' --shares` and `-u guest -p ''`, or `smbclient -N -L` and `-U 'guest%'` when netexec is missing or too old |
| RDP | nmap `rdp-enum-encryption`, `rdp-ntlm-info` |
| SNMP (UDP) | nmap `snmp-sysdescr`, `snmp-info` with community `public` |
| NFS | nmap `nfs-showmount` (no mount) |
| LDAP | nmap `ldap-rootdse`, `ldap-search` for one object, distinguished name only |
| Redis | nmap `redis-info` |
| MongoDB | nmap `mongodb-databases` (names only) |
| Elasticsearch | `GET /` and `GET /_cat/indices?h=index` (index names only) |
| Docker API | `GET /version` |
| rsync | nmap `rsync-list-modules` |
| VNC | nmap `vnc-info` |
| X11 | nmap `x11-access`, unless service detection already answered it |
| IPMI (UDP) | nmap `ipmi-version`, `ipmi-cipher-zero` |
| TLS (any TLS port) | nmap `ssl-cert` and `ssl-enum-ciphers` |

- **Intrusive:** `ssl-enum-ciphers` is in nmap's intrusive category because it makes many TLS handshakes (one per protocol and cipher suite). It is on by default; remove it from `nse.allowlist` in the config to skip it. Everything else is in nmap's safe category.
- **Never sent:** password guesses, writes, file downloads, exploits, or anything to an address outside the scope. HTTP requests ignore proxy settings and never follow redirects, so they cannot leave the scope.
- **Response size:** each HTTP answer is read up to 256 KB. If more follows, the check log says `cut at the 256 KB limit`, an Elasticsearch index list says `list cut at the size limit`, and an answer that cannot be read because of the cut is NOT ASSESSED with `body over the size limit`.
- **Imports:** before the checks, up to 5 hosts get one TCP connect each on a known open port, to see whether this machine can reach them.

## Install

- External tools (nmap is required, the rest are used when present):

```bash
sudo apt install nmap exploitdb metasploit-framework netexec smbclient pipx
```

- PortGoblin itself (Python 3.11 or later), straight from GitHub:

```bash
pipx install git+https://github.com/eniat/port-goblin.git
```

- pipx puts `portgoblin` in `~/.local/bin`. If the shell cannot find it, run `pipx ensurepath` and open a new terminal.
- `~/.local/bin` is not on sudo's path, so live scans call it by full path: `sudo "$(command -v portgoblin)" ...`.
- Update or remove it:

```bash
pipx upgrade portgoblin
```

```bash
pipx uninstall portgoblin
```

- Tested with nmap 7.94SVN, netexec 1.5.1, smbclient 4.19.5, Python 3.11 and 3.13 on Ubuntu 24.04. Not tested on Kali itself.

## Running from a VPS or jump box

- **Install:** as above. On a Debian or Ubuntu VPS without Kali's repositories, `exploitdb`, `metasploit-framework` and `netexec` may not be packaged. PortGoblin runs without them: the missing parts are reported as not assessed, with the install command.
- **Root:** run as root or with sudo, as shown in Quick start.
- **Allowlisting:** ask the client to allowlist the VPS's public address on their firewall, WAF and IPS before the test, or traffic may be blocked part way through. Pre-flight shows the local source address. On a cloud VPS behind NAT, check the public one:

```bash
curl -4 https://ifconfig.me
```

- **Long scans:** run inside `tmux` so a dropped SSH session does not stop the scan:

```bash
tmux new -s portgoblin
```

- If the scan stops anyway, `portgoblin runs` and `resume` carry it on (see Quick start).
- **Time:** the TCP scan takes up to hosts × 65,535 ÷ 100 seconds. One host is under 11 minutes; a /24 is up to about 47 hours. Pre-flight shows the estimate. Raise `--rate` if the rules of engagement allow it.
- **Copy results off the box:** `--save` writes the report as plain text and `--keep-raw DIR` keeps nmap's `.xml`, `.nmap` and `.gnmap` files.

## Reading the results

### Levels for internet-facing services

- **CRITICAL:** anyone on the internet gets in with no credentials. For example an unauthenticated Docker API or Redis, VNC with no password, an open X11 server, IPMI cipher zero, or a KEV-listed CVE with CVSS 9 or more.
- **HIGH:** serious exposure that needs little or no effort. For example unauthenticated MongoDB or Elasticsearch, SMB, NetBIOS, RPC or NFS reachable from the internet, rlogin or rsh, SSLv2 or SSLv3, anonymous or export TLS suites.
- **MEDIUM:** a real weakness that needs a condition to exploit. For example a database, RDP, Telnet, WinRM or container API exposed, RDP without NLA, anonymous FTP or LDAP search, SNMP `public`, an expired or weak certificate, end-of-life software.
- **LOW:** hardening that matters. For example TLS 1.0 or 1.1, CBC or SHA-1 SSH algorithms, a self-signed certificate, SNMP reachable.
- **INFO:** worth reporting, harmless alone. For example SSH reachable from the internet, RDP's NTLM host and domain names, rsync module names.
- **Other statuses:**
    - `MANUAL CHECK`: a possible issue PortGoblin deliberately did not confirm, with the steps to confirm it.
    - `OBSERVATION`: context, for example an address that may belong to a CDN.
    - `OK`: the check passed.
    - `NOT ASSESSED`: the check could not run, with the reason.
- **Raised levels:** some levels depend on what was seen, and "Why it matters" then says why:
    - anonymous FTP is HIGH when nmap marks part of it writeable (from the listing, nothing is written)
    - NFS is HIGH when an export allows any host
    - an SMB null or guest share listing is HIGH when netexec reports READ or WRITE on a share other than `IPC$`
- **Tool ratings:** where a tool gives its own rating, "Why it matters" ends with it, for example "Rating: nmap ssl-enum-ciphers least strength F, raised here as HIGH."
- **CVE levels** follow CVSS: 9 and over CRITICAL, 7 HIGH, 4 MEDIUM, anything lower LOW. With no score the result is a manual check.
- Every finding rated LOW or worse, and every manual check, has a reproduce command that is safe to run as it is.

### One host

A run where only one host has open ports keeps the single host layout:

1. Summary: mode, targets, live hosts, open ports, duration and a count per level.
2. Quick wins: every finding from CRITICAL to INFO, then manual checks, worst first, each with what was seen, why it matters, the fix and the commands to reproduce it.
3. Observations, Vulnerable versions, Results by host, Hosts, Services, Passed checks, Not assessed.

### Several hosts

When two or more hosts have open ports, the report reads as one assessment:

1. **Summary.**
2. **Overview:**
    - Findings down the side (ID and title), hosts across the top, each cell the host's level: `CRIT`, `HIGH`, `MED`, `LOW`, `INFO`, `OBS`, or `MAN` for a host where the finding is a manual check. `·` means the host does not have it.
    - Under the grid, per host: manual checks, not assessed and open TCP/UDP ports.
    - On a narrow terminal the host columns are numbered, with a key above the grid.
    - Over 12 hosts, or when even numbered columns do not fit, the grid shows how many hosts have each finding and the worst level, followed by the Results by host table.
    - Then one line for hosts with no open ports, and one for hosts that were down or skipped, with the reason.
3. **Findings across N hosts:**
    - Each finding once, worst level first, then the one affecting most hosts.
    - The title line says how many hosts it affects, for example `3 of 8 hosts`, and adds `, same result` when every affected host showed the same thing.
    - A finding on one host reads like a normal finding, under that host.
    - Otherwise hosts with the same result are listed together: what they observed once, then one line per host with its `host:port/proto` and reproduce command. Commands that differ only by the address are shown once with `<host>`.
    - A host that has the finding at a lower level than the worst shows its own level.
    - What is the same on every host (Why, Fix, manual steps) is shown once under the host list.
4. **Vulnerable versions.**
5. **Shared infrastructure:**
    - Hosts that look like the same box or cluster are grouped: the same TLS certificate, the same SSH host key, a scope hostname resolving to them, or the same product and version on every open port (at least two ports).
    - The same product alone (two hosts both running OpenSSH 9.6) does not group them.
    - Each group has one panel saying what the hosts share and which findings they have. The certificate, and the port table when the services match, are printed once there.
6. **Hosts:** one compact block per host with its addresses and names, open ports, findings, what was not assessed, and its port table and certificates unless they were already shown under its group.
7. **Services, Passed checks, Not assessed.**

`--save` writes the same layout as the terminal, without colour.

For example, a lab with four hosts where two share a certificate and SSH key (trimmed):

```text
Overview   4 hosts with open ports, 8 findings

  ID           Finding                                        127.0.0.2   127.0.0.3   127.0.0.4   127.0.0.5
 ───────────────────────────────────────────────────────────────────────────────────────────────────────────
  REDIS-001    Unauthenticated Redis                              ·           ·          CRIT         ·
  TLS-001      Anonymous key exchange cipher suites offered       ·           ·          HIGH         ·
  SSH-001      Weak SSH algorithms offered                       LOW         LOW         MED          ·
  EXPOSE-001   Database service exposed to the internet           ·           ·          MED          ·
  FTP-001      Anonymous FTP login allowed                        ·           ·          MED          ·
  TLS-002      Legacy SSL or TLS protocols offered               LOW         LOW         LOW          ·
  TLS-003      Self-signed TLS certificate                       LOW         LOW         LOW          ·
  EXPOSE-002   SSH exposed to the internet                       INFO        INFO        INFO         ·

               Manual checks                                      0           0           0           0
               Not assessed                                       0           0           0           0
               Open TCP/UDP                                      3/0         3/0         5/0         1/0

  No open ports    none
  Down or skipped  none

   LOW   TLS-003  Self-signed TLS certificate   3 of 4 hosts
    2 hosts, same result
      Observed     subject and issuer commonName=web.lab/organizationName=Lab Ltd
      127.0.0.2:443/tcp  nmap -Pn -sV --script ssl-cert --script-args 'tls.servername=web.lab' -p 443 127.0.0.2
      127.0.0.3:443/tcp  nmap -Pn -sV --script ssl-cert --script-args 'tls.servername=web.lab' -p 443 127.0.0.3
    127.0.0.4:8443/tcp
      Observed     subject and issuer commonName=fs01.lab
      Reproduce    nmap -Pn -sV --script ssl-cert --script-args 'tls.servername=fs01.lab' -p 8443 127.0.0.4
    Why          Clients cannot verify the server, so they must trust it on first use or ignore warnings, which makes
                 interception easier. LOW because it is common on internal services.
    Fix          Use a certificate from a trusted (internal or public) CA.

Shared infrastructure   1 group

╭─ Group 1: 127.0.0.2, 127.0.0.3 (web.lab) ────────────────────────────────────────────────────────────────────────────╮
│ Same TLS certificate  443/tcp, SHA256:3D:C2:67:52:63:6...7F:27:99:07                                                 │
│ Same SSH host key     22/tcp, ED25519 SHA256:r3f/XJEe8fX2z6Vaz8d/baxImZfQk7PEHloLzMAIyPI                             │
│ Same hostname         web.lab resolves to them                                                                       │
│ Likely                one server, or a cluster behind several addresses                                              │
│ Findings              SSH-001 LOW (all, same result)                                                                 │
│                       TLS-002 LOW (all, same result)                                                                 │
│                       TLS-003 LOW (all, same result)                                                                 │
│                       EXPOSE-002 INFO (all, same result)                                                             │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
  Certificate on 443/tcp  CN web.lab, O Lab Ltd | SAN web.lab, www.web.lab | self-signed | valid to 2027-12-09
```

### Using the IDs and host lists

- IDs are numbered per prefix, worst first. In a multi-host report the number belongs to the finding across the whole run, so `SSH-001` is the same finding on every host. In a single host report the numbering is the same, for that host.
- A result that passed (`OK`) under the same title as a finding gets its own ID in Passed checks.
- Each finding's host list is the list of affected assets for the report. Each line is `host:port/proto` with its own reproduce command, ready to paste into the evidence.
- Prefixes:

| Prefix | Area |
|---|---|
| EXPOSE | Services exposed to the internet (external mode) |
| SCOPE | Addresses that may belong to a provider (external mode) |
| TLS, SSH, FTP, SMB, RDP, SNMP, NFS, LDAP, REDIS, MONGO, ES, DOCKER, RSYNC, VNC, X11, IPMI, CLEAR | Follow-up checks |
| VER, EOL | Version intelligence |
| CHK | Follow-up checks as a whole (for example skipped at the prompt) |

### Exposure findings

In external mode (the default), every confirmed open port of these kinds is an EXPOSE finding. They sit alongside the check findings: an unauthenticated Redis is REDIS CRITICAL and also EXPOSE MEDIUM.

| Title | Level | Services |
|---|---|---|
| File sharing or RPC service exposed to the internet | HIGH | SMB, NetBIOS, MSRPC, rpcbind, NFS |
| Database service exposed to the internet | MEDIUM | MySQL, PostgreSQL, MSSQL, Oracle, Redis, MongoDB, Elasticsearch, CouchDB, Cassandra, memcached, InfluxDB |
| Remote administration service exposed to the internet | MEDIUM | RDP, VNC, Telnet, WinRM, IPMI, rlogin, rsh, rexec, X11 |
| Container or orchestration API exposed to the internet | MEDIUM | Docker API, Kubernetes API, kubelet, etcd |
| SNMP exposed to the internet | LOW | SNMP (confirmed open only) |
| SSH exposed to the internet | INFO | SSH |

- Services are matched by nmap's service name, then its product, then the port number when nmap could not name the service.
- UDP `open|filtered` is not confirmed, so it is not an exposure finding.

### Grouping on one host and port

Where several problems of one kind hit the same host and port, they become one finding at the worst level, with one numbered line per problem and its level. A single problem keeps its own title.

| Kind | Group title | Single-problem titles |
|---|---|---|
| SMB signing | SMB signing weaknesses | SMB signing not required, SMB signing disabled, SMBv1 signing not required, SMBv1 signing disabled |
| SSH algorithms | Weak SSH algorithms offered | SSH none cipher offered, SSH none MAC offered, SSH RC4 ciphers offered, SSH 1024-bit group key exchange offered, SSH 64-bit block ciphers offered, SSH CBC mode ciphers offered, SSH SHA-1 key exchange offered, SSH MD5 MACs offered, SSH 96-bit MACs offered, SSH DSA host key offered, SSH RSA SHA-1 host key signature offered |
| TLS protocols | Legacy SSL or TLS protocols offered | SSLv2 offered, SSLv3 offered, TLS 1.0 offered, TLS 1.1 offered |
| TLS ciphers | Weak TLS cipher suites offered | Anonymous key exchange cipher suites offered, Export cipher suites offered, RC4 cipher suites offered, 64-bit block cipher suites offered, CBC cipher suites in SSLv3, Cipher suites with MD5 integrity offered, Key exchange weaker than the certificate offered, No forward secrecy, Cipher suites graded C/D/E/F by nmap offered |
| TLS certificate key and signature | Weak TLS certificate key or signature | TLS certificate key under 2048 bits, TLS certificate signed with MD5, TLS certificate signed with SHA-1 |

## Follow-up checks

They run after the scan, one host at a time. All NSE scripts a host needs are batched into one nmap call per protocol, and only allowlisted scripts run. Output nmap already produced in service detection is reused, so for example there is no second anonymous FTP login. A check whose tool is missing reports `Not assessed` with the install command.

| Service | Findings (prefix: title, level) | Limitations |
|---|---|---|
| FTP (21, 990) | FTP: Anonymous FTP login allowed, MEDIUM, or HIGH when nmap marks anything writeable. Top-level names only. | No output is read as "anonymous refused". |
| SSH | SSH: Weak SSH algorithms offered, grouped: `none` cipher or MAC HIGH; RC4 and the 1024-bit group1 key exchange MEDIUM; 64-bit block ciphers, CBC, SHA-1 key exchange, MD5 and 96-bit MACs, `ssh-dss` and `ssh-rsa` LOW. Host keys are collected for Shared infrastructure. | `hmac-sha1` and `umac-64` are OpenSSH defaults and are not flagged. Terrapin (CVE-2023-48795) is left to version intelligence. |
| SMB (445, 139) | SMB: SMB signing weaknesses, grouped, each MEDIUM. SMBv1 enabled, MEDIUM. SMB null or guest session share listing, MEDIUM, or HIGH with READ or WRITE on a share other than `IPC$`. SMB null or guest session accepted (listing refused), LOW. | netexec is only used if its `--help` lists `--file-write-check`: those builds check write access from ACLs and create nothing. Otherwise `smbclient` lists names only, so it never raises to HIGH. `smb-security-mode` logs in as guest, which is part of the script. |
| RDP (3389) | RDP: RDP without NLA, MEDIUM. RDP discloses host and domain names, INFO. | Tested against nmap's example output only. |
| SNMP (161/udp, open only) | SNMP: SNMP community public readable, MEDIUM, with the sysDescr. | Needs root. |
| NFS (111) | NFS: NFS exports visible, MEDIUM, or HIGH when an export allows any host. | Mounting is never attempted. Tested against nmap's example output only. |
| LDAP (389, 636, 3268, 3269) | LDAP: LDAP anonymous search allowed, MEDIUM. LDAP naming contexts readable, OBSERVATION. | |
| Redis (6379) | REDIS: Unauthenticated Redis, CRITICAL. | No output on a detected Redis is read as OK (authentication required). |
| MongoDB (27017) | MONGO: Unauthenticated MongoDB, HIGH. Database names only. | Tested against nmap's example output only. |
| Elasticsearch (9200, 9201, or product Elasticsearch) | ES: Unauthenticated Elasticsearch, HIGH, with index names only. | Tested against documented responses only. |
| Docker API (2375, 2376) | DOCKER: Unauthenticated Docker API, CRITICAL. | A refused TLS handshake on 2376 is read as "client certificate required". |
| rsync (873) | RSYNC: rsync modules listed, INFO. Module list not confirmed, MANUAL CHECK. | nmap 7.94 cannot read the greeting of rsync 3.2 and later, so PortGoblin then gives the manual `rsync rsync://host/` command. |
| VNC (5900-5910) | VNC: VNC with no authentication, CRITICAL. | |
| X11 (6000-6009) | X11: Open X11 server, CRITICAL. | |
| IPMI (623/udp) | IPMI: IPMI cipher zero accepted, CRITICAL. IPMI exposed, LOW. | Needs root. Tested against nmap's example output only. |
| Telnet, rlogin, rsh, rexec | CLEAR: Telnet exposed, MEDIUM. rlogin, rsh or rexec exposed, HIGH. | Presence only, no login attempts. |
| TFTP (69/udp) | CLEAR: TFTP exposed, MEDIUM. TFTP possibly exposed (`open\|filtered`), MANUAL CHECK. | No files are requested. |
| TLS (any TLS port) | TLS, grouped per host and port: SSLv2 and SSLv3 HIGH, TLS 1.0 and 1.1 LOW. Ciphers by nmap's warning: anonymous and export HIGH; RC4, 64-bit block (SWEET32) and CBC in SSLv3 MEDIUM; MD5 integrity, weak key exchange and no forward secrecy LOW; with no warning, nmap's least strength (F HIGH, D or E MEDIUM, C LOW). Expired certificate MEDIUM. Self-signed LOW. Key under 2048 bits or MD5 or SHA-1 signature MEDIUM. | nmap 7.94 grades TLS 1.0 CBC suites "A", so protocols are checked separately from grades. `ssl-cert` only prints the issuer with `-v`, so self-signed certificates are often missed. |

## Version intelligence

For every open service with a versioned CPE from `-sV`, PortGoblin looks up:

- CVEs from NVD, with each CVE's CVSS score
- the CISA Known Exploited Vulnerabilities flag
- the FIRST EPSS score
- Exploit-DB entries (`searchsploit`, local) and Metasploit modules (local module metadata)
- end-of-life status from endoflife.date

Results:

- Services with a KEV-listed CVE or a Metasploit module become VER findings at the CVSS band of the worst such CVE.
- End-of-life releases become EOL findings at MEDIUM.
- Everything else is in the Vulnerable versions table, with every CVE under `--verbose`.
- Every result is version-based and unconfirmed: distro builds often backport fixes without changing the version string, so confirm before reporting.

### When a lookup fails

A source that did not answer never reads as a clean result. This is tracked per service, so one lookup can fail while another works.

- **NVD did not answer for a service:**
    - Its row stays in the Vulnerable versions table with CVEs `? (lookup failed)` and level NOT ASSESSED.
    - A note under the table says `CVEs not checked:` and why (for example `NVD lookup failed (HTTP 503)`).
    - The section heading adds `CVEs not checked for N`.
- **Cached answers first:** when NVD does not answer, PortGoblin uses an older cached answer for that CPE if it has one. The note then says `CVEs from the cache saved <date>`.
- **searchsploit (offline):** with no cached answer, searchsploit's local Exploit-DB copy is searched by product and version.
    - Each match is labelled `searchsploit (offline)`.
    - Title matches have no CVSS score, so the service becomes a MANUAL CHECK finding, `<service>: Exploit-DB title matches, CVEs not checked`. No level is made up from them.
    - With no match, or no searchsploit, the row stays NOT ASSESSED.
- **One finding for NVD:** a single NOT ASSESSED finding titled `NVD` lists every service NVD did not answer for. Each line says whether it fell back to `searchsploit (offline)` or could not be checked at all.
- **Other sources:**
    - CISA KEV, FIRST EPSS, Exploit-DB, Metasploit and endoflife.date each get their own NOT ASSESSED finding when they fail.
    - Their table columns show `?`, not `0` or `-`.
    - KEV and endoflife.date fall back to a cached copy of any age, which is noted above the table.
- `No CVE matches` is only printed when NVD, or its cache, answered for every service.

### Outside hosts it contacts

| Host | What is sent |
|---|---|
| services.nvd.nist.gov | CPE strings (product and version) |
| www.cisa.gov | Nothing: the KEV feed is downloaded |
| api.first.org | CVE IDs |
| endoflife.date | Nothing: the product list is downloaded |

- Target addresses and hostnames are never sent. Pre-flight says what will be sent.
- `NVD_API_KEY` (an environment variable) speeds NVD lookups up. It is only sent in NVD's `apiKey` header and never printed. sudo drops environment variables, so pass it through:

```bash
sudo --preserve-env=NVD_API_KEY "$(command -v portgoblin)" scan -f scope.txt --save results.txt
```

- `--no-intel` turns version intelligence off, for offline use or when client data must not leave the box:

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --no-intel --save results.txt
```

- These lookups follow your proxy settings. Traffic to the client's hosts does not.
- Results are cached for 24 hours in `~/.cache/portgoblin`.
- **Limitations:**
    - endoflife.date does not cover OpenSSH, IIS or vsftpd, and Windows Server is not mapped.
    - searchsploit's `--json` output has not been checked on Kali. Run `searchsploit --json vsftpd 2.3.4` once to confirm it.
    - If NVD cannot be reached at all, PortGoblin stops asking it after the first failure and uses cached answers and searchsploit for the rest, as above.

## Commands and options

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt
sudo "$(command -v portgoblin)" scan 203.0.113.10 --tcp-only
sudo "$(command -v portgoblin)" scan -f scope.txt --exclude-file exclude.txt --max-rate 200
portgoblin import full-tcp.xml udp.xml --save results.txt
portgoblin import full-tcp.xml --max-rate 50 --no-intel
portgoblin runs
sudo "$(command -v portgoblin)" resume <run-id>
portgoblin doctor
portgoblin update
portgoblin --version
```

`scan` and `resume` need root, so they run through sudo. `<run-id>` comes from `portgoblin runs`.

| Option | Effect |
|---|---|
| `-f FILE` | Targets from a file (see Scope). |
| `--exclude TARGETS`, `--exclude-file FILE` | Never scanned. |
| `--external` | The default: no host discovery (`-Pn`), exposure and provider findings. |
| `--internal` | Internal network: host discovery first, no exposure or provider findings. On `import`, it says the scan was internal. |
| `--tcp-only`, `--udp-only` | Skip the other protocol. |
| `--top-udp N` | Top UDP ports (default 200). |
| `--rate PPS` | `--min-rate` for the full TCP scan (default 100 external, 300 internal). |
| `--max-rate PPS` | nmap `--max-rate` on every nmap call, follow-up checks included. Also lowers `--rate` to match. |
| `--no-checks` | Skip follow-up checks. |
| `--no-intel` | Skip version intelligence. |
| `--save FILE` | Also write the report as plain text. Asks before overwriting; with `--yes` an existing file stops the run before any traffic. |
| `--keep-raw DIR` | Copy the raw nmap files there before the working directory is deleted. |
| `-y`, `--yes` | Skip `Proceed? [y/N]`. |
| `-v`, `--verbose` | Every port with its CPE, every CVE, every observed line, references, and the log of what each check sent. |
| `--no-color` | Plain output. |
| `--config FILE` | Config file (see Configuration). |

Exit codes: `0` done; `1` stopped (not root, nmap missing, `Proceed?` declined, nmap failed, or no imported file could be read); `2` bad arguments or targets; `130` interrupted with Ctrl+C.

## Scan details

- **Pre-flight:** shows each target and what it resolves to, exclusions, the host count, the mode, timing, source address, phases, whether checks and version intelligence will run, missing tools, scope warnings and a time estimate, then `Proceed? [y/N]`.
    - The TCP estimate is a worst case: hosts × 65,535 ÷ `--min-rate`. nmap is usually faster.
    - The UDP figure is a rough guide: about one second per port per group of 64 hosts, because most hosts rate-limit ICMP port unreachable replies.
    - Service detection is not in the estimate.
- **Chunks:** large scopes are split into chunks of one /24 (`scan.chunk_prefix`). Each chunk finishes before the next starts, so results arrive early.
- **UDP:** runs without `--min-rate`, which makes UDP miss ports. `open|filtered` is reported separately from `open`, and only confirmed `open` ports go into the service lists and exposure findings.
- **Progress:** comes from nmap's `--stats-every 30s` lines. Each nmap runs in its own session with a pseudo-terminal, because nmap 7.94 only prints them on a terminal.
- **Ctrl+C:** stops nmap (waiting up to `scan.interrupt_grace_seconds`, then killing it), prints the results so far and keeps the working directory for `resume`.
- **Resume:** a phase that was running continues with `nmap --resume`. A phase whose XML is complete is never resumed, because nmap would append a second document. Service detection is per host, so unfinished hosts are scanned again. Follow-up checks and version intelligence run again in full.
- **Clean-up:** on success the working directory is deleted. Raw files are only kept with `--keep-raw`.
- **Files:** run state lives in `~/.local/share/portgoblin/runs/` and the cache in `~/.cache/portgoblin/` (or `$XDG_DATA_HOME` and `$XDG_CACHE_HOME`). Under sudo these follow `$HOME` as sudo sets it.

## Import

```bash
portgoblin import full-tcp.xml udp.xml --save results.txt
```

- Takes one or more nmap XML files (TCP, UDP or both) from any nmap version and goes straight to analysis.
- Shared infrastructure works best with nmap's default scripts (`-sC` or `-A`), which collect certificates and SSH host keys. Without them the follow-up checks collect both.
- XML is parsed with defusedxml (entity expansion is refused) and files over 512 MB are refused.
- Follow-up checks send traffic, so import first lists the hosts and checks and asks `Proceed? [y/N]`. If none of up to 5 hosts answer a TCP connect, no checks run and the result is `Not assessed: hosts not reachable from this machine`.
- Imports are treated as external. Add `--internal` for an internal scan, to leave out exposure and provider findings.

## NSE scripts

Every follow-up script is checked against nmap's `script.db` before it runs: it must be on the allowlist, installed, and outside `brute`, `dos`, `exploit` and `intrusive`, unless the tester confirmed it (`nse.confirmed_non_safe`). `portgoblin doctor` shows this table for the installed nmap. Categories are from nmap 7.94SVN.

| Script | Categories | Used by |
|---|---|---|
| ftp-anon | auth, default, safe | FTP |
| ssh2-enum-algos | discovery, safe | SSH |
| ssh-hostkey | default, discovery, safe | SSH host keys for Shared infrastructure |
| smb2-security-mode | default, discovery, safe | SMB signing |
| smb-security-mode | default, discovery, safe | SMB signing (SMBv1) |
| smb-protocols | discovery, safe | SMBv1 |
| rdp-enum-encryption | discovery, safe | RDP NLA |
| rdp-ntlm-info | default, discovery, safe | RDP NTLM info |
| snmp-info | default, safe, version | SNMP |
| snmp-sysdescr | default, discovery, safe | SNMP |
| nfs-showmount | discovery, safe | NFS |
| ldap-rootdse | discovery, safe | LDAP |
| ldap-search | discovery, safe | LDAP anonymous search |
| redis-info | discovery, safe | Redis |
| mongodb-info | default, discovery, safe | Allowlisted, not run by a check |
| mongodb-databases | default, discovery, safe | MongoDB |
| rsync-list-modules | discovery, safe | rsync |
| vnc-info | default, discovery, safe | VNC |
| x11-access | auth, default, safe | X11 |
| ipmi-version | discovery, safe | IPMI |
| ipmi-cipher-zero | safe, vuln | IPMI |
| ssl-cert | default, discovery, safe | TLS |
| ssl-enum-ciphers | discovery, **intrusive** | TLS. Confirmed by the tester: it makes many TLS handshakes. |

## Configuration

PortGoblin reads the first of `--config`, `$PORTGOBLIN_CONFIG`, `~/.config/portgoblin/portgoblin.toml` and, when run from a clone, the repository's `config/portgoblin.toml`. Otherwise it uses built-in defaults, which match that file. To change them, copy the file and edit it:

```bash
mkdir -p ~/.config/portgoblin && curl -o ~/.config/portgoblin/portgoblin.toml https://raw.githubusercontent.com/eniat/port-goblin/main/config/portgoblin.toml
```

Unknown keys are refused.

- `[rates]` `external`, `internal`: `--min-rate` per mode.
- `[scan]` `chunk_prefix`, `top_udp`, `udp_parallel`, `stats_every`, `max_hosts`, `interrupt_grace_seconds`.
- `[nse]` `allowlist`, `confirmed_non_safe`.
- `[timeouts]` `default` (per check), `reachability`, `http`.
- `[intelligence]` `cache_ttl_hours`, `request_timeout`, `nvd_delay_no_key`, `nvd_delay_with_key`, `max_cves_shown`, and `[intelligence.eol_aliases]`.
- API keys come only from environment variables (`NVD_API_KEY`).

## doctor and update

- `doctor` shows each tool with its version and install command, whether netexec's share check writes, whether PortGoblin runs as root, the cache and feed dates, `NVD_API_KEY`, and the allowlisted scripts with their categories.
- `update` refreshes the KEV feed and endoflife.date data, runs `searchsploit -u` (which uses `sudo apt` on Kali and may ask for a password), and reports where the Metasploit metadata is.

## Internal networks

PortGoblin also works on internal networks with `--internal`:

```bash
sudo "$(command -v portgoblin)" scan 10.0.0.0/24 --internal --save internal.txt
```

- **Host discovery** runs first: `nmap -sn -PE -PP -PS21,22,25,80,135,139,443,445,3389 -PA80,443 -T3`. On the local subnet nmap uses ARP instead, which almost every host answers. Later phases scan only hosts found live.
- A host that answers none of those probes is reported as down ("no reply to host discovery"). If you know it is up but it filters them, scan it without `--internal`: external mode skips discovery.
- The full TCP scan runs at `--min-rate 300`. One host takes under 4 minutes before service detection and UDP.
- No exposure (EXPOSE) or provider (SCOPE) findings: being reachable on an internal network is expected.
- Checks that matter most internally: SMB signing (NTLM relay), null and guest SMB sessions, LDAP anonymous search, NFS exports, IPMI, X11 and SNMP.
- The private address warning in pre-flight only applies to external scopes.

## Adding a check

Drop a file into `portgoblin/checks/`. The engine does not need editing.

- `ScriptCheck`: set `scripts` (allowlisted NSE scripts), optionally `script_args`, `protocol` and `states`, and implement `matches(port)` and `evaluate(host, ports, results)`. Override `host_args(host)` for per-host script arguments and `fresh_scripts(host)` for scripts whose scan output must not be reused (the TLS check does both for SNI).
- `DirectCheck`: implement `matches(port)` and `async run(ctx, host, ports)`, using `ctx.run_tool(...)` or `ctx.http_get(...)` so every request lands in the check log.
- Set `prefix` (for example `SMB`).
- Return `Finding` objects (the `finding()` helper). Use the same title for the same problem on every host, so the multi-host layout shows it once. Every finding rated LOW or worse, and every manual check, needs a reproduce command. Start each Observed line with `host:port: ` so each host keeps its own lines.
- For several problems of one kind on one host and port, build `Problem` objects and call `grouped_finding()`.
- New scripts must be added to `nse.allowlist`. A test fails if a check uses a script that is not on it.

## Development

```bash
git clone https://github.com/eniat/port-goblin.git && cd port-goblin
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check . && black --check . && pytest
```

- GitHub Actions (`.github/workflows/ci.yml`) runs the same checks on Python 3.11, 3.12 and 3.13.
- Tests use saved fixtures and never touch the network or run nmap.
- `tests/fixtures/checks/` holds real output from FTP, SSH, Samba, SNMP, Redis, LDAP, rsync, VNC, X11 and TLS servers, plus netexec and smbclient output. `crafted_from_nsedoc.xml` copies nmap's own examples for RDP, NFS, MongoDB and IPMI.
- `tests/fixtures/intel/` holds trimmed responses from NVD, CISA KEV, FIRST EPSS, endoflife.date and Metasploit's module metadata.
