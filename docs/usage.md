# Usage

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

- External is the default mode: no host discovery (`-Pn`), because internet hosts usually drop ICMP. `--internal` is for internal networks (see [Internal networks](#internal-networks)).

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
    - A hostname that also has an IPv6 address is named at pre-flight and in the report (`IPv6 address not scanned`, OBSERVATION). This is a DNS lookup only: IPv6 addresses are never scanned.
    - nmap gets the addresses, never the names, so it cannot resolve them differently later.
    - TLS checks send the hostname as SNI, so you see the certificate the client serves for that name. Web URLs in the report use the hostname.
- **Check that every address is the client's:**
    - CDN, WAF and shared hosting addresses (Cloudflare, Akamai, CloudFront, Fastly, Azure Front Door, Imperva, shared web hosts) belong to the provider, not the client. The client cannot authorise testing them.
    - Pre-flight warns for every hostname, for every address whose reverse DNS looks like one of these providers, and for any private, loopback, CGNAT or reserved address in an external scope.
    - The report adds a SCOPE observation ("Address may belong to a CDN or hosting provider") when reverse DNS, a service banner or an HTTP Server header points at a provider.
- **Certificate names:** hostnames in the certificates that are not in the scope are listed as an observation ("Certificate names not in the scope"). They were not scanned, and need the client's approval first. Addresses that look like a CDN are left out, as their certificates carry other customers' names.
- **Limits:** scanning is IPv4 only. Scopes over 65,536 addresses are refused (`scan.max_hosts`).

## What it sends to client hosts

This section is written to be copied into rules of engagement.

- **Source:** every packet comes from the machine PortGoblin runs on. Pre-flight shows the local source address. If that address is private, the machine is behind NAT and the client sees its public address instead.
- **Timing:**
    - nmap timing template `-T3` throughout.
    - Full TCP scan at `--min-rate 100` packets per second (`--rate` changes it).
    - `--max-rate N` caps every nmap call, including the follow-up checks, at N packets per second. Use it when the rules of engagement set a maximum rate.
    - Hosts are checked one at a time after the scan.
- **Root:** live scans need root for SYN (`-sS`) and UDP (`-sU`) scans. Imports need root only for the UDP checks (SNMP, IPMI, DNS, NTP, IKE and Memcached).
- **Scan phases** (external mode):
    1. All TCP ports: `nmap -sS -Pn -p- -T3 --min-rate 100 --max-retries 2`
    2. Service detection on the open TCP ports, per host: `nmap -sS -Pn -sV --script "default and not (brute or dos or exploit or intrusive)" -p <open ports> -T3`
    3. Top 200 UDP ports plus 1194 (OpenVPN), 3702 (WS-Discovery) and 11211 (Memcached), which nmap's top 200 leaves out: `nmap -sU -Pn -p <the list> -sV --version-intensity 0 -T3 --max-retries 1`. Runs alongside the TCP phases. `--tcp-only` skips it.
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
| SMTP (25, 587), IMAP (143), POP3 (110) and FTP (21) that offer STARTTLS | The same two scripts, which ask for STARTTLS first |
| SMTP | nmap `smtp-commands` (`EHLO` and `HELP`). No mail is sent and no address is tried. Usually reused from service detection. |
| IMAP, POP3 | nmap `imap-capabilities`, `pop3-capabilities` (the capability list, no login). Usually reused from service detection. |
| DNS (53/udp) | nmap `dns-recursion`: one lookup of `www.wikipedia.org`. A server with open recursion then looks that outside name up itself, so it sends DNS traffic to servers outside the scope. |
| NTP (123/udp) | nmap `ntp-info` (one time request and one control query) |
| IKE VPN (500/udp) | nmap `ike-version` (four handshake requests, in main and aggressive mode, to read the vendor ID; no key or login) |
| Memcached (11211 TCP and UDP) | nmap `memcached-info` (`stats` and settings, no keys or values) |
| Kubernetes API (6443), kubelet (10250, 10255), etcd (2379) | One `GET /version` each |

- **Intrusive:** `ssl-enum-ciphers` is in nmap's intrusive category because it makes many TLS handshakes (one per protocol and cipher suite). It is on by default; remove it from `nse.allowlist` in the config to skip it. Everything else is in nmap's safe category.
- **Given as a command, never sent:** zone transfers (`dig axfr`), the open relay test (`smtp-open-relay`), NTP `monlist` and capturing an IKE aggressive mode hash (`ike-scan -A`). Each is a manual check with the command to run by hand.
- **No extra traffic:** the edge device, NTLM, Basic authentication, Java, Memcached version, page title and certificate name results are all read from what service detection already collected.
- **Never sent:** password guesses, writes, file downloads, exploits, or anything to an address outside the scope. HTTP requests ignore proxy settings and never follow redirects, so they cannot leave the scope.
- **Response size:** each HTTP answer is read up to 256 KB. If more follows, the check log says `cut at the 256 KB limit`, an Elasticsearch index list says `list cut at the size limit`, and an answer that cannot be read because of the cut is NOT ASSESSED with `body over the size limit`.
- **Imports:** before the checks, up to 5 hosts get one TCP connect each on a known open port, to see whether this machine can reach them.

## Running from a VPS or jump box

- **Install:** as in the README's [Install on Kali](../README.md#install-on-kali). On a Debian or Ubuntu VPS without Kali's repositories, `exploitdb`, `metasploit-framework` and `netexec` may not be packaged. PortGoblin runs without them: the missing parts are reported as not assessed, with the install command.
- **Root:** run as root or with sudo, as shown in Quick start.
- **Allowlisting:** ask the client to allowlist the VPS's public address on their firewall, WAF and IPS before the test, or traffic may be blocked part way through. Pre-flight shows the local source address. On a cloud VPS behind NAT, check the public one:

```bash
curl -4 https://ifconfig.me
```

- **Long scans:** run inside `tmux` so a dropped SSH session does not stop the scan:

```bash
tmux new -s portgoblin
```

- If the scan stops anyway, `portgoblin runs` and `resume` carry it on (see [Quick start](#quick-start)).
- **Time:** the TCP scan takes up to hosts × 65,535 ÷ 100 seconds. One host is under 11 minutes; a /24 is up to about 47 hours. Pre-flight shows the estimate. Raise `--rate` if the rules of engagement allow it.
- **Copy results off the box:** `--save` writes the report as plain text and `--keep-raw DIR` keeps nmap's `.xml`, `.nmap` and `.gnmap` files.

## Reading the results

### Levels for internet-facing services

- **CRITICAL:** anyone on the internet gets in with no credentials. For example an unauthenticated Docker API or Redis, VNC with no password, an open X11 server, IPMI cipher zero, a Java debug port, or a KEV-listed CVE with CVSS 9 or more.
- **HIGH:** serious exposure that needs little or no effort. For example unauthenticated MongoDB, Elasticsearch, Memcached or etcd, Basic authentication over plain HTTP, SMB, NetBIOS, RPC or NFS reachable from the internet, rlogin or rsh, SSLv2 or SSLv3, anonymous or export TLS suites.
- **MEDIUM:** a real weakness that needs a condition to exploit. For example a database, RDP, Telnet, WinRM, IPMI or container API exposed, RDP without NLA, anonymous FTP or LDAP search, SNMP `public`, a firewall or hypervisor login page, mail logins offered without encryption, open DNS recursion, an expired or weak certificate, end-of-life software.
- **LOW:** hardening that matters. For example TLS 1.0 or 1.1, CBC or SHA-1 SSH algorithms, a self-signed certificate, SNMP reachable.
- **INFO:** worth reporting, harmless alone. For example SSH reachable from the internet, NTLM host and domain names, rsync module names, no TLS forward secrecy, an edge device and what identified it.
- **Other statuses:**
    - `MANUAL CHECK`: a possible issue PortGoblin deliberately did not confirm, with the steps to confirm it.
    - `OBSERVATION`: context, for example an address that may belong to a CDN.
    - `OK`: the check passed.
    - `NOT ASSESSED`: the check could not run, with the reason.
- **Raised levels:** some levels depend on what was seen, and "Why it matters" then says why:
    - anonymous FTP is HIGH when nmap marks part of it writeable (from the listing, nothing is written)
    - NFS is HIGH when an export allows any host
    - an SMB share listing without a password is HIGH when netexec reports READ or WRITE on a share other than `IPC$`
- **Lowered levels:** TLS problems on SMTP port 25 are LOW at most. Mail between servers falls back to plain text by design, so refusing weak TLS there can mean no encryption at all. "Why it matters" says so.
- **One finding, one level:** a finding on several ports has the worst level and is counted once. When ports differ, each shows its own level.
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
  TLS-001      Weak TLS cipher suites offered                     ·           ·          HIGH         ·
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
| EDGE | VPN gateways, firewalls and other edge devices (external mode) |
| SCOPE | Addresses that may belong to a provider, certificate names not in the scope (external mode) and IPv6 addresses not scanned |
| TLS, SSH, FTP, SMB, RDP, SNMP, NFS, LDAP, REDIS, MONGO, ES, MEMCACHED, DOCKER, K8S, RSYNC, VNC, X11, IPMI, CLEAR, MAIL, DNS, NTP, IKE | Follow-up checks |
| NTLM, WEB, JAVA | Findings read from what service detection already collected |
| VER, EOL | Version intelligence |
| CHK | Follow-up checks as a whole (for example skipped at the prompt) |

## Version intelligence

For every open service with a known version, PortGoblin looks up the items below. The version comes from:

- the CPE nmap gives
- nmap's version joined to a CPE that has none, without the distro suffix (Samba `4.3.11-Ubuntu` is 4.3.11)
- a product or Server header in `Name/version` form, such as `Apache/2.4.18 (Ubuntu)`, for known products only
- `mysql-info`, `ms-sql-info` and `memcached-info`, when nmap ran them

A range such as `3.X - 4.X` is never used as a version.

- CVEs from NVD for that exact version, with each CVE's CVSS score. Where NVD lists a product under more than one vendor (nginx, MySQL, Redis), all are asked
- the CISA Known Exploited Vulnerabilities flag
- the FIRST EPSS score
- Exploit-DB entries (`searchsploit`, local) and Metasploit modules (local module metadata)
- end-of-life status from endoflife.date
- the latest release of the service's own product, from the source that publishes it (see [Checks: Latest versions](checks.md#latest-versions))

Results:

- Services with a KEV-listed CVE or a Metasploit module become VER findings at the CVSS band of the worst such CVE.
- End-of-life releases become one EOL finding at MEDIUM, with a line, Fix link and Markdown row per product and release.
- Services with a newer release and no VER or EOL finding are listed in one MANUAL CHECK finding, `Outdated services`. Distros backport fixes without changing the version, so confirm the installed package first.
- Everything else is in the Vulnerable versions table, with every CVE under `--verbose`. Its Latest column shows each latest release with its date and source, for example `10.6p2 (2026-07-01, GitHub openssh/openssh-portable)` or `8.12.2 (<date>, endoflife.date)`.
- A newer upstream release does not prove the installed package is unpatched: distro builds such as `8.9p1 Ubuntu-3ubuntu0.10` carry backported fixes. Only the first word of a version is compared, in the vendor's own format (9.6p1 is older than 9.9p1).
- **Fix** names the product, the version to move to and where to get it, for example `Apache httpd: upgrade to 2.4.72 or later: https://httpd.apache.org/download.cgi`:
    - A release line that is still supported gives its own latest release as well as the newest.
    - A distro build (Ubuntu, Debian, el8 and so on) says to install the distro's current package first, with the upstream link second.
    - The link is the product's download page, else its GitHub releases, else the page endoflife.date gives. With none of these there is no link.
    - Links are only in Fix, never in the tables, and are never split across lines.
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
| api.github.com | Nothing about the target: the release list of the projects in `latest_sources.toml` (OpenSSH, nginx, Apache httpd, PHP, BIND, lighttpd, Pure-FTPd) |
| raw.githubusercontent.com | Nothing: `portgoblin update` downloads `latest_sources.toml` from PortGoblin's repository |

- Target addresses and hostnames are never sent. Pre-flight says what will be sent.
- `NVD_API_KEY` (an environment variable) speeds NVD lookups up. It is only sent in NVD's `apiKey` header and never printed. sudo drops environment variables, so pass it through:

```bash
sudo --preserve-env=NVD_API_KEY "$(command -v portgoblin)" scan -f scope.txt --save results.txt
```

- `GITHUB_TOKEN` (optional) raises GitHub's rate limit of 60 requests an hour without one. It is only sent to api.github.com and never printed. Pass it through sudo the same way.
- `--no-intel` turns version intelligence off, for offline use or when client data must not leave the box:

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --no-intel --save results.txt
```

- These lookups follow your proxy settings. Traffic to the client's hosts does not.
- Results are cached for 24 hours in `~/.cache/portgoblin`.
- **Edge devices** (FortiGate, NetScaler, Ivanti and so on) rarely give a version. PortGoblin then shows what identified the device, how many CVEs CISA KEV lists for the product, and the newest, as a manual check that says the version is not known. See [Checks: Edge devices](checks.md#edge-devices).
- **Limitations:**
    - nmap reports most recent Samba releases as `4.6.2`, which is a guess from the protocol. Confirm a Samba 4.6.2 result before reporting it.
    - Where neither endoflife.date nor `latest_sources.toml` covers a product, Latest is Unknown. IIS, FileZilla Server and IBM Db2 have no release list PortGoblin can read; see [Checks: Latest versions](checks.md#latest-versions).
    - searchsploit's `--json` output has not been checked on Kali. Run `searchsploit --json vsftpd 2.3.4` once to confirm it.
    - If NVD cannot be reached at all, PortGoblin stops asking it after the first failure and uses cached answers and searchsploit for the rest, as above.

## Reports

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt --json results.json --html report.html
```

```bash
portgoblin import full-tcp.xml --json results.json --html report.html
```

- `--save`, `--json` and `--html` work on `scan`, `import` and `resume`, and can be used together. Each is one file for the whole run.
- Finding IDs are the same in all three and in the terminal for the same run. They can change between runs.
- All three pass through the same mask, so nothing is in the JSON or HTML that `--save` would hide. The only secret PortGoblin holds is `NVD_API_KEY`, which no output ever contains.
- **HTML:** one page that opens offline, with no outside fonts or scripts and a Content-Security-Policy that allows only its own script. Filters by level, host, module and text; Copy buttons on reproduce commands; a Copy as Markdown button beside every table (a GitHub pipe table ready to paste into a report); a Markdown row on version findings (below); for several hosts, a By finding view (overview grid, each finding once with its hosts, shared infrastructure) and a By host view.
- **JSON:** the same layout as ProbeGoblin's `--json`, so one parser can read both:
    - Top level: `tool` (`"PortGoblin"`), `version`, `schema` (`1`), `generated` (UTC), `levels` (worst first), then `mode`, `scope`, `excluded`, `max_rate` (the `--max-rate` the run kept to, or `null`), `options` (`tcp`, `udp`, `top_udp`, `checks`, `intel`), `ipv6_not_scanned`, `comparison` (from `--compare`, or `null`), `targets`, and `findings` for results about the run itself that name no host (a lookup source that did not answer).
    - One entry in `targets` per host: `target` (the scope name or the address), `host`, `ips`, `hostnames`, `skipped_reason` (down or excluded, otherwise `null`), `counts` per level, `ports` (protocol, port, state, service name, product, version, CPEs, page title and Server header), and `modules`.
    - One module per check prefix (`SSH`, `TLS`, `VER` and so on), each `{"module", "findings", "tables"}`. `VER` carries the host's Vulnerable versions table.
    - One finding per host and port, with ProbeGoblin's fields: `finding_id`, `title`, `status`, `affected_url` (`host:port`, or the host), `observed` (that host's own lines), `expected` (always `null`), `why_it_matters`, `remediation`, `reproduce`, `manual_steps`, `references`.
    - Then PortGoblin's own: `check` (a stable key such as `tls/self-signed-tls-certificate` that never holds a host, port or version), `prefix`, `hosts` (every `host:port` the finding affects), `port`, `protocol`, `service`, and `cves` (`cve`, `cvss`, `epss`, `kev`, `exploitdb`, `metasploit`) for version findings, and `markdown` (below, or `null`).
    - OK and NOT ASSESSED results are included.
- **Markdown for version findings:** VER and EOL findings carry a table to paste into a report, shown in the HTML under Reproduce with a Copy button and in the JSON as `markdown`. It is not in the terminal or `--save`. One row per affected host and port:

| Host | Software | Installed version | Latest version | CVEs |
| --- | --- | --- | --- | --- |
| 203.0.113.10:22/tcp | OpenSSH | 8.9p1 Ubuntu 3ubuntu0.6 | Unknown | CVE-2024-6387, CVE-2023-38408 |
| 203.0.113.11:6379/tcp | Redis key-value store | 7.0.15 | Unsupported (latest 8.12.0) | None known |

- Host is `ip:port/proto`; Software and Installed version are as nmap reported them.
- Latest version is the newest stable release of the product, from the source in [Checks: Latest versions](checks.md#latest-versions). `Unsupported (latest X)` or `Unsupported` when the installed release is end of life, `X or later` for a release known to exist on a project's own site, `Replaced by …` for a replaced product, and `Unknown` when no source covers the product or the source did not answer.
- CVEs lists every CVE matched for that version, worst CVSS first. `None known` only when NVD (or its cache) answered with none; `CVEs not checked` when no source answered, so a failed lookup never reads as a clean result.

## Comparing with an earlier scan

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --compare last-time.json --save results.txt --json results.json
```

- `--compare` takes a PortGoblin `--json` file, from 0.1.1 or later, and works on `scan`, `import` and `resume`. The comparison is in the terminal, `--save`, `--json` and `--html`.
- **Ports:** new, closed, changed (another product or version) and not checked.
- **Findings:** new, fixed, still present and not checked. They are matched on host, port and check key, never on the finding ID. Where one check raised several findings on a port, the title has to match too. A changed level is noted, for example `was HIGH`.
- **Files from 0.1.4 and earlier:** titles and check keys that changed in 0.1.5 are matched, so an unchanged host has nothing new and nothing fixed against a 0.1.4 file. See [Checks: Grouping](checks.md#grouping).
- **Not checked is never fixed:** a host or port that was not scanned or did not answer this time, a check that did not run, a lookup that failed and a version finding whose service still has the same version are all `not checked`, with the reason.
- A port that a firewall now drops does not answer, so it is `not checked` (`port did not answer (filtered)`). Only a port that answers as closed is `closed`.
- It warns when the scope, mode, options or PortGoblin version differ between the two scans. Files from 0.1.3 and earlier do not record their options.

## Web targets for ProbeGoblin

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --web-targets web.txt
```

```bash
probegoblin scan -f web.txt
```

- One URL per line for every open web service, with the scope hostname when there is one, else the IP. No duplicates. A `#` line above a URL gives its page title and Server header, which ProbeGoblin skips.
- Addresses that look like a CDN are left out unless you gave the hostname. PortGoblin says how many it left out.

## Commands and options

```bash
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt
sudo "$(command -v portgoblin)" scan -f scope.txt --save results.txt --json results.json --html report.html
sudo "$(command -v portgoblin)" scan 203.0.113.10 --tcp-only
sudo "$(command -v portgoblin)" scan -f scope.txt --compare last-time.json --web-targets web.txt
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
| `-f FILE` | Targets from a file (see [Scope](#scope)). |
| `--exclude TARGETS`, `--exclude-file FILE` | Never scanned. |
| `--external` | The default: no host discovery (`-Pn`), exposure and provider findings. |
| `--internal` | Internal network: host discovery first, no exposure or provider findings. On `import`, it says the scan was internal. |
| `--tcp-only`, `--udp-only` | Skip the other protocol. |
| `--top-udp N` | Top UDP ports (default 200). 1194, 3702 and 11211 are always added. |
| `--rate PPS` | `--min-rate` for the full TCP scan (default 100 external, 300 internal). |
| `--max-rate PPS` | nmap `--max-rate` on every nmap call, follow-up checks included. Also lowers `--rate` to match. |
| `--no-checks` | Skip follow-up checks. |
| `--no-intel` | Skip version intelligence. |
| `--save FILE` | Also write the report as plain text. |
| `--json FILE` | Also write the results as JSON (see [Reports](#reports)). |
| `--html FILE` | Also write an HTML report that works offline (see [Reports](#reports)). |
| `--web-targets FILE` | Also write the web services as URLs for ProbeGoblin (see [Web targets for ProbeGoblin](#web-targets-for-probegoblin)). |
| `--compare FILE` | Compare with an earlier `--json` file (see [Comparing with an earlier scan](#comparing-with-an-earlier-scan)). |
| `--keep-raw DIR` | Copy the raw nmap files there before the working directory is deleted. |
| `-y`, `--yes` | Skip `Proceed? [y/N]`. |
| `-v`, `--verbose` | Every port with its CPE, every CVE, every observed line, references, and the log of what each check sent. |
| `--no-color` | Plain output. |
| `--config FILE` | Config file (see [Configuration](#configuration)). |

- An existing `--save`, `--json` or `--html` file is only overwritten when you answer `y` at `Overwrite? [y/N]`. With `--yes`, or when you answer `n`, the results go to a new name with the date and time added, for example `results-20261213-101500.json`. This is checked before any traffic.
- `resume` writes to the files the run started with. `--json` and `--html` on `resume` add or replace them.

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
| smtp-commands | default, discovery, safe | Mail logins, VRFY and EXPN |
| imap-capabilities | default, safe | Mail logins |
| pop3-capabilities | default, discovery, safe | Mail logins |
| dns-recursion | default, safe | DNS recursion |
| ntp-info | default, discovery, safe | NTP |
| ike-version | default, discovery, safe, version | IKE VPN |
| memcached-info | discovery, safe | Memcached |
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
- `update` refreshes the KEV feed and endoflife.date data, downloads the newest `latest_sources.toml` (used only once it validates, so new latest-release sources reach you without a new PortGoblin release), runs `searchsploit -u` (which uses `sudo apt` on Kali and may ask for a password), and reports where the Metasploit metadata is.

## Internal networks

PortGoblin also works on internal networks with `--internal`:

```bash
sudo "$(command -v portgoblin)" scan 10.0.0.0/24 --internal --save internal.txt
```

- **Host discovery** runs first: `nmap -sn -PE -PP -PS21,22,25,80,135,139,443,445,3389 -PA80,443 -T3`. On the local subnet nmap uses ARP instead, which almost every host answers. Later phases scan only hosts found live.
- A host that answers none of those probes is reported as down ("no reply to host discovery"). If you know it is up but it filters them, scan it without `--internal`: external mode skips discovery.
- The full TCP scan runs at `--min-rate 300`. One host takes under 4 minutes before service detection and UDP.
- No exposure (EXPOSE), edge device (EDGE) or provider (SCOPE) findings: being reachable on an internal network is expected.
- Checks that matter most internally: SMB signing (NTLM relay), null and guest SMB sessions, LDAP anonymous search, NFS exports, IPMI, X11 and SNMP.
- The private address warning in pre-flight only applies to external scopes.

## Development

```bash
git clone https://github.com/eniat/port-goblin.git && cd port-goblin
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check portgoblin tests && black --check portgoblin tests && mypy && pytest
```

- GitHub Actions (`.github/workflows/ci.yml`) runs the same checks on Python 3.11, 3.12 and 3.13.
- Releases: bump `__version__` in `portgoblin/__init__.py` (the only place the version is set), move the notes under `[Unreleased]` in `CHANGELOG.md` into a dated section for that version, then push a `vX.Y.Z` tag. `.github/workflows/release.yml` checks the tag matches the version, runs the checks, builds the package and publishes a GitHub release with that CHANGELOG section.
- Tests use saved fixtures and never touch the network or run nmap.
- `tests/fixtures/checks/` holds real output from FTP, SSH, Samba, SNMP, Redis, LDAP, rsync, VNC, X11 and TLS servers, plus netexec and smbclient output. The `ubuntu1604_*.xml` files there and in `tests/fixtures/nmap/` are real scans of an Ubuntu 16.04 lab (Samba, Apache httpd, Postfix, Dovecot, Memcached, ntpd). `crafted_from_nsedoc.xml` copies nmap's own examples for RDP, NFS, MongoDB and IPMI.
- `tests/fixtures/intel/` holds trimmed responses from NVD, CISA KEV, FIRST EPSS, endoflife.date and Metasploit's module metadata.
