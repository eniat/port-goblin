# Checks

What each follow-up check looks at, the findings it can raise and their levels, and how to add one. What is sent to client hosts is in [Usage: What it sends to client hosts](usage.md#what-it-sends-to-client-hosts).

## Follow-up checks

They run after the scan, one host at a time. All NSE scripts a host needs are batched into one nmap call per protocol, and only allowlisted scripts run. Output nmap already produced in service detection is reused, so for example there is no second anonymous FTP login. A check whose tool is missing reports `Not assessed` with the install command.

| Service | Findings (prefix: title, level) | Limitations |
|---|---|---|
| SMTP, IMAP, POP3 | MAIL: Mail login allowed without encryption, MEDIUM, when AUTH PLAIN or LOGIN (or POP3 USER) is offered before STARTTLS. SMTP VRFY or EXPN offered, INFO. SMTP open relay not tested, MANUAL CHECK with the command. | Read from the capability list: no login is tried and no mail is sent. |
| DNS (53) | DNS: Open DNS recursion, MEDIUM (UDP). DNS zone transfer not tested, MANUAL CHECK with the `dig` command. | Recursion needs root, and a server that cannot reach the internet itself reads as refused. |
| NTP (123/udp) | NTP: NTP discloses version and host details, INFO. NTP monlist not tested, MANUAL CHECK with the command: nmap lists `ntp-monlist` as intrusive. | Needs root. |
| IKE VPN (500/udp) | IKE: IKE VPN identified, INFO, with the vendor ID. IKE aggressive mode not tested, MANUAL CHECK with the `ike-scan` command. | Needs root. Tested against nmap's example output only. |
| FTP (21, 990) | FTP: Anonymous FTP login allowed, MEDIUM, or HIGH when nmap marks anything writeable. Top-level names only. | No output is read as "anonymous refused". |
| SSH | SSH: Weak SSH algorithms offered, grouped: `none` cipher or MAC HIGH; RC4 and the 1024-bit group1 key exchange MEDIUM; 64-bit block ciphers, CBC, SHA-1 key exchange, MD5 and 96-bit MACs, `ssh-dss` and `ssh-rsa` LOW. Host keys are collected for Shared infrastructure. | `hmac-sha1` and `umac-64` are OpenSSH defaults and are not flagged. Terrapin (CVE-2023-48795) is left to version intelligence. |
| SMB (445, 139) | SMB: SMB signing weaknesses, grouped, each MEDIUM. SMBv1 enabled, MEDIUM. SMB shares listed without a password, MEDIUM, or HIGH with READ or WRITE on a share other than `IPC$`. SMB null or guest session accepted (listing refused), LOW. Both have a line per session type, and a port with both only has the first. | netexec is only used if its `--help` lists `--file-write-check`: those builds check write access from ACLs and create nothing. Otherwise `smbclient` lists names only, so it never raises to HIGH. `smb-security-mode` logs in as guest, which is part of the script. |
| RDP (3389) | RDP: RDP without NLA, MEDIUM. NTLM: NTLM discloses host and domain names, INFO, with RDP as the service. | Tested against nmap's example output only. |
| SNMP (161/udp, open only) | SNMP: SNMP community public readable, MEDIUM, with the sysDescr. | Needs root. |
| NFS (111) | NFS: NFS exports visible, MEDIUM, or HIGH when an export allows any host. | Mounting is never attempted. Tested against nmap's example output only. |
| LDAP (389, 636, 3268, 3269) | LDAP: LDAP anonymous search allowed, MEDIUM. LDAP naming contexts readable, OBSERVATION. | |
| Redis (6379) | REDIS: Unauthenticated Redis, CRITICAL. | No output on a detected Redis is read as OK (authentication required). |
| MongoDB (27017) | MONGO: Unauthenticated MongoDB, HIGH. Database names only. | Tested against nmap's example output only. |
| Elasticsearch (9200, 9201, or product Elasticsearch) | ES: Unauthenticated Elasticsearch, HIGH, with index names only. | Tested against documented responses only. |
| Memcached (11211 TCP and UDP) | MEMCACHED: Unauthenticated Memcached, HIGH. Over UDP it says the port can also be used to amplify denial of service attacks. | UDP needs root. |
| Kubernetes API (6443), kubelet (10250, 10255), etcd (2379) | K8S: Kubernetes API answers anonymous requests, LOW. Kubelet may allow anonymous access, MANUAL CHECK. etcd answers without a client certificate, HIGH. That the port is exposed is a separate EXPOSE finding. | One `GET /version` each. Kubernetes allows `/version` to anyone by default, so that alone proves little. The kubelet has no such page: 401 or 403 is a refusal, and 404 means the request was let through. Tested against documented responses only. |
| Docker API (2375, 2376) | DOCKER: Unauthenticated Docker API, CRITICAL. | A refused TLS handshake on 2376 is read as "client certificate required". |
| rsync (873) | RSYNC: rsync modules listed, INFO. Module list not confirmed, MANUAL CHECK. | nmap 7.94 cannot read the greeting of rsync 3.2 and later, so PortGoblin then gives the manual `rsync rsync://host/` command. |
| VNC (5900-5910) | VNC: VNC with no authentication, CRITICAL. | |
| X11 (6000-6009) | X11: Open X11 server, CRITICAL. | |
| IPMI (623/udp) | IPMI: IPMI cipher zero accepted, CRITICAL. IPMI exposed, LOW, or MEDIUM in external mode. | Needs root. Tested against nmap's example output only. |
| Telnet, rlogin, rsh, rexec | CLEAR: Telnet exposed, MEDIUM. rlogin, rsh or rexec exposed, HIGH. | Presence only, no login attempts. |
| TFTP (69/udp) | CLEAR: TFTP exposed, MEDIUM. TFTP possibly exposed (`open\|filtered`), MANUAL CHECK. | No files are requested. |
| TLS (any TLS port, and SMTP, IMAP, POP3 and FTP with STARTTLS) | TLS, grouped per host and port: SSLv2 and SSLv3 HIGH (with CBC suites, SSLv3 is named as open to POODLE), TLS 1.0 and 1.1 LOW. Ciphers by nmap's warning: anonymous and export HIGH; RC4 and 64-bit block (SWEET32) MEDIUM; MD5 integrity and weak key exchange LOW; no forward secrecy INFO; with no warning, nmap's least strength (F HIGH, D or E MEDIUM, C LOW). Expired certificate MEDIUM. Self-signed LOW. Key under 2048 bits or MD5 or SHA-1 signature MEDIUM. | nmap 7.94 grades TLS 1.0 CBC suites "A", so protocols are checked separately from grades. The certificate is read from nmap's XML, which has the issuer, key and signature even when the text leaves them out. If any of them cannot be read the result is NOT ASSESSED. SMTP on port 25 is LOW at most, because it falls back to plain text by design. |

### Read from service detection

nmap's default scripts already ran in service detection. These findings only read their output, so they send nothing:

| Script | Finding |
|---|---|
| `http-ntlm-info`, `smtp-ntlm-info`, `imap-ntlm-info`, `pop3-ntlm-info`, `ms-sql-ntlm-info`, `telnet-ntlm-info` | NTLM: NTLM discloses host and domain names, INFO |
| `http-auth` | WEB: Basic authentication over plain HTTP, HIGH. Not raised over TLS. |
| `jdwp-info` | JAVA: Java debug port reachable, CRITICAL |
| `rmi-dumpregistry`, `ajp-methods` | JAVA: Java RMI or AJP exposed, MEDIUM |
| `http-title`, `http-server-header` | Shown beside each URL in Services, in the port tables and in `--web-targets` |
| `mysql-info`, `ms-sql-info`, `memcached-info` | The version, for version intelligence. `cassandra-info` is not used: its version is the Thrift API's, not Cassandra's. |
| `ssl-cert` | SCOPE: Certificate names not in the scope, OBSERVATION |

## Exposure findings

In external mode (the default), every confirmed open port of these kinds is an EXPOSE finding. They sit alongside findings that prove a different problem: an unauthenticated Redis is REDIS CRITICAL and also EXPOSE MEDIUM, because the port should still be closed once it has a password.

Telnet exposed, rlogin, rsh or rexec exposed, IPMI exposed, and Java RMI or AJP exposed only say that the service is there. In external mode those findings also say that the port is reachable from the internet, give the firewall fix and take the higher of the two levels, and EXPOSE leaves the port out. If the check did not run or raised nothing, EXPOSE lists the port.

| Title | Level | Services |
|---|---|---|
| File sharing or RPC service exposed to the internet | HIGH | SMB, NetBIOS, MSRPC, rpcbind, NFS |
| iSCSI storage exposed to the internet | HIGH | iSCSI |
| Database service exposed to the internet | MEDIUM | MySQL, PostgreSQL, MSSQL, Oracle, Redis, MongoDB, Elasticsearch, CouchDB, Cassandra, Memcached (TCP and UDP), InfluxDB |
| Remote administration service exposed to the internet | MEDIUM | RDP, VNC, Telnet, WinRM, IPMI, rlogin, rsh, rexec, X11 |
| Container or orchestration API exposed to the internet | MEDIUM | Docker API, Kubernetes API, kubelet, etcd |
| Message queue or cluster service exposed to the internet | MEDIUM | MQTT, RabbitMQ, ZooKeeper, Kafka |
| Java RMI or AJP service exposed to the internet | MEDIUM | Java RMI, AJP |
| Management interface exposed to the internet | MEDIUM | The admin login of an edge device (below) |
| Printer service exposed to the internet | LOW | JetDirect (9100), LPD (515), IPP (631) |
| SNMP exposed to the internet | LOW | SNMP (confirmed open only) |
| SSH exposed to the internet | INFO | SSH |

- Services are matched by nmap's service name, then its product, then the port number when nmap could not name the service or only guessed its name from the port number.
- UDP `open|filtered` is not confirmed, so it is not an exposure finding.

## Edge devices

In external mode, VPN gateways, firewalls, mail front ends and hypervisors are identified from what the scan already collected: page titles, Server headers, certificate subjects and issuers, nmap's product and the IKE vendor ID. Nothing extra is sent.

- **Devices:** Fortinet FortiGate, Citrix NetScaler, Ivanti Connect Secure, Palo Alto GlobalProtect, Cisco ASA or AnyConnect, SonicWall, F5 BIG-IP, Sophos, WatchGuard, Check Point, Zyxel, MikroTik, Microsoft Exchange or Outlook on the web, VMware ESXi and VMware vCenter.
- **Match:** one sign only that product gives (such as a redirect to `/remote/login` or `/+CSCOE+/logon.html`), or two different weak signs together. A page that only mentions a vendor's name is not a match.

| Title | Level | When |
|---|---|---|
| EDGE: Edge device identified | INFO | With what matched, unless the version finding below is raised for the device |
| EXPOSE: Management interface exposed to the internet | MEDIUM | An admin login is reachable: ESXi, vCenter or a firewall's admin page |
| EDGE: Edge device version not known | MANUAL CHECK | With version intelligence on: what matched, how many CVEs CISA KEV lists for the product and the newest. It never says the device is vulnerable. |

Fix links the vendor's security advisories, because firmware downloads need a login.

## Grouping

Problems of one kind are one finding, on every port and host that has any of them:

- Each host and port has one numbered line per problem, with its level and name: `203.0.113.10:443: 1. LOW TLS 1.0 offered: TLSv1.0 accepted`. A single problem has one too.
- The finding takes the worst level. When ports differ, each shows its own.
- Why and Fix cover every problem listed, each by name.
- OK results use the same title.

| Kind | Title | Problems |
|---|---|---|
| SMB signing | SMB signing weaknesses | SMB signing not required, SMB signing disabled, SMBv1 signing not required, SMBv1 signing disabled |
| SSH algorithms | Weak SSH algorithms offered | SSH none cipher offered, SSH none MAC offered, SSH RC4 ciphers offered, SSH 1024-bit group key exchange offered, SSH 64-bit block ciphers offered, SSH CBC mode ciphers offered, SSH SHA-1 key exchange offered, SSH MD5 MACs offered, SSH 96-bit MACs offered, SSH DSA host key offered, SSH RSA SHA-1 host key signature offered |
| TLS protocols | Legacy SSL or TLS protocols offered | SSLv2 offered, SSLv3 offered, TLS 1.0 offered, TLS 1.1 offered |
| TLS ciphers | Weak TLS cipher suites offered | Anonymous key exchange cipher suites offered, Export cipher suites offered, RC4 cipher suites offered, 64-bit block cipher suites offered, Cipher suites with MD5 integrity offered, Key exchange weaker than the certificate offered, No forward secrecy, Cipher suites graded C/D/E/F by nmap offered |
| TLS certificate key and signature | Weak TLS certificate key or signature | TLS certificate key under 2048 bits, TLS certificate signed with MD5, TLS certificate signed with SHA-1 |

Up to 0.1.4 a single problem was the title. These also changed in 0.1.5:

| Up to 0.1.4 | Now |
|---|---|
| SMB null session share listing, SMB guest session share listing | SMB shares listed without a password |
| SMB null session accepted, SMB guest session accepted | SMB null or guest session accepted |
| RDP discloses host and domain names (`RDP`) | NTLM discloses host and domain names (`NTLM`) |
| CBC cipher suites in SSLv3 | Legacy SSL or TLS protocols offered, on the SSLv3 line |
| End-of-life software: Redis 7.0 ended 2024-07-29 | End-of-life software |

`--compare` matches the old titles and check keys to these.

## Latest versions

The Latest column of Vulnerable versions, and the Latest version column of the Markdown tables, come from the service's own product: the first CPE nmap reports for the port, never a component such as PHP or OpenSSL on a web server. Each source is read live at each scan and cached for 24 hours.

- **Default: endoflife.date.** The latest release of the product's newest release line. Pre-releases (rc, beta, alpha, dev, nightly) are skipped.
- **`portgoblin/data/latest_sources.toml`** holds an entry only where endoflife.date gets it wrong or has no entry. `portgoblin update` fetches the newest copy. Each entry has one kind, or only a `download` key:
    - `github`: the project's newest GitHub release, else its highest stable version tag, mapped through the entry's tag pattern. Every page of tags is read.
    - `endoflife`: another endoflife.date product, where nmap names the CPE differently.
    - `at_least`: a release known to exist on the project's own site, shown as `X or later` with when it was checked.
    - `successor`: the product that replaced this one, shown as `Replaced by …`.
    - `none`: no public release list, so Latest stays Unknown.
    - `download` (optional, with any kind or alone): the official page to get the release from, shown in Fix. On its own it does not change where Latest is read from. Without it Fix links the project's GitHub releases, or the page endoflife.date gives, or nothing.
- A source that does not answer (moved repository, 404, rate limit) gives `Unknown` with the source named, and one NOT ASSESSED finding, **Latest versions**, lists those services. It never falls back to an older or guessed value.

| Product (nmap CPE) | Latest from |
|---|---|
| OpenSSH (`openbsd:openssh`) | GitHub openssh/openssh-portable, tags `V_10_6_P2` → 10.6p2 |
| nginx (`igor_sysoev:nginx`) | GitHub nginx/nginx, tags `release-1.31.11`; mainline included |
| Apache httpd (`apache:http_server`) | GitHub apache/httpd, tags `2.4.72` |
| PHP (`php:php`) | GitHub php/php-src, tags `php-8.6.1` |
| BIND (`isc:bind`) | GitHub isc-projects/bind9, tags `v9.20.32`; odd minor versions are development releases and are skipped |
| lighttpd (`lighttpd:lighttpd`) | GitHub lighttpd/lighttpd1.4, tags `lighttpd-1.4.85` |
| Pure-FTPd (`pureftpd:pure-ftpd`) | GitHub jedisct1/pure-ftpd, tags `1.0.54` |
| MySQL (`mysql:mysql`) | endoflife.date `mysql` |
| Redis (`redislabs:redis`) | endoflife.date `redis` |
| Varnish (`varnish-cache:varnish`) | endoflife.date `varnish` |
| vsftpd | 3.0.5 or later, from security.appspot.com |
| dnsmasq | 2.93 or later, from thekelleys.org.uk |
| Sendmail | 8.18.2 or later, from ftp.sendmail.org |
| Microsoft IIS | none: the version follows Windows |
| FileZilla Server | none: its site refuses automated reads |
| IBM Db2 | none: endoflife.date has release lines without a latest release |
| Jenkins | endoflife.date: the LTS line |
| Exim, HAProxy | endoflife.date: their GitHub repositories do not tag every release |
| Every other product endoflife.date lists (Postfix, Dovecot, ProFTPD, Samba, Squid, Tomcat, OpenSSL, MariaDB, PostgreSQL, MongoDB, Elasticsearch, Node.js and about 40 more) | endoflife.date |
| Anything else | Unknown |

To add a product, add an entry under its CPE vendor:product as nmap reports it. A test checks that every entry has one kind, or only a `download`, and that each GitHub pattern maps the project's real tags.

## Adding a check

Drop a file into `portgoblin/checks/`. The engine does not need editing.

- `ScriptCheck`: set `scripts` (allowlisted NSE scripts), optionally `script_args`, `protocol` and `states`, and implement `matches(port)` and `evaluate(host, ports, results)`. Override `host_args(host)` for per-host script arguments and `fresh_scripts(host)` for scripts whose scan output must not be reused (the TLS check does both for SNI).
- A check that only reads service detection's output sets `collected = True` and no `scripts`. It then runs without being listed as traffic.
- `DirectCheck`: implement `matches(port)` and `async run(ctx, host, ports)`, using `ctx.run_tool(...)` or `ctx.http_get(...)` so every request lands in the check log.
- Set `prefix` (for example `SMB`).
- Return `Finding` objects (the `finding()` helper). Use the same title for the same problem on every host, so the multi-host layout shows it once. Every finding rated LOW or worse, and every manual check, needs a reproduce command. Start each Observed line with `host:port: ` so each host keeps its own lines.
- For problems of one kind on one host and port, build `Problem` objects and call `grouped_finding()`, also when there is only one. Never put a count or a level in a title.
- When a title or check ID changes, add the old one to `portgoblin/analysis/renamed.py`, so `--compare` still matches earlier files.
- New scripts must be added to `nse.allowlist`. A test fails if a check uses a script that is not on it.
