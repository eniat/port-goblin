# Checks

What each follow-up check looks at, the findings it can raise and their levels, and how to add one. What is sent to client hosts is in [Usage: What it sends to client hosts](usage.md#what-it-sends-to-client-hosts).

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

## Exposure findings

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

## Grouping on one host and port

Where several problems of one kind hit the same host and port, they become one finding at the worst level, with one numbered line per problem and its level. A single problem keeps its own title.

| Kind | Group title | Single-problem titles |
|---|---|---|
| SMB signing | SMB signing weaknesses | SMB signing not required, SMB signing disabled, SMBv1 signing not required, SMBv1 signing disabled |
| SSH algorithms | Weak SSH algorithms offered | SSH none cipher offered, SSH none MAC offered, SSH RC4 ciphers offered, SSH 1024-bit group key exchange offered, SSH 64-bit block ciphers offered, SSH CBC mode ciphers offered, SSH SHA-1 key exchange offered, SSH MD5 MACs offered, SSH 96-bit MACs offered, SSH DSA host key offered, SSH RSA SHA-1 host key signature offered |
| TLS protocols | Legacy SSL or TLS protocols offered | SSLv2 offered, SSLv3 offered, TLS 1.0 offered, TLS 1.1 offered |
| TLS ciphers | Weak TLS cipher suites offered | Anonymous key exchange cipher suites offered, Export cipher suites offered, RC4 cipher suites offered, 64-bit block cipher suites offered, CBC cipher suites in SSLv3, Cipher suites with MD5 integrity offered, Key exchange weaker than the certificate offered, No forward secrecy, Cipher suites graded C/D/E/F by nmap offered |
| TLS certificate key and signature | Weak TLS certificate key or signature | TLS certificate key under 2048 bits, TLS certificate signed with MD5, TLS certificate signed with SHA-1 |

## Adding a check

Drop a file into `portgoblin/checks/`. The engine does not need editing.

- `ScriptCheck`: set `scripts` (allowlisted NSE scripts), optionally `script_args`, `protocol` and `states`, and implement `matches(port)` and `evaluate(host, ports, results)`. Override `host_args(host)` for per-host script arguments and `fresh_scripts(host)` for scripts whose scan output must not be reused (the TLS check does both for SNI).
- `DirectCheck`: implement `matches(port)` and `async run(ctx, host, ports)`, using `ctx.run_tool(...)` or `ctx.http_get(...)` so every request lands in the check log.
- Set `prefix` (for example `SMB`).
- Return `Finding` objects (the `finding()` helper). Use the same title for the same problem on every host, so the multi-host layout shows it once. Every finding rated LOW or worse, and every manual check, needs a reproduce command. Start each Observed line with `host:port: ` so each host keeps its own lines.
- For several problems of one kind on one host and port, build `Problem` objects and call `grouped_finding()`.
- New scripts must be added to `nse.allowlist`. A test fails if a check uses a script that is not on it.
