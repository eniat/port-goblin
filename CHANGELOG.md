# Changelog

All notable changes to PortGoblin are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.5] - 2026-12-23

One finding per problem, with the right level. No new checks and no new traffic. Some titles and check keys changed: [Grouping](https://github.com/eniat/port-goblin/blob/v0.1.5/docs/checks.md#grouping) lists them.

### Changed

- **Titles no longer depend on how many problems a port has.** SMB signing, SSH algorithms, TLS protocols, TLS ciphers and certificate key or signature always use their group title, with a numbered line per problem even for one. Before, the same weakness was `TLS 1.0 offered` on one port and `Legacy SSL or TLS protocols offered` on another.
- **One finding per title**, at the worst level. Ports at different levels each show their own, for example `203.0.113.10:443 (HIGH), 203.0.113.10:8443 (LOW)`. Each finding is counted once, at its worst level.
- **Findings with one cause are joined:**
    - `SMB shares listed without a password` and `SMB null or guest session accepted`, with a line per session type, instead of four findings. When a port has both, the first one covers it.
    - RDP host and domain names are a line of `NTLM discloses host and domain names`.
    - CBC suites in SSLv3 are named as POODLE on the SSLv3 line.
    - `Edge device version not known` says what identified the device, so `Edge device identified` is left out for that device.
    - `End-of-life software` is one finding with a line, Fix link, reference and Markdown row per product and release.
- **An exposed port is raised once in external mode.** Telnet, rlogin, rsh and rexec, IPMI, and Java RMI and AJP keep their own finding, which now says that the port is reachable from the internet and gives the firewall fix. EXPOSE still lists the port when that check did not raise it. IPMI exposed is MEDIUM in external mode and stays LOW with `--internal`.
- No forward secrecy is INFO, and its Fix says what to offer.
- `--compare` matches the old titles and check keys, so an unchanged host shows nothing new and nothing fixed against a 0.1.4 file.

### Fixed

- A finding on several ports kept only the first port's Why and Fix. It now has the text for every problem listed, each named. Two edge devices, or two end-of-life products, each keep their Fix.
- With one of two weak ciphers fixed, `--compare` showed one finding fixed and another new. It is now still present.
- The second Telnet or rlogin port on a host had no `host:port` at the start of its Observed line.
- With several hosts, ports of one host with the same result were counted as hosts. `4 hosts, same result` is now `1 host, 4 services, same result`.
- A version or end-of-life finding on several hosts gave every host the first host's reproduce command, and a UDP service the TCP one. Each now has its own.

## [0.1.4] - 2026-12-22

### Added

- **Fix links:** VER and EOL findings name the product, the version to move to and where to get it, for example `Apache httpd: upgrade to 2.4.72 or later: https://httpd.apache.org/download.cgi`. The link is the new `download` key in `latest_sources.toml`, else the project's GitHub releases, else the page endoflife.date gives, else none. A distro build says to install the distro's current package first, and a release line that is still supported gives its own latest release too. Links are only in Fix, and are never split across lines.
- **Outdated services**, one MANUAL CHECK finding for services with a newer release and no VER or EOL finding.
- **Edge devices** (`EDGE`): FortiGate, NetScaler, Ivanti Connect Secure, GlobalProtect, Cisco ASA and AnyConnect, SonicWall, BIG-IP, Sophos, WatchGuard, Check Point, Zyxel, MikroTik, Exchange and Outlook on the web, ESXi and vCenter, identified from what the scan already collected. Exposed management logins are MEDIUM. The known exploited CVEs CISA KEV lists for the product are a manual check that says the version is not known.
- **Mail** (`MAIL`): the TLS check runs on SMTP, IMAP, POP3 and FTP that offer STARTTLS (LOW at most on port 25, with the reason), logins offered without encryption are MEDIUM, VRFY and EXPN are INFO, and the open relay test is given as a command.
- **More external checks:** open DNS recursion (`DNS`), NTP details (`NTP`), IKE VPN gateways (`IKE`), Memcached without a login over TCP and UDP (`MEMCACHED`), and anonymous access to the Kubernetes API, kubelet and etcd (`K8S`). Zone transfers, NTP monlist and IKE aggressive mode are given as commands to run by hand.
- **Read from service detection, with no extra traffic:** NTLM host and domain names (`NTLM`), Basic authentication over plain HTTP (`WEB`), Java debug, RMI and AJP ports (`JAVA`), MySQL, SQL Server and Memcached versions, page titles and Server headers beside each URL, and hostnames in certificates that are not in the scope (`SCOPE`).
- EXPOSE findings for message queues and cluster services, Java RMI and AJP, iSCSI, printers and Memcached over UDP.
- UDP 1194, 3702 and 11211 are always scanned, as nmap's top 200 leaves them out.
- `--web-targets FILE` writes the web services as URLs for `probegoblin scan -f`.
- `--compare FILE` compares with an earlier `--json` file: new, closed and changed ports, and new, fixed and still present findings, in every output. Anything that was not scanned or did not answer is `not checked`, never `fixed`.
- A scope hostname that also has an IPv6 address is named at pre-flight and in the report. IPv6 addresses are not scanned.
- `--json` has `options`, `ipv6_not_scanned` and `comparison` at the top level, and `title` and `server` on each port.
- mypy runs in CI and before a release.

### Changed

- Seven NSE scripts are on `nse.allowlist`, all in nmap's safe category: `smtp-commands`, `imap-capabilities`, `pop3-capabilities`, `dns-recursion`, `ntp-info`, `ike-version` and `memcached-info`. Add them to your own config file if it sets `allowlist`.

### Fixed

- A self-signed, 1024-bit or SHA-1 certificate raised nothing when the target was given by IP. The certificate is now read from nmap's XML, which has the issuer, key and signature that the text leaves out. If any of them cannot be read the result is NOT ASSESSED.
- Samba (`4.3.11-Ubuntu` with a CPE that has no version) and Apache on 443 (`Apache/2.4.18 (Ubuntu)` with no CPE) were reported as having no version. A version range such as `3.X - 4.X` is never used as one.
- NVD lookups returned CVEs that do not affect the installed version and missed some that do. For Apache httpd 2.4.18, 130 of 164 did not apply. NVD is now asked for the exact version. nginx, MySQL and Redis are looked up under both vendors NVD uses.
- An exposed UDP port was named without `/udp`, so the same port open over TCP hid it.


## [0.1.3] - 2026-12-21

### Added

- Every product's latest release comes from the source that publishes it, read live at each scan: endoflife.date by default, the project's own GitHub releases or version tags for OpenSSH, nginx, Apache httpd, PHP, BIND, lighttpd and Pure-FTPd, endoflife.date under the right name for MySQL, Redis and Varnish, and a checked release for vsftpd, dnsmasq and Sendmail (shown as `X or later`). IIS, FileZilla Server and IBM Db2 stay Unknown, with the reason. The sources are listed in `portgoblin/data/latest_sources.toml`, which `portgoblin update` refreshes between releases.
- The Vulnerable versions table has a Latest column with each latest release's date and source, for example `10.6p2 (2026-07-01, GitHub openssh/openssh-portable)`. The JSON and HTML version tables carry the same text.
- Versions are compared in each vendor's own format (9.6p1 before 9.9p1, distro suffixes ignored), and each row records whether a newer upstream release exists. A newer upstream release is not taken as proof that a distro package is unpatched.
- A source that does not answer gives `Unknown` with the source named, and one NOT ASSESSED finding, `Latest versions`, lists those services. `GITHUB_TOKEN` is sent to api.github.com when set, for a higher rate limit.

### Fixed

- A port with several CPEs took its latest version from the last one, so Apache httpd could show PHP's or OpenSSL's latest release and Elasticsearch showed Lucene's. Latest now comes from the port's own product.
- An end-of-life component (PHP on Apache httpd) marked the whole service Unsupported in the Markdown table. Only the service's own product does now; the component's EOL finding names the component and its version.
- End of life was not checked for a service whose NVD lookup failed.
- Latest was Unknown when endoflife.date did not list the installed release line, although the product's latest release was known.
- nmap's CPEs for MySQL, Redis and Varnish did not match endoflife.date's, so those had no latest release or end-of-life status unless NVD mapped the vendor.
- A pre-release as the newest release line's latest (rc, beta, alpha, dev, nightly) would have made every stable install look outdated; it is skipped.

## [0.1.2] - 2026-12-21

### Added

- HTML report: every table, the overview grid included, has a Copy as Markdown button beside its title that copies it as a GitHub pipe table, ready to paste into a report.
- VER and EOL findings carry a `markdown` table (Host, Software, Installed version, Latest version, CVEs), one row per affected host and port. The HTML report shows it under Reproduce with a Copy button and `--json` carries it in the finding's `markdown` field. It is not in the terminal or `--save`.
- Latest version comes from endoflife.date: `Unsupported (latest X)` for an end-of-life release, `Unknown` where it is not known. CVEs are listed worst first; `None known` only when a lookup answered, `CVEs not checked` when none did.

### Changed

- HTML report: multi-line Fix text keeps its line breaks.
- HTML report: after Copied, a copy button gets its own label back.

## [0.1.1] - 2026-12-12

### Added

- `--json FILE` on `scan`, `import` and `resume`: one document for the whole run in ProbeGoblin's layout (`tool`, `version`, `schema`, `generated`, `levels`, `targets`), plus `mode`, `scope`, `excluded`, `max_rate` and run-wide `findings`. One target per host with its ports and one module per check prefix; one finding per host and port with ProbeGoblin's fields plus a stable `check` key, `prefix`, `hosts`, `port`, `protocol`, `service` and CVE details. OK and NOT ASSESSED results are included.
- `--html FILE` on the same commands: an offline report in ProbeGoblin's style, with filters by level, host, module and text, Copy buttons on reproduce commands, and for several hosts a By finding view (overview grid, each finding once with its hosts, shared infrastructure) beside a By host view.
- Finding IDs are the same in the terminal, `--save`, `--json` and `--html` for the same run, and all of them pass through the same mask.
- Example JSON and HTML reports in `docs/`.

### Changed

- An existing `--save` file is now handled as ProbeGoblin handles it: overwritten only when you answer `y`; with `--yes`, or when you answer `n`, the results go to a new name with the date and time added. Before, `--yes` stopped the run.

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

[Unreleased]: https://github.com/eniat/port-goblin/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/eniat/port-goblin/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/eniat/port-goblin/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/eniat/port-goblin/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/eniat/port-goblin/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/eniat/port-goblin/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/eniat/port-goblin/releases/tag/v0.1.0
