# Security policy

## Supported versions

Security fixes go into the latest release. Upgrade with `pipx upgrade portgoblin` before reporting.

## Reporting a vulnerability in PortGoblin

- Please report privately through GitHub: the repository's **Security** tab, then **Report a vulnerability**. Do not open a public issue for a vulnerability.
- Include the version (`portgoblin --version`), what you ran, what happened and what you expected.
- Examples of what counts: PortGoblin sending traffic to an address outside the scope or on the exclude list, running an NSE script that is not on the allowlist, a follow-up check that writes, guesses a password or downloads a file, an HTTP request that follows a redirect or uses the proxy settings, an `NVD_API_KEY` value appearing in any output, or a command in a reproduce step that is not safe to run as is.
- You will get an acknowledgement within 7 days and a fix or a decision within 30 days.

## Findings about other systems

PortGoblin reports on the hosts you scan. Those findings belong to the owner of the host, not to this project: report them to that owner, under the terms of your authorisation.

## Authorised use

Run PortGoblin only against systems you own or have written permission to test.
