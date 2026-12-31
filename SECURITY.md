# Security

## What counts as a security issue

pqc-check runs your own `ssh` client against a host you name. It promises
(see "What it does to your system" in the [README](README.md)):

- it writes none of your files (known_hosts is copied to a temporary file),
- it offers no credentials (no keys, agent, passwords),
- it leaves nothing running and shares no existing connection.

A way to break one of these promises – for example an option or
configuration that makes the measurement write to your known_hosts, offer a
key or leave an ssh process behind – is a security issue. So is a report
that classifies a classical algorithm as post-quantum, or that shows a host
key as `verified` although it does not match known_hosts or the server did
not prove that it has the private key.

Known limits are listed in the README under [Limits](README.md#limits), for
example when a server (OpenSSH 8.7 to 9.9) or a local process can still forge
a report. Please report cases that go beyond what is described there.

Weaknesses in OpenSSH itself belong to the
[OpenSSH project](https://www.openssh.com/security.html).

## Reporting

Please report security issues privately via GitHub: **Security → Report a
vulnerability** in this repository. Do not open a public issue.

Include the pqc-check version (`pqc-check --version`), the `ssh -V` output
and the steps to reproduce. Remove host names, addresses, user names and
key fingerprints you do not want to share; a reproduction against the lab in
`lab/` is ideal.

## Supported versions

Only the latest release receives fixes.
