# Changelog

## Unreleased

- JSON report: new field `client.forgeable_by`: who could still forge the
  report with this ssh client (`local_processes`, `server_or_local_processes`,
  `not_attributable`, `unknown`, or `null` if no connection was tried). The
  table shows it as *Forgeable by*, with a warning for OpenSSH 8.7 to 9.9 and
  unknown clients. The limits themselves are not new, see README, "Limits".
  `schema_version` is `1.1.0`. Other values and exit codes are unchanged.

## 0.1.3 – 2026-12-31

### Security

Affects 0.1.2 with OpenSSH clients before 8.7 and with clients whose version
pqc-check does not recognise. **Update, and measure again where a report
matters.**

- A server that guessed ssh's process id could forge the whole report,
  including `hybrid_pq` and `verified`, although the README of 0.1.2 promised
  `null` for clients before 8.7: marked lines were accepted from clients that
  do not write such marks. What a mark must have now depends on the client version: before
  8.7 no line counts as marked; from 10.0 on, and for an unknown version, the
  random name is always required.

The limit for OpenSSH 8.7 to 9.9 remains, see README, "Limits".

### Changes

- **Changed values:** with OpenSSH before 8.7 the connection values are always
  `null`, also if the log has lines that look marked. With a client whose
  version pqc-check does not recognise they are `null` unless the marks have
  the random name; 0.1.2 accepted the process id alone, so honest runs with
  such a client can now give `null` too. `schema_version` is `1.0.1`.
- CI: unit tests on Python 3.10 and 3.15 (GitHub Actions); the Docker lab is
  not part of it. A run that finds no tests fails. The package is installed
  in a new environment and its `pqc-check --version` run outside the source
  tree.
- `SECURITY.md`: a report that wrongly shows a host key as `verified` is a
  security issue; known limits are in the README.

## 0.1.2 – 2026-12-25

### Security

Affects 0.1.0 and 0.1.1. **Update, and measure again where a report matters:**
a report from these versions does not show whether it was affected.

- A server could put text into the log that pqc-check read as ssh's own
  lines, and so forge the report: a classical key exchange shown as
  `hybrid_pq`, an unknown host key as `verified`. Output of `Match exec`
  commands was read the same way.
- `host_key.trust` was `verified` although the server had not proved that it
  has the private key.
- A key marked `@revoked` was reported as `unknown` or `null`.
- A later key exchange in the same connection could hide a changed host key
  or a classical key exchange.

Only the report was affected: ssh itself checked host keys as configured.
**Remaining limit:** with OpenSSH 8.7 to 9.9 a server that guesses ssh's
process id can still forge a report, which is realistic in containers. See
README, "Limits". Details of the changes are below.

### Changes

- JSON report: new first field `schema_version` (`1.0.0`), versioned
  separately from the tool; rules in the README ("Report format versions").
  Reports without it are from 0.1.0/0.1.1.
- `--raw-dir`: directory `0700`, files `0600`.
- `--raw-dir`: `known_hosts.before`/`.after` hold only the lines ssh looks up
  for the target (HostKeyAlias, or HostName with port; the address too with
  CheckHostIP), including matching `@cert-authority`/`@revoked` lines; other
  host names and comments on those lines are removed. Negations that apply
  to a looked-up name stay, so every kept line matches those names as in
  the original (`*,!192.0.2.10` does not become `*`). Previously they were a
  full copy of the user's known_hosts. The measurement still uses the full
  copy.
- README, `--help` and the issue template warn that raw data is sensitive.
- **Changed values:** `Unable to negotiate` is reported by cause:
  `termination.reason` `no_host_key_match`, `no_cipher_match`,
  `no_mac_match`, `no_compression_match` (new), `no_kex_match` (now only for
  key exchange), `negotiation_failed` for an unknown text. v0.1.1 reported
  all of them as `no_kex_match`.
- **Changed values:** with no host key algorithm in common,
  `host_key.algorithm` is `null` (was the string `"(no match)"`, class
  `unknown`); new event `host_key_no_match`.
- Lab: scenarios 16 (no common host key algorithm) and 17 (no common cipher)
  with all four clients (60 expected reports); a new server
  `lab-ed25519-only`. `run-all.sh` keeps `environment.txt` on partial runs
  and no longer skips `server.log` at random.
- **Changed field:** `target.resolved_ip` is now `target.connected_ip`: the
  address of the last `Connecting to` line before `Connection established.`,
  with both lines as evidence; `null` (and a `missing_evidence` entry) when no
  connection was made. v0.1.1 reported the first address ssh tried, also
  when that attempt failed and ssh connected to another address, and an
  address for a refused connection. `--raw-dir` uses this address for the
  `CheckHostIP` lines of known_hosts.
- Lab: fixed subnet and server addresses (`LAB_NET_PREFIX`); scenario 18,
  a name with two addresses, the first refusing (64 expected reports).
  `cli-e2e.py` also checks `target.connected_ip`, against the address Docker
  reports for the server.
- **Changed values:** a proxy that `ssh -G` does not show (e.g. set inside
  `Match exec`) is read from the log: `client.proxy = proxy_detected` with
  the proxy line as evidence, `target.connected_ip = null`. v0.1.1 reported
  such a run as a direct connection (`proxy: none`). If the log may hold
  lines of the proxy's own ssh (always for `ProxyJump`; otherwise unless the
  log shows exactly one SSH connection with a server banner), the connection
  values are `null`, `events` is empty and `termination.reason` is
  `unknown`, each with a `missing_evidence` entry. `kex.completed` can
  therefore be `null` (the table shows *completion unknown*).
- Lab: scenario 21, a `ProxyCommand` set for the real run only (76 expected
  reports).
- **Changed values:** on a port other than 22, `client.known_hosts_state`
  counts the entry without the port when ssh found the key there (`found
  matching key w/out port`, now the evidence for the field); `--raw-dir`
  keeps that entry. v0.1.1 reported `entry_present: false` although ssh
  trusted the key. Lab: scenarios 19/20 (72 expected reports).
- **Changed values:** the log is recorded with `LogVerbose=*`, and only lines
  that carry ssh's own mark are evidence (shown without it): a random name
  since OpenSSH 10.0, the process id since 8.7. Output of `Match exec`
  commands is no evidence. If lines cannot be attributed (OpenSSH before 8.7,
  or before 10.0 marks with other process ids), the connection values are
  `null`, `events` is empty and `termination.reason` is `unknown`, each with
  a `missing_evidence` entry.
  See README, "Limits". Lab: all raw logs recorded again; the expected
  reports differ in evidence line numbers and in the lab addresses of runs
  recorded before the fixed subnet.
- **Changed values:** new `host_key.trust` value `revoked` for a key marked
  `@revoked` in known_hosts. v0.1.1 reported `unknown`, or `null` with
  `StrictHostKeyChecking=no`. Lab: scenarios 22/23 (84 expected reports).
- **Changed values:** `host_key.trust` is `verified` (and the event
  `host_key_verified` present) only if the key exchange went on to
  `SSH2_MSG_NEWKEYS`, i.e. the server proved that it has the key; else `null`.
  `changed` outranks `verified`. Host certificates are evaluated (were `null`).
- **Changed values:** if a later key exchange in the same connection used
  another algorithm, `kex.algorithm` is `null` with a reason.
- Processes ssh leaves behind (e.g. a `ProxyCommand`) are stopped at the end.
- The table escapes control characters.
- Fix: a process that a `ProxyCommand` leaves running no longer turns a
  finished run into `termination.reason = timeout`.
- Fix: `client.known_hosts_state` with `HostKeyAlias` on a port other than 22
  looked up `[alias]:port`; ssh looks up the alias without a port.

## 0.1.1 – 2026-12-03

- Works with OpenSSH clients older than 8.7: `ForkAfterAuthentication` (8.7)
  and `KnownHostsCommand` (8.5) are only passed to clients that know them
  (checked with 8.4p1).
- `--timeout` is one limit for the whole run, including both `ssh -G` calls.
- `target.host` is the destination as given (an alias stays an alias; also
  `ssh://` URIs); known_hosts lookups still use the HostName from `ssh -G`.
- `--raw-dir`: removed again if the run fails; the report no longer points to
  it if writing the raw data fails.
- `ssh -V` running into the time limit is reported as an error instead of a
  traceback.
- If `ssh -G` (e.g. a slow `Match exec`) leaves less than `ConnectTimeout`
  + 1 s, the run stops with an error instead of blaming the server with a
  `timeout`.
- Recognises the version string of Win32-OpenSSH (`OpenSSH_for_Windows_…`).
- `--raw-dir`: parent directories created for the run and partially written
  files are removed again on failure.
- Parser: the resolver error (`<program>: Could not resolve hostname …`) is
  `connect_failed` whatever the ssh binary is called.
- Lab: scenario 14 (`StrictHostKeyChecking accept-new` in the profile) and
  15 (host name that does not resolve); Ubuntu 22.04 (OpenSSH 8.9p1) and
  24.04 (9.6p1) package clients as fixtures (52 expected reports). Ubuntu
  22.04 negotiates classical `curve25519-sha256` by default.
- Lab: `make_expected.py` fails on missing run directories;
  `mux-experiment.sh` waits for sshd and checks the master connection.

## 0.1.0 – 2026-12-03

First release. SSH only.

- `pqc-check ssh`: measures one new SSH connection with the real OpenSSH
  client and its effective configuration; reports key exchange and host key
  algorithm with class (`hybrid_pq` / `classical` / `unknown`), host key
  trust, events and termination reason, each tied to `ssh -vv` log lines.
- Modes `profile` (trust as configured, known_hosts copied to a temporary
  file) and `observe` (all trust sources isolated).
- No side effects on the user's files; no credentials offered; no
  connection sharing; no background sessions; proxy configurations detected
  and not measured.
- Output as table or JSON; optional raw data directory.
- Docker lab with checksum-verified OpenSSH 10.6p2 (servers) and clients
  10.6p2 / 9.9p2, 13 scenarios, raw logs and 24 approved expected reports
  used as test fixtures; multiplexing experiment.
