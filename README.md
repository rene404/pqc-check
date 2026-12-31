# pqc-check

**Supported is not used.** pqc-check shows which cryptography a new SSH
connection *actually negotiates* with your real OpenSSH client and its
effective configuration – and records the log lines that prove it.

Status: v0.1.3, SSH only. Scope and decisions: [PLAN.md](PLAN.md).

## Why

A server that supports post-quantum key exchange does not mean your
connection uses it. From the lab in this repository (server OpenSSH 10.6p2
with ML-KEM support and an ML-DSA host key in every scenario):

| Client and profile | Key exchange | Host key |
|---|---|---|
| OpenSSH 10.6p2, defaults | `mlkem768x25519-sha256` (hybrid PQ) | `ssh-ed25519` (classical) |
| OpenSSH 9.9p2, defaults | `sntrup761x25519-sha512` (hybrid PQ) | `ssh-ed25519` (classical) |
| OpenSSH 10.6p2, `KexAlgorithms curve25519-sha256` | `curve25519-sha256` (classical), **no warning** | `ssh-ed25519` (classical) |
| OpenSSH 10.6p2, only the ML-DSA host key in known_hosts | `mlkem768x25519-sha256` (hybrid PQ) | `ssh-mldsa44-ed25519` (hybrid PQ) |
| Ubuntu 24.04 package (OpenSSH 9.6p1), defaults | `sntrup761x25519-sha512@openssh.com` (hybrid PQ) | `ssh-ed25519` (classical) |
| Ubuntu 22.04 package (OpenSSH 8.9p1), defaults | `curve25519-sha256` (classical), **no warning** | `ssh-ed25519` (classical) |

The same server, six different results – decided by the client, its
configuration and its known_hosts. Details: [lab/README.md](lab/README.md).

## How it differs

- [ssh-audit](https://github.com/jtesta/ssh-audit) shows what a **server
  offers**, using its own SSH implementation.
- pqc-check runs **your `ssh`** with **your configuration** and reports what
  this client and this server agreed on for one new connection.

## Install

Requires Python 3.10+ and an OpenSSH client. No other dependencies.
Tested with OpenSSH 9.9p2 and 10.6p2 (source builds) and the Ubuntu 22.04
(8.9p1) and 24.04 (9.6p1) packages (lab fixtures), and 8.4p1 (options
accepted); on clients older than 8.7 / 8.5, the measurement options
`ForkAfterAuthentication` / `KnownHostsCommand` are left out, because those
clients have neither option to begin with. On clients older than 8.7 the
negotiated values are `null`, see [Limits](#limits).

```bash
pip install .                 # provides the pqc-check command
python3 -m pqc_check --help   # or run it from the source tree
```

## Usage

```
pqc-check ssh [-F config] [-o Option=value ...] [-p port] [--profile NAME]
              [--mode profile|observe] [--timeout S] [--connect-timeout S]
              [--ssh PATH] [--json] [--raw-dir DIR]
              [user@]host
```

| Option | Meaning |
|---|---|
| `-F`, `-o`, `-p` | The client profile, passed to `ssh` exactly as given. Without them, your normal configuration applies. |
| `--profile NAME` | Label for the profile in the report (default `default`). |
| `--mode profile` | Default. Host key trust as configured (copy of your known_hosts). |
| `--mode observe` | All trust sources isolated; any host key is accepted into a fresh temporary file and reported as `not_verified_observe_mode`. Use it to see the negotiation with hosts you have not verified yet. |
| `--timeout`, `--connect-timeout` | Time limit for the whole run, including `ssh -G` (default 15 s); ssh `ConnectTimeout` (default 5). If less than `ConnectTimeout` + 1 s is left for the connection, the run stops with an error instead of reporting a timeout. |
| `--ssh PATH` | Measure another ssh binary (default: `ssh` in `PATH`). |
| `--json` | Print the full JSON report instead of the table. |
| `--raw-dir DIR` | Write raw `ssh -G` / `ssh -vv` output, arguments, the known_hosts lines for the target and `report.json` to a new directory (never overwritten; owner-only, `0700`/`0600`). See [Raw data](#raw-data) before sharing it. |

Exit codes: `0` measurement done (whatever its result), `1` ssh not found,
`ssh -V`/`ssh -G` failed or too slow, or writing `--raw-dir` failed (the
partial files are removed), `2` invalid arguments or `--raw-dir` exists.

## Example

```
$ pqc-check ssh -F lab/profiles/default/ssh_config lab-hybrid
pqc-check ssh  2026-12-03T14:06:31Z

Target         lab-hybrid:22 (172.30.0.5)
Client         OpenSSH_9.9p2, profile default, mode profile
Forgeable by   WARNING: a server that guesses ssh's process id (easy in containers), and local processes; use OpenSSH 10.0 or later (README, Limits)
Server         OpenSSH_10.6
Key exchange   sntrup761x25519-sha512  [hybrid_pq]  completed
Host key       ssh-ed25519  [classical]  trust: verified
Known hosts    ecdsa-sha2-nistp256, ssh-ed25519, ssh-mldsa44-ed25519, ssh-rsa
StrictHostKey  ask
Proxy          none
User auth      not evaluated
Events         kex_selected, host_key_verified, newkeys_sent, newkeys_received
Ended          auth_denied (source: log)

Evidence (ssh -vv log line)
     24  debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6
     59  debug1: kex: algorithm: sntrup761x25519-sha512
     60  debug1: kex: host key algorithm: ssh-ed25519
     69  debug1: Host 'lab-hybrid' is known and matches the ED25519 host key.
     74  debug1: SSH2_MSG_NEWKEYS sent
     78  debug1: SSH2_MSG_NEWKEYS received
    104  labuser@lab-hybrid: Permission denied (publickey).
```

`auth_denied` is the expected end: pqc-check offers no credentials.

## Reading the report

| Field | Meaning |
|---|---|
| `target.connected_ip` | Address ssh connected to: the last `Connecting to` line before `Connection established.` (ssh tries the addresses of a name in turn). `null` if no connection was made. IPv6 is covered by parser tests only; the lab has no IPv6. |
| `client.forgeable_by` | Who could still forge this report, see [Limits](#limits). `local_processes`: OpenSSH 10.0 and later, and the random name was in the log. `server_or_local_processes`: 8.7 to 9.9, only the process id marks ssh's lines. `not_attributable`: before 8.7, the connection values are `null`. `unknown`: not OpenSSH, or ssh's own lines were not found; treat it like a server that can forge the report. `null`: no connection was tried. |
| `client.known_hosts_state` | Key types recorded in the copy of your known_hosts for the names ssh looks up: `HostKeyAlias`, else the host name, as `[host]:port` on a port other than 22. On such a port ssh also accepts an entry without the port if nothing is recorded with it and the key matches; that name counts only when the log shows it (`found matching key w/out port`, the evidence). |
| `client.proxy` | `proxy_detected` if `ssh -G` shows a `ProxyJump`/`ProxyCommand` (then nothing is measured, `termination.reason = not_measured`) or if the log shows that ssh used a proxy anyway (evidence: `Executing proxy command:`, `Executing proxy dialer command:` or `Setting implicit ProxyCommand from ProxyJump:`). Through a proxy `target.connected_ip` is `null`. See [Limits](#limits). |
| `kex.algorithm`, `kex.pq_class` | Selected key exchange (`kex: algorithm:` line) and its class: `hybrid_pq`, `classical` or `unknown`. |
| `kex.completed` | `SSH2_MSG_NEWKEYS` sent **and** received – the keys from this exchange are in use. `null` (shown as *completion unknown*) when the log cannot say, see `client.proxy`. |
| `host_key.algorithm`, `host_key.pq_class` | Algorithm the server authenticated itself with in **this** connection. |
| `host_key.trust` | `verified` (see [Limits](#limits)), `unknown`, `changed`, `revoked` or `not_verified_observe_mode`. Independent of the algorithm class. `revoked`: the key is marked `@revoked` in known_hosts; with `StrictHostKeyChecking=no` ssh connects anyway. A key listed in a `RevokedHostKeys` file is rejected by ssh and reported as `unknown`. |
| `events` | What was observed, in log order, e.g. `none_auth_accepted`. |
| `termination` | Why the run ended (`auth_denied`, `host_key_rejected`, `connect_failed`, `timeout`, `not_measured`, `unknown`; for `Unable to negotiate`: `no_kex_match`, `no_host_key_match`, `no_cipher_match`, `no_mac_match`, `no_compression_match`, or `negotiation_failed` for a text pqc-check does not know) and whether the log or pqc-check itself saw it. |
| `evidence` / `missing_evidence` | Log lines (with line numbers, without the source tag, see [Limits](#limits)) behind each value; values a run could not provide are `null` with a reason. |

Classes come from explicit name lists ([pqc_check/algorithms.py](pqc_check/algorithms.py));
a name not on a list is `unknown`, never guessed. `hybrid_pq` means a hybrid
of a post-quantum and a classical scheme, as used by OpenSSH.

### Report format versions

`schema_version` (first field of the JSON report, from 0.1.2 on, starting at
`1.0.0`) versions the report format, independently of `tool.version`:

- **major**: a field or value is removed, renamed or changes its meaning;
- **minor**: a new field, or a new value for a field with a fixed set of
  values (`termination.reason`, `events`, `trust`, `pq_class`, ...);
- **patch**: no change to fields or values (e.g. a parser fix).

New values can break code that expects only the values it knows: treat an
unknown value as unknown, not as an error. Reports without `schema_version`
come from 0.1.0/0.1.1 (legacy). `1.0.1` (0.1.3) is a parser fix. `1.1.0` added `client.forgeable_by`. The [CHANGELOG](CHANGELOG.md) marks changes
to the format with **Changed values**.

## What it does to your system

- **Runs your `ssh` three times** (plus `ssh -V`): `ssh -G` with your profile
  (to find the known_hosts files), then `ssh -G` and `ssh -vv` with identical
  arguments:
  fixed measurement options first (the first value wins, ssh_config(5)), then
  your profile options.
- **Leaves nothing running:** `ForkAfterAuthentication=no`, so ssh never forks
  into the background, even if your profile asks for it. ssh runs in its own
  session; what is left of it at the end (e.g. a `ProxyCommand`) is stopped.
- **Writes none of your files.** known_hosts is copied into a temporary file
  per run (deleted afterwards); `UpdateHostKeys=no`; `ControlPath=none`, so no
  connection sharing in either direction; `PermitLocalCommand=no`.
- **Offers no credentials:** `PreferredAuthentications=none`, public key,
  password, keyboard-interactive, GSSAPI and host-based authentication off,
  `IdentityAgent=none`, `BatchMode=yes`.
- **Commands from your configuration still run.** `Match exec` commands are
  executed by every `ssh` invocation (three times per measurement), and in
  `profile` mode a configured `KnownHostsCommand` runs as it would for a
  normal connection. pqc-check does not filter your configuration.
- **ProxyJump / ProxyCommand** are detected via `ssh -G`; the connection is
  then **not** measured (`termination.reason = not_measured`). A proxy that
  only the real run uses (e.g. set inside a `Match exec` block) is found in
  the log, see [Limits](#limits).

## Limits

- **One connection, one moment.** The result holds for this client, profile
  and server at the time of the run. Behind a load balancer, another server
  may answer the next time.
- **User authentication is not evaluated** – which key types your client
  would offer, and with which signature algorithm, is out of scope.
- **The OpenSSH debug log is not a stable interface.** The parser is tested
  against raw logs of OpenSSH 9.9p2, 10.6p2 and the Ubuntu 22.04 / 24.04
  packages. On other versions it reports
  `unknown` or `missing_evidence` rather than guessing; please report such
  cases with the `--raw-dir` output (see [Raw data](#raw-data)).
- **Text the server sends ends up in the same log**, with its line breaks, so
  it can look like lines ssh wrote. pqc-check runs ssh with `LogVerbose=*`,
  which marks each of ssh's own messages, and uses only lines with that mark.
  How hard the mark is to forge depends on the client; `client.forgeable_by`
  in the report says which case applies:
  - OpenSSH 10.0 and later: the mark has the name ssh was started with;
    pqc-check uses a random one per run, which the server does not see. Name
    and process id must both be right.
  - OpenSSH 8.7 to 9.9: only ssh's process id. A server that guesses it can
    forge the whole report. In a container the id is often nearly the same
    for each run, so **do not rely on these clients in a container against a
    server you do not trust**. If the log has marks with other process ids,
    the connection values are `null`; a server can cause that on purpose.
  - Local processes can read both: a server or process on the same machine,
    and a `ProxyCommand`, which ssh starts itself.
  - With `--ssh` pointing to a wrapper script the connection values are
    `null`: with OpenSSH 10.0 and later always (a script cannot pass the name
    on), before that unless it starts ssh with `exec`.
- **`verified` means:** the key matches known_hosts and the server proved that
  it has the private key (ssh went on to `SSH2_MSG_NEWKEYS`). Without the
  proof, trust is `null` with a reason. The version string and the name lists
  are what the server claims.
- **The first key exchange is reported.** A server that accepts `none` can
  start another one while ssh stays connected. If that uses another
  algorithm, `kex.algorithm` is `null` with a reason; `changed` and `revoked`
  count from any of them.
- **OpenSSH before 8.7** does not write the process id. pqc-check then reports
  what happened up to the connection (address, `connect_failed`); banner, key
  exchange, host key, trust and events are `null`/empty and
  `termination.reason` is `unknown` (or `timeout`), each listed under
  `missing_evidence`. Lines that look marked are ignored: they are not ssh's.
- **A client whose version pqc-check does not recognise** must have the random
  name in its marks, like OpenSSH 10.0 and later; else the connection values
  are `null`, and if the log has other marks, the address and
  `connect_failed` are missing too.
- **Builds differ.** A build without GSSAPI prints
  `Unsupported option "gssapiauthentication"`; this is expected and harmless.
- **A proxy `ssh -G` does not show.** `Match exec` can decide differently
  for `ssh -G` and the real run. pqc-check then reads the proxy from the log
  (`client.proxy = proxy_detected`, `target.connected_ip = null`). The
  proxy's own output goes to the same log: a `ProxyJump` runs `ssh` with
  the same `-v` flags, so the jump host's banner, key exchange and host key
  lines look like the target's. pqc-check reports the connection values
  only for a `ProxyCommand` whose log shows exactly one SSH connection with
  a server banner. For a `ProxyJump`, or any other proxy log, banner,
  key exchange (including `completed`), host key, trust and events are
  `null`/empty and `termination.reason` is `unknown`, each listed under
  `missing_evidence`; a timeout still shows as `timeout`. The evidence
  includes the full proxy command line, which may name internal hosts,
  users or paths.
- **Hybrid PQ is a property of the negotiated algorithm, not a guarantee** for
  the whole connection or the systems behind it.

## Raw data

`--raw-dir` keeps what is needed to check a result. known_hosts is reduced to
the lines ssh looks up for this target, including an entry without the port
if ssh found the key that way (other host names and comments on those lines
removed; wildcards and negations that apply to a looked-up name stay, so a
line still matches as in your file); everything else is written as ssh printed it, except that the random name
ssh was started with is replaced by `ssh`.

The files are still **sensitive**: user name, home directory paths, host
names, IP addresses, host key fingerprints, known_hosts patterns that may
reveal internal name or address ranges, and your effective ssh
configuration (`ssh-G.txt`), including commands from `Match exec`,
`ProxyCommand` or `KnownHostsCommand`. Read them and replace what you do not
want to publish before attaching them to a public issue. Automatic redaction
(`--redact`) is planned, not available yet.

## Lab and tests

`lab/` contains a Docker lab with pinned, checksum-verified OpenSSH builds
and pinned Ubuntu client images, 23 scenarios, the raw logs per client version and the approved expected
reports that serve as test fixtures. See [lab/README.md](lab/README.md).

```bash
python3 -m unittest discover -s tests -t .           # parser, CLI, known_hosts (no Docker)
lab/scripts/run-all.sh                                # re-record raw logs (client 10.6p2)
CLIENT_VERSION=9.9p2 lab/scripts/run-all.sh           # ... with client 9.9p2
CLIENT_VERSION=ubuntu-22.04 lab/scripts/run-all.sh    # ... with Ubuntu's package
lab/scripts/cli-e2e.py                                # CLI against the live lab
```

## License

MIT, see [LICENSE](LICENSE).
