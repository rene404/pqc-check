# pqc-check

**Supported is not used.** pqc-check shows which cryptography a new SSH
connection *actually negotiates* with your real OpenSSH client and its
effective configuration, and records the log lines that prove it.

- `ssh-audit` shows what a **server offers**, using its own SSH
  implementation.
- pqc-check runs **your `ssh`** with **your configuration** and reports what
  this client and this server agreed on: key exchange (hybrid post-quantum or
  classical), host key algorithm, host key trust, and why the run ended.

Status: v0.1 in development (SSH only). See [PLAN.md](PLAN.md).

## Example

```
$ pqc-check ssh -F lab/profiles/default/ssh_config lab-hybrid

Target         lab-hybrid:22 (172.30.0.5)
Client         OpenSSH_9.9p2, profile default, mode profile
Server         OpenSSH_10.6
Key exchange   sntrup761x25519-sha512  [hybrid_pq]  completed
Host key       ssh-ed25519  [classical]  trust: verified
Known hosts    ecdsa-sha2-nistp256, ssh-ed25519, ssh-mldsa44-ed25519, ssh-rsa
...
Evidence (ssh -vv log line)
     59  debug1: kex: algorithm: sntrup761x25519-sha512
     60  debug1: kex: host key algorithm: ssh-ed25519
     69  debug1: Host 'lab-hybrid' is known and matches the ED25519 host key.
```

The server supports ML-KEM and an ML-DSA host key; this client still
negotiated sntrup761 and authenticated the host with Ed25519.

## Usage

Requires Python 3.10+ and an OpenSSH client. No other dependencies.

```bash
pip install .            # or: python3 -m pqc_check ...
pqc-check ssh [-F config] [-o Option=value ...] [-p port] [--profile NAME]
              [--mode profile|observe] [--timeout S] [--json] [--raw-dir DIR]
              [user@]host
```

- `-F`, `-o`, `-p` describe the client profile, exactly as for `ssh`.
- `--mode profile` (default): host key trust as configured.
  `--mode observe`: all trust sources isolated; any host key is accepted into
  a fresh temporary file and reported as `not_verified_observe_mode`.
- `--json` prints the full report; `--raw-dir` keeps the raw `ssh -G` /
  `ssh -vv` output next to `report.json`.

## What it does – and does not do

- Runs `ssh -G` and `ssh -vv` with identical arguments: fixed measurement
  options first (they win, ssh_config(5)), then your profile options.
- Never modifies your files: known_hosts is copied into a temporary file per
  run, `UpdateHostKeys=no`, no connection sharing (`ControlPath=none`).
- Offers no keys or passwords (`PreferredAuthentications=none`, agent off).
  User authentication is **not evaluated**.
- ProxyJump/ProxyCommand: detected, not measured (v0.1).
- The OpenSSH debug log is not a stable interface. The parser is tested
  against raw logs of OpenSSH 9.9p2 and 10.6p2 from the lab.

## Lab and tests

`lab/` holds a Docker lab with pinned OpenSSH builds, eleven scenarios, the
raw logs and the approved expected reports. See [lab/README.md](lab/README.md).

```bash
python3 -m unittest discover -s tests -t .     # parser, CLI, known_hosts
lab/scripts/run-all.sh                          # re-record raw logs
lab/scripts/cli-e2e.py                          # CLI against the live lab
```
