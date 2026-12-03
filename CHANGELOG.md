# Changelog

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
