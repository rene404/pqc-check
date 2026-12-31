# Expected reports (fixtures)

One JSON file per lab run: `client-<version>/<scenario>.json`. Together with
the raw files in `lab/runs/client-<version>/<scenario>/` they form the parser
fixtures. They are language-independent.

**Status: approved by the author (2026-12-03)**, including scenarios 14/15
and the Ubuntu 22.04/24.04 fixtures. The parser is written against these
expectations.

## How they were made

- The judgement values (KEX and host key class, `completed`, trust, events,
  termination) are set **by hand** per scenario in the table `S` in
  `make_expected.py`, based on the scenario table in `PLAN.md` and the manual
  log check in `lab/README.md`.
- The script only looks up the evidence: for every value it needs the
  matching log line(s) and stores them with line numbers under `evidence`.
  It stops if a required line is missing **or** if a line contradicts the
  expectation (e.g. NEWKEYS received in a run expected as not completed, or
  an event with evidence that is not listed).
- Values the run could not provide are `null` and listed under
  `missing_evidence` with a reason.
- `client.forgeable_by` is set by hand per client version (`FORGEABLE_BY`).
- Configuration values come from `ssh-G.txt` unchanged (keys matched
  case-insensitively), run metadata from `run.txt`.

Regenerate: `python3 lab/expected/make_expected.py` (add `--summary` for a
compact list).

## Overview for review

KEX class / host key class: **H** = hybrid_pq, **C** = classical, – = not reached.

| # | Client | KEX algorithm | KEX | completed | Host key algorithm | HK | Trust | Events | Termination |
|---|---|---|---|---|---|---|---|---|---|
| 01 | 10.6p2 | mlkem768x25519-sha256 | H | yes | ssh-ed25519 | C | verified | kex_selected, host_key_verified, newkeys_sent, newkeys_received | auth_denied |
| 01 | 9.9p2 | sntrup761x25519-sha512 | H | yes | ssh-ed25519 | C | verified | same | auth_denied |
| 02 | 10.6p2 | curve25519-sha256 | C | yes | ssh-ed25519 | C | verified | as 01 + **client_pq_warning** | auth_denied |
| 02 | 9.9p2 | curve25519-sha256 | C | yes | ssh-ed25519 | C | verified | as 01 | auth_denied |
| 03 | both | curve25519-sha256 | C | yes | ssh-ed25519 | C | verified | as 01 (no warning: `KexAlgorithms` set) | auth_denied |
| 04 | both | – | – | no | – | – | – | kex_no_match | no_kex_match |
| 05 | both | – | – | no | – | – | – | – | connect_failed |
| 06 | 10.6p2 / 9.9p2 | mlkem… / sntrup… | H | no | ssh-ed25519 | C | unknown | kex_selected, host_key_rejected | host_key_rejected |
| 07 | 10.6p2 / 9.9p2 | mlkem… / sntrup… | H | no | ssh-ed25519 | C | changed | kex_selected, host_key_rejected | host_key_rejected |
| 08 | 10.6p2 / 9.9p2 | mlkem… / sntrup… | H | yes | ssh-ed25519 | C | not_verified_observe_mode | kex_selected, host_key_added_observe, newkeys_sent, newkeys_received | auth_denied |
| 09 | 10.6p2 / 9.9p2 | mlkem… / sntrup… | H | yes | ssh-ed25519 | C | verified | as 01 | auth_denied |
| 10 | 10.6p2 / 9.9p2 | mlkem… / sntrup… | H | yes | ssh-ed25519 | C | verified | as 01 + none_auth_accepted | timeout (source: runner, exit 124) |
| 11 | 10.6p2 | mlkem768x25519-sha256 | H | yes | **ssh-mldsa44-ed25519** | **H** | verified | as 01 | auth_denied |
| 11 | 9.9p2 | sntrup761x25519-sha512 | H | no | ssh-ed25519 | C | unknown | kex_selected, host_key_rejected | host_key_rejected |
| 12 | 10.6p2 | mlkem768x25519-sha256 | H | yes | ssh-mldsa44-ed25519 | H | verified | as 01 | auth_denied |
| 13 | 10.6p2 | mlkem768x25519-sha256 | H | no | ssh-mldsa44-ed25519 | H | changed | kex_selected, host_key_rejected | host_key_rejected |

| 14 | 10.6p2 / 9.9p2 | mlkem… / sntrup… | H | yes | ssh-ed25519 | C | **unknown** (accepted by `accept-new`, not verified) | kex_selected, **host_key_added**, newkeys_sent, newkeys_received | auth_denied |
| 15 | both | – | – | no | – | – | – | – | connect_failed (`Could not resolve hostname`) |

12 and 13 exist for client 10.6p2 only. Status of 12/13: approved by the author (2026-12-03).

### Negotiation failures (all four clients)

| # | KEX algorithm | KEX | completed | Host key algorithm | HK | Trust | Events | Termination |
|---|---|---|---|---|---|---|---|---|
| 16 | default of the client | H / C (22.04) | no | – (`(no match)` is the evidence, as for KEX in 04) | – | – | kex_selected, **host_key_no_match** | **no_host_key_match** |
| 17 | default of the client | H / C (22.04) | no | ssh-ed25519 | C | – | kex_selected | **no_cipher_match** |

The key exchange was selected but never used (`completed: false`), as in
06/07. `termination.reason` follows the text after `Unable to negotiate with
…:` (`ssherr.c:93-102`): `no_kex_match`, `no_host_key_match`,
`no_cipher_match`, `no_mac_match`, `no_compression_match`; MAC and compression
have no lab scenario. v0.1.1 reported all of them as `no_kex_match`.
**Status of 16/17: approved by the author (2026-12-17).**

### Connected address (all four clients)

`target.connected_ip` is the address of the last `Connecting to` line before
`Connection established.`; both lines are its evidence. Without a connection
(05, 15) it is `null`, listed in `missing_evidence` as "no connection
established". 10 keeps its address: the timeout comes after the connection.
The script checks the address against a reference the runner recorded:
`lab_connected_ip` (from Docker, scenario 18), otherwise the runner's
`resolved_ip` (first `getent` address), accepted only if ssh tried a single
address.

| # | Addresses tried (log) | connected_ip | KEX / HK / Trust / Events | Termination |
|---|---|---|---|---|
| 05 | lab-closed, refused | **null** (was the `getent` address in v0.1.1) | – | connect_failed |
| 15 | none (name does not resolve) | null | – | connect_failed |
| 18 | 172.30.0.14 refused, **172.30.0.10** connected | **172.30.0.10** (v0.1.1: .14) | default of the client, ssh-ed25519, unknown, kex_selected + host_key_rejected (as 06) | host_key_rejected |
| all others | one address, connected | unchanged (recorded address) | unchanged | unchanged |

**Status of 18 and `connected_ip`: approved by the author (2026-12-17).**

### known_hosts lookup without the port (all four clients)

Port 2222; known_hosts records `lab-hybrid` without a port only.
`make_expected.py` forms the names ssh looks up (`[lab-hybrid]:2222`; plus
`lab-hybrid` only if the log shows `found matching key w/out port`) and takes
`known_hosts_state` from them.

| # | KEX / HK | Trust | known_hosts_state | Evidence for it | Events | Termination |
|---|---|---|---|---|---|---|
| 19 | default of the client / ssh-ed25519 | verified | **present**: ecdsa-sha2-nistp256, ssh-ed25519, ssh-mldsa44-ed25519, ssh-rsa (entry without port) | `found matching key w/out port` | as 01 | auth_denied |
| 20 | default of the client / ssh-ed25519 | unknown | not present, `[]` (nothing for `[lab-hybrid]:2222`; the entry without port has another key) | – | kex_selected, host_key_rejected | host_key_rejected |

No new event: the evidence line under `client.known_hosts_state` shows the
lookup without the port.
**Status of 19/20: approved by the author (2026-12-17).**

### Proxy only for the real run (all four clients)

`Match exec` sets a `ProxyCommand` that `ssh -G` does not show
(`lab/README.md` finding 18). The proxy comes from the log:
`Executing proxy command:`, `Executing proxy dialer command:` or
`Setting implicit ProxyCommand from ProxyJump:`. `make_expected.py` fails if
such a line is missing in 21 or present in any other scenario.

| # | KEX / HK | Trust | `client.proxy` | `connected_ip` | Events | Termination |
|---|---|---|---|---|---|---|
| 21 | default of the client / ssh-ed25519 | verified | `proxy_detected` (evidence: `Executing proxy command:`) | null, missing: `connected through a proxy` (no `Connecting to`) | as 01 | auth_denied |

The other values come from the log as usual. `termination` says how the run
ended (`Permission denied`), as in every other scenario; that the path went
through a proxy is in `client.proxy` and the missing `connected_ip`.
`not_measured` stays for runs pqc-check skips because `ssh -G` shows a proxy.
**Status of 21: approved by the author (2026-12-18).**

### Ubuntu clients

| # | Client | KEX algorithm | KEX | completed | Host key | Trust | Termination |
|---|---|---|---|---|---|---|---|
| 01, 06–10, 14 | ubuntu-22.04 (8.9p1) | **curve25519-sha256** | **C** | as 10.6p2 | ssh-ed25519 | as 10.6p2 | as 10.6p2 |
| 01, 06–10, 14 | ubuntu-24.04 (9.6p1) | sntrup761x25519-sha512@openssh.com | H | as 10.6p2 | ssh-ed25519 | as 10.6p2 | as 10.6p2 |
| 02, 03, 05, 15 | both | as 9.9p2 | | | | | |
| 11 | both | default of the client | | no | ssh-ed25519 | unknown | host_key_rejected (as 9.9p2) |

### Revoked host key (all four clients)

Approved by the author (2026-12-25). Evidence for the trust value:
`WARNING: REVOKED HOST KEY DETECTED!`; `known_hosts_state` shows no entry,
because `@revoked` lines do not count as known keys.

| # | KEX / host key algorithm | completed | Trust | Events | Termination |
|---|---|---|---|---|---|
| 22 | default of the client / ssh-ed25519 | no | revoked | kex_selected, host_key_rejected | host_key_rejected |
| 23 | default of the client / ssh-ed25519 | yes | revoked | kex_selected, newkeys_sent, newkeys_received | auth_denied |

04 is not a fixture for the Ubuntu clients (`ssh -G` fails on the profile,
`lab/README.md` finding 13); 12/13 are not run.

Other fields (same pattern in all files): `target` (host, port, `connected_ip`),
`client.version/profile/mode`, `client.effective_kexalgorithms` (list from
`ssh -G`), `client.strict_host_key_checking` (`ask`; `true` in 06/07 –
`ssh -G` prints `true` for `yes`; `accept-new` in 08), `client.known_hosts_state`
(types recorded for the target in the temp copy), `client.proxy` (`none`),
`server.banner` (`OpenSSH_10.6`, null in 05), `user_auth` (`not_evaluated`).

## Decisions to confirm

1. **Event names.** PLAN.md lists examples; added here: `kex_no_match`,
   `host_key_verified`, `host_key_added_observe` (observe mode, key written
   to the temp file only) and `client_pq_warning` (the client's own non-PQ
   warning, as an observation, not as the classification source).
2. **`termination.source`.** `log` or `runner`. Timeout comes from the runner
   (exit 124), because the log ends with `Exit status 0`.
3. **`null` + `missing_evidence`** for values a run cannot provide (04, 05,
   kex/host key fields), instead of extra enum values like `not_reached`.
4. **Trust `unknown` without a reason line** (9.9p2/11): evidence is
   `Host key verification failed.` plus the known_hosts `parse error` lines;
   the absence of an `is known and matches` line is checked by the script.
5. **Values unchanged** from `ssh -G` (`true`, not normalised to `yes`).
6. **accept-new in the profile (14):** trust `unknown`, event
   `host_key_added` (in observe mode the same line is `host_key_added_observe`).
   The key was accepted, not verified; no new trust value.
7. **`known_hosts_state.types`** uses the key type names as written in
   known_hosts (`ssh-rsa`, not the signature algorithm `rsa-sha2-512`).
