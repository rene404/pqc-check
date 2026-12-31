#!/usr/bin/env python3
"""Builds lab/expected/client-<v>/<scenario>.json from the raw lab runs.

Usage: python3 lab/expected/make_expected.py [repo-root]


Judgement values (class, trust, completed, events, termination) are set by
hand per scenario below; the connected address is checked against a
reference the runner recorded (see build()). The script only looks up evidence lines and fails
if a required line is missing or a forbidden line is present.
"""
import json, re, sys
from pathlib import Path

_args = [a for a in sys.argv[1:] if not a.startswith("--")]
ROOT = Path(_args[0]) if _args else Path(__file__).resolve().parents[2]
RUNS = ROOT / "lab/runs"
OUT = ROOT / "lab/expected"

HYBRID_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512",
              "sntrup761x25519-sha512@openssh.com"}
HYBRID_SIG = {"ssh-mldsa44-ed25519"}

# Evidence patterns (regex on whole log line).
P = {
    "connecting": r"debug1: Connecting to .* \[[^\]]+\] port \d+\.",
    "established": r"debug1: Connection established\.",
    "banner": r"debug1: Remote protocol version .*",
    "kex_selected": r"debug1: kex: algorithm: (?!\(no match\)).*",
    "kex_no_match": r"debug1: kex: algorithm: \(no match\)",
    "unable_negotiate": r"Unable to negotiate with .*",
    "host_key_alg": r"debug1: kex: host key algorithm: (?!\(no match\)).*",
    "host_key_no_match": r"debug1: kex: host key algorithm: \(no match\)",
    "server_host_key": r"debug1: Server host key: .*",
    "host_key_verified": r"debug1: Host '.*' is known and matches the .* host key\.",
    "host_key_unknown_strict": r"No .* host key is known for .* and you have requested strict checking\.",
    "host_key_changed": r"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @",
    "host_key_revoked": r"@       WARNING: REVOKED HOST KEY DETECTED!               @",
    "host_key_verification_failed": r"Host key verification failed\.",
    "host_key_added": r"Warning: Permanently added .* to the list of known hosts\.",
    "known_hosts_parse_error": r"debug1: .*: parse error in hostkeys file",
    "kh_without_port": r"debug1: found matching key w/out port",
    "newkeys_sent": r"debug1: SSH2_MSG_NEWKEYS sent",
    "newkeys_received": r"debug1: SSH2_MSG_NEWKEYS received",
    "pq_warning": r"\*\* WARNING: connection is not using a post-quantum key exchange algorithm\.",
    "connect_failed": r"ssh: connect to host .* port \d+: .*|\S+: Could not resolve hostname .*",
    "auth_denied": r".*: Permission denied \(.*\)\.",
    "none_auth_accepted": r'Authenticated to .* using "none"\.',
    # A proxy ssh used, even if ssh -G did not show it (sshconnect.c:243/160,
    # ssh.c:1327 in 10.6p2).
    "proxy_command": r"debug1: Executing proxy command: .*",
    "proxy_dialer": r"debug1: Executing proxy dialer command: .*",
    "proxy_jump_implicit": r"debug1: Setting implicit ProxyCommand from ProxyJump: .*",
}
PROXY_KEYS = ("proxy_jump_implicit", "proxy_command", "proxy_dialer")

# Hand-set expectations. kex None = no algorithm selected.
# trust None = not reached. Per-version overrides in "by_version".
S = {
    "01-hybrid-default": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied"),
    "02-classic-default": dict(kex="curve25519-sha256", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied",
        by_version={"10.6p2": dict(events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received", "client_pq_warning"])}),
    "03-hybrid-classic-only": dict(kex="curve25519-sha256", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied"),
    "04-classic-pq-only": dict(kex=None, hk=None, completed=False, trust=None,
        events=["kex_no_match"], term="no_kex_match"),
    "05-closed-default": dict(kex=None, hk=None, completed=False, trust=None, banner=False, connected=False,
        events=[], term="connect_failed"),
    "06-hybrid-unknown-strict": dict(kex="DEFAULT", hk="ssh-ed25519", completed=False, trust="unknown",
        events=["kex_selected", "host_key_rejected"], term="host_key_rejected"),
    "07-hybrid-changed-strict": dict(kex="DEFAULT", hk="ssh-ed25519", completed=False, trust="changed",
        events=["kex_selected", "host_key_rejected"], term="host_key_rejected"),
    "08-hybrid-unknown-observe": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="not_verified_observe_mode",
        events=["kex_selected", "host_key_added_observe", "newkeys_sent", "newkeys_received"], term="auth_denied"),
    "09-hybrid-controlmaster": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied"),
    "10-noneauth-default": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received", "none_auth_accepted"], term="timeout"),
    "11-hybrid-mldsa-known": dict(kex="DEFAULT", hk="ssh-mldsa44-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied",
        by_version={v: dict(hk="ssh-ed25519", completed=False, trust="unknown",
            events=["kex_selected", "host_key_rejected"], term="host_key_rejected")
            for v in ("9.9p2", "ubuntu-22.04", "ubuntu-24.04")}),
    # 12/13: client 10.6p2 only (9.9p2 does not know ssh-mldsa44-ed25519).
    "12-hybrid-mldsa-preferred": dict(kex="DEFAULT", hk="ssh-mldsa44-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied"),
    "13-hybrid-mldsa-preferred-ed25519-known": dict(kex="DEFAULT", hk="ssh-mldsa44-ed25519", completed=False, trust="changed",
        events=["kex_selected", "host_key_rejected"], term="host_key_rejected"),
    # Unknown key accepted by the profile (accept-new): trust stays unknown.
    "14-hybrid-unknown-accept-new": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="unknown",
        events=["kex_selected", "host_key_added", "newkeys_sent", "newkeys_received"], term="auth_denied"),
    "15-unresolvable-default": dict(kex=None, hk=None, completed=False, trust=None, banner=False, connected=False,
        events=[], term="connect_failed"),
    # Negotiation fails after the key exchange was selected (kex.c order:
    # kex, host key, then ciphers/MACs/compression).
    "16-ed25519only-hostkey-ecdsa": dict(kex="DEFAULT", hk=None, completed=False, trust=None,
        events=["kex_selected", "host_key_no_match"], term="no_host_key_match"),
    "17-hybrid-cipher-cbc": dict(kex="DEFAULT", hk="ssh-ed25519", completed=False, trust=None,
        events=["kex_selected"], term="no_cipher_match"),
    # Two addresses, the first refuses (run-all.sh checks the order and
    # records lab_connected_ip); lab-multi is in no known_hosts.
    "18-multi-address": dict(kex="DEFAULT", hk="ssh-ed25519", completed=False, trust="unknown",
        events=["kex_selected", "host_key_rejected"], term="host_key_rejected"),
    # Port 2222, known_hosts has lab-hybrid without a port only: the lookup
    # without the port finds the key (19) or a different one (20).
    "19-hybrid-port-fallback": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied",
        kh_without_port=True),
    "20-hybrid-port-fallback-changed": dict(kex="DEFAULT", hk="ssh-ed25519", completed=False, trust="unknown",
        events=["kex_selected", "host_key_rejected"], term="host_key_rejected"),
    # Match exec sets a ProxyCommand for the real run only: ssh -G shows no
    # proxy, the log does. ssh connected through the proxy, so there is no
    # "Connecting to" line and no address. The other values come from the log
    # as usual; termination says how the run ended, client.proxy that it went
    # through a proxy (not_measured stays for runs pqc-check skips on ssh -G).
    "21-hybrid-proxy-match-exec": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="verified",
        events=["kex_selected", "host_key_verified", "newkeys_sent", "newkeys_received"], term="auth_denied",
        connected=False, proxy_in_log=True),
    # The server's key is marked @revoked: ssh rejects it, or with
    # StrictHostKeyChecking=no goes on (sshconnect.c:1287-1305).
    "22-hybrid-revoked-strict": dict(kex="DEFAULT", hk="ssh-ed25519", completed=False, trust="revoked",
        events=["kex_selected", "host_key_rejected"], term="host_key_rejected"),
    "23-hybrid-revoked-nonstrict": dict(kex="DEFAULT", hk="ssh-ed25519", completed=True, trust="revoked",
        events=["kex_selected", "newkeys_sent", "newkeys_received"], term="auth_denied"),
}
# Text after "Unable to negotiate with …: " per reason (ssherr.c:93-102).
NEGOTIATE_TEXT = {
    "no_kex_match": "no matching key exchange method found",
    "no_host_key_match": "no matching host key type found",
    "no_cipher_match": "no matching cipher found",
    "no_mac_match": "no matching MAC found",
    "no_compression_match": "no matching compression method found",
}
DEFAULT_KEX = {"10.6p2": "mlkem768x25519-sha256", "9.9p2": "sntrup761x25519-sha512",
               "ubuntu-24.04": "sntrup761x25519-sha512@openssh.com",
               "ubuntu-22.04": "curve25519-sha256"}
VERSIONS = list(DEFAULT_KEX)
# Who could still forge the report (README, "Limits"): since OpenSSH 10.0 ssh's
# log lines carry a name the server does not see, before that the process id.
FORGEABLE_BY = {"10.6p2": "local_processes",
                "9.9p2": "server_or_local_processes",
                "ubuntu-24.04": "server_or_local_processes",
                "ubuntu-22.04": "server_or_local_processes"}
EVENT_EVIDENCE = {
    "kex_selected": ["kex_selected"], "kex_no_match": ["kex_no_match", "unable_negotiate"],
    "host_key_no_match": ["host_key_no_match", "unable_negotiate"],
    "host_key_verified": ["host_key_verified"], "newkeys_sent": ["newkeys_sent"],
    "newkeys_received": ["newkeys_received"], "client_pq_warning": ["pq_warning"],
    "host_key_added_observe": ["host_key_added"], "host_key_added": ["host_key_added"],
    "none_auth_accepted": ["none_auth_accepted"],
    "host_key_rejected": ["host_key_verification_failed"],
}
ALL_EVENTS = set(EVENT_EVIDENCE)


# `LogVerbose=*` marks every message ssh logs once its configuration is read:
# "<level>: <file>:<function>():<line> (bin=<argv0>, pid=<pid>): <message>".
TAG = re.compile(r"((?:debug[123]: )?)[\w.-]+\.c:\w+\(\):\d+ \((?:bin=[^,]*, )?pid=(\d+)\): ")


def own_lines(text, where):
    """The log without tags; lines ssh did not mark after the first marked one
    are blanked (line numbers stay). The lab servers send no text that looks
    like a tag, so all tags must have one process id."""
    out, pids = [], set()
    for l in text.splitlines():
        if m := TAG.match(l):
            pids.add(m[2])
            l = m[1] + l[m.end():]
        elif pids:
            l = ""
        out.append(l)
    if len(pids) != 1:
        sys.exit(f"{where}: expected one process id in the log, found {sorted(pids)}")
    return out


def find(lines, key):
    rx = re.compile(P[key])
    return [{"line": i, "text": l} for i, l in enumerate(lines, 1) if rx.fullmatch(l)]


def scenario_clients(sid):
    """Client versions a scenario runs on: CLIENTS= in its .env, else all."""
    env = ROOT / "lab" / "scenarios" / f"{sid}.env"
    m = re.search(r'^CLIENTS="?([^"\n]*)"?', env.read_text(), re.M)
    return m[1].split() if m else VERSIONS


def kv(path, sep):
    d = {}
    for l in path.read_text().splitlines():
        k, _, v = l.partition(sep)
        d.setdefault(k.lower(), v)
    return d


def pq(alg, hybrid):
    if alg is None:
        return None
    return "hybrid_pq" if alg in hybrid else "classical"


def build(v, sid, spec):
    spec = {**spec, **spec.get("by_version", {}).get(v, {})}
    run = RUNS / f"client-{v}" / sid
    lines = own_lines((run / "ssh-vv.log").read_text(), f"{v}/{sid}")
    G = kv(run / "ssh-G.txt", " ")
    R = kv(run / "run.txt", "=")
    kex = DEFAULT_KEX[v] if spec["kex"] == "DEFAULT" else spec["kex"]
    ev, missing = {}, []

    def need(field, key, expect_text=None):
        hits = find(lines, key)
        if not hits:
            sys.exit(f"{v}/{sid}: missing evidence {key} for {field}")
        if expect_text and not any(expect_text in h["text"] for h in hits):
            sys.exit(f"{v}/{sid}: {key} does not contain {expect_text!r}")
        ev.setdefault(field, []).extend(hits)

    def forbid(key):
        if find(lines, key):
            sys.exit(f"{v}/{sid}: unexpected evidence {key}")

    # connected address: the last "Connecting to" before "Connection
    # established." (sshconnect.c:522/559). Reference independent of the log:
    # lab_connected_ip (from Docker, run-all.sh), else the runner's getent
    # address, valid only if ssh tried a single address.
    connected_ip = None
    est = find(lines, "established")
    if spec.get("connected", True):
        if len(est) != 1:
            sys.exit(f"{v}/{sid}: expected one 'Connection established.', found {len(est)}")
        tries = find(lines, "connecting")
        before = [h for h in tries if h["line"] < est[0]["line"]]
        if not before:
            sys.exit(f"{v}/{sid}: no 'Connecting to' before 'Connection established.'")
        connected_ip = re.search(r"\[([^\]]+)\] port", before[-1]["text"])[1]
        ref = R.get("lab_connected_ip") or (R["resolved_ip"] if len(tries) == 1 else None)
        if connected_ip != ref:
            sys.exit(f"{v}/{sid}: connected {connected_ip}, reference {ref}")
        ev["target.connected_ip"] = [before[-1], est[0]]
    else:
        if est:
            sys.exit(f"{v}/{sid}: unexpected 'Connection established.'")
        if spec.get("proxy_in_log"):
            forbid("connecting")
            missing.append({"field": "target.connected_ip", "reason": "connected through a proxy"})
        else:
            missing.append({"field": "target.connected_ip", "reason": "no connection established"})
    # banner
    banner = None
    if spec.get("banner", True):
        need("server.banner", "banner")
        banner = ev["server.banner"][0]["text"].split("remote software version ", 1)[1]
    else:
        forbid("banner")
    # kex
    if kex:
        need("kex.algorithm", "kex_selected", f"kex: algorithm: {kex}")
    else:
        forbid("kex_selected")
        if spec["term"] == "no_kex_match":
            need("kex.algorithm", "kex_no_match")
        else:
            missing.append({"field": "kex.algorithm", "reason": "no key exchange started"})
    # host key
    if spec["hk"]:
        need("host_key.algorithm", "host_key_alg", f"host key algorithm: {spec['hk']}")
    else:
        forbid("host_key_alg")
        if spec["term"] == "no_host_key_match":
            need("host_key.algorithm", "host_key_no_match")
        else:
            forbid("host_key_no_match")
            missing.append({"field": "host_key.algorithm", "reason": "key exchange did not reach host key selection"})
    # completed
    if spec["completed"]:
        need("kex.completed", "newkeys_sent"); need("kex.completed", "newkeys_received")
    else:
        forbid("newkeys_received")
    # trust
    t = spec["trust"]
    if t != "revoked":
        forbid("host_key_revoked")
    if t == "verified":
        need("host_key.trust", "host_key_verified")
    elif t == "changed":
        need("host_key.trust", "host_key_changed"); need("host_key.trust", "host_key_verification_failed")
    elif t == "revoked":
        forbid("host_key_verified"); forbid("host_key_changed"); forbid("host_key_added")
        need("host_key.trust", "host_key_revoked")
        if not spec["completed"]:
            need("host_key.trust", "host_key_verification_failed")
    elif t == "unknown" and spec["completed"]:
        # accept-new in the profile: the unknown key was added, not verified.
        forbid("host_key_verified"); forbid("host_key_changed")
        need("host_key.trust", "host_key_added")
    elif t == "unknown":
        forbid("host_key_verified"); forbid("host_key_changed")
        if find(lines, "host_key_unknown_strict"):
            need("host_key.trust", "host_key_unknown_strict")
        need("host_key.trust", "host_key_verification_failed")
        if find(lines, "known_hosts_parse_error"):
            need("host_key.trust", "known_hosts_parse_error")
    elif t == "not_verified_observe_mode":
        forbid("host_key_verified"); need("host_key.trust", "host_key_added")
    else:
        forbid("host_key_verified")
        missing.append({"field": "host_key.trust", "reason": "no host key received"})
    # events: listed ones must have evidence, others must not
    for e in sorted(ALL_EVENTS):
        # The same log line is host_key_added_observe in observe mode.
        if e == ("host_key_added" if R["mode"] == "observe" else "host_key_added_observe"):
            continue
        keys = EVENT_EVIDENCE[e]
        present = all(find(lines, k) for k in keys)
        if e in spec["events"] and not present:
            sys.exit(f"{v}/{sid}: event {e} without evidence")
        if e not in spec["events"] and present:
            sys.exit(f"{v}/{sid}: evidence for unlisted event {e}")
    # termination
    term = spec["term"]
    term_src = "log"
    if term == "auth_denied":
        need("termination.reason", "auth_denied")
    elif term == "connect_failed":
        need("termination.reason", "connect_failed")
    elif term in NEGOTIATE_TEXT:
        need("termination.reason", "unable_negotiate", f": {NEGOTIATE_TEXT[term]}. Their offer:")
    elif term == "host_key_rejected":
        need("termination.reason", "host_key_verification_failed")
    elif term == "timeout":
        term_src = "runner"
        if R["ssh_exit"] != "124":
            sys.exit(f"{v}/{sid}: timeout expected, exit {R['ssh_exit']}")

    kh = [l.split()[:2] for l in (run / "known_hosts.before").read_text().splitlines() if l.strip()]
    target = R["target"]
    # Names ssh looks up (sshconnect.c get_hostfile_hostname_ipaddr()):
    # HostKeyAlias as given, else HostName, as [name]:port off port 22; the
    # name without the port only if the log shows that lookup found the key
    # (sshconnect.c:1181-1192). Lab known_hosts files hold plain names.
    port = int(G["port"])
    host = G.get("hostname") or target
    alias = G.get("hostkeyalias")
    names = [alias] if alias else [host if port == 22 else f"[{host}]:{port}"]
    if spec.get("kh_without_port"):
        need("client.known_hosts_state", "kh_without_port")
        names.append(host)
    else:
        forbid("kh_without_port")
    kh_types = sorted({t for h, t in kh if any(n in h.split(",") for n in names)})
    # Proxy: from ssh -G, or from the log when the real run used one that
    # ssh -G did not show (Match exec, scenario 21).
    proxy_g = any(k in G for k in ("proxyjump", "proxycommand"))
    proxy_log = [h for k in PROXY_KEYS for h in find(lines, k)]
    if spec.get("proxy_in_log"):
        if proxy_g or not proxy_log:
            sys.exit(f"{v}/{sid}: proxy expected in the log only")
        ev["client.proxy"] = proxy_log
    elif proxy_log:
        sys.exit(f"{v}/{sid}: unexpected proxy line in the log")
    proxy = "proxy_detected" if proxy_g or proxy_log else "none"

    return {
        "fixture": {"client_version": v, "scenario": sid, "raw_log": f"lab/runs/client-{v}/{sid}/ssh-vv.log"},
        "target": {"host": target, "port": int(G["port"]), "connected_ip": connected_ip},
        "client": {
            "version": (run / "ssh-V.txt").read_text().split(",")[0].strip(),
            "forgeable_by": FORGEABLE_BY[v],
            "profile": R["profile"],
            "mode": R["mode"],
            "effective_kexalgorithms": G["kexalgorithms"].split(","),
            "strict_host_key_checking": G["stricthostkeychecking"],
            "known_hosts_state": {"entry_present": bool(kh_types), "types": kh_types},
            "proxy": proxy,
        },
        "server": {"banner": banner},
        "kex": {"algorithm": kex, "pq_class": pq(kex, HYBRID_KEX), "completed": spec["completed"]},
        "host_key": {"algorithm": spec["hk"], "pq_class": pq(spec["hk"], HYBRID_SIG), "trust": t},
        "user_auth": "not_evaluated",
        "events": spec["events"],
        "termination": {"reason": term, "source": term_src,
                        **({"ssh_exit": int(R["ssh_exit"])} if term_src == "runner" else {})},
        "evidence": ev,
        "missing_evidence": missing,
    }


rows = []
for v in VERSIONS:
    for sid, spec in S.items():
        if v not in scenario_clients(sid):
            continue  # scenario limited to other client versions (CLIENTS=)
        if not (RUNS / f"client-{v}" / sid).is_dir():
            sys.exit(f"{v}/{sid}: run directory missing - re-run lab/scripts/run-all.sh")
        rep = build(v, sid, spec)
        p = OUT / f"client-{v}" / f"{sid}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n")
        rows.append(rep)
if "--summary" in sys.argv:
    print(json.dumps([[r["fixture"]["client_version"], r["fixture"]["scenario"], r["kex"]["algorithm"],
                   r["kex"]["pq_class"], r["kex"]["completed"], r["host_key"]["algorithm"],
                   r["host_key"]["pq_class"], r["host_key"]["trust"], r["termination"]["reason"],
                   r["client"]["strict_host_key_checking"], r["client"]["known_hosts_state"]["types"]] for r in rows]))
else:
    print(f"wrote {len(rows)} expected reports")
