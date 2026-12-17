"""Builds a pqc-check report from one measurement's raw output.

Inputs are the outputs of `ssh -V`, `ssh -G` and `ssh -vv` (stderr) plus the
runner's own facts (target, profile, mode, exit code, timeout). Every value
in the report is tied to the log lines it was taken from; values a run could
not provide are None and listed under missing_evidence.

The debug log is not a stable interface. The patterns below were checked
against the OpenSSH 9.9p2 and 10.6p2 sources (see lab/README.md) and are
exercised by the lab fixtures.
"""
import re
from dataclasses import dataclass
from typing import Optional

from .algorithms import classify_host_key, classify_kex
from .known_hosts import host_key_name, key_types_for

# Full-line patterns, named after what they show.
PATTERNS = {
    "connecting": r"debug1: Connecting to .* \[(?P<ip>[^\]]+)\] port \d+\.",
    "established": r"debug1: Connection established\.",
    "kh_without_port": r"debug1: found matching key w/out port",
    "banner": r"debug1: Remote protocol version (?P<proto>\S+), remote software version (?P<software>.*)",
    "kex": r"debug1: kex: algorithm: (?P<alg>.*)",
    "host_key_alg": r"debug1: kex: host key algorithm: (?P<alg>.*)",
    "server_host_key": r"debug1: Server host key: .*",
    "newkeys_sent": r"debug1: SSH2_MSG_NEWKEYS sent",
    "newkeys_received": r"debug1: SSH2_MSG_NEWKEYS received",
    "host_key_verified": r"debug1: Host '.*' is known and matches the .* host (key|certificate)\.",
    "host_key_changed": r"@\s+WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\s+@",
    "host_key_unknown_strict": r"No .* host key is known for .* and you have requested strict checking\.",
    "host_key_verification_failed": r"Host key verification failed\.",
    "host_key_added": r"Warning: Permanently added .* to the list of known hosts\.",
    "known_hosts_parse_error": r"debug1: .*: parse error in hostkeys file",
    "pq_warning": r"\*\* WARNING: connection is not using a post-quantum key exchange algorithm\.",
    "unable_to_negotiate": r"Unable to negotiate with .*",
    # "ssh: connect to host" is fixed text (sshconnect.c); the resolver error
    # starts with the program name (__progname, ssh.c resolve_host()).
    "connect_failed": r"ssh: connect to host .* port \d+: .*|\S+: Could not resolve hostname .*",
    "auth_denied": r".*: Permission denied \(.*\)\.",
    "none_auth_accepted": r'Authenticated to .* using "none"\.',
}
_RX = {name: re.compile(p) for name, p in PATTERNS.items()}

NO_MATCH = "(no match)"

# Text after "Unable to negotiate with <host> port <n>: " (packet.c, the
# ssh_err() strings of ssherr.c) -> termination.reason.
NEGOTIATE_REASONS = {
    "no matching key exchange method found": "no_kex_match",
    "no matching host key type found": "no_host_key_match",
    "no matching cipher found": "no_cipher_match",
    "no matching MAC found": "no_mac_match",
    "no matching compression method found": "no_compression_match",
}
_NEGOTIATE_TEXT = re.compile(r"Unable to negotiate with .* port \d+: (?P<what>.*?)\. Their offer: .*")


@dataclass(frozen=True)
class RunInfo:
    """Facts the runner knows; not taken from the log."""
    target: str
    profile: str
    mode: str  # "profile" or "observe"
    exit_code: Optional[int]  # None if ssh was not run or was killed
    timed_out: bool


class Log:
    def __init__(self, text: str):
        self.lines = text.splitlines()

    def all(self, name):
        rx = _RX[name]
        return [(i, line, m) for i, line in enumerate(self.lines, 1)
                if (m := rx.fullmatch(line))]

    def first(self, name):
        hits = self.all(name)
        return hits[0] if hits else None


def _connected(lg: Log):
    """The `Connecting to` line of the address ssh connected to and the
    `Connection established.` line, or None. ssh logs `Connecting to` once
    per address it tries (sshconnect.c:522); the connected one is the last
    before `Connection established.` (:559), which names no address."""
    est = lg.first("established")
    if not est:
        return None
    tries = [h for h in lg.all("connecting") if h[0] < est[0]]
    return (tries[-1], est) if tries else None


def parse_ssh_g(text: str) -> dict:
    """`ssh -G` output: keys lower-cased (case differs between versions),
    values unchanged, first occurrence wins."""
    config = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key:
            config.setdefault(key.lower(), value)
    return config


def found_without_port(log: str) -> bool:
    """ssh found the host key under the name without the port: its second
    lookup on a port other than 22 when nothing is recorded with the port
    (sshconnect.c:1181-1192). `checking without port identifier` alone only
    means the lookup ran."""
    return Log(log).first("kh_without_port") is not None


def known_hosts_names(ssh_g: str, target: str, ip: Optional[str] = None,
                      without_port: bool = False) -> list:
    """Names ssh looks up in known_hosts (get_hostfile_hostname_ipaddr() in
    sshconnect.c): HostKeyAlias as given, without a port; otherwise HostName
    from `ssh -G` with put_host_port(); with CheckHostIP also the address.
    without_port (found_without_port()): the same names without the port
    too, as in ssh's second lookup; never with HostKeyAlias."""
    g = parse_ssh_g(ssh_g)
    port = int(g.get("port", "22"))
    alias = g.get("hostkeyalias")
    if alias:
        return [alias] + ([host_key_name(ip, port)] if ip and g.get("checkhostip") == "yes" else [])
    host = (g.get("hostname") or target).lower()
    hosts = [host] + ([ip] if ip and g.get("checkhostip") == "yes" else [])
    names = [host_key_name(h, port) for h in hosts]
    if without_port and port != 22:
        names += hosts
    return names


def _ev(hit):
    line_no, text, _ = hit
    return {"line": line_no, "text": text}


def build_report(run: RunInfo, ssh_v: str, ssh_g: str, log: str, known_hosts: str) -> dict:
    g = parse_ssh_g(ssh_g)
    lg = Log(log)
    evidence = {}
    missing = []

    def add(field, hits):
        if hits:
            evidence.setdefault(field, []).extend(_ev(h) for h in hits)

    # Connected address.
    connected_ip = None
    if hit := _connected(lg):
        connected_ip = hit[0][2]["ip"]
        add("target.connected_ip", list(hit))
    else:
        missing.append({"field": "target.connected_ip", "reason": "no connection established"})

    # Server banner.
    banner = None
    if hit := lg.first("banner"):
        banner = hit[2]["software"]
        add("server.banner", [hit])

    # Key exchange.
    kex_alg = None
    if hit := lg.first("kex"):
        add("kex.algorithm", [hit])
        if hit[2]["alg"] != NO_MATCH:
            kex_alg = hit[2]["alg"]
    else:
        missing.append({"field": "kex.algorithm", "reason": "no key exchange started"})

    sent, received = lg.first("newkeys_sent"), lg.first("newkeys_received")
    completed = bool(sent and received)
    if completed:
        add("kex.completed", [sent, received])

    # Host key. "(no match)": no algorithm in common; the line is the evidence.
    host_key_alg = None
    if hit := lg.first("host_key_alg"):
        add("host_key.algorithm", [hit])
        if hit[2]["alg"] != NO_MATCH:
            host_key_alg = hit[2]["alg"]
    else:
        missing.append({"field": "host_key.algorithm",
                        "reason": "key exchange did not reach host key selection"})

    trust = _trust(run, lg, add, missing)

    # Termination.
    termination = _termination(run, lg, add)

    port = int(g.get("port", "22"))
    # Names for the target itself (no address): with the port, and without
    # it if ssh found the key that way.
    without_port = lg.first("kh_without_port")
    if without_port:
        add("client.known_hosts_state", [without_port])
    kh_names = known_hosts_names(ssh_g, run.target, without_port=bool(without_port))
    kh_types = sorted({t for name in kh_names for t in key_types_for(known_hosts, name)})

    return {
        "target": {"host": run.target, "port": port, "connected_ip": connected_ip},
        "client": {
            "version": ssh_v.strip().split(",")[0].strip() or None,
            "profile": run.profile,
            "mode": run.mode,
            "effective_kexalgorithms": g["kexalgorithms"].split(",") if "kexalgorithms" in g else [],
            "strict_host_key_checking": g.get("stricthostkeychecking"),
            "known_hosts_state": {"entry_present": bool(kh_types), "types": kh_types},
            "proxy": "proxy_detected" if ("proxyjump" in g or "proxycommand" in g) else "none",
        },
        "server": {"banner": banner},
        "kex": {"algorithm": kex_alg, "pq_class": classify_kex(kex_alg), "completed": completed},
        "host_key": {"algorithm": host_key_alg, "pq_class": classify_host_key(host_key_alg),
                     "trust": trust},
        "user_auth": "not_evaluated",
        "events": _events(run, lg),
        "termination": termination,
        "evidence": evidence,
        "missing_evidence": missing,
    }


def _trust(run, lg, add, missing):
    if not lg.first("server_host_key"):
        missing.append({"field": "host_key.trust", "reason": "no host key received"})
        return None
    if run.mode == "observe":
        # All trust sources isolated; any key is accepted into a fresh temp file.
        add("host_key.trust", lg.all("host_key_added"))
        return "not_verified_observe_mode"
    if hit := lg.first("host_key_verified"):
        add("host_key.trust", [hit])
        return "verified"
    if hit := lg.first("host_key_changed"):
        add("host_key.trust", [hit] + lg.all("host_key_verification_failed"))
        return "changed"
    if failed := lg.all("host_key_verification_failed"):
        # A rejection may come without a reason line (BatchMode with
        # StrictHostKeyChecking=ask). Unknown = no matching key was found.
        add("host_key.trust", lg.all("host_key_unknown_strict") + failed
            + lg.all("known_hosts_parse_error"))
        return "unknown"
    if added := lg.all("host_key_added"):
        # accept-new in the profile: key was not known before this run.
        add("host_key.trust", added)
        return "unknown"
    missing.append({"field": "host_key.trust", "reason": "no host key verification result"})
    return None


def _termination(run, lg, add):
    if run.timed_out:
        return {"reason": "timeout", "source": "runner", "ssh_exit": run.exit_code}
    if hit := lg.first("unable_to_negotiate"):
        add("termination.reason", [hit])
        m = _NEGOTIATE_TEXT.fullmatch(hit[1])
        # A text this parser does not know is not guessed.
        reason = NEGOTIATE_REASONS.get(m["what"], "negotiation_failed") if m else "negotiation_failed"
        return {"reason": reason, "source": "log"}
    for name, reason in (
        ("connect_failed", "connect_failed"),
        ("host_key_verification_failed", "host_key_rejected"),
        ("auth_denied", "auth_denied"),
    ):
        if hit := lg.first(name):
            add("termination.reason", [hit])
            return {"reason": reason, "source": "log"}
    return {"reason": "unknown", "source": "log"}


def _events(run, lg):
    """Observed events, each once, in log order."""
    found = []
    for i, line in enumerate(lg.lines, 1):
        name = None
        if m := _RX["kex"].fullmatch(line):
            name = "kex_no_match" if m["alg"] == NO_MATCH else "kex_selected"
        elif (m := _RX["host_key_alg"].fullmatch(line)) and m["alg"] == NO_MATCH:
            name = "host_key_no_match"
        elif _RX["host_key_verified"].fullmatch(line):
            name = "host_key_verified"
        elif _RX["host_key_added"].fullmatch(line):
            name = "host_key_added_observe" if run.mode == "observe" else "host_key_added"
        elif _RX["host_key_verification_failed"].fullmatch(line):
            name = "host_key_rejected"
        elif _RX["newkeys_sent"].fullmatch(line):
            name = "newkeys_sent"
        elif _RX["newkeys_received"].fullmatch(line):
            name = "newkeys_received"
        elif _RX["pq_warning"].fullmatch(line):
            name = "client_pq_warning"
        elif _RX["none_auth_accepted"].fullmatch(line):
            name = "none_auth_accepted"
        if name and name not in found:
            found.append(name)
    return found
