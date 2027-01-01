"""Builds a pqc-check report from one measurement's raw output.

Inputs are the outputs of `ssh -V`, `ssh -G` and `ssh -vv` (stderr) plus the
runner's own facts (target, profile, mode, exit code, timeout). Every value
in the report is tied to the log lines it was taken from; values a run could
not provide are None and listed under missing_evidence.

The debug log is not a stable interface. The patterns below were checked
against the OpenSSH 9.9p2 and 10.6p2 sources (see lab/README.md) and are
exercised by the lab fixtures.

The server can write into this log: its texts (disconnect and debug messages,
algorithm lists, login banner, ...) are printed with their line breaks, so a
server can send lines that look like ssh's own. Only lines ssh can be shown
to have written are evidence, see Log.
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
    "server_host_key": r"debug1: Server host (key|certificate): .*",
    "newkeys_sent": r"debug1: SSH2_MSG_NEWKEYS sent",
    "newkeys_received": r"debug1: SSH2_MSG_NEWKEYS received",
    "host_key_verified": r"debug1: Host '.*' is known and matches the .* host (key|certificate)\.",
    # The certificate does not count after all, e.g. issued for another name;
    # ssh may have logged a match before (sshconnect.c:1115, :1120, :1479).
    "cert_retry": r"debug1: No matching CA found\. Retry with plain key",
    "host_key_changed": r"@\s+WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\s+@",
    # @revoked in known_hosts; not the RevokedHostKeys option, which logs
    # "Host key ... revoked by file ..." (sshconnect.c:1553).
    "host_key_revoked": r"@\s+WARNING: REVOKED HOST KEY DETECTED!\s+@",
    "host_key_unknown_strict": r"No .* host key is known for .* and you have requested strict checking\.",
    "host_key_verification_failed": r"Host key verification failed\.",
    "host_key_added": r"Warning: Permanently added .* to the list of known hosts\.",
    "known_hosts_parse_error": r"debug1: .*: parse error in hostkeys file",
    "pq_warning": r"\*\* WARNING: connection is not using a post-quantum key exchange algorithm\.",
    "unable_to_negotiate": r"Unable to negotiate with .*",
    # "ssh: connect to host" is fixed text (sshconnect.c); the resolver error
    # starts with the program name (__progname, ssh.c resolve_host()).
    "connect_failed": r"ssh: connect to host .* port \d+: .*|\S+: Could not resolve hostname .*",
    "auth_denied": r"(?!debug\d: ).*: Permission denied \(.*",
    "none_auth_accepted": r'Authenticated to .* using "none"\.',
    # One per SSH connection, logged after the own version string was sent
    # (kex.c:1324 in 10.6p2, :1260 in 8.9p1).
    "local_version": r"debug1: Local version string .*",
    # A proxy ssh used, also one `ssh -G` did not show (Match exec):
    # sshconnect.c:243 and :160, ssh.c:1327 in 10.6p2.
    "proxy_command": r"debug1: Executing proxy command: .*",
    "proxy_dialer": r"debug1: Executing proxy dialer command: .*",
    "proxy_jump": r"debug1: Setting implicit ProxyCommand from ProxyJump: .*",
}
_RX = {name: re.compile(p) for name, p in PATTERNS.items()}

# The source file that logs each line, the same in 8.9p1 and 10.6p2.
SOURCES = {
    **dict.fromkeys(("connecting", "established", "kh_without_port", "server_host_key",
                     "host_key_verified", "cert_retry", "host_key_changed", "host_key_revoked",
                     "host_key_unknown_strict",
                     "host_key_added", "pq_warning", "proxy_command", "proxy_dialer"),
                    {"sshconnect.c"}),
    **dict.fromkeys(("banner", "kex", "host_key_alg", "newkeys_sent", "newkeys_received",
                     "local_version"), {"kex.c"}),
    **dict.fromkeys(("host_key_verification_failed", "auth_denied", "none_auth_accepted"),
                    {"sshconnect2.c"}),
    "unable_to_negotiate": {"packet.c"},
    "known_hosts_parse_error": {"hostfile.c"},
    "connect_failed": {"sshconnect.c", "ssh.c"},
    "proxy_jump": {"ssh.c"},
}

# What `LogVerbose=*` puts in front of each message (sshlogv() in log.c), with
# the process id since 8.7 and `bin=` since 10.0:
# "debug1: kex.c:kex_choose_conf():906 (bin=ssh, pid=4242): kex: algorithm: ..."
_TAG = re.compile(r"(?P<level>debug[123]: )?(?P<file>[^\s:()]+):[^\s:()]*\(\):\d+ "
                  r"\((?:bin=(?P<bin>.*?), )?pid=(?P<pid>\d+)\): ")
# LogVerbose exists since 8.5, but only since 8.7 does it mark each message
# with the process id, since 10.0 also with argv[0] (log.c).
LOG_TAG_SINCE = (8, 7)
LOG_NAME_SINCE = (10, 0)
# From here on the log can hold text from outside: the connection stands, or
# a proxy command (same stderr) was started.
_CONTACT = re.compile(r"Connection established\.|Local version string |Executing proxy ")
# ssh runs a `Match exec` command (readconf.c:540).
_EXEC = "debug1: Executing command: "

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
    # How ssh marks its own log lines, see Log. None: not known (a recorded log).
    ssh_name: Optional[str] = None  # argv[0] given to ssh
    ssh_pid: Optional[int] = None


def openssh_version(ssh_v: str) -> Optional[tuple]:
    """(major, minor) from `ssh -V`, None if it is not OpenSSH."""
    # Win32-OpenSSH prints "OpenSSH_for_Windows_8.1p1, LibreSSL ...".
    m = re.search(r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)", ssh_v)
    return (int(m[1]), int(m[2])) if m else None


class Log:
    """The log lines that ssh itself wrote.

    With `LogVerbose=*` ssh starts every message with a tag. The tag holds
    argv[0] (since 10.0), a random name the runner chose, and ssh's process id
    (since 8.7); both must be right. Only lines with that tag count, each only from the
    source file that logs it (SOURCES). `mark` says what ssh's lines were
    recognised by: "name" (and process id), "pid" (only that) or None (not found).

    What a tag must have depends on the client (`ssh -V`), not on the log: a
    client before 8.7 writes no such tags, so any in its log are not ssh's.
    From 10.0 on, and for a client of unknown version, the name is required.

    Lines before the first tag are not evidence: LogVerbose takes effect after
    the configuration is read (ssh.c:1378), and `Match exec` commands write to
    the same stderr before that. The one exception is the ProxyJump line,
    which ssh logs there; it can only take values out of the report.

    `doubt` says why the lines after the contact cannot be attributed, else
    None: no tags, or only the process id to go by and tags with another one
    (a server that tries ids; one of them may be right)."""

    def __init__(self, text: str, ssh_v: str, run: Optional[RunInfo] = None):
        # Not splitlines(): that also splits at characters a login banner may
        # contain (U+2028, form feed) and would shift the line numbers.
        raw = [l.rstrip("\r") for l in text.split("\n")]
        version = openssh_version(ssh_v)
        tags = [_TAG.match(l) for l in raw]
        if version is not None and version < LOG_TAG_SINCE:
            tags = [None] * len(raw)
        self.all_messages = [(m["level"] or "") + l[m.end():] if m else l
                             for l, m in zip(raw, tags)]
        name, pid = (run.ssh_name, run.ssh_pid) if run else (None, None)
        # Tags from before the contact cannot come from the server.
        early = [m for m in tags[:len(_until_contact([(0, l, None) for l in raw]))] if m]
        if pid is None and early:
            pid = int(early[0]["pid"])  # a recorded log
        # 8.7 to 9.9: no name, unless the log shows one after all.
        named = version is None or version >= LOG_NAME_SINCE or (
            name is not None and (any(m["bin"] for m in early)
                                  or any(m and m["bin"] == name for m in tags)))
        if name is None and version is not None and early:
            name = early[0]["bin"]  # a recorded log
        own = [m is not None and int(m["pid"]) == pid
               and (not named or (name is not None and m["bin"] == name)) for m in tags]
        foreign = any(m and not o for m, o in zip(tags, own))
        lines = [(i, msg, m["file"] if m else None)
                 for i, (msg, m) in enumerate(zip(self.all_messages, tags), 1)]
        self.doubt = None
        self.mark = ("name" if named else "pid") if any(own) else None
        if any(own):
            first = own.index(True) + 1
            self.lines = [e for e, o in zip(lines, own)
                          if o or (e[0] < first and _RX["proxy_jump"].fullmatch(e[1]))]
            if foreign and not named:
                self.doubt = FOREIGN_TAGS
                self.lines = _until_contact(self.lines)
            return
        self.lines = _until_contact(lines)
        if early:
            self.doubt = FOREIGN_TAGS
        elif len(self.lines) < len(lines) or any(_EXEC in l for l in raw):
            self.doubt = UNTAGGED
        if early or any(_EXEC in l for l in raw):
            # Nothing is certain, except that there may be a proxy.
            self.lines = [e for e in self.lines
                          if any(_RX[n].fullmatch(e[1]) for n in PROXY_LINES)]

    def match(self, name, entry):
        _, line, source = entry
        if source is not None and source not in SOURCES[name]:
            return None
        return _RX[name].fullmatch(line)

    def all(self, name):
        return [(e[0], e[1], m) for e in self.lines if (m := self.match(name, e))]

    def first(self, name, before=None):
        """The first line of this kind (before the given line number)."""
        hits = [h for h in self.all(name) if before is None or h[0] < before]
        return hits[0] if hits else None

    def count_anywhere(self, name):
        """Lines of this kind whoever wrote them."""
        return sum(bool(_RX[name].fullmatch(l)) for l in self.all_messages)


def _until_contact(lines):
    contact = next((n for n, (_, l, _) in enumerate(lines) if _CONTACT.search(l)), None)
    return lines if contact is None else lines[:contact + 1]


PROXY_LINES = ("proxy_jump", "proxy_command", "proxy_dialer")

# missing_evidence reasons for a run through a proxy.
THROUGH_PROXY = "connected through a proxy"
NOT_ATTRIBUTABLE = ("proxy in the log: its lines cannot be told apart from "
                    "those of the connection to the target")
# ... and for a log whose lines cannot be told apart from the server's text.
UNTAGGED = ("the log has no lines marked with ssh's process id (OpenSSH before 8.7?): "
            "they cannot be told apart from text the server sent")
FOREIGN_TAGS = ("the log has lines marked with another process id or program name (sent by "
                "the server, or ssh is a wrapper): ssh's own lines cannot be told apart")
UNPROVEN = ("the key matches known_hosts, but the server did not prove that it has the "
            "private key (no SSH2_MSG_NEWKEYS)")
OTHER_KEX = "a later key exchange in the same connection used another algorithm"


def _proxy_lines(lg: Log):
    return sorted(h for name in PROXY_LINES for h in lg.all(name))


def _not_attributable(lg: Log) -> bool:
    """True if the log ran through a proxy and its lines may not all belong
    to the connection to the target. The proxy writes to the same stderr
    (sshconnect.c:263-268): a ProxyJump runs ssh with the same -v flags
    (ssh.c:1307-1325), so the jump connection logs banner, kex, host key and
    termination lines like the target's; a proxy ssh without -v still prints
    its errors. Only a ProxyCommand/dialer log with exactly one SSH
    connection that got a banner (one `Local version string`, one `Remote
    protocol version`) is read as usual; ProxyJump never is."""
    if not _proxy_lines(lg):
        return False
    return bool(lg.all("proxy_jump")) or lg.count_anywhere("local_version") != 1 \
        or lg.count_anywhere("banner") != 1


def _open_reason(lg: Log) -> Optional[str]:
    """Why the values of the connection cannot be read from the log, or None."""
    return NOT_ATTRIBUTABLE if _not_attributable(lg) else lg.doubt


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


def found_without_port(log: str, ssh_v: str, run: Optional[RunInfo] = None) -> bool:
    """ssh found the host key under the name without the port: its second
    lookup on a port other than 22 when nothing is recorded with the port
    (sshconnect.c:1181-1192). `checking without port identifier` alone only
    means the lookup ran. Not if the line may come from a proxy's ssh."""
    lg = Log(log, ssh_v, run)
    return lg.first("kh_without_port") is not None and _open_reason(lg) is None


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


def _forgeable_by(run: RunInfo, ssh_v: str, lg: Log, log: str) -> Optional[str]:
    """Who could still make this report say something else (README, Limits).
    None: no connection was tried. Never better than what the log shows: the
    version alone does not prove that ssh's own lines were found (a wrapper,
    a build that logs differently)."""
    if not log and run.ssh_name is None:
        return None
    version = openssh_version(ssh_v)
    if version is not None and version < LOG_TAG_SINCE:
        return "not_attributable"
    if version is None or lg.mark is None:
        return "unknown"
    return "local_processes" if version >= LOG_NAME_SINCE else "server_or_local_processes"


def _ev(hit):
    line_no, text, _ = hit
    return {"line": line_no, "text": text}


def build_report(run: RunInfo, ssh_v: str, ssh_g: str, log: str, known_hosts: str) -> dict:
    g = parse_ssh_g(ssh_g)
    lg = Log(log, ssh_v, run)
    forgeable_by = _forgeable_by(run, ssh_v, lg, log)
    evidence = {}
    missing = []

    def add(field, hits):
        if hits:
            evidence.setdefault(field, []).extend(_ev(h) for h in hits)

    # Proxy: from ssh -G, or from the log when the real run used one that
    # ssh -G did not show.
    proxy_hits = _proxy_lines(lg)
    add("client.proxy", proxy_hits)
    proxy = "proxy_detected" if proxy_hits or "proxyjump" in g or "proxycommand" in g else "none"

    # Connected address. Through a proxy ssh connects to no address itself;
    # a `Connecting to` line could only be the proxy's.
    connected_ip = None
    if proxy_hits:
        missing.append({"field": "target.connected_ip", "reason": THROUGH_PROXY})
    elif hit := _connected(lg):
        connected_ip = hit[0][2]["ip"]
        add("target.connected_ip", list(hit))
    else:
        missing.append({"field": "target.connected_ip", "reason": lg.doubt or "no connection established"})

    if reason := _open_reason(lg):
        missing += [{"field": f, "reason": reason} for f in (
            "server.banner", "kex.algorithm", "kex.completed", "host_key.algorithm",
            "host_key.trust", "events", *([] if run.timed_out else ["termination.reason"]))]
        return _report(run, ssh_v, g, ssh_g, known_hosts, proxy, evidence, missing,
                       termination=_timeout(run) or {"reason": "unknown", "source": "log"},
                       connected_ip=connected_ip, forgeable_by=forgeable_by)

    # Server banner.
    banner = None
    if hit := lg.first("banner"):
        banner = hit[2]["software"]
        add("server.banner", [hit])

    # Key exchange. The values are those of the first one; a server that
    # accepts `none` can start another while ssh stays connected.
    kex_alg = None
    kexes = lg.all("kex")
    second = _second_exchange(lg)
    if kexes:
        hit = kexes[0]
        add("kex.algorithm", [hit])
        other = next((h for h in kexes if h[2]["alg"] != hit[2]["alg"]), None)
        if other:
            add("kex.algorithm", [other])
            missing.append({"field": "kex.algorithm", "reason": OTHER_KEX})
        elif hit[2]["alg"] != NO_MATCH:
            kex_alg = hit[2]["alg"]
    else:
        missing.append({"field": "kex.algorithm", "reason": "no key exchange started"})

    sent, received = lg.first("newkeys_sent", second), lg.first("newkeys_received", second)
    completed = bool(sent and received)
    if completed:
        add("kex.completed", [sent, received])

    # Host key. "(no match)": no algorithm in common; the line is the evidence.
    host_key_alg = None
    if hit := lg.first("host_key_alg", second):
        add("host_key.algorithm", [hit])
        if hit[2]["alg"] != NO_MATCH:
            host_key_alg = hit[2]["alg"]
    else:
        missing.append({"field": "host_key.algorithm",
                        "reason": "key exchange did not reach host key selection"})

    trust = _trust(run, lg, add, missing)

    # Termination.
    termination = _termination(run, lg, add)

    # Names for the target itself (no address): with the port, and without
    # it if ssh found the key that way.
    without_port = lg.first("kh_without_port")
    if without_port:
        add("client.known_hosts_state", [without_port])

    return _report(run, ssh_v, g, ssh_g, known_hosts, proxy, evidence, missing,
                   termination, without_port=bool(without_port), connected_ip=connected_ip,
                   banner=banner, kex_alg=kex_alg, completed=completed,
                   host_key_alg=host_key_alg, trust=trust, events=_events(run, lg),
                   forgeable_by=forgeable_by)


def _report(run, ssh_v, g, ssh_g, known_hosts, proxy, evidence, missing, termination,
            without_port=False, connected_ip=None, banner=None, kex_alg=None,
            completed=None, host_key_alg=None, trust=None, events=(), forgeable_by=None):
    """The report; values not given stay null (completed: unknown)."""
    kh_names = known_hosts_names(ssh_g, run.target, without_port=without_port)
    kh_types = sorted({t for name in kh_names for t in key_types_for(known_hosts, name)})
    return {
        "target": {"host": run.target, "port": int(g.get("port", "22")), "connected_ip": connected_ip},
        "client": {
            "version": ssh_v.strip().split(",")[0].strip() or None,
            "forgeable_by": forgeable_by,
            "profile": run.profile,
            "mode": run.mode,
            "effective_kexalgorithms": g["kexalgorithms"].split(",") if "kexalgorithms" in g else [],
            "strict_host_key_checking": g.get("stricthostkeychecking"),
            "known_hosts_state": {"entry_present": bool(kh_types), "types": kh_types},
            "proxy": proxy,
        },
        "server": {"banner": banner},
        "kex": {"algorithm": kex_alg, "pq_class": classify_kex(kex_alg), "completed": completed},
        "host_key": {"algorithm": host_key_alg, "pq_class": classify_host_key(host_key_alg),
                     "trust": trust},
        "user_auth": "not_evaluated",
        "events": list(events),
        "termination": termination,
        "evidence": evidence,
        "missing_evidence": missing,
    }


def _second_exchange(lg):
    """Line number where a second key exchange starts, or None."""
    kexes = lg.all("kex")
    return kexes[1][0] if len(kexes) > 1 else None


def _verified(lg):
    """The line that says the host key is known, if it counts: from the first
    key exchange, not a certificate ssh then dropped, and followed by NEWKEYS.
    ssh looks the key up before it checks the server's signature, and sends
    NEWKEYS only after that (kexgen.c:171, :232, :237; kexgexc.c the same)."""
    second = _second_exchange(lg)
    retry = lg.first("cert_retry", second)
    hits = [h for h in lg.all("host_key_verified")
            if (second is None or h[0] < second) and (retry is None or h[0] > retry[0])]
    sent = lg.first("newkeys_sent", second)
    return hits[0] if hits and sent and sent[0] > hits[0][0] else None


def _trust(run, lg, add, missing):
    if not lg.first("server_host_key"):
        missing.append({"field": "host_key.trust", "reason": "no host key received"})
        return None
    if run.mode == "observe":
        # All trust sources isolated; any key is accepted into a fresh temp file.
        add("host_key.trust", lg.all("host_key_added"))
        return "not_verified_observe_mode"
    if hit := lg.first("host_key_revoked"):
        # With StrictHostKeyChecking=no ssh goes on (sshconnect.c:1299-1305).
        add("host_key.trust", [hit] + lg.all("host_key_verification_failed"))
        return "revoked"
    # Before "verified": it stays true whatever a later key exchange shows.
    if hit := lg.first("host_key_changed"):
        add("host_key.trust", [hit] + lg.all("host_key_verification_failed"))
        return "changed"
    if hit := _verified(lg):
        add("host_key.trust", [hit])
        return "verified"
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
    missing.append({"field": "host_key.trust", "reason": UNPROVEN if lg.first("host_key_verified")
                    else "no host key verification result"})
    return None


def _timeout(run):
    """The runner stopped ssh; this outranks anything in the log."""
    if run.timed_out:
        return {"reason": "timeout", "source": "runner", "ssh_exit": run.exit_code}
    return None


def _termination(run, lg, add):
    if t := _timeout(run):
        return t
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
    verified = _verified(lg)
    for entry in lg.lines:
        def is_(name):
            return lg.match(name, entry)
        name = None
        if m := is_("kex"):
            name = "kex_no_match" if m["alg"] == NO_MATCH else "kex_selected"
        elif (m := is_("host_key_alg")) and m["alg"] == NO_MATCH:
            name = "host_key_no_match"
        elif verified and entry[0] == verified[0]:
            name = "host_key_verified"
        elif is_("host_key_added"):
            name = "host_key_added_observe" if run.mode == "observe" else "host_key_added"
        elif is_("host_key_verification_failed"):
            name = "host_key_rejected"
        elif is_("newkeys_sent"):
            name = "newkeys_sent"
        elif is_("newkeys_received"):
            name = "newkeys_received"
        elif is_("pq_warning"):
            name = "client_pq_warning"
        elif is_("none_auth_accepted"):
            name = "none_auth_accepted"
        if name and name not in found:
            found.append(name)
    return found
