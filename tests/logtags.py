"""Synthetic `ssh -vv` logs as ssh writes them with `LogVerbose=*`: every
message starts with `<file>:<function>():<line> (bin=<argv0>, pid=<pid>): `
(sshlogv() in log.c; without `bin=` before 10.0)."""
import re

PID = 4242

# Message -> source file (10.6p2). Written out here, not taken from the parser.
_FILES = (
    (r"debug1: (Connecting to|connect to address|Connection established|Server host key"
     r"|Host '|found matching key|checking without port|Executing proxy)", "sshconnect.c"),
    (r"ssh: connect to host|No .* host key is known|@ |Warning: Permanently added|\*\* WARNING",
     "sshconnect.c"),
    (r"debug1: (Local version|Remote protocol|kex: |SSH2_MSG_)|debug2: |kex_exchange", "kex.c"),
    (r"Host key verification failed|.*: Permission denied|Authenticated to", "sshconnect2.c"),
    (r"Unable to negotiate|debug1: Remote: |Received disconnect|Disconnect", "packet.c"),
    (r"\S+: Could not resolve hostname", "ssh.c"),
)


def tag(message, pid=PID, file=None, bin="bin=ssh, "):
    """One log message with the tag ssh puts in front of it."""
    file = file or next((f for rx, f in _FILES if re.match(rx, message)), "misc.c")
    level, text = re.match(r"(debug[123]: )?(.*)", message, re.S).groups()
    return f"{level or ''}{file}:some_function():123 ({bin}pid={pid}): {text}"


def tagged(lines, pid=PID):
    """`Setting implicit ProxyCommand` stays as it is: ssh logs it before
    LogVerbose takes effect (ssh.c:1327, log_verbose_add() at :1378)."""
    return [l if l.startswith("debug1: Setting implicit") else tag(l, pid) for l in lines]
