"""Which host key types a known_hosts file records for a target.

Read only. Follows OpenSSH's file format (sshd(8) "SSH_KNOWN_HOSTS FILE
FORMAT"): comma-separated host patterns with `*`/`?` wildcards and `!`
negation, hashed names `|1|salt|HMAC-SHA1(salt, name)` (hostfile.c), and
`[host]:port` for ports other than 22 (put_host_port() in misc.c).
Lines with a marker (@cert-authority, @revoked) are not plain host keys:
known_host_key_types() skips them, entries_for() keeps them (hostfile.c
check_markers(): the marker comes before the host patterns).
"""
import base64
import hashlib
import hmac
import re

HASH_MAGIC = "|1|"


def host_key_name(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def _hashed_match(entry: str, name: str) -> bool:
    try:
        salt_b64, hash_b64 = entry[len(HASH_MAGIC):].split("|", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
    except (ValueError, base64.binascii.Error):
        return False
    digest = hmac.new(salt, name.encode(), hashlib.sha1).digest()
    return hmac.compare_digest(digest, expected)


def _pattern_match(name: str, pattern: str) -> bool:
    """OpenSSH match_pattern(): only `*` and `?` are special; everything
    else, including `[` and `]` of `[host]:port`, is literal."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, name, re.DOTALL) is not None


def hosts_match(field: str, name: str) -> bool:
    if field.startswith(HASH_MAGIC):
        return _hashed_match(field, name)
    matched = False
    for pattern in field.split(","):
        negated = pattern.startswith("!")
        if negated:
            pattern = pattern[1:]
        # match_pattern_list(..., dolower=1) lower-cases the pattern (match.c).
        if _pattern_match(name, pattern.lower()):
            if negated:
                return False
            matched = True
    return matched


def known_host_key_types(text: str, host: str, port: int = 22) -> list:
    """Sorted key types recorded for host:port (as written in the file)."""
    return key_types_for(text, host_key_name(host.lower(), port))


def key_types_for(text: str, name: str) -> list:
    """Sorted key types recorded for a lookup name as ssh forms it
    (parser.known_hosts_names())."""
    types = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("@"):
            continue
        fields = line.split()
        if len(fields) < 3:
            continue
        if hosts_match(fields[0], name):
            types.add(fields[1])
    return sorted(types)


def entries_for(text: str, names: list) -> str:
    """Only the lines that apply to one of names (host_key_name() form),
    for sharing raw data. On a kept line, the patterns that match none of
    names are dropped, and so are comments; negations that match one of
    names stay, so that for every name in names a kept line matches exactly
    as in the original (`*,!192.0.2.10` must not become `*`). A hashed field
    is one name and is kept whole. Lines that apply to nothing in names are
    left out."""
    names = [n.lower() for n in names if n]
    out = []
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        marker = [fields.pop(0)] if fields[0].startswith("@") else []
        if len(fields) < 3:
            continue
        hosts, keytype, key = fields[:3]
        if not any(hosts_match(hosts, n) for n in names):
            continue
        if not hosts.startswith(HASH_MAGIC):
            hosts = ",".join(p for p in hosts.split(",")
                             if any(_pattern_match(n, p.removeprefix("!").lower()) for n in names))
        out.append(" ".join(marker + [hosts, keytype, key]))
    return "".join(f"{l}\n" for l in out)
