"""Which host key types a known_hosts file records for a target.

Read only. Follows OpenSSH's file format (sshd(8) "SSH_KNOWN_HOSTS FILE
FORMAT"): comma-separated host patterns with `*`/`?` wildcards and `!`
negation, hashed names `|1|salt|HMAC-SHA1(salt, name)` (hostfile.c), and
`[host]:port` for ports other than 22 (put_host_port() in misc.c).
Lines with a marker (@cert-authority, @revoked) are not plain host keys and
are skipped.
"""
import base64
import fnmatch
import hashlib
import hmac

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


def hosts_match(field: str, name: str) -> bool:
    if field.startswith(HASH_MAGIC):
        return _hashed_match(field, name)
    matched = False
    for pattern in field.split(","):
        negated = pattern.startswith("!")
        if negated:
            pattern = pattern[1:]
        if fnmatch.fnmatchcase(name.lower(), pattern.lower()):
            if negated:
                return False
            matched = True
    return matched


def known_host_key_types(text: str, host: str, port: int = 22) -> list:
    """Sorted key types recorded for host:port (as written in the file)."""
    name = host_key_name(host.lower(), port)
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
