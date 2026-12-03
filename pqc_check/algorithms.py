"""Classification of negotiated SSH algorithms.

Names are listed explicitly; anything not listed is "unknown" rather than
guessed. Sources: OpenSSH 10.6p2 kex-names.c (entries flagged KEX_IS_PQ) and
`ssh -Q kex` / `ssh -Q HostKeyAlgorithms` of OpenSSH 9.9p2 and 10.6p2.
"""

HYBRID_PQ = "hybrid_pq"
CLASSICAL = "classical"
UNKNOWN = "unknown"

# kex-names.c, KEX_IS_PQ (10.6p2).
HYBRID_KEX = frozenset({
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
})

CLASSICAL_KEX = frozenset({
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
})

# Composite ML-DSA-44 + Ed25519 (enabled by default since 10.6).
HYBRID_HOST_KEY = frozenset({
    "ssh-mldsa44-ed25519",
    "ssh-mldsa44-ed25519-cert",
})

CLASSICAL_HOST_KEY = frozenset({
    "ssh-ed25519",
    "ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
    "rsa-sha2-256",
    "rsa-sha2-256-cert-v01@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-512-cert-v01@openssh.com",
})


def _classify(name, hybrid, classical):
    if name is None:
        return None
    if name in hybrid:
        return HYBRID_PQ
    if name in classical:
        return CLASSICAL
    return UNKNOWN


def classify_kex(name):
    """hybrid_pq / classical / unknown; None if no algorithm was selected."""
    return _classify(name, HYBRID_KEX, CLASSICAL_KEX)


def classify_host_key(name):
    """hybrid_pq / classical / unknown; None if no algorithm was selected."""
    return _classify(name, HYBRID_HOST_KEY, CLASSICAL_HOST_KEY)
