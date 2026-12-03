"""known_hosts matching. Hashed lines were produced by `ssh-keygen -H`
(OpenSSH 10.6p2, lab image) from a synthetic key; `ssh-keygen -F` found
line 1 for example-host and line 2 for [example-host]:2222."""
import unittest

from pqc_check.known_hosts import known_host_key_types

KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIJuiJjwOpxMmgDHXqIV58czQ0ZvdJlcP+c0AXPfj/Iwy"
HASHED = (
    f"|1|v4rBgRNgltBzprag/dnk1D1fqH0=|zWpYEKLCrgmYs+eLFEcL/jD2L8U= ssh-ed25519 {KEY}\n"
    f"|1|Be4VjaW2ojTEkIe9eEPFIRiZb4w=|uVY+9i8SCTSQ3Ar9HFkEMf8JgM8= ssh-ed25519 {KEY}\n"
)


class KnownHostsTest(unittest.TestCase):
    def test_hashed_default_port(self):
        self.assertEqual(known_host_key_types(HASHED, "example-host"), ["ssh-ed25519"])

    def test_hashed_other_port(self):
        self.assertEqual(known_host_key_types(HASHED, "example-host", 2222), ["ssh-ed25519"])
        self.assertEqual(known_host_key_types(HASHED.splitlines()[0], "example-host", 2222), [])

    def test_hashed_other_host(self):
        self.assertEqual(known_host_key_types(HASHED, "other-host"), [])

    def test_patterns_and_negation(self):
        text = (f"*.example.org,!bad.example.org ssh-ed25519 {KEY}\n"
                f"good.example.org ecdsa-sha2-nistp256 {KEY}\n")
        self.assertEqual(known_host_key_types(text, "good.example.org"),
                         ["ecdsa-sha2-nistp256", "ssh-ed25519"])
        self.assertEqual(known_host_key_types(text, "bad.example.org"), [])

    def test_comments_markers_and_short_lines_skipped(self):
        text = (f"# comment\n\n@cert-authority example-host ssh-ed25519 {KEY}\n"
                f"@revoked example-host ssh-rsa {KEY}\nexample-host ssh-ed25519\n")
        self.assertEqual(known_host_key_types(text, "example-host"), [])

    def test_plain_bracket_port_entries(self):
        # `[` and `]` are literal in OpenSSH patterns (review finding).
        text = (f"[example-host]:2222 ssh-ed25519 {KEY}\n"
                f"[::1]:2222 ecdsa-sha2-nistp256 {KEY}\n"
                f"[e]xample-host ssh-rsa {KEY}\n")
        self.assertEqual(known_host_key_types(text, "example-host", 2222), ["ssh-ed25519"])
        self.assertEqual(known_host_key_types(text, "::1", 2222), ["ecdsa-sha2-nistp256"])
        self.assertEqual(known_host_key_types(text, "example-host"), [])

    def test_wildcards(self):
        text = f"lab-?.example.org,*.test ssh-ed25519 {KEY}\n"
        self.assertEqual(known_host_key_types(text, "lab-1.example.org"), ["ssh-ed25519"])
        self.assertEqual(known_host_key_types(text, "lab-12.example.org"), [])
        self.assertEqual(known_host_key_types(text, "a.b.test"), ["ssh-ed25519"])
        self.assertEqual(known_host_key_types(text, "[a.test]:2222"), [])

    def test_case_insensitive_host(self):
        self.assertEqual(known_host_key_types(f"Example-Host ssh-ed25519 {KEY}", "example-host"),
                         ["ssh-ed25519"])


if __name__ == "__main__":
    unittest.main()
