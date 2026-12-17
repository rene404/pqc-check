"""known_hosts matching. Hashed lines were produced by `ssh-keygen -H`
(OpenSSH 10.6p2, lab image) from a synthetic key; `ssh-keygen -F` found
line 1 for example-host and line 2 for [example-host]:2222."""
import unittest

from pqc_check.known_hosts import entries_for, known_host_key_types
from pqc_check.parser import RunInfo, build_report, known_hosts_names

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


class EntriesForTest(unittest.TestCase):
    """Reducing known_hosts to the target before raw data is shared."""

    def test_other_hosts_names_and_comments_dropped(self):
        text = (f"# my servers\n\n"
                f"a.example.org,b.example.org,!c.example.org ssh-ed25519 {KEY} laptop key\n"
                f"other.example.net ssh-rsa {KEY}\n")
        self.assertEqual(entries_for(text, ["a.example.org"]),
                         f"a.example.org ssh-ed25519 {KEY}\n")

    def test_matching_wildcard_kept_negated_line_dropped(self):
        text = (f"*.example.org,!bad.example.org ssh-ed25519 {KEY}\n"
                f"db.example.org ssh-rsa {KEY}\n")
        self.assertEqual(entries_for(text, ["good.example.org"]),
                         f"*.example.org ssh-ed25519 {KEY}\n")
        self.assertEqual(entries_for(text, ["bad.example.org"]), "")

    def test_markers_kept_when_they_apply(self):
        text = (f"@cert-authority *.example.org,*.example.net ssh-ed25519 {KEY} ca\n"
                f"@revoked a.example.org ssh-rsa {KEY}\n"
                f"@revoked z.example.org ssh-rsa {KEY}\n")
        self.assertEqual(entries_for(text, ["a.example.org"]),
                         f"@cert-authority *.example.org ssh-ed25519 {KEY}\n"
                         f"@revoked a.example.org ssh-rsa {KEY}\n")

    def test_hashed_lines_kept_whole(self):
        self.assertEqual(entries_for(HASHED, ["example-host"]), HASHED.splitlines()[0] + "\n")
        self.assertEqual(entries_for(HASHED, ["[example-host]:2222"]), HASHED.splitlines()[1] + "\n")
        self.assertEqual(entries_for(HASHED, ["other-host"]), "")

    def test_port_and_case(self):
        text = (f"Example-Host ssh-ed25519 {KEY}\n"
                f"[example-host]:2222 ssh-rsa {KEY}\n")
        self.assertEqual(entries_for(text, ["[example-host]:2222"]),
                         f"[example-host]:2222 ssh-rsa {KEY}\n")
        self.assertEqual(entries_for(text, ["example-host"]), f"Example-Host ssh-ed25519 {KEY}\n")

    def test_short_lines_dropped(self):
        self.assertEqual(entries_for("example-host ssh-ed25519\n@revoked\n", ["example-host"]), "")


class KnownHostsNamesTest(unittest.TestCase):
    def test_host_key_alias_as_given_without_port(self):
        g = "hostname 192.0.2.10\nport 2222\nhostkeyalias lab-alias\ncheckhostip no\n"
        self.assertEqual(known_hosts_names(g, "lab", "192.0.2.10"), ["lab-alias"])

    def test_report_state_uses_alias_without_port(self):
        # Regression: with HostKeyAlias and a port other than 22 the report
        # looked for "[lab-alias]:2222", which ssh never looks up.
        g = "hostname 192.0.2.10\nport 2222\nhostkeyalias lab-alias\n"
        run = RunInfo(target="lab", profile="default", mode="profile",
                      resolved_ip=None, exit_code=None, timed_out=False)
        r = build_report(run, "OpenSSH_10.6p2", g, "", f"lab-alias ssh-ed25519 {KEY}\n")
        self.assertEqual(r["client"]["known_hosts_state"],
                         {"entry_present": True, "types": ["ssh-ed25519"]})

    def test_port_and_check_host_ip(self):
        g = "hostname lab.example.org\nport 2222\ncheckhostip yes\n"
        self.assertEqual(known_hosts_names(g, "lab", "192.0.2.10"),
                         ["[lab.example.org]:2222", "[192.0.2.10]:2222"])
        self.assertEqual(known_hosts_names(g.replace("yes", "no"), "lab", "192.0.2.10"),
                         ["[lab.example.org]:2222"])


if __name__ == "__main__":
    unittest.main()
