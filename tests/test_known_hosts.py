"""known_hosts matching. Hashed lines were produced by `ssh-keygen -H`
(OpenSSH 10.6p2, lab image) from a synthetic key; `ssh-keygen -F` found
line 1 for example-host and line 2 for [example-host]:2222."""
import unittest

import itertools

from pqc_check.known_hosts import entries_for, hosts_match, known_host_key_types
from pqc_check.parser import RunInfo, build_report, found_without_port, known_hosts_names
from tests.logtags import tag, tagged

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

    def test_negation_for_another_looked_up_name_kept(self):
        # Host and address (CheckHostIP): "*" applies to the host, the
        # negation excludes the address. Without it the export would apply
        # to the address too.
        text = f"*,!192.0.2.10,!192.0.2.99 ssh-ed25519 {KEY}\n"
        self.assertEqual(entries_for(text, ["lab.example.org", "192.0.2.10"]),
                         f"*,!192.0.2.10 ssh-ed25519 {KEY}\n")

    def test_export_matches_like_the_original(self):
        """For every looked-up name, every exported line matches exactly as
        its original line (hosts_match), over all combinations of up to
        three patterns."""
        patterns = ["lab.example.org", "*.example.org", "!lab.example.org", "!*.example.org",
                    "192.0.2.10", "192.0.2.*", "!192.0.2.10", "[lab.example.org]:2222",
                    "![lab.example.org]:2222", "*", "other.example.net", "!other.example.net"]
        name_sets = [["lab.example.org"], ["[lab.example.org]:2222"],
                     ["lab.example.org", "192.0.2.10"],
                     ["[lab.example.org]:2222", "[192.0.2.10]:2222", "lab.example.org", "192.0.2.10"]]
        checked = 0
        for n in range(1, 4):
            for combo in itertools.permutations(patterns, n):
                field = ",".join(combo)
                for marker in ("", "@revoked "):
                    for names in name_sets:
                        out = entries_for(f"{marker}{field} ssh-ed25519 {KEY}\n", names)
                        exported = out.split()[1 if marker else 0] if out else None
                        for name in names:
                            self.assertEqual(hosts_match(exported, name) if exported else False,
                                             hosts_match(field, name), (field, names, name, out))
                        checked += 1
        self.assertGreater(checked, 10000)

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
                      exit_code=None, timed_out=False)
        r = build_report(run, "OpenSSH_10.6p2", g, "", f"lab-alias ssh-ed25519 {KEY}\n")
        self.assertEqual(r["client"]["known_hosts_state"],
                         {"entry_present": True, "types": ["ssh-ed25519"]})

    def test_port_and_check_host_ip(self):
        g = "hostname lab.example.org\nport 2222\ncheckhostip yes\n"
        self.assertEqual(known_hosts_names(g, "lab", "192.0.2.10"),
                         ["[lab.example.org]:2222", "[192.0.2.10]:2222"])
        self.assertEqual(known_hosts_names(g.replace("yes", "no"), "lab", "192.0.2.10"),
                         ["[lab.example.org]:2222"])


FOUND = "debug1: found matching key w/out port"
CHECKING = "debug1: checking without port identifier"
RUN = RunInfo(target="lab", profile="default", mode="profile", exit_code=None, timed_out=False)


class WithoutPortTest(unittest.TestCase):
    """ssh's second lookup without the port (sshconnect.c:1181-1192); the
    lab covers 19 (found) and 20 (different key without the port)."""

    def state(self, g, log, known_hosts):
        r = build_report(RUN, "OpenSSH_10.6p2", g, "\n".join(tagged(log)) + "\n", known_hosts)
        return r["client"]["known_hosts_state"], r["evidence"].get("client.known_hosts_state")

    def test_names(self):
        g = "hostname lab.example.org\nport 2222\ncheckhostip yes\n"
        self.assertEqual(known_hosts_names(g, "lab", "192.0.2.10", without_port=True),
                         ["[lab.example.org]:2222", "[192.0.2.10]:2222",
                          "lab.example.org", "192.0.2.10"])

    def test_found_without_port(self):
        state, ev = self.state("hostname lab\nport 2222\n", [CHECKING, FOUND],
                               f"lab ssh-ed25519 {KEY}\n")
        self.assertEqual(state, {"entry_present": True, "types": ["ssh-ed25519"]})
        self.assertEqual(ev, [{"line": 2, "text": FOUND}])

    def test_entry_with_port(self):
        state, ev = self.state("hostname lab\nport 2222\n", [],
                               f"[lab]:2222 ssh-ed25519 {KEY}\nlab ssh-rsa {KEY}\n")
        self.assertEqual(state, {"entry_present": True, "types": ["ssh-ed25519"]})
        self.assertIsNone(ev)

    def test_lookup_without_port_not_found(self):
        state, ev = self.state("hostname lab\nport 2222\n", [CHECKING],
                               f"lab ssh-ed25519 {KEY}\n")
        self.assertEqual(state, {"entry_present": False, "types": []})
        self.assertIsNone(ev)

    def test_changed_key_with_port_no_second_lookup(self):
        # HOST_CHANGED for [lab]:2222: ssh does not look without the port.
        state, _ = self.state("hostname lab\nport 2222\n",
                              ["@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @"],
                              f"[lab]:2222 ssh-ed25519 {KEY}\nlab ssh-rsa {KEY}\n")
        self.assertEqual(state, {"entry_present": True, "types": ["ssh-ed25519"]})

    def test_host_key_alias_never_without_port(self):
        g = "hostname lab\nport 2222\nhostkeyalias lab-alias\ncheckhostip yes\n"
        self.assertEqual(known_hosts_names(g, "lab", "192.0.2.10", without_port=True),
                         ["lab-alias", "[192.0.2.10]:2222"])

    def test_port_22(self):
        g = "hostname lab\nport 22\n"
        self.assertEqual(known_hosts_names(g, "lab", without_port=True), ["lab"])

    def test_export_keeps_the_entry_found_without_port(self):
        g = "hostname lab\nport 2222\n"
        text = f"lab ssh-ed25519 {KEY}\nother ssh-ed25519 {KEY}\n"
        names = known_hosts_names(g, "lab", without_port=found_without_port(tag(FOUND) + "\n", "OpenSSH_10.6p2"))
        self.assertEqual(entries_for(text, names), f"lab ssh-ed25519 {KEY}\n")
        names = known_hosts_names(g, "lab", without_port=found_without_port(tag(CHECKING) + "\n", "OpenSSH_10.6p2"))
        self.assertEqual(entries_for(text, names), "")


if __name__ == "__main__":
    unittest.main()
