"""Parser cases the lab has no scenario for. Log lines follow the OpenSSH
10.6p2 format strings (packet.c:2098, ssherr.c:93-102, kex.c:906/925,
sshconnect.c:522/541/554/559). The lab network has no IPv6: IPv6 is tested
here only."""
import unittest

from pqc_check.parser import RunInfo, build_report

RUN = RunInfo(target="host", profile="default", mode="profile",
              exit_code=255, timed_out=False)
G = "hostname host\nport 22\n"


def report(*lines):
    return build_report(RUN, "OpenSSH_10.6p2", G, "\n".join(lines) + "\n", "")


def negotiate(remote, what):
    return f"Unable to negotiate with {remote} port 22: {what}. Their offer: x,y"


class NegotiationFailureTest(unittest.TestCase):
    def test_mac_and_compression(self):
        for what, reason in (("no matching MAC found", "no_mac_match"),
                             ("no matching compression method found", "no_compression_match")):
            with self.subTest(reason=reason):
                r = report("debug1: kex: algorithm: mlkem768x25519-sha256",
                           "debug1: kex: host key algorithm: ssh-ed25519",
                           negotiate("192.0.2.10", what))
                self.assertEqual(r["termination"], {"reason": reason, "source": "log"})
                self.assertEqual(r["kex"]["algorithm"], "mlkem768x25519-sha256")
                self.assertFalse(r["kex"]["completed"])

    def test_ipv6_remote(self):
        r = report("debug1: kex: algorithm: (no match)",
                   negotiate("2001:db8::1", "no matching key exchange method found"))
        self.assertEqual(r["termination"]["reason"], "no_kex_match")

    def test_unknown_text_is_not_guessed(self):
        r = report("debug1: kex: algorithm: mlkem768x25519-sha256",
                   negotiate("192.0.2.10", "no matching quantum flux found"))
        self.assertEqual(r["termination"]["reason"], "negotiation_failed")
        r = report("Unable to negotiate with 192.0.2.10 port 22: something else")
        self.assertEqual(r["termination"]["reason"], "negotiation_failed")

    def test_host_key_no_match_is_not_an_algorithm(self):
        r = report("debug1: kex: algorithm: mlkem768x25519-sha256",
                   "debug1: kex: host key algorithm: (no match)",
                   negotiate("192.0.2.10", "no matching host key type found"))
        self.assertIsNone(r["host_key"]["algorithm"])
        self.assertIsNone(r["host_key"]["pq_class"])
        self.assertEqual(r["events"], ["kex_selected", "host_key_no_match"])
        self.assertEqual(r["evidence"]["host_key.algorithm"][0]["line"], 2)
        self.assertNotIn("host_key.algorithm", [m["field"] for m in r["missing_evidence"]])



def attempt(ip, error=None):
    lines = [f"debug1: Connecting to host [{ip}] port 22."]
    if error:
        lines.append(f"debug1: connect to address {ip} port 22: {error}")
    return lines


ESTABLISHED = "debug1: Connection established."


class ConnectedAddressTest(unittest.TestCase):
    def connected(self, *lines):
        r = report(*lines)
        return r["target"]["connected_ip"], r

    def test_ipv6(self):
        ip, r = self.connected(*attempt("2001:db8::1"), ESTABLISHED)
        self.assertEqual(ip, "2001:db8::1")
        self.assertEqual([e["line"] for e in r["evidence"]["target.connected_ip"]], [1, 2])

    def test_ipv6_fails_ipv4_connects(self):
        ip, _ = self.connected(*attempt("2001:db8::1", "Network is unreachable"),
                               *attempt("192.0.2.10"), ESTABLISHED)
        self.assertEqual(ip, "192.0.2.10")

    def test_ipv4_fails_ipv6_connects(self):
        ip, _ = self.connected(*attempt("192.0.2.10", "Connection refused"),
                               *attempt("2001:db8::1"), ESTABLISHED)
        self.assertEqual(ip, "2001:db8::1")

    def test_several_ipv6(self):
        ip, _ = self.connected(*attempt("2001:db8::1", "Connection timed out"),
                               *attempt("2001:db8::2", "Connection refused"),
                               *attempt("2001:db8::3"), ESTABLISHED)
        self.assertEqual(ip, "2001:db8::3")

    def test_all_fail(self):
        ip, r = self.connected(*attempt("2001:db8::1", "Network is unreachable"),
                               *attempt("192.0.2.10", "Connection refused"),
                               "ssh: connect to host host port 22: Connection refused")
        self.assertIsNone(ip)
        self.assertNotIn("target.connected_ip", r["evidence"])
        self.assertIn({"field": "target.connected_ip", "reason": "no connection established"},
                      r["missing_evidence"])

    def test_log_ends_before_connection(self):
        ip, _ = self.connected(*attempt("192.0.2.10"))
        self.assertIsNone(ip)


if __name__ == "__main__":
    unittest.main()
