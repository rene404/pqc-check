"""Parser cases the lab has no scenario for. Log lines follow the OpenSSH
10.6p2 format strings (packet.c:2098, ssherr.c:93-102, kex.c:906/925,
sshconnect.c:522/541/554/559). The lab network has no IPv6: IPv6 is tested
here only."""
import unittest

from pqc_check.parser import RunInfo, build_report, found_without_port
from tests.logtags import tagged

RUN = RunInfo(target="host", profile="default", mode="profile",
              exit_code=255, timed_out=False)
G = "hostname host\nport 22\n"


def report(*lines):
    return build_report(RUN, "OpenSSH_10.6p2", G, "\n".join(tagged(lines)) + "\n", "")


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


# A run through a proxy that ssh -G did not show. Lines in the 10.6p2 format
# (sshconnect.c:243, ssh.c:1327, kex.c:1324/1433, sshconnect.c:1135).
JUMP_CMD = "ssh -vv -W '[%h]:%p' jump"
PROXY_JUMP = f"debug1: Setting implicit ProxyCommand from ProxyJump: {JUMP_CMD}"
PROXY_CMD = f"debug1: Executing proxy command: exec {JUMP_CMD}"


def connection(name, kex="mlkem768x25519-sha256", end=None):
    """The lines one ssh -vv connection logs, up to the user auth result."""
    lines = ["debug1: Local version string SSH-2.0-OpenSSH_10.6",
             "debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6",
             f"debug1: kex: algorithm: {kex}",
             "debug1: kex: host key algorithm: ssh-ed25519",
             "debug1: Server host key: ssh-ed25519 SHA256:x",
             f"debug1: Host '{name}' is known and matches the ED25519 host key.",
             "debug1: SSH2_MSG_NEWKEYS sent",
             "debug1: SSH2_MSG_NEWKEYS received"]
    return lines + ([end] if end else [])


NOT_ATTRIBUTABLE = ("proxy in the log: its lines cannot be told apart from "
                    "those of the connection to the target")
CONNECTION_FIELDS = ["server.banner", "kex.algorithm", "kex.completed", "host_key.algorithm",
                     "host_key.trust", "events", "termination.reason"]


class ProxyFromLogTest(unittest.TestCase):
    def assertNotAttributed(self, r, proxy_lines):
        self.assertEqual(r["client"]["proxy"], "proxy_detected")
        self.assertEqual([e["line"] for e in r["evidence"]["client.proxy"]], proxy_lines)
        self.assertEqual(list(r["evidence"]), ["client.proxy"])
        self.assertIsNone(r["target"]["connected_ip"])
        self.assertIsNone(r["server"]["banner"])
        self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": None})
        self.assertEqual(r["host_key"], {"algorithm": None, "pq_class": None, "trust": None})
        self.assertEqual(r["events"], [])
        self.assertEqual(r["missing_evidence"][0],
                         {"field": "target.connected_ip", "reason": "connected through a proxy"})
        self.assertEqual(r["missing_evidence"][1:],
                         [{"field": f, "reason": NOT_ATTRIBUTABLE} for f in CONNECTION_FIELDS])
        self.assertEqual(r["termination"], {"reason": "unknown", "source": "log"})

    def test_proxy_jump_jump_lines_first(self):
        # The jump connection is classical, the target hybrid: neither is reported.
        r = report(PROXY_JUMP, PROXY_CMD,
                   *attempt("192.0.2.1"), ESTABLISHED,
                   *connection("jump", kex="curve25519-sha256"),
                   *connection("host", end="host: Permission denied (publickey)."))
        self.assertNotAttributed(r, [1, 2])

    def test_proxy_jump_interleaved(self):
        jump = connection("jump", kex="curve25519-sha256")
        target = connection("host", end="host: Permission denied (publickey).")
        mixed = [l for pair in zip(jump, target) for l in pair] + target[len(jump):]
        r = report(PROXY_JUMP, PROXY_CMD, *mixed)
        self.assertNotAttributed(r, [1, 2])

    def test_proxy_jump_one_connection_is_not_enough(self):
        # Only the jump's connection got far: its lines look like the target's.
        r = report(PROXY_JUMP, PROXY_CMD,
                   *connection("jump", end="Host key verification failed."),
                   "kex_exchange_identification: Connection closed by remote host")
        self.assertNotAttributed(r, [1, 2])

    def test_proxy_jump_jump_unreachable(self):
        # Not connect_failed: the refused address is the jump host's.
        r = report(PROXY_JUMP, PROXY_CMD,
                   *attempt("192.0.2.1", "Connection refused"),
                   "ssh: connect to host jump port 22: Connection refused",
                   "kex_exchange_identification: Connection closed by remote host")
        self.assertNotAttributed(r, [1, 2])

    def test_proxy_command_ssh_with_v(self):
        # A ProxyCommand that is itself `ssh -v`: two connections in the log.
        r = report(PROXY_CMD, *connection("jump"),
                   *connection("host", end="host: Permission denied (publickey)."))
        self.assertNotAttributed(r, [1])

    def test_proxy_command_quiet_ssh_fails(self):
        # A quiet proxy ssh prints only its error; the target sent no banner.
        r = report("debug1: Executing proxy command: exec ssh -W '[host]:22' jump",
                   "Host key verification failed.",
                   "debug1: Local version string SSH-2.0-OpenSSH_10.6",
                   "kex_exchange_identification: Connection closed by remote host")
        self.assertNotAttributed(r, [1])

    def test_timeout_outranks(self):
        run = RunInfo(target="host", profile="default", mode="profile",
                      exit_code=None, timed_out=True)
        r = build_report(run, "OpenSSH_10.6p2", G,
                         "\n".join(tagged([PROXY_JUMP, PROXY_CMD, *connection("jump")])) + "\n", "")
        self.assertEqual(r["termination"], {"reason": "timeout", "source": "runner", "ssh_exit": None})
        self.assertNotIn("termination.reason", [m["field"] for m in r["missing_evidence"]])
        self.assertIsNone(r["kex"]["completed"])

    def test_without_port_line_of_the_jump_is_ignored(self):
        g = "hostname host\nport 2222\n"
        log = "\n".join(tagged([PROXY_JUMP, PROXY_CMD, "debug1: found matching key w/out port",
                                *connection("jump")])) + "\n"
        r = build_report(RUN, "OpenSSH_10.6p2", g, log, "host ssh-ed25519 AAAA\n")
        self.assertEqual(r["client"]["known_hosts_state"], {"entry_present": False, "types": []})
        self.assertFalse(found_without_port(log, "OpenSSH_10.6p2"))

    def test_proxy_command_one_connection_is_read(self):
        # As lab scenario 21; a `Connecting to` line can only be the proxy's.
        r = report(PROXY_CMD, *attempt("192.0.2.1"), ESTABLISHED,
                   *connection("host", end="host: Permission denied (publickey)."))
        self.assertEqual(r["client"]["proxy"], "proxy_detected")
        self.assertIsNone(r["target"]["connected_ip"])
        self.assertNotIn("target.connected_ip", r["evidence"])
        self.assertEqual(r["missing_evidence"],
                         [{"field": "target.connected_ip", "reason": "connected through a proxy"}])
        self.assertEqual(r["kex"]["algorithm"], "mlkem768x25519-sha256")
        self.assertTrue(r["kex"]["completed"])
        self.assertEqual(r["host_key"]["trust"], "verified")
        self.assertEqual(r["termination"], {"reason": "auth_denied", "source": "log"})

    def test_no_proxy_line_no_proxy(self):
        r = report(*connection("host", end="host: Permission denied (publickey)."))
        self.assertEqual(r["client"]["proxy"], "none")
        self.assertNotIn("client.proxy", r["evidence"])


if __name__ == "__main__":
    unittest.main()
