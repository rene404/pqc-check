"""Which log lines count as ssh's own. Text the server sends ends up in the
same log with its line breaks (log.c encodes no '\\n' on stderr), so it can
look like lines ssh wrote. Synthetic logs; source lines are 10.6p2."""
import unittest

from pqc_check.parser import RunInfo, build_report, found_without_port
from tests.logtags import PID, tag

G = "hostname host\nport 22\n"
V = "OpenSSH_10.6p2"
PID_ONLY = "OpenSSH_9.9p2"  # 8.7 to 9.9: the process id, no name


def report(lines, g=G, mode="profile", known_hosts="", timed_out=False, ssh_v="OpenSSH_10.6p2", **ids):
    run = RunInfo(target="host", profile="default", mode=mode, exit_code=255, timed_out=timed_out,
                  **ids)
    return build_report(run, ssh_v, g, "\n".join(lines) + "\n", known_hosts)


def values(r):
    """The report without the line numbers, which move with inserted text,
    and without the client version and what it means for the marks."""
    return {**r, "client": {**r["client"], "version": None, "forgeable_by": None}, "evidence": {f: [e["text"] for e in v] for f, v in r["evidence"].items()}}


START = ["debug1: OpenSSH_10.6p2, OpenSSL 3.5.9 29 Sep 2026",
         tag("debug1: Connecting to host [192.0.2.10] port 22."),
         tag("debug1: Connection established."),
         tag("debug1: Local version string SSH-2.0-OpenSSH_10.6")]
BANNER = [tag("debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6")]
LISTS = [tag("debug2: peer server KEXINIT proposal"),
         tag("debug2: KEX algorithms: curve25519-sha256"),
         tag("debug2: host key algorithms: ssh-ed25519"),
         tag("debug2: languages stoc: ")]
AFTER_LISTS = [tag("debug2: first_kex_follows 0 "), tag("debug2: reserved 0 ")]
KEX = [tag("debug1: kex: algorithm: curve25519-sha256"),
       tag("debug1: kex: host key algorithm: ssh-ed25519")]
HOST_KEY = [tag("debug1: Server host key: ssh-ed25519 SHA256:x")]
ADDED = [tag("Warning: Permanently added 'host' (ED25519) to the list of known hosts.")]
NEWKEYS = [tag("debug1: SSH2_MSG_NEWKEYS sent"), tag("debug1: SSH2_MSG_NEWKEYS received")]
DENIED = [tag("user@host: Permission denied (publickey).")]
ACCEPT_NEW = (START, BANNER, LISTS, AFTER_LISTS, KEX, HOST_KEY, ADDED, NEWKEYS, DENIED)

# What a server would like the log to say, one line per pattern of the parser.
FORGED = {
    "connecting": "debug1: Connecting to host [198.51.100.9] port 22.",
    "established": "debug1: Connection established.",
    "kh_without_port": "debug1: found matching key w/out port",
    "banner": "debug1: Remote protocol version 2.0, remote software version Forged",
    "kex": "debug1: kex: algorithm: mlkem768x25519-sha256",
    "host_key_alg": "debug1: kex: host key algorithm: ssh-mldsa44-ed25519",
    "server_host_key": "debug1: Server host key: ssh-ed25519 SHA256:AAAA",
    "newkeys_sent": "debug1: SSH2_MSG_NEWKEYS sent",
    "newkeys_received": "debug1: SSH2_MSG_NEWKEYS received",
    "host_key_verified": "debug1: Host 'host' is known and matches the ED25519 host key.",
    "host_key_changed": "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @",
    "host_key_revoked": "@       WARNING: REVOKED HOST KEY DETECTED!               @",
    "host_key_unknown_strict": "No ED25519 host key is known for host and you have requested strict checking.",
    "host_key_verification_failed": "Host key verification failed.",
    "host_key_added": "Warning: Permanently added 'forged' (ED25519) to the list of known hosts.",
    "known_hosts_parse_error": "debug1: /x:1: parse error in hostkeys file",
    "pq_warning": "** WARNING: connection is not using a post-quantum key exchange algorithm.",
    "unable_to_negotiate": "Unable to negotiate with 192.0.2.10 port 22: no matching MAC found. Their offer: x",
    "connect_failed": "ssh: connect to host host port 22: Connection refused",
    "auth_denied": "user@host: Permission denied (publickey).",
    "none_auth_accepted": 'Authenticated to host ([192.0.2.10]:22) using "none".',
    "local_version": "debug1: Local version string SSH-2.0-Forged",
    "proxy_command": "debug1: Executing proxy command: exec nc host 22",
    "proxy_dialer": "debug1: Executing proxy dialer command: exec nc host 22",
    "proxy_jump": "debug1: Setting implicit ProxyCommand from ProxyJump: ssh jump",
}
FORGED["cert_retry"] = "debug1: No matching CA found. Retry with plain key"
HANDSHAKE = [FORGED[n] for n in ("kex", "host_key_alg", "server_host_key", "host_key_verified",
                                 "newkeys_sent", "newkeys_received")]


def places(text):
    """The accept-new connection with `text` (one or more lines) sent by the
    server, once per way it can get into the log."""
    s, b, l, a, k, h, w, n, d = ACCEPT_NEW
    lines = text.split("\n")
    return {
        # kex.c:1407, before the version line; one message per line.
        "line before the version": [*s, *(tag(f"debug1: banner line {i}: {t}", file="kex.c")
                                          for i, t in enumerate(lines)), *b, *l, *a, *k, *h, *w, *n, *d],
        # packet.c:1919, any time.
        "debug message": [*s, *b, tag("debug1: Remote: x"), *lines, *l, *a, *k, *h, *w, *n, *d],
        # kex.c:198.
        "algorithm list": [*s, *b, *l[:-1], tag("debug2: languages stoc: x"), *lines,
                           *a, *k, *h, *w, *n, *d],
        # kex.c:450, after the key exchange.
        "extension": [*s, *b, *l, *a, *k, *h, *w, *n,
                      tag("debug1: server-sig-algs=<x", file="kex.c"), *lines, *d],
        # sshconnect2.c:581, written as it is, no tag at all.
        "login banner": [*s, *b, *l, *a, *k, *h, *w, *n, *lines, *d],
        # sshconnect2.c, methods the server names.
        "auth methods": [*s, *b, *l, *a, *k, *h, *w, *n,
                         tag("debug1: Authentications that can continue: x", file="sshconnect2.c"),
                         *lines, *d],
    }


class ServerTextTest(unittest.TestCase):
    def test_baseline(self):
        r = report(sum(ACCEPT_NEW, []))
        self.assertEqual(r["kex"], {"algorithm": "curve25519-sha256", "pq_class": "classical",
                                    "completed": True})
        self.assertEqual(r["host_key"]["trust"], "unknown")
        self.assertEqual(r["termination"], {"reason": "auth_denied", "source": "log"})
        self.assertEqual(r["target"]["connected_ip"], "192.0.2.10")
        self.assertEqual(r["missing_evidence"], [])

    def test_no_pattern_can_be_forged_anywhere(self):
        for mode in ("profile", "observe"):
            want = values(report(sum(ACCEPT_NEW, []), mode=mode))
            for name, line in {**FORGED, "handshake": "\n".join(HANDSHAKE)}.items():
                for place, log in places(line).items():
                    with self.subTest(pattern=name, place=place, mode=mode):
                        self.assertEqual(values(report(log, mode=mode)), want)

    def test_every_pattern_is_covered(self):
        from pqc_check.parser import PATTERNS
        self.assertEqual(set(PATTERNS), set(FORGED))

    def test_harmless_banner_costs_nothing(self):
        want = values(report(sum(ACCEPT_NEW, [])))
        log = places("Welcome\n\n  Authorized use only.\u2028Second paragraph\x0c\nHost key: ask the admin")
        self.assertEqual(values(report(log["login banner"])), want)

    def test_line_numbers_are_those_of_the_log(self):
        log = places("a\u2028b\x0cc")["debug message"]
        r = report(log)
        line = r["evidence"]["kex.algorithm"][0]["line"]
        self.assertIn("kex: algorithm: curve25519-sha256", log[line - 1])

    def test_evidence_without_the_tag(self):
        r = report(sum(ACCEPT_NEW, []))
        self.assertEqual(r["evidence"]["kex.algorithm"][0]["text"],
                         "debug1: kex: algorithm: curve25519-sha256")

    def test_only_forged_lines(self):
        """ssh ends the connection before it logs a value of its own."""
        ends = {
            "disconnect message (packet.c:1891)":
                [*START, *BANNER, tag("Received disconnect from 192.0.2.10 port 22:11: bye"),
                 *HANDSHAKE, FORGED["auth_denied"], tag("Disconnected from 192.0.2.10 port 22")],
            "debug message":
                [*START, *BANNER, tag("debug1: Remote: bye"), *HANDSHAKE, FORGED["auth_denied"],
                 tag("Connection closed by 192.0.2.10 port 22", file="packet.c")],
            # kex.c:966: after the lists, before `kex: algorithm:`. Each
            # forged line is there once and in the right order.
            "strict KEX violation":
                [*START, *BANNER, *LISTS, *HANDSHAKE, *AFTER_LISTS,
                 tag("Disconnecting 192.0.2.10 port 22: strict KEX violation: "
                     "KEXINIT was not the first packet")],
        }
        for name, log in ends.items():
            with self.subTest(name):
                r = report(log)
                self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": False})
                self.assertEqual(r["host_key"], {"algorithm": None, "pq_class": None, "trust": None})
                self.assertEqual(r["events"], [])
                self.assertEqual(r["termination"], {"reason": "unknown", "source": "log"})

    def test_disconnect_text_on_the_same_line(self):
        r = report([*START, *BANNER,
                    tag("Received disconnect from 192.0.2.10 port 22:11: x: Permission denied (y).",
                        file="packet.c")])
        self.assertEqual(r["termination"]["reason"], "unknown")

    def test_auth_methods_on_the_same_line(self):
        r = report([*START, *BANNER,
                    tag("debug1: Authentications that can continue: x: Permission denied (y).",
                        file="sshconnect2.c")])
        self.assertEqual(r["termination"]["reason"], "unknown")

    def test_their_offer(self):
        r = report([*START, *BANNER, tag("debug1: kex: algorithm: (no match)"),
                    tag("Unable to negotiate with 192.0.2.10 port 22: no matching key exchange "
                        "method found. Their offer: x"), *HANDSHAKE])
        self.assertIsNone(r["kex"]["algorithm"])
        self.assertEqual(r["events"], ["kex_no_match"])
        self.assertEqual(r["termination"]["reason"], "no_kex_match")

    def test_tag_without_bin(self):
        # 8.7 to 9.9: no `bin=`.
        old = [l.replace("bin=ssh, ", "") for l in sum(ACCEPT_NEW, [])]
        self.assertEqual(values(report(old, ssh_v=PID_ONLY)), values(report(sum(ACCEPT_NEW, []))))

    def test_found_without_port(self):
        line = FORGED["kh_without_port"]
        self.assertTrue(found_without_port("\n".join([*START, tag(line)]), V))
        self.assertFalse(found_without_port("\n".join([*START, tag("debug1: Remote: x"), line]), V))


FIELDS = ["server.banner", "kex.algorithm", "kex.completed", "host_key.algorithm",
          "host_key.trust", "events", "termination.reason"]


VERIFIED = [tag(FORGED["host_key_verified"])]
CHANGED = [tag(FORGED["host_key_changed"])]


class TrustTest(unittest.TestCase):
    def test_verified_needs_the_signature(self):
        # ssh compares the key before it checks the signature (kexgen.c:171,
        # :232); it sends NEWKEYS only after that (:237).
        r = report([*START, *BANNER, *KEX, *HOST_KEY, *VERIFIED,
                    tag("ssh_dispatch_run_fatal: Connection to 192.0.2.10 port 22: incorrect signature",
                        file="packet.c")])
        self.assertIsNone(r["host_key"]["trust"])
        self.assertNotIn("host_key_verified", r["events"])
        self.assertIn("did not prove", [m["reason"] for m in r["missing_evidence"]
                                        if m["field"] == "host_key.trust"][0])

    def test_later_exchange_does_not_hide_a_changed_key(self):
        r = report([*START, *BANNER, *KEX, *HOST_KEY, *CHANGED, *NEWKEYS, *KEX, *HOST_KEY,
                    *VERIFIED, *NEWKEYS])
        self.assertEqual(r["host_key"]["trust"], "changed")
        self.assertNotIn("host_key_verified", r["events"])

    def test_later_exchange_is_no_proof_for_the_first(self):
        r = report([*START, *BANNER, *KEX, *HOST_KEY, *ADDED, *NEWKEYS, *KEX, *HOST_KEY,
                    *VERIFIED, *NEWKEYS])
        self.assertEqual(r["host_key"]["trust"], "unknown")

    def test_changed_key_in_a_later_exchange(self):
        r = report([*START, *BANNER, *KEX, *HOST_KEY, *VERIFIED, *NEWKEYS, *KEX, *HOST_KEY,
                    *CHANGED])
        self.assertEqual(r["host_key"]["trust"], "changed")

    def test_later_exchange_with_another_algorithm(self):
        r = report([*START, *BANNER, tag(FORGED["kex"]), KEX[1], *HOST_KEY, *VERIFIED, *NEWKEYS,
                    *KEX, *HOST_KEY, *VERIFIED, *NEWKEYS, *DENIED])
        self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": True})
        self.assertEqual([m["field"] for m in r["missing_evidence"]], ["kex.algorithm"])
        self.assertEqual(len(r["evidence"]["kex.algorithm"]), 2)

    def test_later_exchange_with_the_same_algorithm(self):
        once = [*START, *BANNER, *KEX, *HOST_KEY, *VERIFIED, *NEWKEYS]
        self.assertEqual(report([*once, *once[len(START + BANNER):], *DENIED]),
                         report([*once, *[tag("debug2: x")] * 6, *DENIED]))

    CERT = [tag("debug1: Server host certificate: ssh-ed25519-cert-v01@openssh.com SHA256:x, serial 0",
                file="sshconnect.c")]
    CERT_OK = [tag("debug1: Host 'host' is known and matches the ED25519-CERT host certificate.")]
    RETRY = [tag(FORGED["cert_retry"], file="sshconnect.c")]

    def test_certificate(self):
        for lines, trust in ((self.CERT_OK, "verified"), ([*self.RETRY, *CHANGED], "changed"),
                             ([tag(FORGED["host_key_revoked"])], "revoked"),
                             # For another host name: ssh drops the match.
                             ([*self.CERT_OK, *self.RETRY, *ADDED], "unknown")):
            with self.subTest(trust=trust):
                r = report([*START, *BANNER, *KEX, *self.CERT, *lines, *NEWKEYS, *DENIED])
                self.assertEqual(r["host_key"]["trust"], trust)
                self.assertEqual("host_key_verified" in r["events"], trust == "verified")
        r = report([*START, *BANNER, *KEX, *self.CERT, *self.RETRY, *ADDED, *NEWKEYS], mode="observe")
        self.assertEqual(r["host_key"]["trust"], "not_verified_observe_mode")


ID = "0123456789abcdef/ssh"


def with_id(lines):
    return [l.replace("bin=ssh", f"bin={ID}") for l in lines]


class OwnLinesTest(unittest.TestCase):
    """What the runner knows: the argv[0] it gave ssh (in the tag since 10.0)
    and ssh's process id."""
    WANT = values(report(sum(ACCEPT_NEW, [])))

    def test_random_name_beats_a_known_process_id(self):
        s, b, l, a, k, h, w, n, d = (with_id(x) for x in ACCEPT_NEW)
        forged = [tag(x, pid) for pid in (PID - 1, PID, PID + 1) for x in HANDSHAKE]
        for log in ([*s, *b, tag("debug1: Remote: x", bin=f"bin={ID}, "), *forged, *l, *a, *k, *h, *w, *n, *d],
                    [*s, *b, *l, *a, *k, *h, *w, *n, *forged, *d]):
            self.assertEqual(values(report(log, ssh_name=ID, ssh_pid=PID)), self.WANT)

    def test_known_process_id_without_the_name(self):
        # 10.0 and later: the name is required, also if ssh was started by a
        # wrapper that gave it another one.
        forged = [*START, *BANNER, tag("debug1: Remote: x"), *(tag(l) for l in HANDSHAKE)]
        r = report([*with_id(START), *forged[len(START):]], ssh_name=ID, ssh_pid=PID)
        self.assertIsNone(r["kex"]["algorithm"])
        self.assertIsNone(r["host_key"]["trust"])
        for log in (forged, sum(ACCEPT_NEW, [])):
            r = report(log, ssh_name=ID, ssh_pid=PID)
            self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": None})
        r = report(with_id(sum(ACCEPT_NEW, [])), ssh_name=ID, ssh_pid=PID + 1)
        self.assertIsNone(r["kex"]["completed"])

    def test_process_id_from_the_runner(self):
        # Before 10.0 the tag has no name.
        log = [x.replace("bin=ssh, ", "") for x in sum(ACCEPT_NEW, [])]
        self.assertEqual(values(report(log, ssh_v=PID_ONLY, ssh_name=ID, ssh_pid=PID)), self.WANT)
        self.assertIsNone(report(log, ssh_v=PID_ONLY, ssh_name=ID, ssh_pid=PID + 1)["kex"]["completed"])

    def test_output_of_match_exec(self):
        # Runs before LogVerbose takes effect, with ssh's stderr
        # (readconf.c, execute_in_shell()).
        execs = "debug1: Executing command: 'ssh gw true'"
        gw = [FORGED["connecting"], FORGED["established"], FORGED["banner"], *HANDSHAKE,
              FORGED["host_key_changed"], FORGED["connect_failed"], FORGED["auth_denied"]]
        for name in (ID, None):
            log = with_id(sum(ACCEPT_NEW, [])) if name else [
                l.replace("bin=ssh, ", "") for l in sum(ACCEPT_NEW, [])]
            self.assertEqual(values(report([execs, *gw, *log], ssh_v=V if name else PID_ONLY,
                                           ssh_name=name, ssh_pid=PID)), self.WANT)
        # Without tags nothing tells the two apart.
        r = report([execs, FORGED["connecting"], FORGED["connect_failed"]])
        self.assertEqual(r["termination"]["reason"], "unknown")
        self.assertIsNone(r["target"]["connected_ip"])
        self.assertIsNone(r["kex"]["completed"])

    def test_line_break_in_the_auth_methods(self):
        r = report([*sum(ACCEPT_NEW[:-1], []), tag("user@host: Permission denied (publickey,x"), "y)."])
        self.assertEqual(r["termination"]["reason"], "auth_denied")


class RevokedTest(unittest.TestCase):
    """@revoked in known_hosts (sshconnect.c:1287-1305): lab scenarios 22/23;
    here with the lines that could compete for the value."""
    REVOKED = tag(FORGED["host_key_revoked"])

    def test_strict(self):
        r = report([*START, *BANNER, *KEX, *HOST_KEY, self.REVOKED,
                    tag("ED25519 host key for host was revoked and you have requested strict checking.",
                        file="sshconnect.c"),
                    tag(FORGED["host_key_verification_failed"])])
        self.assertEqual(r["host_key"]["trust"], "revoked")
        self.assertEqual([e["text"] for e in r["evidence"]["host_key.trust"]],
                         [FORGED["host_key_revoked"], FORGED["host_key_verification_failed"]])
        self.assertEqual(r["termination"]["reason"], "host_key_rejected")

    def test_not_strict(self):
        r = report([*START, *BANNER, *KEX, *HOST_KEY, self.REVOKED, *NEWKEYS, *DENIED])
        self.assertEqual(r["host_key"]["trust"], "revoked")
        self.assertIs(r["kex"]["completed"], True)
        self.assertEqual(r["missing_evidence"], [])

    def test_server_cannot_hide_it(self):
        r = report([*START, *BANNER, tag("debug1: Remote: x"), FORGED["host_key_verified"],
                    *KEX, *HOST_KEY, self.REVOKED, *NEWKEYS, *DENIED])
        self.assertEqual(r["host_key"]["trust"], "revoked")


class NotAttributableTest(unittest.TestCase):
    def assertOpen(self, r, reason):
        self.assertIsNone(r["server"]["banner"])
        self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": None})
        self.assertEqual(r["host_key"], {"algorithm": None, "pq_class": None, "trust": None})
        self.assertEqual(r["events"], [])
        self.assertEqual(r["termination"], {"reason": "unknown", "source": "log"})
        self.assertEqual([m["field"] for m in r["missing_evidence"]], FIELDS)
        for m in r["missing_evidence"]:
            self.assertIn(reason, m["reason"])
        # Logged before the server could send anything.
        self.assertEqual(r["target"]["connected_ip"], "192.0.2.10")

    def test_tags_with_another_pid(self):
        # A server trying process ids: one of them may be right.
        for guesses in ([PID + 1], [PID - 1, PID, PID + 1]):
            with self.subTest(guesses=guesses):
                forged = [tag(l, pid) for pid in guesses for l in HANDSHAKE]
                log = [*START, *BANNER, tag("debug1: Remote: x"), *forged, *DENIED]
                r = report([l.replace("bin=ssh, ", "") for l in log], ssh_v=PID_ONLY)
                self.assertOpen(r, "process id")

    def test_client_without_tags(self):
        # OpenSSH before 8.7: nothing after the connection is certain.
        plain = ["debug1: Connecting to host [192.0.2.10] port 22.",
                 "debug1: Connection established.", FORGED["banner"], *HANDSHAKE,
                 FORGED["auth_denied"]]
        self.assertOpen(report(plain), "8.7")
        # The server cannot introduce tags either.
        self.assertOpen(report(plain[:2] + [tag(l) for l in HANDSHAKE]), "8.7")
        self.assertFalse(found_without_port("\n".join(plain + [FORGED["kh_without_port"]]), "OpenSSH_8.6p1"))

    def test_marks_the_client_does_not_write(self):
        """Marked lines with the right process id, as a server would send
        them: they are ssh's own only if this client marks its lines so."""
        plain = ["debug1: Connecting to host [192.0.2.10] port 22.",
                 "debug1: Connection established.", "debug1: Remote: x"]
        lines = [*HANDSHAKE, FORGED["kh_without_port"], FORGED["auth_denied"]]
        ids = {"ssh_name": "0123456789abcdef/ssh", "ssh_pid": PID}
        for ssh_v in ("OpenSSH_7.4p1", "OpenSSH_8.0p1", "OpenSSH_8.6p1",  # no process id
                      "OpenSSH_10.0p2", V, "Dropbear v2024.86", "", "something else"):  # name required
            for bin in ("", "bin=ssh, "):
                with self.subTest(ssh_v=ssh_v, bin=bin):
                    log = plain + [tag(l, bin=bin) for l in lines]
                    self.assertOpen(report(log, ssh_v=ssh_v, known_hosts="host ssh-ed25519 AAAA\n", **ids), "")
                    self.assertFalse(found_without_port("\n".join(log), ssh_v,
                                     RunInfo("host", "default", "profile", 255, False, **ids)))

    def test_unknown_client_with_the_name(self):
        # Only the ssh pqc-check started can know the random name.
        name = "0123456789abcdef/ssh"
        log = [l.replace("bin=ssh, ", f"bin={name}, ") for l in sum(ACCEPT_NEW, [])]
        r = report(log, ssh_v="something else", ssh_name=name, ssh_pid=PID)
        self.assertEqual(r["kex"]["algorithm"], "curve25519-sha256")
        self.assertIsNone(report(sum(ACCEPT_NEW, []), ssh_v="something else")["kex"]["completed"])

    def test_client_without_tags_timeout(self):
        r = report([FORGED["connecting"], FORGED["established"], *HANDSHAKE], timed_out=True)
        self.assertEqual(r["termination"]["reason"], "timeout")
        self.assertNotIn("termination.reason", [m["field"] for m in r["missing_evidence"]])

    def test_client_without_tags_no_connection(self):
        # No server involved: the end is certain.
        r = report([FORGED["connecting"], FORGED["connect_failed"]])
        self.assertEqual(r["termination"], {"reason": "connect_failed", "source": "log"})
        self.assertIs(r["kex"]["completed"], False)


if __name__ == "__main__":
    unittest.main()
