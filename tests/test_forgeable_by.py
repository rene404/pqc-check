"""client.forgeable_by: who could still forge the report (README, Limits)."""
import unittest

from pqc_check import cli
from pqc_check.parser import RunInfo, build_report
from tests.logtags import PID, tag

NAME = "0123456789abcdef/ssh"
NAMED = f"bin={NAME}, "
LINES = ["debug1: Connecting to host [192.0.2.10] port 22.",
         "debug1: Connection established.",
         "debug1: Local version string SSH-2.0-OpenSSH_10.6",
         "debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6",
         "debug1: kex: algorithm: curve25519-sha256"]


def report(ssh_v, bin=NAMED, name=NAME, pid=PID, log=None, extra=()):
    run = RunInfo(target="host", profile="default", mode="profile", exit_code=255,
                  timed_out=False, ssh_name=name, ssh_pid=pid)
    if log is None:
        log = "\n".join([*(l if bin is None else tag(l, bin=bin) for l in LINES), *extra]) + "\n"
    return build_report(run, ssh_v, "hostname host\nport 22\n", log, "")


def forgeable_by(*args, **kw):
    return report(*args, **kw)["client"]["forgeable_by"]


class ForgeableByTest(unittest.TestCase):
    def test_name_in_the_log(self):
        for v in ("OpenSSH_10.0p2, OpenSSL 3.5.0", "OpenSSH_10.6p2", "OpenSSH_11.0p1",
                  "OpenSSH_for_Windows_10.0p2, LibreSSL 4.0"):
            with self.subTest(v):
                self.assertEqual(forgeable_by(v), "local_processes")

    def test_process_id_only(self):
        for v in ("OpenSSH_8.7p1", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.18, OpenSSL 3.0.2", "OpenSSH_9.9p2"):
            with self.subTest(v):
                self.assertEqual(forgeable_by(v, bin=""), "server_or_local_processes")

    def test_before_the_marks(self):
        for v in ("OpenSSH_8.6p1", "OpenSSH_8.4p1", "OpenSSH_7.4p1"):
            with self.subTest(v):
                r = report(v, bin=None)
                self.assertEqual(r["client"]["forgeable_by"], "not_attributable")
                self.assertIsNone(r["kex"]["algorithm"])

    def test_not_openssh(self):
        for v in ("", "Dropbear v2024.86", "Sun_SSH_2.4", "OpenSSH_x"):
            with self.subTest(v):
                self.assertEqual(forgeable_by(v), "unknown")

    def test_new_version_is_not_enough(self):
        """10.0 or later, but the log does not show the random name."""
        v = "OpenSSH_10.6p2"
        self.assertEqual(forgeable_by(v, bin=""), "unknown")
        self.assertEqual(forgeable_by(v, bin="bin=ssh, "), "unknown")  # a wrapper
        self.assertEqual(forgeable_by(v, bin=None), "unknown")
        self.assertEqual(forgeable_by(v, log=""), "unknown")
        self.assertEqual(forgeable_by(v, pid=PID + 1), "unknown")

    def test_own_lines_not_found(self):
        """8.7 to 9.9: a wrapper without exec, or an empty log."""
        v = "OpenSSH_9.9p2"
        self.assertEqual(forgeable_by(v, bin="", pid=PID + 1), "unknown")
        self.assertEqual(forgeable_by(v, log=""), "unknown")

    def test_forged_marks_before_8_7(self):
        """The right process id does not make the report say more."""
        plain = "\n".join(LINES[:3]) + "\n"
        for bin in ("", "bin=ssh, "):
            r = report("OpenSSH_8.6p1", log=plain + "\n".join(tag(l, bin=bin) for l in LINES) + "\n")
            self.assertEqual(r["client"]["forgeable_by"], "not_attributable")
            self.assertIsNone(r["kex"]["algorithm"])

    def test_recorded_log(self):
        ids = {"name": None, "pid": None}
        self.assertEqual(forgeable_by("OpenSSH_10.6p2", bin="bin=ssh, ", **ids), "local_processes")
        self.assertEqual(forgeable_by("OpenSSH_10.6p2", bin=None, **ids), "unknown")

    def test_server_cannot_change_it(self):
        forged = [tag(LINES[-1], pid=p, bin=b) for p in (PID, PID + 1)
                  for b in ("", "bin=ssh, ", "bin=x/ssh, ")]
        self.assertEqual(forgeable_by("OpenSSH_10.6p2", extra=forged), "local_processes")
        self.assertEqual(forgeable_by("OpenSSH_9.9p2", bin="", extra=forged), "server_or_local_processes")

    def test_no_connection_tried(self):
        self.assertIsNone(forgeable_by("OpenSSH_10.6p2", name=None, pid=None, log=""))

    def test_table(self):
        """Every value has a text; only the server cases warn, and no text
        calls the report safe."""
        for value, text in cli._FORGEABLE_BY.items():
            with self.subTest(value):
                self.assertEqual("WARNING" in text, value in ("server_or_local_processes", "unknown"))
                self.assertNotRegex(text.lower(), r"\b(protected|safe|secure)\b")
        for value in ("local_processes", "server_or_local_processes"):
            self.assertIn("local processes", cli._FORGEABLE_BY[value])
        r = {"schema_version": "", "timestamp": "", "raw": {"dir": None}, "measurement": {"note": ""},
             **report("OpenSSH_9.9p2", bin="")}
        self.assertRegex(cli.render_table(r), r"\nForgeable by +WARNING: a server that guesses")


if __name__ == "__main__":
    unittest.main()
