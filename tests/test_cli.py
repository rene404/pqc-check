"""CLI and measurement without Docker: a fake `ssh` replays lab raw data."""
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from pqc_check import cli

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "lab" / "runs" / "client-10.6p2" / "01-hybrid-default"
EXPECTED = ROOT / "lab" / "expected" / "client-10.6p2" / "01-hybrid-default.json"

# Replays FIXTURE. Records its arguments, and on -vv appends a line to the
# UserKnownHostsFile it was given (to prove writes only reach the temp copy).
FAKE_SSH = textwrap.dedent(f"""\
    #!{sys.executable}
    import os, re, subprocess, sys, time
    from pathlib import Path
    fx = Path(os.environ["FAKE_FIXTURE"])
    args = sys.argv[1:]
    with open(os.environ["FAKE_ARGLOG"], "a") as f:
        f.write(repr(args) + "\\n")
    if args == ["-V"]:
        time.sleep(float(os.environ.get("FAKE_V_SLEEP", "0")))
        # A script does not get argv[0] and so cannot tag like 10.0 and later.
        sys.stderr.write(os.environ.get("FAKE_V", "OpenSSH_9.9p2")); sys.exit(0)
    if args[0] == "-G":
        time.sleep(float(os.environ.get("FAKE_G_SLEEP", "0")))
        kh = next((a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile=")),
                  os.environ["FAKE_PROFILE_KH"])
        out = (fx / "ssh-G.txt").read_text().replace("<tmp-known-hosts>", kh)
        sys.stdout.write(out + os.environ.get("FAKE_EXTRA_G", "")); sys.exit(0)
    if args[0] == "-vv":
        if "FAKE_BACKGROUND" in os.environ:  # inherits stdout and stderr
            subprocess.Popen(["sleep", os.environ["FAKE_BACKGROUND"]])
        kh = next(a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile="))
        with open(kh, "a") as f:
            f.write("written-by-ssh ssh-ed25519 AAAA\\n")
        log = (fx / "ssh-vv.log").read_text().replace("<tmp-known-hosts>", kh)
        # ssh logs its own process id (a wrapper that does not exec: another one).
        pid = os.environ.get("FAKE_PID", os.getpid())
        # Tag like 8.7 to 9.9: without `bin=`.
        sys.stderr.write(re.sub(r"(bin=ssh, )?pid=[0-9]+", f"pid={{pid}}", log))
        sys.stderr.flush()
        time.sleep(float(os.environ.get("FAKE_SLEEP", "0")))
        sys.exit(255)
    sys.exit(2)
""")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.ssh = d / "ssh"
        self.ssh.write_text(FAKE_SSH)
        self.ssh.chmod(self.ssh.stat().st_mode | stat.S_IXUSR)
        self.user_kh = d / "user_known_hosts"
        self.user_kh.write_text((FIXTURE / "known_hosts.before").read_text())
        self.arglog = d / "args.log"
        self.env = {"FAKE_FIXTURE": str(FIXTURE), "FAKE_ARGLOG": str(self.arglog),
                    "FAKE_PROFILE_KH": str(self.user_kh)}
        os.environ.update(self.env)

    def tearDown(self):
        for k in self.env:
            os.environ.pop(k, None)
        for k in ("FAKE_SLEEP", "FAKE_EXTRA_G", "FAKE_G_SLEEP", "FAKE_V_SLEEP", "FAKE_BACKGROUND", "FAKE_PID", "FAKE_V"):
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def run_cli(self, *extra):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--json", *extra, "lab-hybrid"])
        return rc, (json.loads(out.getvalue()) if rc == 0 else None)

    def calls(self):
        return [eval(l) for l in self.arglog.read_text().splitlines()]

    def test_report_matches_fixture(self):
        rc, r = self.run_cli()
        self.assertEqual(rc, 0)
        want = json.loads(EXPECTED.read_text())
        for key in ("kex", "host_key", "events", "termination", "missing_evidence", "user_auth"):
            self.assertEqual(r[key], want[key], key)
        self.assertEqual(r["client"]["known_hosts_state"], want["client"]["known_hosts_state"])
        self.assertEqual(r["target"]["connected_ip"], want["target"]["connected_ip"])
        self.assertEqual(r["measurement"]["known_hosts_sources"], [str(self.user_kh)])

    def test_schema_version_first(self):
        rc, r = self.run_cli()
        self.assertEqual(rc, 0)
        self.assertEqual(next(iter(r)), "schema_version")
        self.assertEqual(r["schema_version"], "1.1.0")

    def test_forgeable_by(self):
        for ssh_v, want in (("OpenSSH_8.4p1", "not_attributable"),
                            ("OpenSSH_9.9p2", "server_or_local_processes"),
                            ("OpenSSH_10.6p2", "unknown"),  # the fake cannot log the name
                            ("something else", "unknown")):
            with self.subTest(ssh_v):
                os.environ["FAKE_V"] = ssh_v
                rc, r = self.run_cli()
                self.assertEqual((rc, r["client"]["forgeable_by"]), (0, want))

    def test_user_known_hosts_never_written(self):
        before = self.user_kh.read_bytes()
        self.run_cli()
        self.assertEqual(self.user_kh.read_bytes(), before)

    def test_identical_args_measurement_options_first(self):
        self.run_cli("-o", "KexAlgorithms=curve25519-sha256")
        calls = self.calls()
        g = next(c for c in calls if c[0] == "-G" and any(a.startswith("UserKnownHostsFile=") for a in c))
        vv = next(c for c in calls if c[0] == "-vv")
        self.assertEqual(g[1:], vv[1:])
        self.assertLess(vv.index("ControlPath=none"), vv.index("KexAlgorithms=curve25519-sha256"))
        self.assertEqual(vv[-1], "lab-hybrid")

    def test_observe_mode_isolates_trust_sources(self):
        rc, r = self.run_cli("--mode", "observe")
        vv = next(c for c in self.calls() if c[0] == "-vv")
        for opt in ("GlobalKnownHostsFile=/dev/null", "KnownHostsCommand=none",
                    "VerifyHostKeyDNS=no", "StrictHostKeyChecking=accept-new"):
            self.assertIn(opt, vv)
        self.assertEqual(r["measurement"]["known_hosts_sources"], [])

    def test_timeout_keeps_partial_log(self):
        os.environ["FAKE_SLEEP"] = "5"
        rc, r = self.run_cli("--timeout", "3", "--connect-timeout", "1")
        self.assertEqual(r["termination"], {"reason": "timeout", "source": "runner", "ssh_exit": None})
        self.assertEqual(r["kex"]["algorithm"], "mlkem768x25519-sha256")

    def test_background_process_does_not_delay_the_end(self):
        # A ProxyCommand can leave a process that keeps ssh's stderr open
        # (lab scenario 21): ssh ended, so this is no timeout.
        os.environ["FAKE_BACKGROUND"] = "4"
        rc, r = self.run_cli("--timeout", "3", "--connect-timeout", "1")
        self.assertEqual(r["termination"], {"reason": "auth_denied", "source": "log"})

    def test_nothing_left_running(self):
        for sleep in ("0", "5"):  # ssh ends by itself; pqc-check stops it
            with self.subTest(sleep=sleep):
                os.environ["FAKE_BACKGROUND"] = "47.125"
                os.environ["FAKE_SLEEP"] = sleep
                self.run_cli("--timeout", "3", "--connect-timeout", "1")
                time.sleep(0.2)
                ps = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True).stdout \
                    if shutil.which("ps") else ""
                self.assertNotIn("sleep 47.125", ps)

    def test_tags_of_another_process(self):
        os.environ["FAKE_PID"] = "1"
        rc, r = self.run_cli()
        self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": None})
        self.assertIsNone(r["host_key"]["trust"])

    def test_marks_the_client_does_not_write(self):
        """The right process id is no evidence for a client that does not
        mark its lines that way."""
        for ssh_v in ("OpenSSH_8.6p1", "OpenSSH_10.6p2", "something else"):
            with self.subTest(ssh_v):
                os.environ["FAKE_V"] = ssh_v
                rc, r = self.run_cli()
                self.assertEqual(rc, 0)
                self.assertEqual(r["kex"], {"algorithm": None, "pq_class": None, "completed": None})
                self.assertIsNone(r["host_key"]["trust"])

    def test_random_name(self):
        """argv[0] for `ssh -vv`: new for each run, not in report or raw data."""
        import dataclasses
        from pqc_check.measure import _run_ssh, measure
        log = Path(self.tmp.name) / "log"
        names = {_run_ssh("/bin/sh", ["-c", "exit 0"], log, 5)[0] for _ in range(2)}
        self.assertEqual(len(names), 2)
        m = measure("lab-hybrid", [], "default", ssh=str(self.ssh))
        self.assertRegex(m.run.ssh_name, r"^[0-9a-f]{16}/ssh$")
        m = dataclasses.replace(m, log=m.log.replace("(pid=", f"(bin={m.run.ssh_name}, pid="))
        raw = Path(self.tmp.name) / "raw"
        raw.mkdir()
        report = cli.full_report(m, raw)
        self.assertEqual(report["host_key"]["trust"], "verified")
        cli.save_raw(m, report, raw)
        for f in raw.iterdir():
            self.assertNotIn(m.run.ssh_name.split("/")[0], f.read_text(), f.name)
        self.assertIn("(bin=ssh, pid=", (raw / "ssh-vv.log").read_text())

    def test_control_characters_do_not_reach_the_terminal(self):
        rc, r = self.run_cli()
        r["server"]["banner"] = "a\b\x1b[2Jb"
        r["evidence"]["server.banner"][0]["text"] = "c\rd"
        out = cli.render_table(r)
        self.assertEqual([c for c in out if not c.isprintable() and c != "\n"], [])
        self.assertIn("a\\x08\\x1b[2Jb", out)

    def test_proxy_not_measured(self):
        os.environ["FAKE_EXTRA_G"] = "proxyjump jump.example\n"
        rc, r = self.run_cli()
        self.assertEqual(r["client"]["proxy"], "proxy_detected")
        self.assertEqual(r["termination"]["reason"], "not_measured")
        self.assertIsNone(r["client"]["forgeable_by"])
        self.assertFalse(any(c[0] == "-vv" for c in self.calls()))

    def test_proxy_only_in_log(self):
        # Scenario 21: ssh -G shows no proxy, the real run used one.
        os.environ["FAKE_FIXTURE"] = str(ROOT / "lab" / "runs" / "client-10.6p2"
                                         / "21-hybrid-proxy-match-exec")
        rc, r = self.run_cli()
        self.assertEqual(r["client"]["proxy"], "proxy_detected")
        self.assertIsNone(r["target"]["connected_ip"])
        self.assertEqual(r["termination"], {"reason": "auth_denied", "source": "log"})
        self.assertTrue(any(c[0] == "-vv" for c in self.calls()))

    def test_completion_unknown_in_table(self):
        # A ProxyJump in the log: the table must not say "not completed".
        fx = Path(self.tmp.name) / "fixture"
        fx.mkdir()
        for name in ("ssh-V.txt", "ssh-G.txt"):
            (fx / name).write_text((FIXTURE / name).read_text())
        (fx / "ssh-vv.log").write_text(
            "debug1: Setting implicit ProxyCommand from ProxyJump: ssh -vv -W '[%h]:%p' jump\n"
            "debug1: Executing proxy command: exec ssh -vv -W '[%h]:%p' jump\n")
        os.environ["FAKE_FIXTURE"] = str(fx)
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["ssh", "--ssh", str(self.ssh), "lab-hybrid"])
        row = next(l for l in out.getvalue().splitlines() if l.startswith("Key exchange"))
        self.assertIn("completion unknown", row)
        self.assertNotIn("not completed", row)

    def test_raw_dir_written_and_not_overwritten(self):
        raw = Path(self.tmp.name) / "raw"
        rc, _ = self.run_cli("--raw-dir", str(raw))
        self.assertEqual(rc, 0)
        self.assertTrue((raw / "ssh-vv.log").is_file())
        self.assertNotIn(self.tmp.name + "/tmp", (raw / "args.txt").read_text())
        self.assertIn("<tmp-known-hosts>", (raw / "args.txt").read_text())
        rc, _ = self.run_cli("--raw-dir", str(raw))
        self.assertEqual(rc, 2)

    def test_raw_known_hosts_only_target_lines(self):
        raw = Path(self.tmp.name) / "raw"
        rc, r = self.run_cli("--raw-dir", str(raw))
        self.assertEqual(rc, 0)
        before = (raw / "known_hosts.before").read_text().splitlines()
        after = (raw / "known_hosts.after").read_text().splitlines()
        self.assertEqual(len(before), 4)
        self.assertTrue(all(l.startswith("lab-hybrid ") for l in before + after))
        self.assertEqual(before, after)  # the line the fake ssh appended is for another host

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_raw_dir_owner_only(self):
        raw = Path(self.tmp.name) / "a" / "raw"
        old = os.umask(0o022)  # a common umask that would leave files world-readable
        try:
            rc, _ = self.run_cli("--raw-dir", str(raw))
        finally:
            os.umask(old)
        self.assertEqual(rc, 0)
        self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o700)
        files = list(raw.iterdir())
        self.assertTrue(files)
        for f in files:
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, f.name)

    def test_raw_dir_not_creatable_fails_before_measuring(self):
        blocker = Path(self.tmp.name) / "file"
        blocker.write_text("")
        rc, _ = self.run_cli("--raw-dir", str(blocker / "raw"))
        self.assertEqual(rc, 2)
        self.assertFalse(self.arglog.exists(), "ssh must not run")

    def test_fork_after_authentication_disabled_everywhere(self):
        self.run_cli("-o", "ForkAfterAuthentication=yes")
        calls = self.calls()
        for c in calls:
            if c != ["-V"]:
                self.assertIn("ForkAfterAuthentication=no", c)
                self.assertLess(c.index("ForkAfterAuthentication=no"),
                                c.index("ForkAfterAuthentication=yes"))

    def test_known_hosts_none_is_not_a_file(self):
        (Path(self.tmp.name) / "none").write_text("lab-hybrid ssh-ed25519 AAAA\n")
        os.environ["FAKE_PROFILE_KH"] = "none"
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        try:
            rc, r = self.run_cli()
        finally:
            os.chdir(cwd)
        self.assertEqual(r["measurement"]["known_hosts_sources"], [])

    def test_ssh_g_timeout(self):
        os.environ["FAKE_G_SLEEP"] = "5"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--timeout", "1", "lab-hybrid"])
        self.assertEqual(rc, 1)

    def test_failed_run_removes_empty_raw_dir(self):
        os.environ["FAKE_G_SLEEP"] = "5"
        raw = Path(self.tmp.name) / "raw"
        with redirect_stdout(io.StringIO()):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--timeout", "1",
                           "--raw-dir", str(raw), "lab-hybrid"])
        self.assertEqual(rc, 1)
        self.assertFalse(raw.exists())

    def test_one_time_limit_for_the_whole_run(self):
        # Each ssh -G sleeps 0.8 s: alone below the limit, together above it.
        os.environ["FAKE_G_SLEEP"] = "0.8"
        start = __import__("time").monotonic()
        with redirect_stdout(io.StringIO()):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--timeout", "1", "lab-hybrid"])
        self.assertEqual(rc, 1)
        self.assertLess(__import__("time").monotonic() - start, 2.5)

    def test_ssh_v_timeout(self):
        os.environ["FAKE_V_SLEEP"] = "5"
        with redirect_stdout(io.StringIO()):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--timeout", "1", "lab-hybrid"])
        self.assertEqual(rc, 1)

    def test_too_little_time_left_is_not_reported_as_timeout(self):
        # ssh -G uses up the limit: the connection must not run and be blamed.
        os.environ["FAKE_G_SLEEP"] = "0.6"
        with redirect_stdout(io.StringIO()):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--timeout", "3",
                           "--connect-timeout", "2", "lab-hybrid"])
        self.assertEqual(rc, 1)
        self.assertFalse(any(c[0] == "-vv" for c in self.calls()))

    def test_windows_version_string(self):
        from pqc_check.measure import openssh_version
        self.assertEqual(openssh_version("OpenSSH_for_Windows_8.1p1, LibreSSL 3.0.2"), (8, 1))
        self.assertEqual(openssh_version("OpenSSH_10.6p2, OpenSSL 3.5.0"), (10, 6))
        self.assertIsNone(openssh_version("Dropbear v2022.83"))

    def test_failed_run_removes_created_parent_dirs(self):
        os.environ["FAKE_G_SLEEP"] = "5"
        top = Path(self.tmp.name) / "a"
        with redirect_stdout(io.StringIO()):
            rc = cli.main(["ssh", "--ssh", str(self.ssh), "--timeout", "1",
                           "--raw-dir", str(top / "b" / "raw"), "lab-hybrid"])
        self.assertEqual(rc, 1)
        self.assertFalse(top.exists())

    def test_failed_raw_write_removes_partial_files(self):
        from unittest import mock
        top = Path(self.tmp.name) / "a"
        real = Path.write_text

        def failing(path, *a, **kw):
            if path.name == "ssh-G.txt":
                raise OSError("disk full")
            return real(path, *a, **kw)

        with mock.patch.object(Path, "write_text", failing):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(["ssh", "--ssh", str(self.ssh), "--json",
                               "--raw-dir", str(top / "raw"), "lab-hybrid"])
        self.assertEqual(rc, 1)
        self.assertFalse(top.exists())
        self.assertEqual(json.loads(out.getvalue())["raw"]["dir"], None)

    def test_log_tags_requested_before_the_profile(self):
        # The first value wins (readconf.c): a profile cannot turn them off.
        self.run_cli("-o", "LogVerbose=none")
        vv = next(c for c in self.calls() if c[0] == "-vv")
        self.assertLess(vv.index("LogVerbose=*"), vv.index("LogVerbose=none"))

    def test_log_tags_only_with_process_id(self):
        # 8.5/8.6 know LogVerbose but do not log the process id.
        from pqc_check.measure import measurement_options
        for version, wanted in (((8, 4), False), ((8, 6), False), ((8, 7), True), (None, True)):
            with self.subTest(version=version):
                self.assertEqual("LogVerbose=*" in measurement_options("kh", 5, "profile", version),
                                 wanted)

    def test_old_client_gets_no_unknown_options(self):
        old = Path(self.tmp.name) / "fx-old"
        old.mkdir()
        for f in FIXTURE.iterdir():
            (old / f.name).write_text(f.read_text())
        os.environ["FAKE_V"] = "OpenSSH_8.4p1, without OpenSSL\n"
        os.environ["FAKE_FIXTURE"] = str(old)
        self.run_cli("--mode", "observe")
        for c in self.calls():
            self.assertNotIn("ForkAfterAuthentication=no", c)
            self.assertNotIn("KnownHostsCommand=none", c)
            self.assertNotIn("LogVerbose=*", c)

    def test_destination_host_as_given(self):
        from pqc_check.measure import destination_host
        self.assertEqual(destination_host("bob@prod"), "prod")
        self.assertEqual(destination_host("ssh://bob@example-host:2222"), "example-host")
        self.assertEqual(destination_host("ssh://[::1]:2222"), "::1")
        self.assertEqual(destination_host("example-host"), "example-host")


if __name__ == "__main__":
    unittest.main()
