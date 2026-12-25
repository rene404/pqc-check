"""Runs one measurement with the user's real OpenSSH client.

`ssh -G` and `ssh -vv` get identical arguments: fixed measurement options
first (for each option the first obtained value wins, ssh_config(5)), then
the profile options, then the destination. The user's files are never
written: known_hosts is copied into a fresh temporary file per run.
"""
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .parser import RunInfo, parse_ssh_g

TMP_KNOWN_HOSTS = "<tmp-known-hosts>"

NOTE = ("A new connection is measured with the given client profile; existing "
        "SSH connections are not reused. User authentication is not evaluated; "
        "no keys or passwords are offered.")


# Options newer OpenSSH versions added (release notes). An older client does
# not know them and rejects them, but it also cannot be configured to do what
# they turn off, so leaving them out there is safe.
FORK_OPTION_SINCE = (8, 7)              # ForkAfterAuthentication
KNOWN_HOSTS_COMMAND_SINCE = (8, 5)      # KnownHostsCommand

# LogVerbose exists since 8.5, but only since 8.7 does it mark each message
# with the process id (log.c), which is what the parser needs to tell ssh's
# own lines from text the server sent. Without it the parser reports the
# connection values as null.
LOG_TAG_SINCE = (8, 7)


def openssh_version(ssh_v: str) -> Optional[tuple]:
    """(major, minor) from `ssh -V`, None if it is not OpenSSH."""
    # Win32-OpenSSH prints "OpenSSH_for_Windows_8.1p1, LibreSSL ...".
    m = re.search(r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)", ssh_v)
    return (int(m[1]), int(m[2])) if m else None


def _supports(version, since) -> bool:
    return version is None or version >= since  # unknown: keep the option, fail visibly


def no_fork_options(version=None) -> List[str]:
    return ["-o", "ForkAfterAuthentication=no"] if _supports(version, FORK_OPTION_SINCE) else []


def measurement_options(known_hosts: str, connect_timeout: int, mode: str,
                        version: Optional[tuple] = None) -> List[str]:
    opts = [
        "-N", "-T", "-n",
        *no_fork_options(version),  # never leave a session in the background
        "-o", "ControlPath=none",
        "-o", "ClearAllForwardings=yes",
        "-o", "BatchMode=yes",
        "-o", "PreferredAuthentications=none",
        "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no",
        "-o", "HostbasedAuthentication=no",
        "-o", "IdentityAgent=none",
        "-o", "PermitLocalCommand=no",
        "-o", "UpdateHostKeys=no",
        *(["-o", "LogVerbose=*"] if _supports(version, LOG_TAG_SINCE) else []),
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", f"UserKnownHostsFile={known_hosts}",
    ]
    if mode == "observe":
        opts += [
            "-o", "GlobalKnownHostsFile=/dev/null",
            *(["-o", "KnownHostsCommand=none"]
              if _supports(version, KNOWN_HOSTS_COMMAND_SINCE) else []),
            "-o", "VerifyHostKeyDNS=no",
            "-o", "StrictHostKeyChecking=accept-new",
        ]
    elif mode != "profile":
        raise ValueError(f"unknown mode: {mode}")
    return opts


@dataclass
class Measurement:
    timestamp: str
    args: List[str]                 # with the temp path replaced by TMP_KNOWN_HOSTS
    run: RunInfo
    ssh_v: str
    ssh_g: str
    ssh_g_stderr: str
    log: str
    known_hosts_before: str         # temp copy used for the run
    known_hosts_after: str
    known_hosts_state_text: str     # temp copy + global files (read only)
    sources: List[str] = field(default_factory=list)
    proxy_detected: bool = False


class MeasurementError(Exception):
    pass


def _run(cmd, timeout=None):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, errors="replace", timeout=timeout)


def _run_ssh(ssh, args, log_file, timeout):
    """`ssh -vv`: (argv[0], process id, exit code or None on timeout).

    argv[0] is random: ssh writes it into the mark of its log lines (since
    10.0), so text the server sends cannot carry that mark. With a `/` and not
    an executable, a ProxyJump falls back to plain `ssh` (ssh.c:1297)."""
    name = f"{secrets.token_hex(8)}/ssh"
    # To a file, not a pipe: a process a ProxyCommand leaves behind would keep
    # a pipe open after ssh has ended. Own session: such processes are stopped
    # with ssh.
    with open(log_file, "wb") as err:
        p = subprocess.Popen([name, "-vv", *args], executable=shutil.which(ssh),
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err,
                             start_new_session=True)
        try:
            return name, p.pid, p.wait(timeout)
        except subprocess.TimeoutExpired:
            return name, p.pid, None
        finally:
            if hasattr(os, "killpg"):
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass  # nothing left
            if p.poll() is None:
                p.kill()
                p.wait()


class Deadline:
    """One time limit for the whole run (`--timeout`)."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self.end - time.monotonic()
        if left <= 0:
            raise MeasurementError(f"time limit of {self.seconds}s reached before the "
                                   "connection was measured (a slow Match exec command?)")
        return left


def destination_host(destination: str) -> str:
    """Host part of the destination as the user gave it: [user@]host or
    ssh://[user@]host[:port] (ssh(1))."""
    if destination.startswith("ssh://"):
        rest = destination[len("ssh://"):].rsplit("@", 1)[-1]
        if rest.startswith("["):
            return rest[1:rest.index("]")] if "]" in rest else rest
        return rest.split(":", 1)[0]
    return destination.rsplit("@", 1)[-1]


def _ssh_g(ssh, args, deadline):
    """`ssh -G` also runs `Match exec` commands from the configuration, so it
    counts against the time limit too."""
    try:
        g = _run([ssh, "-G", *args], timeout=deadline.remaining())
    except subprocess.TimeoutExpired:
        raise MeasurementError(f"ssh -G did not finish within the time limit of "
                               f"{deadline.seconds}s (a Match exec command?)") from None
    if g.returncode != 0:
        raise MeasurementError(f"ssh -G failed: {g.stderr.strip()}")
    return g


def _read(paths):
    """Concatenate existing files. `none` (ssh_config) and /dev/null mean no file."""
    text, used = "", []
    for p in paths:
        path = Path(p)
        if p in ("none", "/dev/null") or not path.is_file():
            continue
        text += path.read_text(errors="replace")
        if not text.endswith("\n"):
            text += "\n"
        used.append(str(path))
    return text, used


def measure(target: str, profile_args: List[str], profile_name: str, mode: str = "profile",
            timeout: int = 15, connect_timeout: int = 5, ssh: str = "ssh") -> Measurement:
    if shutil.which(ssh) is None:
        raise MeasurementError(f"ssh client not found: {ssh}")
    deadline = Deadline(timeout)
    try:
        ssh_v = _run([ssh, "-V"], timeout=deadline.remaining())
    except subprocess.TimeoutExpired:
        raise MeasurementError(f"ssh -V did not finish within {timeout}s") from None
    ssh_v_text = ssh_v.stderr or ssh_v.stdout
    version = openssh_version(ssh_v_text)

    # Profile alone: which known_hosts files would it use? -N and
    # ForkAfterAuthentication=no only keep ssh -G from rejecting a profile with
    # ForkAfterAuthentication=yes; they do not change the known_hosts settings.
    pre = _ssh_g(ssh, ["-N", *no_fork_options(version), *profile_args, target], deadline)
    profile_cfg = parse_ssh_g(pre.stdout)
    user_files = profile_cfg.get("userknownhostsfile", "").split()
    global_files = profile_cfg.get("globalknownhostsfile", "").split()

    with tempfile.TemporaryDirectory(prefix="pqc-check-") as tmp:
        kh = Path(tmp) / "known_hosts"
        sources = []
        if mode == "profile":
            text, sources = _read(user_files)
            kh.write_text(text)
        else:
            kh.write_text("")
        before = kh.read_text()

        args = [*measurement_options(str(kh), connect_timeout, mode, version),
                *profile_args, target]
        shown = [a.replace(str(kh), TMP_KNOWN_HOSTS) for a in args]
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        g = _ssh_g(ssh, args, deadline)
        ssh_g = g.stdout.replace(str(kh), TMP_KNOWN_HOSTS)
        ssh_g_stderr = g.stderr.replace(str(kh), TMP_KNOWN_HOSTS)
        cfg = parse_ssh_g(ssh_g)
        proxy = "proxyjump" in cfg or "proxycommand" in cfg

        log, exit_code, timed_out, ssh_name, ssh_pid = "", None, False, None, None
        log_file = Path(tmp) / "ssh-vv.log"
        if not proxy:
            # The connection needs at least ConnectTimeout; if ssh -G (Match
            # exec) used up the limit, a timeout would wrongly blame the server.
            left = deadline.remaining()
            if left < connect_timeout + 1:
                raise MeasurementError(
                    f"only {left:.1f}s of the {timeout}s time limit left for the "
                    f"connection after ssh -G (slow Match exec?); raise --timeout")
            ssh_name, ssh_pid, exit_code = _run_ssh(ssh, args, log_file, left)
            timed_out = exit_code is None
            log = log_file.read_text(errors="replace")
        log = log.replace(str(kh), TMP_KNOWN_HOSTS)
        after = kh.read_text()

    global_text, _ = _read(global_files) if mode == "profile" else ("", [])
    return Measurement(
        timestamp=timestamp,
        args=shown,
        # The destination as given (an alias stays an alias); known_hosts
        # lookups use the HostName from ssh -G (parser).
        run=RunInfo(target=destination_host(target), profile=profile_name, mode=mode,
                    exit_code=exit_code,
                    timed_out=timed_out, ssh_name=ssh_name, ssh_pid=ssh_pid),
        ssh_v=ssh_v_text,
        ssh_g=ssh_g,
        ssh_g_stderr=ssh_g_stderr,
        log=log,
        known_hosts_before=before,
        known_hosts_after=after,
        known_hosts_state_text=before + global_text,
        sources=sources,
        proxy_detected=proxy,
    )
