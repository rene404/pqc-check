"""Runs one measurement with the user's real OpenSSH client.

`ssh -G` and `ssh -vv` get identical arguments: fixed measurement options
first (for each option the first obtained value wins, ssh_config(5)), then
the profile options, then the destination. The user's files are never
written: known_hosts is copied into a fresh temporary file per run.
"""
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .parser import RunInfo, connected_address, parse_ssh_g

TMP_KNOWN_HOSTS = "<tmp-known-hosts>"

NOTE = ("A new connection is measured with the given client profile; existing "
        "SSH connections are not reused. User authentication is not evaluated; "
        "no keys or passwords are offered.")


def measurement_options(known_hosts: str, connect_timeout: int, mode: str) -> List[str]:
    opts = [
        "-N", "-T", "-n",
        "-o", "ForkAfterAuthentication=no",  # never leave a session in the background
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
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", f"UserKnownHostsFile={known_hosts}",
    ]
    if mode == "observe":
        opts += [
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "KnownHostsCommand=none",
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


def _ssh_g(ssh, args, timeout):
    """`ssh -G` also runs `Match exec` commands from the configuration, so it
    gets a time limit too."""
    try:
        g = _run([ssh, "-G", *args], timeout=timeout)
    except subprocess.TimeoutExpired:
        raise MeasurementError(f"ssh -G did not finish within {timeout}s "
                               "(a Match exec command in the configuration?)") from None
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

    # Profile alone: which known_hosts files would it use? -N and
    # ForkAfterAuthentication=no only keep ssh -G from rejecting a profile with
    # ForkAfterAuthentication=yes; they do not change the known_hosts settings.
    pre = _ssh_g(ssh, ["-N", "-o", "ForkAfterAuthentication=no", *profile_args, target], timeout)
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

        args = [*measurement_options(str(kh), connect_timeout, mode), *profile_args, target]
        shown = [a.replace(str(kh), TMP_KNOWN_HOSTS) for a in args]
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        ssh_v = _run([ssh, "-V"])
        g = _ssh_g(ssh, args, timeout)
        ssh_g = g.stdout.replace(str(kh), TMP_KNOWN_HOSTS)
        ssh_g_stderr = g.stderr.replace(str(kh), TMP_KNOWN_HOSTS)
        cfg = parse_ssh_g(ssh_g)
        proxy = "proxyjump" in cfg or "proxycommand" in cfg

        log, exit_code, timed_out = "", None, False
        if not proxy:
            try:
                r = _run([ssh, "-vv", *args], timeout=timeout)
                log, exit_code = r.stderr, r.returncode
            except subprocess.TimeoutExpired as e:
                err = e.stderr or ""
                log = err.decode(errors="replace") if isinstance(err, bytes) else err
                timed_out = True
        log = log.replace(str(kh), TMP_KNOWN_HOSTS)
        after = kh.read_text()

    global_text, _ = _read(global_files) if mode == "profile" else ("", [])
    return Measurement(
        timestamp=timestamp,
        args=shown,
        # Host as ssh resolved it from the destination (also ssh:// URIs, aliases).
        run=RunInfo(target=cfg.get("hostname") or target, profile=profile_name, mode=mode,
                    resolved_ip=connected_address(log), exit_code=exit_code,
                    timed_out=timed_out),
        ssh_v=(ssh_v.stderr or ssh_v.stdout),
        ssh_g=ssh_g,
        ssh_g_stderr=ssh_g_stderr,
        log=log,
        known_hosts_before=before,
        known_hosts_after=after,
        known_hosts_state_text=before + global_text,
        sources=sources,
        proxy_detected=proxy,
    )
