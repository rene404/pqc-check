"""Command line: pqc-check ssh [options] [user@]host"""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .measure import NOTE, Measurement, MeasurementError, measure
from .known_hosts import entries_for
from .parser import build_report, found_without_port, known_hosts_names

# Version of the JSON report format, independent of the tool version.
# See README "Report format versions".
SCHEMA_VERSION = "1.1.0"


def full_report(m: Measurement, raw_dir) -> dict:
    report = build_report(run=m.run, ssh_v=m.ssh_v, ssh_g=m.ssh_g, log=m.log,
                          known_hosts=m.known_hosts_state_text)
    if m.proxy_detected:
        report["client"]["proxy"] = "proxy_detected"
        report["termination"] = {"reason": "not_measured", "source": "runner",
                                 "detail": "ProxyJump/ProxyCommand configured; proxy chains are not measured in v0.1"}
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "pqc-check", "version": __version__},
        "timestamp": m.timestamp,
        **report,
        "measurement": {"args": m.args, "note": NOTE,
                        "known_hosts_sources": m.sources},
        "raw": {"dir": str(raw_dir) if raw_dir else None},
    }


def save_raw(m: Measurement, report: dict, raw_dir: Path) -> None:
    """Write all raw files or none: on an error the files written so far are
    removed again and the error is raised. known_hosts is reduced to the
    lines for the target; the measurement itself used the full copy."""
    names = known_hosts_names(m.ssh_g, m.run.target, report["target"]["connected_ip"],
                              without_port=found_without_port(m.log, m.ssh_v, m.run))
    files = {
        "args.txt": "\n".join(m.args) + "\n",
        "ssh-V.txt": m.ssh_v,
        "ssh-G.txt": m.ssh_g,
        "ssh-G.stderr": m.ssh_g_stderr,
        # Without the random name ssh was started with (measure._run_ssh()).
        "ssh-vv.log": m.log.replace(m.run.ssh_name, "ssh") if m.run.ssh_name else m.log,
        "known_hosts.before": entries_for(m.known_hosts_before, names),
        "known_hosts.after": entries_for(m.known_hosts_after, names),
        "report.json": json.dumps(report, indent=2) + "\n",
    }
    written = []
    try:
        for name, content in files.items():
            path = raw_dir / name
            written.append(path)
            path.write_text(content)
            path.chmod(0o600)  # the directory is already owner only
    except OSError:
        for path in written:
            try:
                path.unlink()
            except OSError:
                pass
        raise


# kex.completed: null when the log cannot say (lines of a proxy's ssh).
_COMPLETED = {True: "completed", False: "not completed", None: "completion unknown"}


# client.forgeable_by in words. No value means "protected": see README, "Limits".
_FORGEABLE_BY = {
    "local_processes": "local processes (README, Limits)",
    "server_or_local_processes": "WARNING: a server that guesses ssh's process id (easy in containers), "
                                 "and local processes; use OpenSSH 10.0 or later (README, Limits)",
    "not_attributable": "connection values not reported: OpenSSH before 8.7 does not mark its log lines",
    "unknown": "WARNING: unknown; do not rely on this report against a server you do not trust",
    None: "–",
}


def _v(value):
    return "–" if value is None else str(value)


def _printable(text):
    """Escapes control characters: ssh leaves some in text from the server."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def render_table(r: dict) -> str:
    t, c, k, h = r["target"], r["client"], r["kex"], r["host_key"]
    kh = c["known_hosts_state"]
    term = r["termination"]
    rows = [
        ("Target", f"{t['host']}:{t['port']}" + (f" ({t['connected_ip']})" if t["connected_ip"] else "")),
        ("Client", f"{_v(c['version'])}, profile {c['profile']}, mode {c['mode']}"),
        ("Forgeable by", _FORGEABLE_BY[c["forgeable_by"]]),
        ("Server", _v(r["server"]["banner"])),
        ("Key exchange", f"{_v(k['algorithm'])}  [{_v(k['pq_class'])}]  "
                         f"{_COMPLETED[k['completed']]}"),
        ("Host key", f"{_v(h['algorithm'])}  [{_v(h['pq_class'])}]  trust: {_v(h['trust'])}"),
        ("Known hosts", ", ".join(kh["types"]) if kh["entry_present"] else "no entry for target"),
        ("StrictHostKey", _v(c["strict_host_key_checking"])),
        ("Proxy", c["proxy"]),
        ("User auth", "not evaluated"),
        ("Events", ", ".join(r["events"]) or "–"),
        ("Ended", f"{term['reason']} (source: {term['source']})"),
    ]
    width = max(len(a) for a, _ in rows)
    out = [f"pqc-check ssh  {r['timestamp']}", ""]
    out += [f"{a.ljust(width)}  {_printable(b)}" for a, b in rows]
    evidence = sorted({(e["line"], e["text"]) for lines in r["evidence"].values() for e in lines})
    if evidence:
        out += ["", "Evidence (ssh -vv log line)"]
        out += [f"  {n:>5}  {_printable(text)}" for n, text in evidence]
    if r["missing_evidence"]:
        out += ["", "Not observed"]
        out += [f"  {m['field']}: {m['reason']}" for m in r["missing_evidence"]]
    if r["raw"]["dir"]:
        out += ["", f"Raw data: {r['raw']['dir']}"]
    out += ["", r["measurement"]["note"]]
    return "\n".join(out) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-check",
                                description="Show which cryptography a new SSH connection actually negotiates.")
    p.add_argument("--version", action="version", version=f"pqc-check {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("ssh", help="measure one SSH connection")
    s.add_argument("destination", help="[user@]host, as given to ssh")
    s.add_argument("-F", dest="config", help="ssh config file of the client profile")
    s.add_argument("-o", dest="options", action="append", default=[], metavar="OPTION",
                   help="ssh option of the client profile (repeatable)")
    s.add_argument("-p", dest="port", help="port")
    s.add_argument("--profile", default="default", help="label for the client profile in the report")
    s.add_argument("--mode", choices=("profile", "observe"), default="profile",
                   help="profile: trust as configured (default); observe: all trust sources isolated")
    s.add_argument("--timeout", type=int, default=15, help="seconds before the measurement is stopped")
    s.add_argument("--connect-timeout", type=int, default=5, help="ssh ConnectTimeout")
    s.add_argument("--ssh", default="ssh", help="ssh binary to measure (default: ssh in PATH)")
    s.add_argument("--json", action="store_true", help="print the JSON report")
    s.add_argument("--raw-dir", type=Path, help="new directory for raw data and report.json (owner-only; contains host names, user name and paths: review before sharing)")
    return p


def _create_raw_dir(raw_dir: Path) -> list:
    """Create raw_dir (and missing parents); return the created directories,
    deepest first, so they can be removed again."""
    created, p = [], raw_dir
    while not p.exists() and p != p.parent:
        created.append(p)
        p = p.parent
    try:
        # Raw data names hosts, users and paths: owner only. mode= is
        # reduced by the umask, chmod sets it exactly (no effect on Windows).
        raw_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        raw_dir.chmod(0o700)
    except OSError:
        _remove_created(created[1:])  # parents made before the failure
        raise
    return created


def _remove_created(created: list) -> None:
    """Remove directories this run created, deepest first, if they are empty."""
    for d in created:
        try:
            d.rmdir()  # only succeeds if empty
        except OSError:
            return


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    profile_args = []
    if args.config:
        profile_args += ["-F", args.config]
    for opt in args.options:
        profile_args += ["-o", opt]
    if args.port:
        profile_args += ["-p", args.port]
    created = []
    if args.raw_dir:
        # Created before measuring, so a bad path fails early and no result is lost.
        try:
            created = _create_raw_dir(args.raw_dir)
        except FileExistsError:
            print(f"pqc-check: raw dir exists, not overwriting: {args.raw_dir}", file=sys.stderr)
            return 2
        except OSError as e:
            print(f"pqc-check: cannot create raw dir {args.raw_dir}: {e}", file=sys.stderr)
            return 2
    try:
        m = measure(args.destination, profile_args, args.profile, args.mode,
                    args.timeout, args.connect_timeout, args.ssh)
    except MeasurementError as e:
        print(f"pqc-check: {e}", file=sys.stderr)
        _remove_created(created)
        return 1
    except BaseException:
        _remove_created(created)
        raise
    report = full_report(m, args.raw_dir)
    rc = 0
    if args.raw_dir:
        try:
            save_raw(m, report, args.raw_dir)
        except OSError as e:
            print(f"pqc-check: writing raw data failed: {e}", file=sys.stderr)
            _remove_created(created)
            report["raw"] = {"dir": None, "error": f"writing raw data failed: {e}"}
            rc = 1
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if args.json else render_table(report))
    return rc


if __name__ == "__main__":
    sys.exit(main())
