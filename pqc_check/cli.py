"""Command line: pqc-check ssh [options] [user@]host"""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .measure import NOTE, Measurement, MeasurementError, measure
from .parser import build_report


def full_report(m: Measurement, raw_dir) -> dict:
    report = build_report(run=m.run, ssh_v=m.ssh_v, ssh_g=m.ssh_g, log=m.log,
                          known_hosts=m.known_hosts_state_text)
    if m.proxy_detected:
        report["client"]["proxy"] = "proxy_detected"
        report["termination"] = {"reason": "not_measured", "source": "runner",
                                 "detail": "ProxyJump/ProxyCommand configured; proxy chains are not measured in v0.1"}
    return {
        "tool": {"name": "pqc-check", "version": __version__},
        "timestamp": m.timestamp,
        **report,
        "measurement": {"args": m.args, "note": NOTE,
                        "known_hosts_sources": m.sources},
        "raw": {"dir": str(raw_dir) if raw_dir else None},
    }


def save_raw(m: Measurement, report: dict, raw_dir: Path) -> None:
    (raw_dir / "args.txt").write_text("\n".join(m.args) + "\n")
    (raw_dir / "ssh-V.txt").write_text(m.ssh_v)
    (raw_dir / "ssh-G.txt").write_text(m.ssh_g)
    (raw_dir / "ssh-G.stderr").write_text(m.ssh_g_stderr)
    (raw_dir / "ssh-vv.log").write_text(m.log)
    (raw_dir / "known_hosts.before").write_text(m.known_hosts_before)
    (raw_dir / "known_hosts.after").write_text(m.known_hosts_after)
    (raw_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")


def _v(value):
    return "–" if value is None else str(value)


def render_table(r: dict) -> str:
    t, c, k, h = r["target"], r["client"], r["kex"], r["host_key"]
    kh = c["known_hosts_state"]
    term = r["termination"]
    rows = [
        ("Target", f"{t['host']}:{t['port']}" + (f" ({t['resolved_ip']})" if t["resolved_ip"] else "")),
        ("Client", f"{_v(c['version'])}, profile {c['profile']}, mode {c['mode']}"),
        ("Server", _v(r["server"]["banner"])),
        ("Key exchange", f"{_v(k['algorithm'])}  [{_v(k['pq_class'])}]  "
                         f"{'completed' if k['completed'] else 'not completed'}"),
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
    out += [f"{a.ljust(width)}  {b}" for a, b in rows]
    evidence = sorted({(e["line"], e["text"]) for lines in r["evidence"].values() for e in lines})
    if evidence:
        out += ["", "Evidence (ssh -vv log line)"]
        out += [f"  {n:>5}  {text}" for n, text in evidence]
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
    s.add_argument("--raw-dir", type=Path, help="new directory for raw data and report.json")
    return p


def _remove_if_empty(raw_dir) -> None:
    """A raw dir created for a run that produced nothing is removed again."""
    if raw_dir:
        try:
            raw_dir.rmdir()  # only succeeds if empty
        except OSError:
            pass


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    profile_args = []
    if args.config:
        profile_args += ["-F", args.config]
    for opt in args.options:
        profile_args += ["-o", opt]
    if args.port:
        profile_args += ["-p", args.port]
    if args.raw_dir:
        # Created before measuring, so a bad path fails early and no result is lost.
        try:
            args.raw_dir.mkdir(parents=True, exist_ok=False)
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
        _remove_if_empty(args.raw_dir)
        return 1
    except BaseException:
        _remove_if_empty(args.raw_dir)
        raise
    report = full_report(m, args.raw_dir)
    rc = 0
    if args.raw_dir:
        try:
            save_raw(m, report, args.raw_dir)
        except OSError as e:
            print(f"pqc-check: writing raw data failed: {e}", file=sys.stderr)
            report["raw"] = {"dir": None, "error": f"writing raw data failed: {e}"}
            rc = 1
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if args.json else render_table(report))
    return rc


if __name__ == "__main__":
    sys.exit(main())
