#!/usr/bin/env python3
"""End-to-end check: runs the pqc-check CLI inside the lab client container
for every scenario and compares the core report fields with the approved
expectations in lab/expected/. Evidence line numbers are not compared (a new
run produces a new log); the fixture test covers them.

Usage (host): CLIENT_VERSION=9.9p2 lab/scripts/cli-e2e.py [scenario-prefix ...]
"""
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent
VERSION = os.environ.get("CLIENT_VERSION", "10.6p2")
CORE = [("target", "host"), ("target", "port"), ("client", "version"),
        ("client", "forgeable_by"), ("client", "profile"),
        ("client", "mode"), ("client", "effective_kexalgorithms"),
        ("client", "strict_host_key_checking"), ("client", "known_hosts_state"),
        ("client", "proxy"), ("server", "banner"), ("kex",), ("host_key",), ("user_auth",),
        ("events",), ("termination", "reason"), ("termination", "source")]


def dc(*args, check=True, capture=True):
    env = {**os.environ, "CLIENT_VERSION": VERSION}
    return subprocess.run(["docker", "compose", *args], cwd=LAB, env=env, check=check,
                          capture_output=capture, text=True)


def service_ip(service):
    """Address of a lab service from Docker: the live reference for
    target.connected_ip (the recorded fixtures may have other addresses)."""
    cid = dc("ps", "-q", service).stdout.strip()
    return subprocess.run(["docker", "inspect", "-f",
                           "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid],
                          check=True, capture_output=True, text=True).stdout.strip()


def get(d, path):
    for p in path:
        d = d[p]
    return d


def main():
    # Same client build settings as run-all.sh (scripts/client-env.sh).
    env = subprocess.run(["bash", "-c", "source scripts/client-env.sh && env -0"], cwd=LAB,
                         env={**os.environ, "CLIENT_VERSION": VERSION}, check=True,
                         capture_output=True, text=True).stdout
    for k, _, v in (e.partition("=") for e in env.split("\0") if e):
        if k.startswith("CLIENT_"):
            os.environ[k] = v
    dc("up", "-d", "--build")
    dc("exec", "-T", "client", "rm", "-rf", "/opt/pqc_check")
    dc("cp", str(ROOT / "pqc_check"), "client:/opt/pqc_check")
    failures = 0
    for env_file in sorted((LAB / "scenarios").glob("*.env")):
        sid = env_file.stem
        if len(sys.argv) > 1 and not any(sid.startswith(a) for a in sys.argv[1:]):
            continue
        sc = {"TIMEOUT": "15", "SETUP": ""}
        for tok in shlex.split(env_file.read_text(), comments=True):
            k, _, v = tok.partition("=")
            sc[k] = v
        if sc.get("CLIENTS") and VERSION not in sc["CLIENTS"].split():
            continue
        cm = ["exec", "-T", "client", "ssh", "-F", "/lab/profiles/controlmaster/ssh_config"]
        if sc["SETUP"] == "controlmaster":
            dc(*cm, "-o", "BatchMode=yes", "-f", "-N", "lab-hybrid")
        r = dc("exec", "-T", "-e", "PYTHONPATH=/opt", "client", "python3", "-m", "pqc_check", "ssh",
               "-F", f"/lab/profiles/{sc['PROFILE']}/ssh_config", "--profile", sc["PROFILE"],
               "--mode", sc["MODE"], "--timeout", sc["TIMEOUT"], "--json", sc["TARGET"], check=False)
        if sc["SETUP"] == "controlmaster":
            dc(*cm, "-O", "exit", "lab-hybrid", check=False)
        if r.returncode != 0:
            print(f"FAIL {sid}: exit {r.returncode}: {r.stderr.strip()}")
            failures += 1
            continue
        got = json.loads(r.stdout)
        want = json.loads((LAB / "expected" / f"client-{VERSION}" / f"{sid}.json").read_text())
        diffs = [".".join(p) for p in CORE if get(got, p) != get(want, p)]
        # Connected address: none where the fixture has none, else the
        # address of the server the scenario connects to (last of
        # EXPECT_ADDRESSES, else the target).
        server = (sc.get("EXPECT_ADDRESSES") or sc["TARGET"]).split()[-1]
        ip_want = service_ip(server) if want["target"]["connected_ip"] else None
        if got["target"]["connected_ip"] != ip_want:
            diffs.append("target.connected_ip")
        fields_got = {f: [e["text"] for e in v] for f, v in got["evidence"].items()}
        fields_want = {f: [e["text"] for e in v] for f, v in want["evidence"].items()}
        if sorted(fields_got) != sorted(fields_want):
            diffs.append("evidence fields")
        if diffs:
            failures += 1
            print(f"FAIL {sid}: {', '.join(diffs)}")
            for p in diffs:
                if p == "target.connected_ip":
                    print(f"   got  {got['target']['connected_ip']}\n   want {ip_want} (Docker)")
                elif p != "evidence fields":
                    path = tuple(p.split("."))
                    print(f"   got  {get(got, path)}\n   want {get(want, path)}")
        else:
            print(f"ok   {sid}: {got['target']['connected_ip']} / {got['kex']['algorithm']} / {got['host_key']['algorithm']} "
                  f"/ {got['host_key']['trust']} / {got['termination']['reason']}")
    print(f"client {VERSION}: {'all ok' if not failures else f'{failures} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
