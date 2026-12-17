"""Parser against the approved lab fixtures (lab/runs + lab/expected)."""
import json
import unittest
from pathlib import Path

from pqc_check.parser import RunInfo, build_report

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "lab" / "runs"
EXPECTED = ROOT / "lab" / "expected"


def load_run_info(run_dir: Path) -> RunInfo:
    """RunInfo as the lab runner recorded it in run.txt."""
    meta = {}
    for line in (run_dir / "run.txt").read_text().splitlines():
        key, _, value = line.partition("=")
        meta[key] = value
    exit_code = int(meta["ssh_exit"])
    return RunInfo(
        target=meta["target"],
        profile=meta["profile"],
        mode=meta["mode"],
        resolved_ip=meta["resolved_ip"] or None,
        exit_code=exit_code,
        # The lab runner used timeout(1), which exits with 124.
        timed_out=exit_code == 124,
    )


def report_for(run_dir: Path) -> dict:
    return build_report(
        run=load_run_info(run_dir),
        ssh_v=(run_dir / "ssh-V.txt").read_text(),
        ssh_g=(run_dir / "ssh-G.txt").read_text(),
        log=(run_dir / "ssh-vv.log").read_text(),
        known_hosts=(run_dir / "known_hosts.before").read_text(),
    )


def normalise(report: dict) -> dict:
    """Evidence order within a field carries no meaning: sort by line."""
    report = dict(report)
    report.pop("fixture", None)
    report["evidence"] = {
        field: sorted(lines, key=lambda e: e["line"])
        for field, lines in report["evidence"].items()
    }
    return report


def fixtures():
    for expected in sorted(EXPECTED.glob("client-*/*.json")):
        yield expected, RUNS / expected.parent.name / expected.stem


class FixtureTest(unittest.TestCase):
    def test_fixtures_present(self):
        self.assertEqual(len(list(fixtures())), 60)

    def test_reports_match_expected(self):
        for expected_path, run_dir in fixtures():
            with self.subTest(fixture=f"{run_dir.parent.name}/{run_dir.name}"):
                expected = json.loads(expected_path.read_text())
                self.maxDiff = None
                self.assertEqual(normalise(report_for(run_dir)), normalise(expected))


if __name__ == "__main__":
    unittest.main()
