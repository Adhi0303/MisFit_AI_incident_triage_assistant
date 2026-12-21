"""CLI tests via subprocess. Always --offline or an empty GEMINI_API_KEY so nothing touches the network."""
import json
import os
import subprocess
import sys

import pytest

from triage.config import CASES_DIR, ROOT

CASE = str(CASES_DIR / "02_regression.json")


def cli(*args, env_extra=None, stdin=None):
    env = {**os.environ, "GEMINI_API_KEY": "", "NO_COLOR": "1", **(env_extra or {})}
    return subprocess.run([sys.executable, "-m", "triage.cli", *args], capture_output=True, text=True,
                          cwd=ROOT, env=env, input=stdin, timeout=120)


def run(tmp_path, *extra, case=CASE):
    return cli("run", case, "--offline", "--approval", "auto_deny", "--out-dir", str(tmp_path / "o"),
               "--trace-dir", str(tmp_path / "t"), *extra)


def test_run_prints_a_report_and_exits_zero(tmp_path):
    r = run(tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines()[0].startswith("[SEV2] REGRESSION")
    assert "Plan" in r.stdout and "Trace:" in r.stdout


def test_run_writes_a_trace_and_records(tmp_path):
    run(tmp_path)
    assert len(list((tmp_path / "t").glob("*.jsonl"))) == 1
    assert (tmp_path / "o" / "tickets.jsonl").exists()
    assert not (tmp_path / "o" / "pages.jsonl").exists()          # nobody approved the page


def test_json_output_is_machine_readable(tmp_path):
    r = run(tmp_path, "--json")
    data = json.loads(r.stdout)
    assert data["final"]["incident_type"] == "regression" and data["trace"] and data["run_id"]


def test_trace_command_replays_a_run(tmp_path):
    data = json.loads(run(tmp_path, "--json").stdout)
    r = cli("trace", data["run_id"], "--trace-dir", str(tmp_path / "t"))
    assert r.returncode == 0 and "signals" in r.stdout and "policy" in r.stdout and "done" in r.stdout
    raw = cli("trace", data["run_id"], "--trace-dir", str(tmp_path / "t"), "--raw")
    assert '"high_risk_flags"' in raw.stdout


def test_traces_command_lists_runs(tmp_path):
    data = json.loads(run(tmp_path, "--json").stdout)
    r = cli("traces", "--trace-dir", str(tmp_path / "t"))
    assert data["run_id"] in r.stdout


def test_adhoc_incident_from_flags(tmp_path):
    r = cli("run", "--title", "API key visible in logs", "--service", "payments-api", "--at", "2026-12-20T08:00:00Z",
            "--offline", "--approval", "auto_deny", "--out-dir", str(tmp_path / "o"), "--trace-dir", str(tmp_path / "t"))
    assert r.returncode == 0 and r.stdout.splitlines()[0].startswith("[SEV2] SECURITY/PRIVACY")


def test_fault_injection_flag(tmp_path):
    r = run(tmp_path, "--fault", "invalid_json")
    assert "AUTOMATED TRIAGE FAILED" in r.stdout and r.returncode == 0


def test_no_terminal_means_high_impact_actions_are_denied_not_run(tmp_path):
    r = cli("run", CASE, "--offline", "--out-dir", str(tmp_path / "o"), "--trace-dir", str(tmp_path / "t"), stdin="approve\n")
    assert r.returncode == 0 and not (tmp_path / "o" / "rollback_proposals.jsonl").exists()


def test_missing_file_is_a_friendly_error(tmp_path):
    r = cli("run", str(tmp_path / "nope.json"), "--offline")
    assert r.returncode == 1 and "Traceback" not in r.stderr and "nope.json" in r.stderr


def test_malformed_json_is_a_friendly_error(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    r = cli("run", str(bad), "--offline")
    assert r.returncode == 1 and "Traceback" not in r.stderr


def test_invalid_incident_is_a_friendly_error(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"incident": {"id": "x"}}))
    r = cli("run", str(bad), "--offline")
    assert r.returncode == 1 and "Traceback" not in r.stderr


def test_live_mode_without_a_key_explains_what_to_do(tmp_path):
    r = cli("run", CASE, "--mode", "live", "--approval", "auto_deny", "--out-dir", str(tmp_path / "o"),
            "--trace-dir", str(tmp_path / "t"))
    assert r.returncode == 1 and "GEMINI_API_KEY" in r.stderr and "Traceback" not in r.stderr


def test_auto_mode_without_a_key_falls_back_to_offline(tmp_path):
    r = cli("run", CASE, "--approval", "auto_deny", "--out-dir", str(tmp_path / "o"), "--trace-dir", str(tmp_path / "t"))
    assert r.returncode == 0 and "rules" in r.stdout.lower()


def test_unknown_trace_id_and_path_traversal(tmp_path):
    assert cli("trace", "nope", "--trace-dir", str(tmp_path)).returncode == 1
    r = cli("trace", "../../etc/passwd", "--trace-dir", str(tmp_path))
    assert r.returncode == 1 and "Traceback" not in r.stderr


def test_trace_refuses_files_that_are_not_traces(tmp_path):
    notes = tmp_path / "notes.txt"
    notes.write_text("just some text\n")
    junk = tmp_path / "junk.jsonl"
    junk.write_text("not json\n{}\n")
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    for f in (notes, junk, empty):
        r = cli("trace", str(f), "--trace-dir", str(tmp_path))
        assert r.returncode == 1 and "Traceback" not in r.stderr, f.name
    assert "not a trace file" in cli("trace", str(notes)).stderr


def test_no_command_shows_help():
    r = cli()
    assert r.returncode != 0 or "usage" in (r.stdout + r.stderr).lower()


def test_python_dash_m_triage_also_works(tmp_path):
    env = {**os.environ, "GEMINI_API_KEY": "", "NO_COLOR": "1"}
    r = subprocess.run([sys.executable, "-m", "triage", "run", CASE, "--offline", "--approval", "auto_deny",
                        "--out-dir", str(tmp_path / "o"), "--trace-dir", str(tmp_path / "t")],
                       capture_output=True, text=True, cwd=ROOT, env=env, timeout=120)
    assert r.returncode == 0 and r.stdout.startswith("[SEV2]")
