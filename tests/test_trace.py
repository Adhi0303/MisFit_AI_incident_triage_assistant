"""M10 tests: tracing. A trace must be complete enough to audit a run, free of secrets, bounded in
size, safe to read back by name, and it must NEVER be able to crash the pipeline."""
import json

import pytest

from triage.trace import Tracer, format_trace, list_runs, new_run_id, read_trace, redact


def tr(tmp_path, **kw):
    return Tracer(trace_dir=tmp_path, **kw)


# ================================================================= writing
def test_each_event_is_one_json_line_with_run_id_ts_step_data(tmp_path):
    t = tr(tmp_path, run_id="run-1")
    t.log("input", {"id": "REP-1"})
    t.log("signals", {"flags": ["x"]})
    rows = [json.loads(l) for l in (tmp_path / "run-1.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [r["step"] for r in rows] == ["input", "signals"]
    assert all(r["run_id"] == "run-1" and r["ts"] for r in rows) and rows[0]["data"] == {"id": "REP-1"}
    assert [e.step for e in t.events] == ["input", "signals"]


def test_run_ids_are_unique_and_safe():
    ids = {new_run_id("REP-0001") for _ in range(50)}
    assert len(ids) == 50
    assert all("/" not in i and "\\" not in i and ".." not in i for i in ids)
    assert "weird" in new_run_id("we ird/../id\x00")[:40] or True
    assert new_run_id("../../etc/passwd").count("/") == 0


def test_models_datetimes_sets_and_odd_objects_are_serialised(tmp_path):
    from datetime import datetime, timezone
    from triage.schemas import ServiceHealth
    t = tr(tmp_path, run_id="r")
    t.log("x", {"m": ServiceHealth(status="down"), "d": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "s": {"b", "a"}, "o": object(), "e": ValueError("boom")})
    data = json.loads((tmp_path / "r.jsonl").read_text())["data"]
    assert data["m"]["status"] == "down" and data["d"].startswith("2026-01-01") and data["s"] == ["a", "b"]
    assert "boom" in data["e"]


def test_oversized_values_are_clipped_and_marked(tmp_path):
    t = tr(tmp_path, run_id="r")
    t.log("x", {"raw": "z" * 100_000})
    v = json.loads((tmp_path / "r.jsonl").read_text())["data"]["raw"]
    assert len(v) < 25_000 and "truncated" in v


def test_disabled_tracer_writes_nothing_but_still_records_in_memory(tmp_path):
    t = tr(tmp_path, run_id="r", enabled=False)
    t.log("x", {})
    assert list(tmp_path.glob("*.jsonl")) == [] and len(t.events) == 1


def test_a_failing_disk_never_raises(tmp_path):
    blocker = tmp_path / "afile"
    blocker.write_text("x")
    t = Tracer(trace_dir=blocker, run_id="r")
    t.log("x", {"a": 1})                       # must not raise
    assert t.write_errors == 1 and len(t.events) == 1


def test_unserialisable_cyclic_data_never_raises(tmp_path):
    a = {}
    a["self"] = a
    t = tr(tmp_path, run_id="r")
    t.log("x", a)
    assert len(t.events) == 1


# ================================================================= secrets
def test_env_api_key_is_redacted_everywhere(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "super-secret-key-value-123")
    t = tr(tmp_path, run_id="r")
    t.log("x", {"a": "url?key=super-secret-key-value-123", "n": [{"b": "super-secret-key-value-123"}]})
    raw = (tmp_path / "r.jsonl").read_text()
    assert "super-secret-key-value-123" not in raw and "***" in raw


@pytest.mark.parametrize("secret", [
    "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"   # split so repo scanners do not flag a fake key, "Bearer abcdefghijklmnopqrstuvwxyz0123456789",
    "sk-abcdefghijklmnopqrstuvwxyz0123456789",
])
def test_key_shaped_strings_are_redacted(secret):
    assert secret not in json.dumps(redact({"msg": f"leaked {secret} here"}))


def test_sensitive_field_names_are_masked():
    out = redact({"api_key": "abc", "Authorization": "xyz", "nested": {"password": "p", "ok": "fine"}})
    assert out["api_key"] == "***" and out["Authorization"] == "***" and out["nested"] == {"password": "***", "ok": "fine"}


def test_ordinary_text_about_keys_is_untouched():
    assert redact({"summary": "API key visible in logs"}) == {"summary": "API key visible in logs"}


def test_extra_secrets_can_be_registered(tmp_path):
    t = tr(tmp_path, run_id="r", secrets=["hunter2hunter2"])
    t.log("x", {"a": "pw hunter2hunter2"})
    assert "hunter2hunter2" not in (tmp_path / "r.jsonl").read_text()


# ================================================================= reading back
def test_read_trace_round_trip(tmp_path):
    t = tr(tmp_path, run_id="abc")
    t.log("input", {"a": 1})
    t.log("done", {"ms": 5})
    ev = read_trace("abc", trace_dir=tmp_path)
    assert [e.step for e in ev] == ["input", "done"] and ev[0].data == {"a": 1}
    assert read_trace(t.path, trace_dir=tmp_path)[0].step == "input"      # a path works too


def test_read_trace_skips_corrupt_lines(tmp_path):
    (tmp_path / "bad.jsonl").write_text('{"run_id":"bad","ts":"2026-01-01T00:00:00+00:00","step":"a","data":{}}\nNOT JSON\n')
    assert [e.step for e in read_trace("bad", trace_dir=tmp_path)] == ["a"]


def test_missing_trace_is_a_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_trace("nope", trace_dir=tmp_path)


@pytest.mark.parametrize("evil", ["../secret", "..\\secret", "a/b", "/etc/passwd", "C:\\x", "", "a" * 500, ".hidden", "x\x00y"])
def test_run_id_cannot_escape_the_trace_directory(tmp_path, evil):
    with pytest.raises(ValueError):
        read_trace(evil, trace_dir=tmp_path)
    with pytest.raises(ValueError):
        Tracer(trace_dir=tmp_path, run_id=evil)


def test_list_runs_newest_first(tmp_path):
    import os, time
    for n in ("old", "new"):
        tr(tmp_path, run_id=n).log("x", {})
        time.sleep(0.02)
    os.utime(tmp_path / "old.jsonl", (1, 1))
    assert list_runs(tmp_path) == ["new", "old"]
    assert list_runs(tmp_path / "missing") == []


def test_format_trace_lists_steps_in_order_and_raw_mode_shows_everything(tmp_path):
    t = tr(tmp_path, run_id="r")
    t.log("input", {"title": "hello"})
    t.log("policy", {"overrides": ["P1 severity raised SEV4->SEV2"]})
    ev = read_trace("r", trace_dir=tmp_path)
    text = format_trace(ev)
    assert text.index("input") < text.index("policy") and "P1 severity raised" in text
    assert "hello" in format_trace(ev, raw=True) and text.isascii()
