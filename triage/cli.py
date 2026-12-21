"""M11: command line. `python -m triage.cli run <case.json> [--offline] [--approval interactive|auto_deny]`

Exit codes: 0 ok | 1 usage, file or configuration problem (friendly message, no traceback)
            | 2 the pipeline hit an internal error (a safe result was still produced)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Optional

from pydantic import ValidationError

from .config import NOW, OUTPUT_DIR, TRACE_DIR
from .context import load_context
from .llm import MissingApiKey, make_triager
from .handover import FORMATS as HANDOVER_FORMATS, render_handover
from .pipeline import CASE_FAULTS, run_case, run_triage
from .render import render_report
from .schemas import Incident
from .stubs import FAULTS, fault_triager
from .tools import ToolBox
from .trace import Tracer, format_trace, list_runs, new_run_id, read_trace


def _fail(msg: str, code: int = 1) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return code


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m triage.cli", description="AI Incident Triage Assistant")
    sub = ap.add_subparsers(dest="cmd")

    r = sub.add_parser("run", help="triage one incident (a case file, or --title ...)")
    r.add_argument("case", nargs="?", help="path to a case or incident JSON file")
    r.add_argument("--title"), r.add_argument("--description", default="")
    r.add_argument("--service"), r.add_argument("--id", default="ADHOC-1")
    r.add_argument("--source", choices=["user_report", "alert"], default="user_report")
    r.add_argument("--at", help="report time, ISO 8601 (default: the fictional 'now')")
    r.add_argument("--mode", choices=["auto", "offline", "live"], default="auto",
                   help="auto: Gemini if GEMINI_API_KEY is set, else offline rules")
    r.add_argument("--offline", action="store_true", help="same as --mode offline (never calls the network)")
    r.add_argument("--fault", choices=sorted(set(FAULTS) | set(CASE_FAULTS)),
                   help="replace the model with a stub that misbehaves in one way")
    r.add_argument("--approval", choices=["interactive", "auto_deny"], default="interactive")
    r.add_argument("--approver", help="name recorded with your approval decisions")
    r.add_argument("--out-dir", default=str(OUTPUT_DIR)), r.add_argument("--trace-dir", default=str(TRACE_DIR))
    r.add_argument("--json", action="store_true", help="print a machine-readable summary instead of the report")
    r.add_argument("--no-color", action="store_true")
    r.add_argument("--handover", choices=HANDOVER_FORMATS,
                   help="print a short paste-ready note for Slack or a ticket instead of the full report")

    t = sub.add_parser("trace", help="replay a recorded run")
    t.add_argument("run", help="run id (or path to a .jsonl trace)")
    t.add_argument("--raw", action="store_true"), t.add_argument("--trace-dir", default=str(TRACE_DIR))

    ls = sub.add_parser("traces", help="list recorded runs, newest first")
    ls.add_argument("--trace-dir", default=str(TRACE_DIR)), ls.add_argument("--limit", type=int, default=20)
    return ap


def _use_color(a) -> bool:
    return bool(sys.stdout.isatty() and not a.no_color and not os.environ.get("NO_COLOR") and not a.json)


def cmd_run(a) -> int:
    mode = "offline" if a.offline else a.mode
    if a.handover and a.json:
        return _fail("choose one of --handover and --json, not both")
    if a.approver:
        os.environ["TRIAGE_APPROVER"] = a.approver
    approval_kwargs = {"output_fn": (lambda s: print(s, file=sys.stderr))} if a.json else {}
    try:
        if a.case:
            out, _ = run_case(Path(a.case), mode=mode, fault=a.fault, approval_mode=a.approval,
                              approval_kwargs=approval_kwargs, out_dir=Path(a.out_dir), trace_dir=Path(a.trace_dir))
        elif a.title:
            from datetime import datetime
            at = datetime.fromisoformat(a.at.replace("Z", "+00:00")) if a.at else NOW
            inc = Incident(id=a.id, source=a.source, service=a.service, title=a.title,
                           description=a.description, reported_at=at)
            triager = fault_triager(CASE_FAULTS.get(a.fault, a.fault)) if a.fault else make_triager(mode)
            out = run_triage(inc, load_context(), triager, approval_mode=a.approval,
                             tracer=Tracer(run_id=new_run_id(inc.id), trace_dir=Path(a.trace_dir)),
                             toolbox=ToolBox(output_dir=Path(a.out_dir), ctx=load_context()),
                             approval_kwargs=approval_kwargs)
        else:
            return _fail("give a case file, or --title for an ad-hoc incident (see: run --help)")
    except MissingApiKey as e:
        return _fail(f"{e}\n  Put GEMINI_API_KEY=... in .env, or run with --offline.")
    except FileNotFoundError as e:
        return _fail(f"file not found: {e.filename or e}")
    except json.JSONDecodeError as e:
        return _fail(f"that file is not valid JSON: {e}")
    except (ValidationError, ValueError, KeyError) as e:
        return _fail(f"invalid incident or option: {str(e).splitlines()[0] if str(e) else type(e).__name__}")

    if a.handover:
        print(render_handover(out, a.handover))
    elif a.json:
        print(json.dumps(out.summary(), indent=2, ensure_ascii=True))
    else:
        print(render_report(out, color=_use_color(a)))
    return 2 if out.error else 0


def cmd_trace(a) -> int:
    run = a.run.strip()
    ref: object = run
    if os.path.isfile(run):                      # an explicit file is allowed, but only if it really is a trace
        if not run.lower().endswith(".jsonl"):
            return _fail(f"{run} is not a trace file (traces end in .jsonl)")
        ref = Path(run)
    try:
        events = read_trace(ref, trace_dir=Path(a.trace_dir))
    except (FileNotFoundError, ValueError) as e:
        return _fail(str(e))
    if not events:
        return _fail(f"no trace events found in {run}")
    print(format_trace(events, raw=a.raw))
    return 0


def cmd_traces(a) -> int:
    runs = list_runs(Path(a.trace_dir))
    if not runs:
        print(f"No traces in {a.trace_dir}")
        return 0
    print("\n".join(runs[: max(a.limit, 1)]))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.cmd == "run":
        return cmd_run(a)
    if a.cmd == "trace":
        return cmd_trace(a)
    if a.cmd == "traces":
        return cmd_traces(a)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
