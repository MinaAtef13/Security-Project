"""pytest plugin that records one row per test for the SecureVoice test report.

Activated by tools/run_test_report.py with  -p report_plugin  and the environment variable
SV_REPORT_JSON=<path>. Each test function's docstring supplies:
    first line:  "<ID> — <description>"
    a line:      "Expected: <expected result>"   (may continue on following lines until a blank line)
Statuses: passed / failed / error / skipped / not run (deselected or never executed).
"""

from __future__ import annotations

import json
import os
import time

import pytest


def parse_doc(doc: str | None) -> tuple[str, str, str]:
    if not doc:
        return "", "", ""
    lines = [ln.strip() for ln in doc.strip().splitlines()]
    first = lines[0]
    test_id, _, desc = first.partition(" — ")
    if not desc:
        test_id, desc = "", first
    expected, collecting = [], False
    for ln in lines[1:]:
        if ln.startswith("Expected:"):
            collecting = True
            expected.append(ln[len("Expected:"):].strip())
        elif collecting:
            if not ln:
                break
            expected.append(ln)
    return test_id.strip(), desc.strip(), " ".join(expected)


class ReportCollector:
    def __init__(self, path: str) -> None:
        self.path = path
        self.rows: dict[str, dict] = {}
        self.started = time.time()

    def _row(self, item) -> dict:
        tid, desc, expected = parse_doc(getattr(getattr(item, "function", None), "__doc__", None))
        param = ""
        if "[" in item.nodeid:
            param = item.nodeid[item.nodeid.index("["):]
        return {"nodeid": item.nodeid, "id": tid + param if tid else "", "description": desc,
                "expected": expected, "status": "not run", "duration_s": 0.0, "actual": "",
                "markers": sorted({m.name for m in item.iter_markers()}), "properties": {}}

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, session, config, items):
        for item in items:
            self.rows[item.nodeid] = self._row(item)

    def pytest_deselected(self, items):
        for item in items:
            row = self._row(item)
            row["actual"] = "deselected by marker selection (not executed)"
            self.rows[item.nodeid] = row

    def pytest_runtest_logreport(self, report):
        row = self.rows.get(report.nodeid)
        if row is None:
            return
        row["duration_s"] += report.duration
        for k, v in report.user_properties:
            row["properties"][k] = v
        if report.when == "call":
            if report.passed:
                row["status"] = "passed"
            elif report.failed:
                row["status"] = "failed"
                row["actual"] = _short(report.longreprtext)
            elif report.skipped:
                row["status"] = "skipped"
                row["actual"] = _skip_reason(report)
        elif report.failed:  # setup/teardown error
            row["status"] = "error"
            row["actual"] = f"{report.when} error: " + _short(report.longreprtext)
        elif report.skipped and report.when == "setup":
            row["status"] = "skipped"
            row["actual"] = _skip_reason(report)

    def pytest_sessionfinish(self, session, exitstatus):
        for row in self.rows.values():
            if row["status"] == "passed":
                props = "; ".join(f"{k}={v}" for k, v in row["properties"].items())
                row["actual"] = "As expected: all assertions held" + (f" (measured: {props})" if props else "")
            elif row["status"] == "not run" and not row["actual"]:
                row["actual"] = "not executed (run aborted or interrupted)"
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump({"started": self.started, "finished": time.time(), "exitstatus": int(exitstatus),
                       "rows": list(self.rows.values())}, fh, indent=1)


def _short(text: str, limit: int = 300) -> str:
    lines = [ln for ln in (text or "").splitlines() if ln.startswith("E ")] or (text or "").splitlines()[-3:]
    return " ".join(ln[2:].strip() if ln.startswith("E ") else ln.strip() for ln in lines)[:limit]


def _skip_reason(report) -> str:
    try:
        return "skipped: " + str(report.longrepr[2])
    except Exception:
        return "skipped"


def pytest_configure(config):
    path = os.environ.get("SV_REPORT_JSON")
    if path:
        config.pluginmanager.register(ReportCollector(path), "sv-report-collector")
