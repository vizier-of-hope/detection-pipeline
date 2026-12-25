"""Local web GUI for the detection pipeline.

Run: python -m dettools.web [--port 8765] [--no-browser]

Serves a single-page app plus a small JSON API on 127.0.0.1 only. It uses the same code as
the CLI tools (targets, translate, evaluator, fieldmap), so the GUI never disagrees with CI.

Safety: binds to loopback; rejects requests whose Host header isn't the loopback address (DNS
rebinding); POSTs must be JSON (blocks cross-site form posts) with a same-origin Origin if
the browser sends one. Nothing here deploys or touches SIEM credentials.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import subprocess
import sys
import threading
import webbrowser
from functools import lru_cache
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import yaml
from sigma.rule import SigmaRule

from dettools.common import REPO_ROOT, load_fixture, load_rules, parse_events
from dettools.evaluator import UnsupportedSigmaFeature, rule_matches
from dettools.targets import TARGETS, convert, join_queries

STATIC = Path(__file__).resolve().parent / "static"
STATIC_FILES = {"/": "index.html", "/app.js": "app.js", "/app.css": "app.css"}
RESULTS_DIR = REPO_ROOT / "agent-tests" / "results"
RESULT_NAME = re.compile(r"^\d{8}-\d{6}\.json$")
MAX_BODY = 512 * 1024
GATE_LOCK = threading.Lock()
FIXTURE_KEYS = ((True, "true_positives"), (False, "true_negatives"))
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


# --------------------------------------------------------------------------- domain logic

def target_info() -> list[dict]:
    return [
        {"key": t.key, "siem": t.siem, "language": t.language, "required": t.required, "caveat": t.caveat}
        for t in TARGETS.values()
    ]


def compile_rule(rule: SigmaRule) -> dict[str, dict]:
    """Per target: {"status": ok|gap|na, "query"|"error", "caveat"}."""
    out = {}
    for key, target in TARGETS.items():
        entry: dict = {"caveat": target.caveat} if target.caveat else {}
        if not target.applies_to(rule):
            entry["status"] = "na"
        else:
            try:
                entry["query"] = join_queries(convert(target, rule))
                entry["status"] = "ok"
            except Exception as exc:  # pySigma raises many specific error types
                entry["status"] = "gap"
                entry["error"] = " ".join(str(exc).split())
        out[key] = entry
    return out


def evaluate_events(rule: SigmaRule, cases: list[dict], expected: bool | None = None) -> list[dict]:
    results = []
    for case in cases:
        if not isinstance(case, dict):
            case = {"name": str(case)}
        name = str(case.get("name") or "unnamed")
        event = case.get("event")
        if not isinstance(event, dict):
            results.append({"name": name, "outcome": "invalid", "detail": "event must be a mapping of field: value"})
            continue
        try:
            matched = rule_matches(rule, event)
        except UnsupportedSigmaFeature as exc:
            results.append({"name": name, "outcome": "unsupported", "detail": str(exc)})
            continue
        row = {"name": name, "outcome": "match" if matched else "no_match", "event": event}
        if expected is not None:
            row["passed"] = matched is expected
        results.append(row)
    return results


def evaluate_fixture(rule: SigmaRule, fixture: dict) -> list[dict]:
    """Results for a tests/events file: each row says which way it should go and whether it did."""
    return [{**row, "kind": key.removesuffix("s")}
            for expected, key in FIXTURE_KEYS
            for row in evaluate_events(rule, fixture.get(key) or [], expected)]


def _repo_state() -> tuple:
    """Changes whenever a rule or fixture file changes, so caches stay fresh while you edit."""
    paths = list((REPO_ROOT / "rules").rglob("*.y*ml")) + list((REPO_ROOT / "tests" / "events").glob("*.y*ml"))
    return tuple(sorted((p.as_posix(), p.stat().st_mtime_ns) for p in paths))


@lru_cache(maxsize=4)
def _overview(state: tuple) -> dict:
    rules = []
    for loaded in load_rules():
        raw = loaded.raw
        compiled = compile_rule(loaded.rule)
        tests = {"passed": 0, "total": 0}
        if loaded.fixture_path.exists():
            rows = evaluate_fixture(loaded.rule, load_fixture(loaded.fixture_path))
            tests = {"passed": sum(bool(r.get("passed")) for r in rows), "total": len(rows)}
        ls = raw.get("logsource") or {}
        rules.append({
            "id": str(raw.get("id")),
            "title": raw.get("title"),
            "status": raw.get("status"),
            "level": raw.get("level"),
            "path": loaded.path.relative_to(REPO_ROOT).as_posix(),
            "logsource": " / ".join(str(ls[k]) for k in ("product", "category", "service") if ls.get(k)),
            "tags": raw.get("tags") or [],
            "coverage": {k: v["status"] for k, v in compiled.items()},
            "gaps": {k: v["error"] for k, v in compiled.items() if v["status"] == "gap"},
            "tests": tests,
        })
    return {"targets": target_info(), "rules": rules}


def overview() -> dict:
    return _overview(_repo_state())


def rule_detail(rule_id: str) -> dict | None:
    for loaded in load_rules():
        if str(loaded.raw.get("id")) != rule_id:
            continue
        fixture_text, cases = None, []
        if loaded.fixture_path.exists():
            fixture_text = loaded.fixture_path.read_text(encoding="utf-8")
            cases = evaluate_fixture(loaded.rule, load_fixture(loaded.fixture_path))
        return {
            "id": rule_id,
            "title": loaded.raw.get("title"),
            "description": loaded.raw.get("description"),
            "path": loaded.path.relative_to(REPO_ROOT).as_posix(),
            "yaml": loaded.path.read_text(encoding="utf-8"),
            "fixture_path": loaded.fixture_path.relative_to(REPO_ROOT).as_posix(),
            "fixture_yaml": fixture_text,
            "cases": cases,
            "queries": compile_rule(loaded.rule),
        }
    return None


def parse_draft(text: str) -> tuple[SigmaRule | None, str | None]:
    if not text.strip():
        return None, "The editor is empty. Paste a Sigma rule or load one from the repo."
    try:
        return SigmaRule.from_yaml(text), None
    except Exception as exc:
        return None, " ".join(str(exc).split())


@lru_cache(maxsize=1)
def field_map() -> dict:
    from dettools import fieldmap  # imported lazily: it probes every pipeline

    logsources = []
    for title, (logsource, fields) in fieldmap.LOGSOURCES.items():
        covered = [key for key in TARGETS if fieldmap.covers(key, logsource)]
        rows = [{"field": field,
                 "cells": {key: fieldmap.mapped_fields(key, logsource, field)[0] or None for key in covered}}
                for field in fields]
        logsources.append({"title": title, "targets": covered, "rows": rows})
    return {"targets": target_info(), "logsources": logsources}


def agent_runs() -> list[dict]:
    runs = []
    if RESULTS_DIR.exists():
        for path in sorted(RESULTS_DIR.glob("*.json"), reverse=True):
            if not RESULT_NAME.match(path.name):
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            runs.append({"file": path.name, "passed": sum(bool(r.get("passed")) for r in data), "total": len(data)})
    return runs


def agent_run(name: str) -> list | None:
    if not RESULT_NAME.match(name):
        return None
    path = RESULTS_DIR / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


GATES = [
    ("Lint YAML", ["-m", "yamllint", "-s", "rules", "tests/events"]),
    ("Sigma spec check", ["-m", "sigma.cli.main", "check", "--fail-on-issues", "rules"]),
    ("Team rule policy", ["-m", "dettools.validate"]),
    ("Unit tests", ["-m", "pytest", "-q", "-p", "no:cacheprovider", "--color=no"]),
]


def run_gates() -> dict:
    if not GATE_LOCK.acquire(blocking=False):
        return {"busy": True, "steps": []}
    try:
        steps = []
        for name, args in GATES:
            proc = subprocess.run(
                [sys.executable, *args], cwd=REPO_ROOT, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=900,
                env={**os.environ, "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1", "PY_COLORS": "0"},
            )
            output = ANSI.sub("", proc.stdout + proc.stderr).strip()
            steps.append({"name": name, "exit": proc.returncode, "output": output[-6000:]})
            if proc.returncode != 0:
                break  # same as CI: later gates are meaningless once one fails
        return {"busy": False, "steps": steps, "passed": all(s["exit"] == 0 for s in steps) and len(steps) == len(GATES)}
    finally:
        GATE_LOCK.release()


# --------------------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "dettools-web"

    def log_message(self, fmt, *args):  # quieter console
        if not getattr(self.server, "quiet", False):
            sys.stderr.write("%s %s\n" % (self.command, self.path))

    # -- helpers
    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data, status: int = 200) -> None:
        # default=str: pasted YAML can hold values JSON has no type for
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json({"error": message}, status)

    def _guard(self) -> bool:
        if self.headers.get("Host", "") not in self._allowed_hosts():
            self._error(HTTPStatus.FORBIDDEN, "Host not allowed. Open the app at http://127.0.0.1:<port>/.")
            return False
        return True

    def _body(self) -> dict | None:
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Send JSON (Content-Type: application/json).")
            return None
        origin = self.headers.get("Origin")
        if origin and origin.removeprefix("http://") not in self._allowed_hosts():
            self._error(HTTPStatus.FORBIDDEN, "Cross-origin requests are not allowed.")
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            self._error(HTTPStatus.BAD_REQUEST, "Content-Length is not valid.")
            return None
        if length > MAX_BODY:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body is larger than 512 KB.")
            return None
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._error(HTTPStatus.BAD_REQUEST, "Body is not valid JSON.")
            return None
        if not isinstance(data, dict):
            self._error(HTTPStatus.BAD_REQUEST, "Body must be a JSON object.")
            return None
        return data

    def _answer(self, route) -> None:
        """Run a route. An unexpected error becomes a message in the page, not a dropped connection."""
        try:
            route()
        except ConnectionError:
            pass  # the browser went away
        except Exception as exc:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, f"{type(exc).__name__}: {exc}")

    # -- routes
    def do_GET(self):
        self._answer(self._get)

    def do_POST(self):
        self._answer(self._post)

    def _get(self):
        if not self._guard():
            return
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path in STATIC_FILES:
            name = STATIC_FILES[url.path]
            ctype = mimetypes.guess_type(name)[0] or "text/plain"
            self._send(200, (STATIC / name).read_bytes(), f"{ctype}; charset=utf-8")
        elif url.path == "/api/overview":
            self._json(overview())
        elif url.path == "/api/rule":
            detail = rule_detail(query.get("id", ""))
            self._json(detail) if detail else self._error(HTTPStatus.NOT_FOUND, "No rule with that id.")
        elif url.path == "/api/fieldmap":
            self._json(field_map())
        elif url.path == "/api/agent-runs":
            self._json(agent_runs())
        elif url.path == "/api/agent-run":
            data = agent_run(query.get("file", ""))
            self._json(data) if data is not None else self._error(HTTPStatus.NOT_FOUND, "No such results file.")
        elif url.path.startswith("/api/"):
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "Use POST for this endpoint.") if url.path in POST_ROUTES \
                else self._error(HTTPStatus.NOT_FOUND, "Unknown endpoint.")
        else:
            self._error(HTTPStatus.NOT_FOUND, "Not found.")

    def _post(self):
        if not self._guard():
            return
        path = urlparse(self.path).path
        if path not in POST_ROUTES:
            self._error(HTTPStatus.NOT_FOUND, "Unknown endpoint.")
            return
        body = self._body()
        if body is None:
            return
        POST_ROUTES[path](self, body)


def _post_translate(handler: Handler, body: dict) -> None:
    rule, error = parse_draft(str(body.get("yaml", "")))
    if error:
        handler._json({"ok": False, "error": error})
        return
    handler._json({"ok": True, "title": rule.title, "queries": compile_rule(rule)})


def _post_evaluate(handler: Handler, body: dict) -> None:
    rule, error = parse_draft(str(body.get("yaml", "")))
    if error:
        handler._json({"ok": False, "error": error})
        return
    try:
        events = parse_events(str(body.get("events", ""))) or []
    except (yaml.YAMLError, ValueError) as exc:
        handler._json({"ok": False, "error": f"Events are not valid YAML/JSON: {' '.join(str(exc).split())}"})
        return
    fixture_keys = [key for _, key in FIXTURE_KEYS if isinstance(events, dict) and key in events]
    if fixture_keys:  # a whole file from tests/events
        if not all(isinstance(events[key] or [], list) for key in fixture_keys):
            handler._json({"ok": False, "error": f"{' and '.join(fixture_keys)} must be a list of events."})
            return
        handler._json({"ok": True, "results": evaluate_fixture(rule, events)})
        return
    if isinstance(events, dict):
        events = [events]
    if not isinstance(events, list):
        handler._json({"ok": False, "error": "Events must be a list, or a single event mapping."})
        return
    # Bare events or {name, event} cases.
    cases = [e if isinstance(e, dict) and "event" in e else {"name": f"event {i}", "event": e}
             for i, e in enumerate(events, 1)]
    handler._json({"ok": True, "results": evaluate_events(rule, cases)})


def _post_gates(handler: Handler, body: dict) -> None:
    result = run_gates()
    handler._json(result, HTTPStatus.CONFLICT if result["busy"] else 200)


POST_ROUTES = {"/api/translate": _post_translate, "/api/evaluate": _post_evaluate, "/api/gates": _post_gates}


def make_server(port: int = 8765, quiet: bool = False) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.quiet = quiet
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    server = make_server(args.port)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Detection workbench running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
