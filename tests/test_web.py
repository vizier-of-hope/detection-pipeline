"""The local web GUI: API behaviour and its request guards."""

import http.client
import json
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from dettools.common import load_rules
from dettools.targets import TARGETS
from dettools.web import server as web


@pytest.fixture(scope="module")
def port():
    srv = web.make_server(port=0, quiet=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    hdrs = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    ctype = resp.getheader("Content-Type", "")
    return resp.status, (json.loads(raw) if ctype.startswith("application/json") else raw.decode("utf-8")), resp


def test_static_pages_are_served_with_a_strict_csp(port):
    status, html, resp = request(port, "GET", "/")
    assert status == 200 and "Detection Workbench" in html
    csp = resp.getheader("Content-Security-Policy")
    assert "default-src 'self'" in csp
    # "Local only": the page may not load anything, fonts included, from another host
    assert "http" not in csp and not re.search(r"""(?:href|src)=["'](?:https?:)?//""", html)
    for path in ("/app.js", "/app.css"):
        assert request(port, "GET", path)[0] == 200


def test_overview_matches_the_cli_view_of_the_repo(port):
    status, data, _ = request(port, "GET", "/api/overview")
    assert status == 200
    assert [t["key"] for t in data["targets"]] == list(TARGETS)
    assert {r["id"] for r in data["rules"]} == {str(r.raw["id"]) for r in load_rules()}
    for r in data["rules"]:
        assert set(r["coverage"]) == set(TARGETS)
        assert set(r["coverage"].values()) <= {"ok", "gap", "na"}
        assert set(r["gaps"]) == {k for k, v in r["coverage"].items() if v == "gap"}
        assert r["tests"]["total"] > 0 and r["tests"]["passed"] == r["tests"]["total"], r["title"]
        # a rule must never be silently skipped by every required target
        assert any(r["coverage"][t.key] == "ok" for t in TARGETS.values() if t.required), r["title"]


def test_rule_detail_and_unknown_rule(port):
    rule = load_rules()[0]
    status, d, _ = request(port, "GET", f"/api/rule?id={rule.raw['id']}")
    assert status == 200 and d["yaml"] == rule.path.read_text(encoding="utf-8")
    assert all(c["passed"] for c in d["cases"])
    assert request(port, "GET", "/api/rule?id=nope")[0] == 404


def test_translate_compiles_a_draft_and_reports_parse_errors(port):
    rule = next(r for r in load_rules() if r.rule.logsource.category == "process_creation")
    status, res, _ = request(port, "POST", "/api/translate", {"yaml": rule.path.read_text(encoding="utf-8")})
    assert status == 200 and res["ok"]
    assert res["queries"]["splunk"]["status"] == "ok"
    assert res["queries"]["sentinel_signin"]["status"] == "na"  # sign-in target doesn't apply to endpoint rules
    status, res, _ = request(port, "POST", "/api/translate", {"yaml": "title: x\ndetection: [broken"})
    assert status == 200 and not res["ok"] and res["error"]


def test_evaluate_accepts_bare_events_and_named_cases(port):
    rule = next(r for r in load_rules() if r.stem == "proc_creation_win_certutil_download")
    events = (
        "- Image: 'C:\\Windows\\System32\\certutil.exe'\n"
        "  CommandLine: 'certutil /urlcache /f http://x/a a'\n"
        "- name: benign\n"
        "  event: {Image: 'C:\\Windows\\System32\\certutil.exe', CommandLine: 'certutil -store My'}\n"
    )
    status, res, _ = request(port, "POST", "/api/evaluate", {"yaml": rule.path.read_text(encoding="utf-8"), "events": events})
    assert status == 200 and res["ok"]
    assert [r["outcome"] for r in res["results"]] == ["match", "no_match"]
    assert res["results"][1]["name"] == "benign"


def test_dns_rebinding_host_is_rejected(port):
    status, res, _ = request(port, "GET", "/api/overview", headers={"Host": "evil.example:80"})
    assert status == 403


def test_cross_site_posts_are_rejected(port):
    # A plain HTML form can't send application/json, so text/plain is refused...
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    conn.request("POST", "/api/gates", body=b"{}", headers={"Host": f"127.0.0.1:{port}", "Content-Type": "text/plain"})
    assert conn.getresponse().status == 415
    conn.close()
    # ...and a foreign Origin is refused even with JSON. Neither reaches run_gates().
    status, _, _ = request(port, "POST", "/api/gates", {}, headers={"Origin": "http://evil.example"})
    assert status == 403


def test_gates_endpoint_is_post_only(port):
    assert request(port, "GET", "/api/gates")[0] == 405


@pytest.mark.parametrize("name", ["../secrets.json", "..\\x.json", "20261009-124735.json/../../x", "x.json"])
def test_agent_run_rejects_paths_outside_results(port, name):
    assert request(port, "GET", f"/api/agent-run?file={name}")[0] == 404


def test_agent_runs_lists_only_well_formed_result_files(port, tmp_path, monkeypatch):
    (tmp_path / "20261018-101500.json").write_text(json.dumps([{"id": "a", "passed": True}, {"id": "b", "passed": False}]))
    (tmp_path / "notes.json").write_text("[]")
    monkeypatch.setattr(web, "RESULTS_DIR", tmp_path)
    status, runs, _ = request(port, "GET", "/api/agent-runs")
    assert status == 200 and runs == [{"file": "20261018-101500.json", "passed": 1, "total": 2}]


def certutil_rule():
    return next(r for r in load_rules() if r.stem == "proc_creation_win_certutil_download")


def evaluate(port, events):
    return request(port, "POST", "/api/evaluate",
                   {"yaml": certutil_rule().path.read_text(encoding="utf-8"), "events": events})


@pytest.mark.parametrize("value", ["2026-12-25", "2026-12-25 10:00:00", "2026-12-25T10:00:00Z", "2026-13-45"])
def test_unquoted_timestamps_in_events_stay_as_written(port, value):
    # YAML turns these into date objects, or fails on the last one. A log only has the text.
    status, res, _ = evaluate(port, f"- UtcTime: {value}\n")
    assert status == 200 and res["ok"]
    assert res["results"][0]["event"] == {"UtcTime": value}


def test_evaluate_accepts_a_whole_fixture_file(port):
    fixture = certutil_rule().fixture_path.read_text(encoding="utf-8")
    status, res, _ = evaluate(port, fixture)
    assert status == 200 and res["ok"]
    assert {r["kind"] for r in res["results"]} == {"true_positive", "true_negative"}
    assert all(r["passed"] for r in res["results"])
    # swapped around, every expectation is wrong and the results say so
    swapped = fixture.replace("true_positives:", "x:").replace("true_negatives:", "true_positives:").replace("x:", "true_negatives:")
    assert not any(r["passed"] for r in evaluate(port, swapped)[1]["results"])


@pytest.mark.parametrize("events", ["true_positives: 5", "true_positives: {name: a}"])
def test_a_malformed_fixture_is_explained(port, events):
    status, res, _ = evaluate(port, events)
    assert status == 200 and not res["ok"] and "true_positives must be a list" in res["error"]


def test_a_fixture_entry_that_is_not_an_event_fails(port):
    status, res, _ = evaluate(port, "true_negatives: [just text]")
    assert status == 200 and res["results"][0]["outcome"] == "invalid" and not res["results"][0].get("passed")


@pytest.mark.parametrize("length", ["abc", "-1"])
def test_bad_content_length_is_refused(port, length):
    assert request(port, "POST", "/api/translate", {}, headers={"Content-Length": length})[0] == 400


def test_unexpected_errors_are_reported_not_dropped(port, monkeypatch):
    def broken():
        raise RuntimeError("boom")

    monkeypatch.setattr(web, "overview", broken)
    status, res, _ = request(port, "GET", "/api/overview")
    assert status == 500 and "boom" in res["error"]


def test_field_map_only_lists_targets_that_cover_the_logsource(port):
    status, data, _ = request(port, "GET", "/api/fieldmap")
    assert status == 200
    other = {"sentinel_signin", "splunk_cloudtrail", "sentinel_cloudtrail", "elastic_cloudtrail"}
    for ls in data["logsources"]:
        assert set(ls["targets"]) == set(TARGETS) - other, ls["title"]
        assert all(list(row["cells"]) == ls["targets"] for row in ls["rows"])


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_browser_code():
    script = Path(__file__).parent / "web" / "app.test.mjs"
    proc = subprocess.run([shutil.which("node"), "--test", str(script)], capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
