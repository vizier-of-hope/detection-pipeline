"""The CI deploy jobs skip a SIEM only when none of its secrets are set."""

import pytest

from dettools import deploy_check

SPLUNK = {"SPLUNK_URL_SET": "true", "SPLUNK_TOKEN_SET": "true"}
ELASTIC = {"KIBANA_URL_SET": "true", "KIBANA_API_KEY_SET": "true"}


@pytest.mark.parametrize("target, limit_to, env, expected, skipped", [
    ("all", "all", {}, "", {"splunk", "elastic"}),
    ("all", "all", {k: "false" for k in SPLUNK | ELASTIC}, "", {"splunk", "elastic"}),
    ("all", "all", SPLUNK | ELASTIC, "all", set()),
    ("all", "all", SPLUNK, "splunk", {"elastic"}),
    ("splunk", "all", ELASTIC, "", {"splunk"}),
    ("elastic", "all", SPLUNK | ELASTIC, "elastic", set()),
    # Half-configured is a mistake: keep it selected so dettools.deploy fails loudly.
    ("splunk", "all", {"SPLUNK_URL_SET": "true", "SPLUNK_TOKEN_SET": "false"}, "splunk", set()),
    # Production never gets a SIEM that staging skipped.
    ("all", "splunk", SPLUNK | ELASTIC, "splunk", {"elastic"}),
    ("elastic", "splunk", SPLUNK | ELASTIC, "", {"elastic"}),
])
def test_check_selects_only_configured_siems(target, limit_to, env, expected, skipped):
    selected, reasons = deploy_check.check(target, limit_to, env)
    assert selected == expected
    assert set(reasons) == skipped


def test_skip_is_reported_to_github(tmp_path, monkeypatch, capsys):
    for name in SPLUNK | ELASTIC:
        monkeypatch.delenv(name, raising=False)
    output, step_summary = tmp_path / "output", tmp_path / "summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(step_summary))
    assert deploy_check.main(["--environment", "staging", "--target", "all"]) == 0
    assert output.read_text(encoding="utf-8") == "target=\n"
    text = step_summary.read_text(encoding="utf-8")
    assert "Deploy to staging: skipped" in text
    assert "`SPLUNK_URL` and `SPLUNK_TOKEN` are not set" in text
    assert "::notice title=Deploy to staging skipped::" in capsys.readouterr().out
