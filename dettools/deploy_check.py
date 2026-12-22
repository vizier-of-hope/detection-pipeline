"""Decide which SIEMs a CI deploy job can reach, so it skips cleanly when no secrets are set.

Run: python3 -m dettools.deploy_check --environment staging --target all [--limit-to splunk]

Reads <NAME>_SET=true/false flags instead of the secrets themselves, so the check never holds a
credential. A SIEM with none of its secrets set is skipped. A SIEM with only some of them set is
a mistake, not a choice: it stays selected and dettools.deploy fails, naming the missing one.

Writes `target` (splunk, elastic, all, or empty for "nothing to deploy") to $GITHUB_OUTPUT and the
reason for every skip to $GITHUB_STEP_SUMMARY. Stdlib only, so CI needs no install step first.
"""

from __future__ import annotations

import argparse
import os
import sys

REQUIRED_SECRETS = {
    "splunk": ("SPLUNK_URL", "SPLUNK_TOKEN"),
    "elastic": ("KIBANA_URL", "KIBANA_API_KEY"),
}
TARGETS = [*REQUIRED_SECRETS, "all"]


def expand(target: str) -> set[str]:
    """The SIEMs a --target value stands for."""
    return set(REQUIRED_SECRETS) if target == "all" else {target}


def check(target: str, limit_to: str, env: dict[str, str]) -> tuple[str, dict[str, str]]:
    """Return the --target value to deploy ("" for none) and the reason for each skipped SIEM."""
    selected, skipped = [], {}
    for siem, secrets in REQUIRED_SECRETS.items():
        if siem not in expand(target):
            continue
        if siem not in expand(limit_to):
            skipped[siem] = "not deployed to staging in this run"
        elif not any(env.get(f"{name}_SET") == "true" for name in secrets):
            skipped[siem] = "secrets " + " and ".join(f"`{name}`" for name in secrets) + " are not set"
        else:
            selected.append(siem)
    return ("all" if len(selected) == len(REQUIRED_SECRETS) else "".join(selected)), skipped


def _state(target: str) -> str:
    return "partly skipped" if target else "skipped"


def summary(environment: str, target: str, skipped: dict[str, str]) -> str:
    lines = [f"## Deploy to {environment}: {_state(target)}", ""]
    lines += [f"- **{siem}** skipped: {reason}" for siem, reason in skipped.items()]
    if not target:
        lines += ["", "Nothing was deployed. The rules passed every gate, and the compiled queries are in"
                      " the `detections-build` artifact."]
    lines += ["", f"To deploy, add the secrets to the `{environment}` environment"
                  " (README, \"One-time GitHub setup\")."]
    return "\n".join(lines) + "\n"


def _append(path_variable: str, text: str) -> None:
    if path := os.environ.get(path_variable):
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--environment", required=True)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--limit-to", choices=TARGETS, default="all",
                        help="only allow these SIEMs (production: the ones staging deployed)")
    args = parser.parse_args(argv)

    target, skipped = check(args.target, args.limit_to, dict(os.environ))
    _append("GITHUB_OUTPUT", f"target={target}\n")
    print(f"{args.environment}: deploying to {target or 'nothing'}")
    if skipped:
        text = summary(args.environment, target, skipped)
        _append("GITHUB_STEP_SUMMARY", text)
        reasons = "; ".join(f"{siem}: {reason}" for siem, reason in skipped.items()).replace("`", "")
        print(f"::notice title=Deploy to {args.environment} {_state(target)}::{reasons}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
