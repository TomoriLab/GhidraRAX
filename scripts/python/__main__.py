"""Report checks independently, even when another check fails."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import checks, policy
from .common import REPORTS, ROOT, CheckError, host, require, run, sha256, toml, write_json

JOBS = (
    "preflight",
    "architecture",
    "license-check",
    "lint",
    "verification-tests",
    "semantic-checks",
    "quality-gate",
)


def execute(args):
    REPORTS.mkdir(parents=True, exist_ok=True)
    # A failed preflight must never leave yesterday's successful gate in place.
    (REPORTS / "quality-gate.json").unlink(missing_ok=True)
    host()
    checks.environment()
    event = args.event
    revision = run(["git", "rev-parse", "HEAD"]).strip() if (ROOT / ".git").exists() else "local"
    if args.github:
        require(os.environ.get("GITHUB_SHA") == revision, "checkout differs from workflow revision")
        if event == "workflow_dispatch":
            require(
                os.getenv("GITHUB_REF") == "refs/heads/main"
                and os.getenv("GITHUB_REF_PROTECTED") == "true",
                "release rehearsal requires protected main",
            )
    require(set(JOBS) == policy.BASE_JOBS, "inconsistent job list")
    needs = {}
    if args.job == "quality-gate":
        needs = json.loads(os.environ["STAGE_NEEDS"])
    selected = JOBS if args.job == "all" else (args.job,)
    failures = []
    for name in selected:
        target = REPORTS / f"{name}.json"
        target.unlink(missing_ok=True)
        if "preflight" in failures and name != "quality-gate":
            needs[name] = {"result": "skipped", "outputs": {}}
            continue
        try:
            report = {
                "job": name,
                "revision": revision,
                "event": event,
                "stage": policy.SUPPORTED,
                "manifest": sha256(ROOT / "ci/stage.toml"),
                "coverage": "unmeasured",
                "publication": "blocked",
                "product_zip": False,
            }
            if name == "preflight":
                state = policy.preflight(event, args.ref, args.base)
                report.update(state)
                config = toml(ROOT / "ci/stage.toml")
                counts = {
                    "files": len(config["required_files"]),
                    "tests": len(config["required_tests"]),
                }
                count = state["files"]
            elif name == "quality-gate":
                count = policy.check_receipts(needs, revision, event)
                counts = {"jobs": count}
                report["dependencies"] = {job: info["result"] for job, info in needs.items()}
            else:
                counts = checks.verify(name)
                if name == "check-version":
                    count = counts["version"]
                else:
                    expected = policy.expected_counts(toml(ROOT / "ci/stage.toml"))[name]
                    count = policy.check_counts(name, counts, expected)
            report["counts"] = counts
            require(count > 0, "zero checks")
            report.update(count=count, result="success")
            write_json(target, report)
            output = json.dumps(report, separators=(",", ":"))
            needs[name] = {"result": "success", "outputs": {"receipt": output}}
            print(
                f"PASS {name}: {count} checks, product coverage unmeasured, publication blocked",
                flush=True,
            )
            if args.github:
                with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
                    print("receipt=" + output, file=stream)
                with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as stream:
                    print(
                        f"**{name}** passed ({count}). Stage 0, product coverage unmeasured, publication blocked.",
                        file=stream,
                    )
        except (
            CheckError,
            OSError,
            ValueError,
            KeyError,
            subprocess.SubprocessError,
            AssertionError,
        ) as err:
            needs[name] = {"result": "failure", "outputs": {}}
            failures.append(name)
            write_json(
                target, {"job": name, "revision": revision, "result": "failure", "error": str(err)}
            )
            print(f"FAIL {name}: {err}", file=sys.stderr, flush=True)
    return int(bool(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", nargs="?", default="all", choices=[*JOBS, "check-version", "all"])
    parser.add_argument("--event", default="local")
    parser.add_argument("--base", default="")
    parser.add_argument("--ref", default="")
    parser.add_argument("--github", action="store_true")
    args = parser.parse_args()
    try:
        require(not args.github or args.job != "all", "GitHub jobs must run separately")
        return execute(args)
    except (CheckError, OSError, KeyError, ValueError) as e:
        print(f"FAIL {args.job}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
