"""Report checks independently, even when another check fails."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import cargo_red, checks, policy, product
from .common import REPORTS, ROOT, CheckError, host, require, run, sha256, toml, write_json

JOBS = (
    "preflight",
    "architecture",
    "license-check",
    "lint",
    "verification-tests",
    "semantic-checks",
    "rust-tests",
    "coverage",
    "red-proof",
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
    dirty = bool(run(["git", "status", "--porcelain"])) if revision != "local" else True
    head = args.head or (os.getenv("PR_HEAD_SHA", "") if args.github else revision)
    if args.github:
        require(not dirty, "GitHub checks require a clean checkout")
        require(event != "pull_request" or head, "missing pull request head")
        require(os.environ.get("GITHUB_SHA") == revision, "checkout differs from workflow revision")
        if event == "workflow_dispatch":
            require(
                os.getenv("GITHUB_REF") == "refs/heads/main"
                and os.getenv("GITHUB_REF_PROTECTED") == "true",
                "release rehearsal requires protected main",
            )
    require(
        set(JOBS) == policy.stage_jobs(policy.SUPPORTED, {"rust"}, changes=True),
        "inconsistent job list",
    )
    needs = {}
    if args.job == "quality-gate":
        needs = json.loads(os.environ["STAGE_NEEDS"])
    selected = JOBS if args.job == "all" else (args.job,)
    failures = []
    red_required = False
    for name in selected:
        target = REPORTS / f"{name}.json"
        target.unlink(missing_ok=True)
        if "preflight" in failures and name != "quality-gate":
            needs[name] = {"result": "skipped", "outputs": {}}
            continue
        if name == "red-proof" and args.job == "all" and not red_required:
            needs[name] = {"result": "skipped", "outputs": {}}
            continue
        try:
            report = {
                "job": name,
                "revision": revision,
                "event": event,
                "stage": policy.SUPPORTED,
                "working_tree": dirty,
                "manifest": sha256(ROOT / "ci/stage.toml"),
                "coverage": "pending",
                "publication": "blocked",
                "product_zip": False,
            }
            if name == "preflight":
                state = policy.preflight(event, args.ref, args.base, head=head)
                red_required = state["red_required"]
                report.update(state)
                config = toml(ROOT / "ci/stage.toml")
                counts = {
                    "files": len(config["required_files"]),
                    "tests": len(config["required_tests"]),
                }
                count = state["files"]
            elif name == "quality-gate":
                count = policy.check_receipts(needs, revision, event, args.base, head)
                report["measurement"] = json.loads(needs["coverage"]["outputs"]["receipt"])[
                    "measurement"
                ]
                report["coverage"] = "100%"
                counts = {"jobs": count}
                report["dependencies"] = {job: info["result"] for job, info in needs.items()}
            else:
                if name == "coverage":
                    counts, report["measurement"] = product.measure(revision)
                    report["coverage"] = "100%"
                elif name == "red-proof":
                    require(event == "pull_request", "red-proof requires a pull request")
                    proof = cargo_red.verify(ROOT, args.base, head, revision, REPORTS)
                    report["proof"] = proof
                    counts = {"assertions": len(proof["assertions"])}
                else:
                    counts = checks.verify(name)
                if name == "check-version":
                    count = sum(counts.values())
                else:
                    expected = policy.expected_counts(toml(ROOT / "ci/stage.toml"))[name]
                    count = policy.check_counts(name, counts, expected)
            if "product" not in report:
                report["product"] = product.identity(toml(ROOT / "ci/stage.toml"))
            report["counts"] = counts
            require(count > 0, "zero checks")
            report.update(count=count, result="success")
            write_json(target, report)
            output = json.dumps(report, separators=(",", ":"))
            needs[name] = {"result": "success", "outputs": {"receipt": output}}
            message = f"{count} checks, stage {policy.SUPPORTED}, product coverage {report['coverage']}, publication blocked"
            print(f"PASS {name}: {message}", flush=True)
            if args.github:
                with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
                    print("receipt=" + output, file=stream)
                with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as stream:
                    print(f"**{name}** passed ({message}).", file=stream)
                    if "measurement" in report:
                        for key, values in report["measurement"]["metrics"].items():
                            print(
                                f"- {product.MODULE} {key} {values['covered']}/{values['count']}",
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
            if args.github:
                from html import escape

                with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as stream:
                    print(f"**{name}** failed.\n<pre>{escape(str(err)[:8000])}</pre>", file=stream)
    return int(bool(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", nargs="?", default="all", choices=[*JOBS, "check-version", "all"])
    parser.add_argument("--event", default="local")
    parser.add_argument("--base", default="")
    parser.add_argument("--ref", default="")
    parser.add_argument("--head", default="")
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
