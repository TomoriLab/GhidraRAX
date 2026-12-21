"""Report checks independently, even when another check fails."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import acceptance, cargo_red, checks, distribution, measurement, policy, product
from .common import REPORTS, ROOT, CheckError, host, require, run, sha256, toml, write_json

JOBS = (
    "preflight",
    "architecture",
    "license-check",
    "lint",
    "verification-tests",
    "semantic-checks",
    "rust-tests",
    "java-tests",
    "integration",
    "coverage",
    "red-proof",
    "package-smoke",
    "desktop-acceptance",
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
        set(JOBS)
        == policy.stage_jobs(
            policy.SUPPORTED, {"rust", "java"}, changes=True, event="workflow_dispatch"
        ),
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
        if ("preflight" in failures and name != "quality-gate") or (
            name == "package-smoke" and failures
        ):
            needs[name] = {"result": "skipped", "outputs": {}}
            continue
        if (
            name == "desktop-acceptance"
            and event not in ("tag", "workflow_dispatch")
            and args.job == "all"
        ):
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
                report["product_zip"] = True
                report["archive"] = json.loads(needs["package-smoke"]["outputs"]["receipt"])[
                    "archive"
                ]
                if args.github:
                    artifact = needs["package-smoke"]["outputs"].get("artifact_id", "")
                    require(
                        artifact.isdigit() and int(artifact) > 0,
                        "package-smoke: missing artifact ID",
                    )
                    received = REPORTS / "download" / report["archive"]["filename"]
                    require(
                        received.is_file() and sha256(received) == report["archive"]["sha256"],
                        "package-smoke: downloaded ZIP mismatch",
                    )
                    source_id = needs["package-smoke"]["outputs"].get("source_id", "")
                    source = report["archive"]["source"]
                    path = REPORTS / "download" / source["filename"]
                    require(
                        source_id.isdigit()
                        and int(source_id) > 0
                        and source_id != artifact
                        and path.is_file()
                        and sha256(path) == source["sha256"],
                        "package-smoke: source artifact does not match",
                    )
                    report["source_id"] = source_id
                    report["artifact_id"] = artifact
                counts = {"jobs": count}
                report["dependencies"] = {job: info["result"] for job, info in needs.items()}
            else:
                if name == "coverage":
                    counts, report["measurement"] = measurement.measure(revision)
                    report["coverage"] = "100%"
                elif name == "package-smoke":
                    counts, report["archive"] = distribution.execute(revision)
                    report["product_zip"] = True
                elif name == "desktop-acceptance":
                    require(
                        args.github and event in ("tag", "workflow_dispatch"),
                        "protected workflow required",
                    )
                    receipt = json.loads(os.environ["PACKAGE_RECEIPT"])
                    distribution.check_artifact(
                        receipt["archive"], revision, toml(ROOT / "ci/stage.toml")
                    )
                    record = acceptance.fetch(receipt, os.environ["ZIP_ID"])
                    report["review"] = record
                    counts = {"environments": len(record["environments"])}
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
                    expected = policy.expected_counts(
                        toml(ROOT / "ci/stage.toml"),
                        base=args.base if name == "red-proof" else None,
                    )[name]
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
                        for module, measurement_report in report["measurement"].items():
                            metrics = ", ".join(
                                f"{metric} {v['covered']}/{v['count']}"
                                for metric, v in measurement_report["metrics"].items()
                            )
                            print(f"- {module} {metrics}", file=stream)
                    if "archive" in report:
                        print(f"ZIP SHA-256 {report['archive']['sha256']}", file=stream)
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
