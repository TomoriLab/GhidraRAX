"""Bind a protected desktop review to one run, one attempt and the actual ZIP bytes."""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

from .common import REPORTS, ROOT, require, toml, write_json
from .desktop import KEY, PLATFORMS, unique, validate_approval

COLUMNS = ("host", "session", "backend", "ghidra", "jdk", "plasma", "ime", "checks")


def number(text):
    require(isinstance(text, str) and re.fullmatch(r"[1-9][0-9]*", text), "positive ID required")
    return int(text)


def identity(receipt, artifact):
    item = receipt["archive"]
    build = item["build"]
    values = (
        os.getenv("GITHUB_RUN_ID"),
        os.getenv("GITHUB_RUN_ATTEMPT"),
        build["source_revision"],
        build["build_id"],
        artifact,
        item["sha256"],
    )
    for field in (values[0], values[1], artifact):
        number(field)
    require(
        values[2] == os.getenv("GITHUB_SHA")
        and re.fullmatch("[0-9a-f]{40}(?:[0-9a-f]{24})?", values[2]),
        "wrong source revision",
    )
    require(
        re.fullmatch(r"[0-9a-f-]{36}", values[3]) and re.fullmatch("[0-9a-f]{64}", values[5]),
        "invalid release identity",
    )
    return dict(zip(KEY, values, strict=True))


def targets():
    matrix = {}
    config = toml(ROOT / "ci/toolchains.toml")
    plasma, ime = (os.environ.get(name, "") for name in ["RAX_PLASMA_VERSION", "RAX_IME"])
    require(
        all(re.fullmatch(r"[\w.+-]{1,64}", v) for v in (plasma, ime)),
        "configure the desktop target versions before rehearsal",
    )
    for host, session in sorted(PLATFORMS):
        systems = config["hosts"][host]
        jdk = config["tools"]["jdk"]["version"] if host == "official" else systems["jdk"]
        matrix[host, session] = (session, systems["ghidra"], jdk, plasma, ime)
    return matrix


def template(identity):
    record = {
        "v": 1,
        "id": [identity[k] for k in KEY],
        "r": [[*key, *row, "000000"] for key, row in targets().items()],
    }
    text = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    require(len(text.encode()) <= 800, "desktop review exceeds 800 bytes")
    return text


def verify(receipt, artifact, archive, history):
    stamp = identity(receipt, artifact)
    require(archive.name == receipt["archive"]["filename"], "wrong artifact filename")
    content = archive.read_bytes()
    expected = targets()
    environment = number(os.environ.get("RAX_REVIEW_ENVIRONMENT"))
    approved = {number(n.strip()) for n in os.environ.get("RAX_REVIEWERS", "").split(",")}
    require(isinstance(history, list), "invalid approval history")
    matching = []
    for review in history:
        if not isinstance(review, dict):
            continue
        user = review.get("user", {})
        environments = review.get("environments")
        if (
            not isinstance(user, dict)
            or type(user.get("id")) is not int
            or not isinstance(environments, list)
            or not any(
                isinstance(item, dict) and type(item.get("id")) is int and item["id"] == environment
                for item in environments
            )
        ):
            continue
        if validate_approval([review], stamp, content, environment, approved, expected):
            matching.append(review)
    require(len(matching) == 1, "expected exactly one authorized desktop review for this attempt")
    review = matching[0]
    rows = json.loads(review["comment"], object_pairs_hook=unique)["r"]
    return {
        "reviewer": review["user"]["id"],
        "environment": environment,
        "identity": stamp,
        "environments": [dict(zip(COLUMNS, row, strict=True)) for row in rows],
    }


def fetch(receipt, artifact):
    # Only the protected review and final gate receive a read-only token.
    run = number(os.getenv("GITHUB_RUN_ID"))
    repo = os.environ["GITHUB_REPOSITORY"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", repo), "invalid repository")
    response = subprocess.run(
        ["gh", "api", "--method", "GET", f"repos/{repo}/actions/runs/{run}/approvals"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=60,
        check=True,
    )
    history = json.loads(response.stdout, object_pairs_hook=unique)
    name = receipt["archive"]["filename"]
    require(Path(name).name == name, "unexpected download path")
    result = verify(receipt, artifact, REPORTS / "download" / name, history)
    write_json(REPORTS / "desktop-evidence.json", result)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("operation", choices=("template", "check"))
    cli.add_argument("file", nargs="?", type=Path)
    args = cli.parse_args()
    receipt = json.loads(os.getenv("PACKAGE_RECEIPT", "{}"), object_pairs_hook=unique)
    if args.operation == "template":
        text = template(identity(receipt, os.getenv("ZIP_ID")))
        url = os.environ["ZIP_URL"]
        require(re.fullmatch("https://[a-zA-Z0-9./_-]+", url), "invalid archive link")
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf8") as summary:
            print(f"[Download the verified ZIP]({url})", file=summary)
            print(
                "Review Hangul composition, commit, 100%, 150%, keyboard navigation and Listing focus in order.",
                file=summary,
            )
            print(
                "Use the exact run, attempt, source, build, artifact and digest below. Change only the six results per row.",
                file=summary,
            )
            print("\n    " + text, file=summary)
    else:
        record = args.file.read_text().removesuffix("\n")
        require(
            len(record.encode()) <= 800 and "\n" not in record and "\r" not in record,
            "invalid comment size",
        )
        fields = json.loads(record, object_pairs_hook=unique)
        require(
            fields["v"] == 1 and set(fields) == {"v", "r", "id"} and len(fields["id"]) == 6,
            "invalid format",
        )
        expected = json.loads(template(dict(zip(KEY, fields["id"], strict=True))))
        for row in expected["r"]:
            row[-1] = "111111"
        require(fields == expected and type(fields["v"]) is int, "incomplete review")
        print("Format passed. The workflow also verifies the run, ZIP and approver.")


if __name__ == "__main__":
    main()
