"""Strict lint driver shared by the checkout and all verification workflows."""

import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from . import ghidra
from .bootstrap import CONFIG, checked
from .common import JDK, NODE, REPORTS, ROOT, TOOLS, CheckError, files, require, run


def workflow_files(root):
    paths = [
        p
        for p in files(root)
        if p.parts[:2] == (".github", "workflows") and p.suffix in (".yml", ".yaml")
    ]
    require(paths, "no workflow inputs")
    return paths


def shell_files(root):
    paths = []
    for path in files(root):
        if path.suffix in (".sh", ".bash"):
            paths.append(path)
        elif not path.suffix and not (root / path).is_symlink():
            with (root / path).open("rb") as f:
                if re.match(rb"^#!.*[/ ](?:ba|da|k|z)?sh\b", f.readline(256)):
                    paths.append(path)
    require(paths, "no shell inputs")
    return paths


def targets():
    """Inventory only; the final job can recount inputs without installing the linters."""
    inventory = files(ROOT)
    markdown = [p for p in inventory if p.suffix == ".md"]
    python = [p for p in inventory if p.suffix == ".py"]
    readme = Path("README.md")
    plan = Path("docs/implementation-plan.ko.md")
    groups = {
        "workflow": workflow_files(ROOT),
        "java": [
            p for p in inventory if p.suffix == ".java" and p.parts[:2] == ("scripts", "java")
        ],
        "java-extension": [
            p for p in inventory if p.suffix == ".java" and p.parts[0] in {"extension", "tests"}
        ],
        "rust-review": [
            p for p in inventory if p.parts[:2] == ("tests", "fixtures") and p.suffix == ".rs"
        ],
        "shell": shell_files(ROOT),
        "links": markdown,
        "svg": [p for p in inventory if p.suffix == ".svg"],
        "web": [p for p in inventory if p.suffix in {".html", ".js", ".mjs", ".cjs", ".css"}],
        "ruff": python,
        "format": python,
        "markdown-readme": [readme],
        "markdown-plan": [plan],
    }
    other = [p for p in markdown if p not in {readme, plan}]
    rust = [p for p in inventory if p.suffix == ".rs" and p.parts[0] == "crates"]
    for check in ("rustfmt", "clippy", "clippy-all"):
        groups[check] = rust
    if other:
        groups["markdown-other"] = other
    require(
        readme in markdown and plan in markdown and groups["svg"] and python,
        "incomplete source inventory",
    )
    require(
        {Path("docs/ui-preview.ko.html"), Path("docs/ui-run-history.ko.html")}
        <= set(groups["web"]),
        "missing preview",
    )
    return groups


def check():
    groups = targets()
    jobs = groups["workflow"]
    for name in ("shellcheck", "actionlint", "jdk"):
        checked(name)
    shellcheck = TOOLS / "bin/shellcheck"
    actionlint = TOOLS / "bin/actionlint"
    require(
        CONFIG["tools"]["shellcheck"]["version"] in run([shellcheck, "--version"]),
        "wrong shellcheck",
    )
    require(
        run([actionlint, "-version"]).splitlines()[0] == CONFIG["tools"]["actionlint"]["version"],
        "wrong actionlint",
    )
    require(run(["node", "-v"]).strip() == "v" + CONFIG["versions"]["node"], "wrong Node version")
    version = re.search(r"libxml version (\d+)", run(["xmllint", "--version"]))
    require(version and version[1] in CONFIG["versions"]["libxml"], "wrong libxml")
    for path in jobs:
        for action in re.findall(r"(?m)^\s*(?:-\s*)?uses:\s*(\S+)", (ROOT / path).read_text()):
            require(
                action.startswith("./") or re.fullmatch(r"[A-Za-z0-9./_-]+@[a-f0-9]{40}", action),
                f"{path}: unpinned action {action}",
            )
    tools = {
        "java": [JDK / "java", "-jar", checked("checkstyle"), "-c", ROOT / "ci/checkstyle.xml"],
        "java-extension": [
            JDK / "java",
            "-jar",
            checked("checkstyle"),
            "-c",
            ROOT / "ci/checkstyle.xml",
        ],
        "rust-review": ["rustfmt", "--edition", "2024", "--check"],
        "rustfmt": ["cargo", "rax-fmt"],
        "clippy": ["cargo", "rax-clippy"],
        "clippy-all": ["cargo", "rax-clippy-all"],
        "workflow": [actionlint, "-no-color", "-shellcheck", shellcheck],
        "shell": [shellcheck],
        "links": ["node", "scripts/js/links.mjs"],
        "svg": ["xmllint", "--nonet", "--noout"],
        "web": [NODE / "biome", "lint", "--max-diagnostics=none", "--error-on-warnings"],
        "ruff": [sys.executable, "-m", "ruff", "check"],
        "format": [sys.executable, "-m", "ruff", "format", "--check"],
        "markdown-readme": [
            NODE / "markdownlint-cli2",
            "--config",
            "ci/readme.markdownlint-cli2.jsonc",
        ],
        "markdown-plan": [
            NODE / "markdownlint-cli2",
            "--config",
            "ci/plan.markdownlint-cli2.jsonc",
        ],
        "markdown-other": [NODE / "markdownlint-cli2"],
    }
    failures = []
    REPORTS.mkdir(exist_ok=True)
    counts = {}
    for name, paths in groups.items():
        count = len(paths)
        try:
            if name == "java":
                with TemporaryDirectory() as d:
                    run(
                        [
                            JDK / "javac",
                            "-proc:none",
                            "--release",
                            "25",
                            "-Xlint:all",
                            "-Werror",
                            "-d",
                            d,
                            *paths,
                        ]
                    )
            if name == "java-extension":
                require(paths, "missing extension lint inputs")
                ghidra.gradle(
                    "compileJava",
                    "compileTestJava",
                    "checkstyleMain",
                    "checkstyleTest",
                    "compileHostTestJava",
                    "checkstyleHostTest",
                    log="gradle-lint",
                )
            if name in ("rustfmt", "clippy", "clippy-all"):
                require(paths, "empty Rust lint inputs")
                info = run(tools[name], timeout=1800)
            else:
                info = run([*tools[name], *paths])
            counts[name] = count
            if name.startswith("markdown"):
                require(f"Linting: {count} file" in info, f"missing {name} files\n{info}")
            if name == "web":
                require(f"Checked {count} file" in info, f"missing web files\n{info}")
            print(f"{name}: {count} input(s) OK")
        except CheckError as exc:
            info = str(exc)
            failures.append(info)
        (REPORTS / f"lint-{name}.log").write_text(info)
    require(not failures, "\n".join(failures))
    return counts
