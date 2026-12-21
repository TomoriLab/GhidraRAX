"""Enforce the Rust package and Java bytecode boundaries in the approved plan."""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from pathlib import Path
from tempfile import TemporaryDirectory

from .bootstrap import checked
from .common import JDK, ROOT, require, run, toml


def policy():
    return toml(ROOT / "ci/architecture.toml")


def check_graph(edges, rules, product=None):
    allowed = rules["rust"]
    external = rules["external"]
    visiting = set()
    visited = set()

    def visit(node, path):
        require(node not in visiting, "cycle: " + " -> ".join([*path, node]))
        if node in visited:
            return
        visiting.add(node)
        for dep in edges.get(node, ()):
            if dep in allowed:
                visit(dep, [*path, node])
        visiting.remove(node)
        visited.add(node)

    for source in sorted(set(edges) & allowed.keys()):
        visit(source, [])
    for source in sorted(set(edges) & allowed.keys()):
        for dep in sorted(edges[source]):
            if dep in allowed:
                require(dep in allowed[source], f"forbidden edge: {source} -> {dep}")
        # Include inactive optional edges. Development dependencies do not ship.
        banned = set(external["ui_only"]) if source != "rax-ui" else set()
        if source in external["domain_layers"]:
            banned.update(external["infrastructure"])
        pending = deque([[source]])
        seen = set()
        while pending:
            path = pending.popleft()
            here = path[-1]
            if here in seen:
                continue
            seen.add(here)
            require(here not in banned, "forbidden product dependency: " + " -> ".join(path))
            for dep in (edges if product is None else product).get(here, ()):
                pending.append([*path, dep])


def check_rust(root: Path):
    data = json.loads(run(["cargo", "rax-metadata", "--offline"], root))
    rules = policy()
    names = {p["id"]: p["name"] for p in data["packages"]}
    members = {names[key] for key in data["workspace_members"]}
    require(members and members <= rules["rust"].keys(), f"unknown or empty workspace: {members}")
    edges = defaultdict(set)
    product = defaultdict(set)
    for package in data["packages"]:
        name = package["name"]
        edges.setdefault(name, set())
        for dep in package["dependencies"]:
            actual = dep["name"]
            if actual in members:
                require(
                    dep.get("path")
                    and Path(dep["path"]).resolve() == (root / "crates" / actual).resolve(),
                    f"{name}: invalid internal source {actual}",
                )
            edges[name].add(actual)
            if dep.get("kind") != "dev":
                product[name].add(actual)
    for node in data["resolve"]["nodes"]:
        name = names[node["id"]]
        for dep in node["deps"]:
            actual = names[dep["pkg"]]
            edges[name].add(actual)
            if any(k["kind"] != "dev" for k in dep["dep_kinds"]):
                product[name].add(actual)
    check_graph(edges, rules, product)
    return len(members)


def _layer(package: str, rules: dict) -> str:
    parts = package.split(".")
    require(
        len(parts) >= 2 and parts[0] == "ghidrarax" and parts[1] in rules,
        f"unregistered Java package: {package!r}",
    )
    return parts[1]


def check_java(sources: Path, *, classpath=None):
    rules = policy()["java"]
    java = sorted(sources.rglob("*.java"))
    inner = []
    for path in java:
        relative = path.relative_to(sources)
        # The directory is only a consistency check. Compiled names are checked again below.
        source = re.sub(r"/\*.*?\*/|//[^\n]*", " ", path.read_text(), flags=re.DOTALL)
        declaration = re.search(r"\bpackage\s+([\w.]+)\s*;", source)
        require(declaration, f"{relative}: missing Java package")
        package = declaration[1]
        layer = _layer(package, rules)
        require(
            package.split(".") == list(relative.parent.parts),
            f"{relative}: package {package} does not match its directory",
        )
        if layer in {"domain", "application"}:
            inner.append(path)
    require(inner, "missing Java domain and application sources")
    with TemporaryDirectory() as folder:
        tmp = Path(folder)
        classes = tmp / "classes"
        args = [JDK / "javac", "-proc:none", "--release", "25", "-Xlint:all", "-Werror"]
        run([*args, "--limit-modules", "java.base", "-d", tmp / "base", *inner])
        options = ["-classpath", classpath] if classpath else []
        run([*args, *options, "-d", classes, *java])
        own = {}
        for file in classes.rglob("*.class"):
            name = ".".join(file.relative_to(classes).with_suffix("").parts)
            own[name] = _layer(name.rpartition(".")[0], rules)
        require(own, "no Java classes compiled")
        jar = tmp / "check.jar"
        run([JDK / "jar", "--create", "--file", jar, "-C", classes, "."])
        listing = run(
            [
                JDK / "jdeps",
                "--multi-release",
                "25",
                *options,
                "-verbose:class",
                "-filter:none",
                jar,
            ]
        )
        checked_classes = set()
        for line in listing.splitlines():
            if not line.startswith(" ") or " -> " not in line:
                continue
            fields = line.split()
            require(len(fields) >= 4 and fields[1] == "->", f"unknown jdeps record: {line}")
            left, _, right, origin = fields[:4]
            require(left in own, f"unknown Java class: {left}")
            checked_classes.add(left)
            if right in own:
                require(
                    own[right] == own[left] or own[right] in rules[own[left]],
                    f"forbidden Java edge: {left} -> {right}",
                )
            else:
                require(
                    not right.startswith("ghidrarax.") and origin != "not",
                    f"unresolved Java edge: {left} -> {right}",
                )
                if own[left] in {"domain", "application"}:
                    require(origin == "java.base", f"{left} -> {right} outside java.base")
        require(
            checked_classes == own.keys(), f"jdeps skipped classes: {own.keys() - checked_classes}"
        )
    return len(java)


def verify():
    checked("jdk")
    rules = policy()
    doc = (ROOT / "docs/implementation-plan.ko.md").read_text()
    for lang, group in (("rust", "Rust 크레이트"), ("java", "Java 패키지")):
        body = doc.split(f"| {group} |", 1)[1].split("\n\n", 1)[0]
        records = {}
        for row in body.splitlines():
            if row.startswith("| " + chr(96)):
                cells = row.split("|")
                records[cells[1].strip().strip(chr(96))] = re.findall(
                    r"\x60([a-z-]+)\x60", cells[-2]
                )
        require(
            records == rules[lang], f"{lang} allowlist differs from architecture table: {records}"
        )
