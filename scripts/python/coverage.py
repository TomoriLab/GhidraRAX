"""Read per-file LLVM counters and per-class JaCoCo counters, not rounded text."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from .common import CheckError, require


def _metric(label, metric, count, covered, may_be_empty):
    require(
        type(count) is int and type(covered) is int and 0 <= covered <= count,
        f"{label}: invalid {metric} counters",
    )
    require(count or may_be_empty, f"{label}: empty {metric}")
    require(count == covered, f"{label}: {metric} missed {count - covered}/{count}")


def check_rust(path, expected, *, branch_probe=False):
    try:
        doc = json.loads(path.read_text())
        require(isinstance(doc, dict) and len(doc["data"]) == 1, "expected one LLVM summary")
        block = doc["data"][0]
        sources = {Path(item["filename"]).resolve() for item in block["files"]}
        require(
            sources
            and sources == {p.resolve() for p in expected}
            and len(block["files"]) == len(sources),
            "LLVM source inventory mismatch",
        )
        keys = ("branches", "lines", "functions", "regions")
        for item in [*block["files"], {"filename": "total", "summary": block["totals"]}]:
            for key in keys:
                metric = item["summary"][key]
                _metric(
                    item["filename"],
                    key,
                    metric["count"],
                    metric["covered"],
                    key == "branches" and not branch_probe,
                )
                require(metric.get("notcovered", 0) == 0, f"nonzero missed {key}")
        for key in keys:
            for field in ("count", "covered"):
                subtotal = sum(item["summary"][key][field] for item in block["files"])
                require(
                    block["totals"][key][field] == subtotal,
                    f"{key}: file {field} sum {subtotal} differs from total",
                )
        if branch_probe:
            require(block["totals"]["branches"]["count"] == 2, "expected two branches in control")
    except (OSError, ValueError, TypeError, KeyError, IndexError) as e:
        raise CheckError(f"invalid LLVM report {path}: {e}") from e


def _counters(element):
    label = element.get("name", "report")
    metrics = {m.attrib["type"]: m for m in element.findall("counter")}
    require(len(metrics) == len(element.findall("counter")), f"{label}: duplicate counters")
    values = {}
    for key in ("BRANCH", "LINE", "METHOD", "INSTRUCTION"):
        if key == "BRANCH" and key not in metrics:
            # JaCoCo omits branch-free counters. Reconcile them with the surrounding scopes.
            values[key] = 0
            continue
        record = metrics[key].attrib
        missed, covered = int(record["missed"]), int(record["covered"])
        _metric(label, key, missed + covered, covered, False)
        values[key] = covered
    return values


def check_java(path, expected, *, branch_probe=False, declarations=frozenset()):
    try:
        root = ET.parse(path).getroot()
        classes = root.findall(".//class")
        names = {x.attrib["name"] for x in classes}
        require(
            root.tag == "report" and names and names == expected and len(classes) == len(names),
            "JaCoCo class inventory mismatch",
        )
        declared = {item.get("name") for item in classes if not item.findall("counter")}
        require(declared == set(declarations), "unexpected Java class without counters")
        totals = _counters(root)
        aggregate = {key: 0 for key in totals}
        for element in classes:
            if element.get("name") in declared:
                require(not element.findall("method"), "executable Java class missing counters")
                continue
            actual = _counters(element)
            if branch_probe:
                require(actual["BRANCH"] == 2, "expected two BRANCH outcomes in control class")
            methods = element.findall("method")
            for key in ("BRANCH", "METHOD", "INSTRUCTION"):
                if methods:
                    detail = 0
                    for method in methods:
                        for counter in method.findall(f"counter[@type='{key}']"):
                            require(int(counter.attrib["missed"]) == 0, f"missed {key} in method")
                            detail += int(counter.attrib["covered"])
                    require(
                        detail == actual[key],
                        f"{element.get('name')}: {key} methods disagree with class",
                    )
                aggregate[key] += actual[key]
        # Java classes can share lines in one source file. Count these once per source.
        sources = root.findall(".//sourcefile")
        lines = 0
        tags = {name.split("/")[-1] + ".java" for name in declared}
        for source in sources or classes:
            if not source.findall("counter"):
                require(
                    source.get("name") in tags and not source.findall("line"),
                    "empty Java source counters",
                )
            else:
                lines += _counters(source)["LINE"]
        aggregate["LINE"] = lines
        for key, count in aggregate.items():
            require(
                count == totals[key], f"{key}: detail sum {count} differs from total {totals[key]}"
            )
        if branch_probe:
            require(totals["BRANCH"] == 2, "expected two BRANCH outcomes in control")
    except (OSError, ValueError, TypeError, KeyError, ET.ParseError) as e:
        raise CheckError(f"invalid JaCoCo report {path}: {e}") from e
