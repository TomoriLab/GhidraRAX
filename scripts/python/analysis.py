"""Compare guest-specific analysis counts with the independently labelled cases."""

import csv
from collections import Counter

from .common import REPORTS, ROOT, require, toml, write_json

GUESTS = ["x86-64", "AArch64"]
FEATURES = {"branch", "strings", "fields"}


def labels():
    totals = Counter()
    positives = Counter()
    negatives = Counter()
    for name in ["branch-proofs", "analysis-cases"]:
        path = ROOT / "tests/fixtures" / f"{name}.tsv"
        with path.open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                key = row["guest"], row.get("type", "branch")
                totals[key] += 1
                # A completed probe for an unsupported inference must emit no claim.
                if row["expected"] in {"-", "unresolved"}:
                    negatives[key] += 1
                else:
                    positives[key] += len(row["expected"].split(","))
    required = {(guest, feature) for guest in GUESTS for feature in FEATURES}
    require(totals.keys() == positives.keys() == negatives.keys() == required, "empty analysis set")
    return totals, positives, negatives


def scores(output):
    thresholds = toml(ROOT / "ci/analysis.toml")
    require(thresholds.keys() == FEATURES, "incomplete analysis thresholds")
    totals, positives, negatives = labels()
    result = {}
    for line in output.splitlines():
        if not line.startswith("RAX_ANALYSIS"):
            continue
        columns = line.split()
        require(len(columns) == 10 and columns[0] == "RAX_ANALYSIS", "malformed analysis row")
        guest, kind = key = tuple(columns[1:3])
        name = f"{guest}.{kind}"
        require(key in totals and name not in result, "unexpected or duplicate analysis group")
        require(all(item.isdecimal() for item in columns[3:]), "invalid analysis counter")
        tp, fp, fn, tn, pending, negative_errors, cases = map(int, columns[3:])
        target = thresholds[kind]
        require(
            target["architectures"] == GUESTS
            and target["min_precision"] == target["min_recall"] == 1
            and target["max_false_positives"] == 0
            and target["unknown_is_negative"] is False,
            f"{name}: changed acceptance criteria",
        )
        require(
            tp > 0
            and tp + fn == positives[key]
            and tn + negative_errors == negatives[key]
            and not pending
            and cases == totals[key],
            f"{name}: incomplete or mismatched labels",
        )
        precision = tp / (tp + fp)
        recall = tp / (tp + fn)
        require(
            precision >= target["min_precision"]
            and recall >= target["min_recall"]
            and negative_errors <= target["max_false_positives"],
            f"{name}: unmet accuracy threshold",
        )
        result[name] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "completed": cases,
            "incomplete": pending,
            "precision": precision,
            "recall": recall,
            "negative_errors": negative_errors,
        }
    require(len(result) == len(totals), "missing analysis groups")
    return result


def verify():
    metrics = scores((REPORTS / "semantic-rust.log").read_text())
    write_json(REPORTS / "analysis.json", metrics)
    for key, values in sorted(metrics.items()):
        print(key, values)
    return len(metrics)
