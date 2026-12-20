"""Offline verifier for the desktop-review record. There is no deployment at stage 0."""

import json
from hashlib import sha256
from itertools import product

KEY = ("run_id", "run_attempt", "source_revision", "build_id", "artifact_id", "zip_sha256")
PLATFORMS = set(product(("official", "debian"), ("wayland", "x11")))


def unique(fields):
    obj = dict(fields)
    if len(obj) != len(fields):
        raise ValueError("duplicate approval key")
    return obj


def validate_approval(history, identity, archive, environment, reviewers, targets):
    """Require a single matching review, even if there are other run attempts."""
    if set(targets) != PLATFORMS or any(
        not isinstance(identity.get(k), str) or not identity[k] for k in KEY
    ):
        return False
    if sha256(archive).hexdigest() != identity["zip_sha256"]:
        return False
    valid = 0
    for review in history:
        try:
            if review["state"] != "approved" or review["user"]["id"] not in reviewers:
                continue
            if environment not in {item["id"] for item in review["environments"]}:
                continue
            line = review["comment"]
            if (
                not isinstance(line, str)
                or len(line.encode()) > 800
                or "\n" in line
                or "\r" in line
            ):
                continue
            record = json.loads(line, object_pairs_hook=unique)
            if (
                not isinstance(record, dict)
                or set(record) != {"id", "r", "v"}
                or type(record["v"]) is not int
                or record["v"] != 1
            ):
                continue
            if record["id"] != [identity[k] for k in KEY]:
                continue
            rows = record["r"]
            if not isinstance(rows, list) or len(rows) != 4:
                continue
            if not all(
                isinstance(row, list) and len(row) == 8 and all(type(v) is str and v for v in row)
                for row in rows
            ):
                continue
            if {tuple(row[:2]) for row in rows} != PLATFORMS:
                continue
            if all(
                row[1] == row[2]
                and tuple(row[2:7]) == targets[tuple(row[:2])]
                and row[7] == "111111"
                for row in rows
            ):
                valid += 1
        except (ValueError, TypeError, KeyError):
            continue
    return valid == 1
