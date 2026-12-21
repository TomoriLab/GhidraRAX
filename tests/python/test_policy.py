import unittest
from pathlib import Path

from scripts.python.common import CheckError
from scripts.python.policy import Stage, check_transition, stage_jobs, validate_gate


class PolicyTests(unittest.TestCase):
    def test_rust_introduction_does_not_require_a_zip(self):
        jobs = stage_jobs("1a", {"rust"}, changes=True)
        self.assertIn("red-proof", jobs)
        self.assertIn("coverage", jobs)
        self.assertNotIn("java-tests", jobs)
        self.assertNotIn("package-smoke", jobs)

    def test_cannot_downgrade_or_hide_code(self):
        for prior, current in [("1a", "0"), ("2", "1b")]:
            with self.assertRaisesRegex(CheckError, "downgrade"):
                check_transition(Stage(prior, {"rust"}), Stage(current, {"rust"}))
        with self.assertRaisesRegex(CheckError, "module"):
            check_transition(Stage("1a", {"rust"}), Stage("1a", {"java"}))

    def test_failure_or_omission_is_not_success(self):
        required = stage_jobs("0", set()) - {"quality-gate"}
        ok = dict.fromkeys(required, "success")
        validate_gate(required, ok)
        for job in required:
            for bad in ("skipped", "cancelled", "failure", None):
                mutated = ok.copy()
                if bad is None:
                    del mutated[job]
                else:
                    mutated[job] = bad
                with self.subTest(job=job, bad=bad), self.assertRaisesRegex(CheckError, job):
                    validate_gate(required, mutated)

    def test_selected_code_sets_minimum(self):
        from scripts.python.policy import detect

        self.assertEqual(detect([Path("crates/rax-core/src/lib.rs")]).name, "1a")
        self.assertEqual(detect([Path("extension/src/main/java/Program.java")]).name, "1a")
        self.assertEqual(
            detect(
                [
                    Path("crates/rax-worker/Cargo.toml"),
                    Path("crates/rax-ui/Cargo.toml"),
                    Path("extension/build.gradle"),
                ]
            ).name,
            "1b",
        )
        self.assertEqual(detect([Path("unlisted/src/example.rs")]).name, "1a")

    def test_desktop_gate_only_at_release(self):
        for event, active in [
            ("pull_request", False),
            ("merge_group", False),
            ("workflow_dispatch", True),
            ("tag", True),
        ]:
            self.assertEqual(
                "desktop-acceptance" in stage_jobs("2", {"rust", "java"}, event=event), active
            )


class ReceiptTests(unittest.TestCase):
    def test_receipts_are_bound_to_job_policy_and_implementation(self):
        import json

        from scripts.python import distribution, product, version
        from scripts.python.common import ROOT, sha256
        from scripts.python.policy import SUPPORTED, active_jobs, check_receipts

        revision = "f" * 40
        required = active_jobs("local")

        from scripts.python.common import toml
        from scripts.python.policy import expected_counts

        cfg = toml(ROOT / "ci/stage.toml")
        budgets = expected_counts(cfg)
        identity = product.identity(cfg)

        def summary(name):
            return {
                "job": name,
                "product": identity,
                "revision": revision,
                "stage": SUPPORTED,
                "event": "local",
                "publication": "blocked",
                "count": sum(budgets[name].values()),
                "counts": budgets[name],
                "product_zip": False,
                "coverage": "pending",
                "result": "success",
                "manifest": sha256(ROOT / "ci/stage.toml"),
            }

        def package(data):
            return {"result": "success", "outputs": {"receipt": json.dumps(data)}}

        completed = {j: package(summary(j)) for j in required - {"quality-gate"}}
        completed["preflight"] = package(
            {
                **summary("preflight"),
                "jobs": sorted(required),
                "red_required": False,
                "files": sum(budgets["preflight"].values()),
            }
        )
        proof = {
            "module": product.MODULE,
            "toolchain": product.NIGHTLY,
            "revision": revision,
            "metrics": {key: {"count": 2, "covered": 2} for key in product.METRICS},
            "report_sha256": "a" * 64,
        }
        proof = {name: {**proof, "module": name} for name in product.RUST_MODULES}
        proof["extension"] = {
            "revision": revision,
            "module": "extension",
            "metrics": {k: {"count": 1, "covered": 1} for k in product.JAVA_METRICS},
            "toolchain": product.JAVA_TOOL,
            "report_sha256": "b" * 64,
        }
        metadata = distribution.info(revision)
        archive = {
            "build": metadata,
            "filename": version.filename(metadata),
            "sha256": "c" * 64,
            "installations": {
                f"{host}.{backend}": "c" * 64
                for host in distribution.hosts(cfg)
                for backend in distribution.BACKENDS
            },
        }
        archive["source"] = {
            "build_id": metadata["build_id"],
            "zip_sha256": archive["sha256"],
            "filename": f"GhidraRAX-{metadata['product_version']}-worker-source.zip",
            "packages": 16,
            "sha256": "d" * 64,
            "original_af": 1,
            "modified_af": 0,
        }
        completed["package-smoke"] = package(
            {**summary("package-smoke"), "archive": archive, "product_zip": True}
        )
        completed["coverage"] = package(
            {**summary("coverage"), "coverage": "100%", "measurement": proof}
        )
        self.assertEqual(check_receipts(completed, revision, "local"), len(required) - 1)
        skipped = {"result": "skipped", "outputs": {}}
        self.assertEqual(
            check_receipts({**completed, "red-proof": skipped}, revision, "local"),
            len(required) - 1,
        )
        for job in required - {"quality-gate"}:
            with self.subTest(skip=job), self.assertRaisesRegex(CheckError, job):
                check_receipts({**completed, job: skipped}, revision, "local")
        with self.assertRaisesRegex(CheckError, "red-proof"):
            check_receipts({**completed, "red-proof": {"result": "failure"}}, revision, "local")
        with self.assertRaisesRegex(CheckError, "coverage"):
            check_receipts(
                {**completed, "coverage": package({**summary("coverage"), "coverage": "100%"})},
                revision,
                "local",
            )
        for key, value in [
            ("revision", "0" * 40),
            ("stage", "0"),
            ("manifest", "0" * 64),
            ("job", "ignored"),
            ("product", {"product_version": "0.0.0-dev"}),
            ("event", "tag"),
            ("count", 0),
            ("count", True),
            ("coverage", 100),
            ("publication", "allowed"),
            ("product_zip", True),
            ("result", "failure"),
        ]:
            bad = package({**summary("lint"), key: value})
            with self.subTest(field=key), self.assertRaises(CheckError):
                check_receipts({**completed, "lint": bad}, revision, "local")
        for job, field, value in [
            ("preflight", "files", 0),
            ("preflight", "red_required", True),
            ("coverage", "coverage", "pending"),
            ("coverage", "measurement", {**proof, "metrics": {}}),
            ("rust-tests", "counts", {}),
            ("java-tests", "counts", {}),
            ("package-smoke", "archive", {**archive, "source": {}}),
            (
                "package-smoke",
                "archive",
                {**archive, "source": {**archive["source"], "modified_af": 1}},
            ),
            ("package-smoke", "archive", {**archive, "installations": {}}),
            (
                "package-smoke",
                "archive",
                {**archive, "build": {**metadata, "source_revision": "x"}},
            ),
            ("package-smoke", "product_zip", False),
            ("coverage", "measurement", {k: v for k, v in proof.items() if k != "rax-ui"}),
            ("integration", "counts", {}),
            ("preflight", "jobs", []),
            ("preflight", "jobs", sorted(required)[:-1]),
            ("semantic-checks", "count", 1),
            ("verification-tests", "count", 1),
            ("lint", "count", 999),
            ("architecture", "count", 1),
            ("license-check", "count", 1),
            ("semantic-checks", "counts", {}),
        ]:
            changed = json.loads(completed[job]["outputs"]["receipt"])
            changed[field] = value
            with self.subTest(job=job, field=field), self.assertRaisesRegex(CheckError, job):
                check_receipts({**completed, job: package(changed)}, revision, "local")
        for field in (
            "architecture",
            "verification-tests",
            "semantic-checks",
            "lint",
            "preflight",
            "license-check",
            "rust-tests",
            "coverage",
        ):
            changed = summary(field)
            distorted = dict(changed["counts"])
            names = list(distorted)
            distorted[names[0]] -= 1
            if len(names) > 1:
                distorted[names[1]] += 1
            with self.subTest(shifted=field), self.assertRaisesRegex(CheckError, field):
                check_receipts(
                    {**completed, field: package({**changed, "counts": distorted})},
                    revision,
                    "local",
                )
        for broken in [{}, {"receipt": "{"}, {"receipt": "[]"}]:
            with self.assertRaises(CheckError):
                check_receipts(
                    {**completed, "lint": {"result": "success", "outputs": broken}},
                    revision,
                    "local",
                )

    def test_missing_method_is_not_a_valid_suite(self):
        from unittest.mock import patch

        from scripts.python.checks import suite

        incomplete = unittest.TestSuite(
            [PolicyTests("test_rust_introduction_does_not_require_a_zip")]
        )
        with (
            patch.object(unittest.defaultTestLoader, "loadTestsFromName", return_value=incomplete),
            self.assertRaisesRegex(CheckError, "inventory"),
        ):
            suite("policy")
