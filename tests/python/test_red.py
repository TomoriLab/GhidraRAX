"""Exercise the Red evidence policy against a disposable, independent Git history."""

import os
import tempfile
import unittest
from pathlib import Path

from scripts.python.common import ROOT, CheckError, run
from scripts.python.red import replay

BUG = "pub fn allow(_: u32, _: u32) -> bool { true }\n"
FIXED = "pub fn allow(active:u32, requested:u32)->bool { active == requested }\n"
CASE = """#[path = "../src/permission.rs"] mod permission;
#[test]
fn previous_execution() {
    assert!(!permission::allow(17,16), "previous-execution");
}
"""
TEST_PATH = "tests/previous.rs"
CODE = "src/permission.rs"


class GitFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        for role in ["AUTHOR", "COMMITTER"]:
            self.env[f"GIT_{role}_NAME"] = "Fixture"
            self.env[f"GIT_{role}_EMAIL"] = "fixture@example.invalid"
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "--quiet", "--template=")

    def git(self, *args):
        return run(["git", *args], self.repo, env=self.env).strip()

    def snapshot(self, base, updates):
        if base:
            self.git("read-tree", base)
        for name, content in updates.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            blob = self.git("hash-object", "-w", name)
            self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
        parents = ["-p", base] if base else []
        return self.git("commit-tree", self.git("write-tree"), *parents, "-m", "fixture")


class RedTests(GitFixture):
    def setUp(self):
        super().setUp()
        self.base = self.snapshot(None, {"README.md": "fixture\n"})
        self.red = self.snapshot(self.base, {TEST_PATH: CASE, CODE: BUG})
        self.green = self.snapshot(self.red, {CODE: FIXED})

    def proof(self, **updates):
        args = {
            "base": self.base,
            "red": self.red,
            "head": self.green,
            "candidate": self.green,
            "test": TEST_PATH,
            "case": "previous_execution",
            "assertion": "previous-execution",
            "skeleton": {CODE},
        }
        return replay(self.repo, **{**args, **updates})

    def test_skeleton_and_existing_behavior(self):
        self.assertIn("previous-execution", self.proof())
        self.assertIn("previous-execution", self.proof(base=self.red, red=None, skeleton=set()))
        refactor = self.snapshot(
            self.green, {CODE: FIXED.replace("active == requested", "requested == active")}
        )
        self.proof(
            base=self.green,
            head=refactor,
            candidate=refactor,
            red=None,
            skeleton=set(),
            refactor=True,
        )

    def test_evidence_is_preserved(self):
        divergent = self.snapshot(self.base, {"other": "diverged"})
        stale = self.snapshot(self.red, {"docs": "moved base"})
        altered = self.snapshot(self.green, {TEST_PATH: CASE + "// changed\n"})
        illicit = self.snapshot(
            self.base, {CODE: BUG, TEST_PATH: CASE, "scripts/sh/skip.sh": "skip"}
        )
        illicit_end = self.snapshot(illicit, {CODE: FIXED})
        for kwargs, reason in [
            ({"red": self.base}, "distinct"),
            ({"red": self.green}, "distinct"),
            ({"base": divergent}, "ancestor"),
            ({"base": stale}, "ancestor"),
            ({"head": divergent}, "ancestor"),
            ({"candidate": altered}, "test inputs"),
            ({"red": illicit, "head": illicit_end, "candidate": illicit_end}, "scope"),
            ({"base": self.red, "red": self.green, "head": altered}, "existing"),
            ({"case": "another_case"}, "test discovery"),
            ({"assertion": "other-assertion"}, "expected assertion"),
            ({"base": self.red, "red": None, "skeleton": set(), "refactor": True}, "refactor"),
            ({"base": self.green, "red": None, "skeleton": set()}, "expected assertion"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(CheckError, reason):
                self.proof(**kwargs)

    def test_compile_failure_and_mutated_inputs_are_not_red(self):
        bad = self.snapshot(self.base, {TEST_PATH: CASE, CODE: "pub fn missing() {}"})
        fixed = self.snapshot(bad, {CODE: FIXED})
        with self.assertRaisesRegex(CheckError, "rustc.*exited"):
            self.proof(red=bad, head=fixed, candidate=fixed)
        modified = self.snapshot(self.green, {"tests/input.json": "42"})
        with self.assertRaisesRegex(CheckError, "test inputs"):
            self.proof(head=modified, candidate=modified)

    def test_candidate_is_bound_to_both_histories(self):
        failing_head = self.snapshot(self.red, {CODE: BUG + "\n"})
        detached = self.snapshot(self.base, {TEST_PATH: CASE, CODE: FIXED})
        unrelated_base = self.snapshot(self.base, {CODE: BUG, "README.md": "other base\n"})
        for params in (
            {"head": failing_head, "candidate": detached},
            {"base": unrelated_base, "red": None, "skeleton": set()},
            {
                "base": self.green,
                "head": self.green,
                "candidate": detached,
                "red": None,
                "skeleton": set(),
                "refactor": True,
            },
        ):
            with self.subTest(params=params), self.assertRaisesRegex(CheckError, "ancestor"):
                self.proof(**params)

    def test_real_merge_may_include_a_newer_base(self):
        current = self.snapshot(self.base, {CODE: BUG, "README.md": "base advanced\n"})
        tree = self.git("rev-parse", self.green + "^{tree}")
        merge = self.git("commit-tree", tree, "-p", current, "-p", self.green, "-m", "merge")
        self.proof(base=current, head=self.green, candidate=merge, red=None, skeleton=set())

    def test_red_preserves_existing_assertions(self):
        initial = CASE.replace("!permission::allow", "permission::allow")
        old = self.snapshot(self.base, {CODE: BUG, TEST_PATH: initial})
        dummy = "src/another.rs"
        red = self.snapshot(old, {dummy: "pub fn marker() {}\n", TEST_PATH: CASE})
        fixed = self.snapshot(red, {CODE: FIXED})
        with self.assertRaisesRegex(CheckError, "existing test"):
            self.proof(base=old, red=red, head=fixed, candidate=fixed, skeleton={dummy})

    def test_skeleton_must_be_compiled_by_selected_test(self):
        original = self.snapshot(self.base, {CODE: BUG})
        dummy = "src/unused.rs"
        red = self.snapshot(original, {dummy: BUG, TEST_PATH: CASE})
        head = self.snapshot(red, {dummy: FIXED, CODE: FIXED})
        with self.assertRaisesRegex(CheckError, "skeleton.*compiled"):
            self.proof(base=original, red=red, head=head, candidate=head, skeleton={dummy})

    def test_only_the_designated_assertion_is_red(self):
        for statement in [
            'println!("previous-execution"); assert!(!permission::allow(17,14), "setup-failure");',
            'assert!(!permission::allow(17,14), "previous-execution-extra");',
            'if permission::allow(17,14) { panic!("previous-execution"); }',
        ]:
            modified = CASE.replace("    assert!", f"    {statement}\n    assert!")
            red = self.snapshot(self.base, {TEST_PATH: modified, CODE: BUG})
            head = self.snapshot(red, {CODE: FIXED})
            with (
                self.subTest(statement=statement),
                self.assertRaisesRegex(CheckError, "expected assertion"),
            ):
                self.proof(red=red, head=head, candidate=head)

    def test_compiled_but_unused_skeleton_cannot_certify_existing_code(self):
        base = self.snapshot(self.base, {CODE: BUG})
        dummy = "src/unused.rs"
        case = '#[path = "../src/unused.rs"] mod unused;\n' + CASE
        red = self.snapshot(base, {dummy: BUG, TEST_PATH: case})
        head = self.snapshot(red, {CODE: FIXED, dummy: FIXED})
        with self.assertRaisesRegex(CheckError, "expected assertion"):
            self.proof(base=base, red=red, head=head, candidate=head, skeleton={dummy})


class CargoProofTests(GitFixture):
    manifest = "crates/rax-core/Cargo.toml"
    source = "crates/rax-core/src/lib.rs"
    case = "crates/rax-core/tests/previous.rs"
    definition = 'mode = "new"\nintroduced = "crates/rax-core/Cargo.toml"\n[assertions]\n"previous.previous_execution" = "previous-execution"\n'
    probe = "use rax_core::allow;\n" + CASE[CASE.index("#[test]") :].replace("permission::", "")

    def setUp(self):
        super().setUp()
        self.base = self.snapshot(
            None,
            {
                name: (ROOT / name).read_text()
                for name in (".cargo/config.toml", "docs/engine-port-matrix.csv")
            },
        )
        # Keep the one-library introduction fixture independent of later packages.
        from tests.python.projects import workspace

        with tempfile.TemporaryDirectory() as d:
            fixture = Path(d)
            workspace(fixture, names=["rax-core"])
            run(["cargo", "generate-lockfile", "--offline"], fixture)
            self.skeleton = {
                name: (fixture / name).read_text()
                for name in ("Cargo.toml", "Cargo.lock", self.manifest)
            }
        self.skeleton.update({self.source: BUG, self.case: self.probe})
        self.red = self.snapshot(self.base, self.skeleton)
        self.implemented = {self.source: FIXED, "ci/red.toml": self.definition}
        self.green = self.snapshot(self.red, self.implemented)

    def proof(self, base=None, head=None, candidate=None):
        from scripts.python import cargo_red

        with tempfile.TemporaryDirectory() as folder:
            evidence = cargo_red.verify(
                self.repo,
                base or self.base,
                head or self.green,
                candidate or head or self.green,
                Path(folder),
            )
            self.assertIn(
                "previous-execution",
                (Path(folder) / "red-previous.previous_execution.log").read_text(),
            )
            self.assertIn(
                "1 passed", (Path(folder) / "green-previous.previous_execution.log").read_text()
            )
            return evidence

    def test_cargo_new_and_existing_failure_proofs(self):
        from scripts.python import cargo_red, policy

        proof = self.proof()
        self.assertEqual(self.red, proof["red"])
        self.assertIn(
            "red-proof", policy.active_jobs("pull_request", self.base, self.green, self.repo)
        )
        docs = self.snapshot(self.green, {"README.md": "fixture\n"})
        self.assertNotIn(
            "red-proof", policy.active_jobs("pull_request", self.green, docs, self.repo)
        )
        cargo_red.check_proof(proof, self.base, self.green, self.green, self.repo)
        for key in ("red", "inputs", "assertions", "candidate", "base", "head"):
            with self.subTest(key=key), self.assertRaisesRegex(CheckError, "red-proof"):
                cargo_red.check_proof(
                    {**proof, key: None}, self.base, self.green, self.green, self.repo
                )
        modified = self.snapshot(
            self.red,
            {
                self.source: FIXED,
                self.case: self.probe + "\n",
                "ci/red.toml": self.definition.replace('mode = "new"', 'mode = "existing"'),
            },
        )
        self.assertIsNone(self.proof(base=self.red, head=modified)["red"])

    def test_cargo_rejects_changed_inputs_and_history(self):
        dirty = self.snapshot(self.base, {**self.skeleton, "ci/skipped": "bad"})
        tampered = self.snapshot(dirty, self.implemented)
        for head, candidate, reason in [
            (tampered, None, "scope"),
            (self.snapshot(self.green, {self.case: self.probe + "\n"}), None, "inputs"),
            (
                self.green,
                self.snapshot(self.green, {"docs/engine-port-matrix.csv": "new"}),
                "inputs",
            ),
            (self.green, self.red, "ancestor"),
            (
                self.snapshot(self.green, {"Cargo.toml": self.skeleton["Cargo.toml"] + "\n"}),
                None,
                "inputs",
            ),
            (self.snapshot(self.base, {**self.skeleton, **self.implemented}), None, "distinct"),
        ]:
            with self.subTest(head=head), self.assertRaisesRegex(CheckError, reason):
                self.proof(head=head, candidate=candidate)

    def test_cargo_demands_one_real_assertion_and_green(self):
        for broken, final, reason in [
            ({self.source: FIXED}, self.implemented, "expected assertion"),
            ({self.source: "syntax error"}, self.implemented, "could not compile"),
            ({self.source: BUG}, {**self.implemented, self.source: BUG}, "candidate failed"),
            (
                {self.case: self.probe.replace("previous_execution", "wrong_test")},
                self.implemented,
                "discovery",
            ),
            (
                {self.case: self.probe.replace("previous-execution", "other-assertion")},
                self.implemented,
                "expected assertion",
            ),
            (
                {"crates/rax-core/src/orphan.rs": "// not compiled\n"},
                self.implemented,
                "not compiled",
            ),
        ]:
            red = self.snapshot(self.base, {**self.skeleton, **broken})
            green = self.snapshot(red, final)
            with self.subTest(reason=reason), self.assertRaisesRegex(CheckError, reason):
                self.proof(head=green)


class StageSequenceTests(unittest.TestCase):
    def test_each_stage_owns_distinct_assertions_for_the_declared_files(self):
        from scripts.python.common import toml

        spec = toml(ROOT / "ci/red.toml")
        self.assertEqual(
            {step.get("stage") for step in spec["steps"]},
            {"1a", "1b", *[str(n) for n in range(2, 9)]},
            "stage proofs",
        )
        from copy import deepcopy

        from scripts.python import series

        config = toml(ROOT / "ci/stage.toml")
        planned = series.groups(config, spec)
        self.assertEqual(
            set().union(*(cases.keys() for _, cases in planned)), spec["assertions"].keys()
        )
        for mutation in ("test", "owner", "duplicate", "scope", "missing", "stage"):
            damaged = deepcopy(spec)
            final = damaged["steps"][-1]
            if mutation == "test":
                final["suites"] = ["trace"]
            if mutation == "owner":
                final["modules"] = ["rax-analysis"]
            if mutation == "duplicate":
                damaged["steps"].append(final)
            if mutation == "scope":
                final["marker"] = "../outside"
            if mutation == "missing":
                damaged["steps"].pop()
            if mutation == "stage":
                final["stage"] = "1a"
            with self.subTest(mutation=mutation), self.assertRaises(CheckError):
                series.groups(config, damaged)

    def test_existing_markers_only_skip_their_own_introduction(self):
        from scripts.python import series
        from scripts.python.common import toml

        config = toml(ROOT / "ci/stage.toml")
        spec = toml(ROOT / "ci/red.toml")
        groups = series.groups(config, spec)
        old = {g["marker"]: ("100644", "a") for g, _ in groups[:-2]}
        active = series.pending(config, spec, old)
        self.assertEqual([g["stage"] for g, _ in active], ["8", "8"])
        old[groups[-1][0]["marker"]] = ("100644", "a")
        self.assertEqual(len(series.pending(config, spec, old)), 1)
        spec["steps"][-1]["baseline"] = True
        self.assertEqual(len(series.pending(config, spec, old)), 2)
        marker = groups[-1][0]["marker"]
        changed = {marker: ("100644", "b")}
        snapshot = series.overlay(old, changed, {marker})
        self.assertEqual(snapshot[marker], changed[marker])
        self.assertNotEqual(old[marker], changed[marker])
        with self.assertRaises(CheckError):
            series.overlay(old, old, {marker})
        with self.assertRaises(CheckError):
            series.overlay(old, {}, {marker})
