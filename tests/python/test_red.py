"""Exercise the Red evidence policy against a disposable, independent Git history."""

import os
import tempfile
import unittest
from pathlib import Path

from scripts.python.common import CheckError, run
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


class RedTests(unittest.TestCase):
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
        self.base = self.snapshot(None, {"README.md": "fixture\n"})
        self.red = self.snapshot(self.base, {TEST_PATH: CASE, CODE: BUG})
        self.green = self.snapshot(self.red, {CODE: FIXED})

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
