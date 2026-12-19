"""The decision rule for matched native shards: classified identical skips pass, nothing else does."""

import json
from pathlib import Path
import tempfile
import unittest

import xsh_compare

CASES = [f"core/tests/t{n}.xsh::case_{n}" for n in range(8)]
NAMESPACES = {"kind": "test_skip", "detail": "requires private util-linux IPC, mount and PID namespaces"}
USERNS = {"kind": "test_skip", "detail": "the kernel refuses unprivileged user namespaces"}
FIXTURE = {"kind": "test_skip", "detail": "fixture environment is absent"}
CRC = {"kind": "test_skip", "detail": "x86 CRC instruction selection"}
ROOT = {"kind": "test_skip", "detail": "changing credentials requires root"}
UNCLASSIFIED = {"kind": "test_skip", "detail": "later"}
PASSED = ("passed", None)


def skipped(reason):
    return ("skipped", reason)


def baseline():
    return {case: PASSED for case in CASES}


def write_arch(root, arch, results, exits=None):
    """Write the four shards per provider that the native jobs upload. results: provider -> case -> row."""
    exits = exits or {}
    for provider, rows in results.items():
        for index in range(xsh_compare.SHARDS):
            selected = CASES[index::xsh_compare.SHARDS]
            base = Path(root) / f"native-{arch}-{provider}-{index}"
            base.mkdir()
            counts = {"passed": 0, "failed": 0, "skipped": 0, "timed_out": 0, "cancelled": 0, "not_executed": 0}
            events = [{"event": "run_started", "run_id": "r", "schema": 1, "selected": selected}]
            for case in selected:
                outcome, reason = rows[case]
                counts[outcome] += 1
                events.append({"event": "case_finished", "run_id": "r", "schema": 1, "case_id": case, "outcome": outcome, "reason": reason})
            status = 1 if counts["failed"] else 2 if counts["skipped"] else 0
            events.append({"event": "run_finished", "run_id": "r", "schema": 1, "selected": len(selected),
                           "completed": len(selected), "counts": counts, "status": status})
            code = exits.get((provider, index), status)
            (base / "status.json").write_text(json.dumps({"provider": provider, "shard": index, "exit": code}))
            (base / "inventory.json").write_text(json.dumps(CASES))
            (base / "selected.json").write_text(json.dumps(selected))
            (base / "events.jsonl").write_text("".join(json.dumps(event) + "\n" for event in events))


class DecisionTests(unittest.TestCase):
    def verdict(self, crabc, musl, exits=None):
        with tempfile.TemporaryDirectory() as root:
            write_arch(root, "x86_64", {"crabc": crabc, "musl": musl}, exits)
            ok, lines = xsh_compare.check(root, "x86_64")
        self.assertEqual(lines[-1], f"x86_64: {'GO' if ok else 'NO-GO'}")
        return ok, lines

    def test_all_passed_is_go(self):
        self.assertTrue(self.verdict(baseline(), baseline())[0])

    def test_identical_classified_skips_are_go_and_reported(self):
        rows = baseline() | {CASES[0]: skipped(NAMESPACES), CASES[1]: skipped(USERNS), CASES[2]: skipped(FIXTURE), CASES[3]: skipped(CRC),
                             CASES[4]: skipped(ROOT)}
        ok, lines = self.verdict(rows, dict(rows))
        self.assertTrue(ok)
        for class_name in ("util-linux-namespaces", "user-namespaces", "fixture-environment", "instruction-selection", "runner-privileges"):
            self.assertEqual(sum(f"skipped    1 {class_name}:" in line for line in lines), 2, class_name)

    def test_skip_on_one_provider_only_is_no_go(self):
        ok, lines = self.verdict(baseline() | {CASES[0]: skipped(USERNS)}, baseline())
        self.assertFalse(ok)
        self.assertIn(CASES[0], "\n".join(lines))

    def test_different_skip_sets_are_no_go(self):
        crabc = baseline() | {CASES[0]: skipped(USERNS)}
        musl = baseline() | {CASES[1]: skipped(USERNS)}
        self.assertFalse(self.verdict(crabc, musl)[0])

    def test_same_id_with_different_classified_reasons_is_no_go(self):
        crabc = baseline() | {CASES[0]: skipped(USERNS)}
        musl = baseline() | {CASES[0]: skipped(FIXTURE)}
        self.assertFalse(self.verdict(crabc, musl)[0])

    def test_identical_unclassified_skip_is_no_go(self):
        rows = baseline() | {CASES[0]: skipped(UNCLASSIFIED)}
        ok, lines = self.verdict(rows, dict(rows))
        self.assertFalse(ok)
        self.assertTrue(any("unclassified skip" in line for line in lines))

    def test_skip_with_unknown_shape_is_unclassified(self):
        for reason in (None, "later", {"kind": "other", "detail": USERNS["detail"]}, {"kind": "test_skip"}):
            rows = baseline() | {CASES[0]: skipped(reason)}
            self.assertFalse(self.verdict(rows, dict(rows))[0], reason)

    def test_skip_self_tests_pass_only_by_case_and_exact_reason(self):
        later = {"kind": "test_skip", "detail": "later"}
        self.assertEqual(xsh_compare.skip_class("tests/xsh/basic.xsh::test_skip", later), "skip-self-test")
        self.assertEqual(xsh_compare.skip_class("tests/xsh/stdlib/test.xsh::test_skip_function_is_covered",
                                                {"kind": "test_skip", "detail": "covered skip"}), "skip-self-test")
        self.assertIsNone(xsh_compare.skip_class("tests/xsh/basic.xsh::test_other", later))
        self.assertIsNone(xsh_compare.skip_class("tests/xsh/basic.xsh::test_skip", {"kind": "test_skip", "detail": "covered skip"}))
        self.assertIsNone(xsh_compare.skip_class("tests/xsh/basic.xsh::test_skip", "later"))
        self.assertIsNone(xsh_compare.skip_class("tests/xsh/basic.xsh::test_other", {"kind": "test_skip"}))

    def test_identical_failure_is_no_go(self):
        rows = baseline() | {CASES[0]: ("failed", {"kind": "assertion"})}
        self.assertFalse(self.verdict(rows, dict(rows))[0])

    def test_crabc_only_failure_is_no_go(self):
        self.assertFalse(self.verdict(baseline() | {CASES[0]: ("failed", None)}, baseline())[0])

    def test_failed_shard_exit_is_not_a_skip_exit(self):
        rows = baseline() | {CASES[0]: skipped(USERNS)}
        self.assertFalse(self.verdict(rows, dict(rows), {("crabc", 0): 1})[0])
        self.assertFalse(self.verdict(rows, dict(rows), {("musl", 0): 124})[0])

    def test_exit_two_needs_skips_alone(self):
        self.assertIsNone(xsh_compare.shard_exit_problem(2, {"status": 2, "counts": {"passed": 1, "skipped": 1}},
                                                         [{"outcome": "passed"}, {"outcome": "skipped"}]))
        self.assertIsNotNone(xsh_compare.shard_exit_problem(2, {"status": 2, "counts": {"passed": 1, "failed": 1, "skipped": 1}},
                                                            [{"outcome": "skipped"}, {"outcome": "failed"}, {"outcome": "passed"}]))
        self.assertIsNotNone(xsh_compare.shard_exit_problem(2, {"status": 0, "counts": {"passed": 1, "skipped": 1}},
                                                            [{"outcome": "passed"}, {"outcome": "skipped"}]))
        self.assertIsNotNone(xsh_compare.shard_exit_problem(2, {"status": 2, "counts": {"skipped": 1, "timed_out": 1}},
                                                            [{"outcome": "skipped"}]))

    def test_missing_shard_is_incomplete(self):
        with tempfile.TemporaryDirectory() as root:
            write_arch(root, "x86_64", {"crabc": baseline(), "musl": baseline()})
            (Path(root) / "native-x86_64-musl-3" / "events.jsonl").unlink()
            self.assertFalse(xsh_compare.check(root, "x86_64")[0])

    def test_classes_cover_the_owner_ruling_and_nothing_else(self):
        for detail in ("the kernel refuses a private user and network namespace", "user namespaces are unavailable",
                       "requires XSH_NET_TEST_URL fixture", "requires HTTPS H2 fixture"):
            self.assertIsNotNone(xsh_compare.classify({"kind": "test_skip", "detail": detail}), detail)
        for detail, class_name in (
                ("set BUN_CODEC_TEST_BINARY to the Bun executable", "fixture-environment"),
                ("the frozen checkpoint commit is not in this repository's history", "fixture-environment"),
                ("chroot requires root", "runner-privileges"), ("requires 2 supplementary groups", "runner-privileges"),
                ("cannot build a network namespace with dummy and veth devices", "runner-privileges"),
                ("raw sockets need CAP_NET_RAW", "runner-privileges"),
                ("clonefile is macOS only", "other-platform"), ("/dev/shm supports xattrs on this system", "other-platform"),
                ("requires macOS and hdiutil to attach an HFS+ volume", "other-platform"),
                ("requires the host mold linker", "host-tool"),
                ("requires docker with the xsh-oracle image (dev/reference/oracle.sh)", "host-tool")):
            self.assertEqual(xsh_compare.classify({"kind": "test_skip", "detail": detail}), class_name, detail)
        # The 2026-12-19 classes name each reason exactly; a near variant or a vague reason stays unclassified.
        for detail in ("later", "covered skip", "chroot requires root, probably", "requires sudo",
                       "requires the host lld linker", "requires macOS and hdiutil to attach an HFSX volume",
                       "set lowercase to something"):
            self.assertIsNone(xsh_compare.classify({"kind": "test_skip", "detail": detail}), detail)


if __name__ == "__main__":
    unittest.main()
