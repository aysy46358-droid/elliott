import tempfile
import unittest
from pathlib import Path

from elliott.dynamic.mutator import generate_mutated_variants, run_mutation_suite
from elliott.dynamic.profiler import inspect_python_file, profile_callable
from elliott.interfaces.cli import main as elliott_main
from elliott.static.tracks import (
    run_all_tracks,
    run_track_1_data_model,
    run_track_2_stdlib_purity,
    run_track_3_complexity,
    run_track_4_patterns_and_zero_mock,
)


class TestElliottAuditAndMutationEngine(unittest.TestCase):

    def test_profiler_captures_types_performance_and_raw_traceback(self):
        def divide(a: int, b: int) -> float:
            return a / b

        ok_rep = profile_callable(divide, 10, 2)
        self.assertTrue(ok_rep.ok)
        self.assertEqual(ok_rep.input_types, {"arg_0": "int", "arg_1": "int"})
        self.assertEqual(ok_rep.output_type, "float")

        err_rep = profile_callable(divide, 10, 0)
        self.assertFalse(err_rep.ok)
        self.assertEqual(err_rep.error_type, "ZeroDivisionError")
        self.assertIn("ZeroDivisionError: division by zero", err_rep.raw_traceback)
        self.assertIsNotNone(err_rep.error_line)

    def test_inspect_python_file_detects_syntax_error_with_raw_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "broken.py"
            bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
            rep = inspect_python_file(bad)
            self.assertFalse(rep["syntax_ok"])
            self.assertEqual(rep["error_type"], "SyntaxError")
            self.assertIn("SyntaxError", rep["raw_traceback"])

    def test_tracks_reject_bad_data_model_silent_fail_cycles_and_mocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mod_a.py").write_text(
                "import mod_b\nfrom unittest.mock import MagicMock\n"
                "class BadModel:\n    def __eq__(self, o):\n        return True\n"
                "def bad_fn(x=[]):\n    try:\n        return eval('1+1')\n    except Exception:\n        pass\n",
                encoding="utf-8",
            )
            (root / "mod_b.py").write_text("import mod_a\n", encoding="utf-8")

            self.assertFalse(run_track_1_data_model(root).passed)
            self.assertFalse(run_track_2_stdlib_purity(root).passed)
            self.assertFalse(run_track_4_patterns_and_zero_mock(root).passed)
            self.assertEqual(run_track_3_complexity(root, budget_ms=-100.0).status, "SLOW")

    def test_mutation_engine_kills_mutants_with_strong_tests_and_catches_weak_tests(self):
        variants = generate_mutated_variants("def is_adult(age):\n    return age >= 18\n")
        self.assertTrue(any(">=" in desc for _, desc, _ in variants))

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "tests").mkdir()
            (proj / "calc.py").write_text("def check_positive(n):\n    return n > 0\n", encoding="utf-8")
            (proj / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom calc import check_positive\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertTrue(check_positive(1))\n        self.assertFalse(check_positive(0))\n",
                encoding="utf-8",
            )
            strong_rep = run_mutation_suite(proj, ["calc.py"])
            self.assertEqual(strong_rep.survived, 0)
            self.assertEqual(strong_rep.score_pct, 100.0)

            (proj / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom calc import check_positive\n"
                "class T(unittest.TestCase):\n"
                "    def test_weak(self):\n        self.assertIsNotNone(check_positive(5))\n",
                encoding="utf-8",
            )
            weak_rep = run_mutation_suite(proj, ["calc.py"])
            self.assertGreater(weak_rep.survived, 0)

    def test_cli_end_to_end_self_audit(self):
        elliott_root = str(Path(__file__).resolve().parents[1])
        self.assertEqual(elliott_main(["audit", elliott_root, "--reveal"]), 0)
        self.assertTrue(all(v.passed for v in run_all_tracks(Path(elliott_root))))

    def test_cli_subcommands_profile_inspect_mutate_and_errors(self):
        self.assertEqual(elliott_main([]), 2)
        self.assertEqual(elliott_main(["audit", "/nonexistent/path/xyz"]), 2)
        self.assertEqual(elliott_main(["unknown_cmd", "."]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "tests").mkdir()
            sample = proj / "sample.py"
            sample.write_text("def add(x, y):\n    return x + y\n", encoding="utf-8")
            (proj / "tests" / "test_sample.py").write_text(
                "import unittest\nfrom sample import add\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )
            self.assertEqual(elliott_main(["inspect", str(sample)]), 0)
            self.assertEqual(elliott_main(["profile", str(sample), "add", "2", "3"]), 0)
            self.assertEqual(elliott_main(["mutate", str(proj)]), 0)

    def test_explorer_tree_lines_imports_secrets_and_layer_remediation(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "handlers").mkdir()
            (proj / ".env").write_text("SECRET_KEY=123456\n", encoding="utf-8")
            bad_ui = proj / "handlers" / "ui.py"
            methods = "\n".join(f"    def m_{i}(self):\n        return {i}" for i in range(13))
            bad_ui.write_text(f"import sqlite3\nclass Giant:\n{methods}\n", encoding="utf-8")

            self.assertEqual(elliott_main(["tree", str(proj)]), 0)
            self.assertEqual(elliott_main(["lines", str(bad_ui)]), 0)
            self.assertEqual(elliott_main(["imports", str(proj)]), 0)
            self.assertEqual(elliott_main(["secrets", str(proj)]), 1)
            self.assertEqual(elliott_main(["audit", str(proj), "--reveal"]), 1)

            empty_proj = proj / "empty_pkg"
            empty_proj.mkdir()
            (empty_proj / "only_pass.py").write_text("def noop():\n    pass\n", encoding="utf-8")
            zero_mut = run_mutation_suite(empty_proj, ["only_pass.py"])
            self.assertFalse(zero_mut.passed)
            self.assertEqual(zero_mut.score_pct, 0.0)

    def test_taint_analysis_and_flexible_test_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            vuln = proj / "db_vuln.py"
            vuln.write_text("def get_user(cur, uid):\n    q = f'SELECT * FROM u WHERE id={uid}'\n    cur.execute(q)\n", encoding="utf-8")
            self.assertFalse(run_track_2_stdlib_purity(proj).passed)

            clean_proj = proj / "custom_repo"
            (clean_proj / "spec_tests").mkdir(parents=True)
            ops = clean_proj / "ops.py"
            ops.write_text("def sub(a, b):\n    return a - b\n", encoding="utf-8")
            (clean_proj / "spec_tests" / "test_ops.py").write_text(
                "import unittest\nfrom ops import sub\nclass T(unittest.TestCase):\n    def test_s(self):\n        self.assertEqual(sub(10, 4), 6)\n",
                encoding="utf-8",
            )
            self.assertEqual(elliott_main(["mutate", str(ops)]), 0)
            self.assertEqual(elliott_main(["mutate", str(clean_proj), "--limit", "1"]), 0)

    def test_cross_file_taint_dead_code_fuzzer_and_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "step1.py").write_text("def make_q(u):\n    return f'SELECT * FROM t WHERE id={u}'\n", encoding="utf-8")
            (proj / "step2.py").write_text("from step1 import make_q\ndef forward_q(u):\n    return make_q(u)\n", encoding="utf-8")
            (proj / "step3.py").write_text("from step2 import forward_q\ndef exec_q(cur, u):\n    q = forward_q(u)\n    cur.execute(q)\n    return 1\n    x = 2\n", encoding="utf-8")
            v2 = run_track_2_stdlib_purity(proj)
            self.assertFalse(v2.passed)
            self.assertTrue(any("Cross-file taint" in item for item in v2.violations))
            self.assertTrue(any("dead code" in item for item in v2.violations))

            fuzz_file = proj / "calc_async.py"
            fuzz_file.write_text("async def safe_div(a: int, b: int) -> float:\n    return a / b\n", encoding="utf-8")
            self.assertEqual(elliott_main(["fuzz", str(fuzz_file)]), 1)

            clean_dir = proj / "clean_only"
            clean_dir.mkdir()
            (clean_dir / "ok.py").write_text("def inc(n: int) -> int:\n    return n + 1\n", encoding="utf-8")
            self.assertEqual(elliott_main(["audit", str(clean_dir), "--json"]), 0)

    def test_checksum_whitelist_unbounded_taint_and_top_level_import_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "hashes.py").write_text(
                'EXPECTED_SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"\n',
                encoding="utf-8",
            )
            for i in range(1, 6):
                prev = f"from hop{i - 1} import fn{i - 1}\ndef fn{i}(x):\n    return fn{i - 1}(x)\n" if i > 1 else "def fn1(x):\n    return f'token={x}'\n"
                (proj / f"hop{i}.py").write_text(prev, encoding="utf-8")
            (proj / "hop6.py").write_text("from hop5 import fn5\ndef send_out(api, x):\n    payload = fn5(x)\n    api.post(payload)\n", encoding="utf-8")
            v2 = run_track_2_stdlib_purity(proj)
            self.assertFalse(v2.passed)
            self.assertFalse(any("hashes.py" in item for item in v2.violations))
            self.assertTrue(any("hop6.py" in item and "post()" in item for item in v2.violations))

            unsafe_mod = proj / "unsafe_top.py"
            unsafe_mod.write_text("import os\nos.system('echo hi')\ndef ok(x: int) -> int:\n    return x\n", encoding="utf-8")
            self.assertEqual(elliott_main(["fuzz", str(unsafe_mod)]), 1)

    def test_class_method_fuzzing_and_all_eight_mutation_classes(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            cls_file = proj / "svc_cls.py"
            cls_file.write_text("class Worker:\n    def divide_item(self, items: list, idx: int) -> int:\n        return items[idx] // idx\n", encoding="utf-8")
            self.assertEqual(elliott_main(["fuzz", str(cls_file)]), 1)

            mut_proj = proj / "full_mut"
            (mut_proj / "tests").mkdir(parents=True)
            (mut_proj / "engine.py").write_text(
                "def eval_ops(a, b, flag):\n    tmp = a ** 2\n    if a is not None and a in b and not flag:\n        return tmp + 1\n    if a < 0:\n        raise ValueError('neg')\n    return 0\n",
                encoding="utf-8",
            )
            (mut_proj / "tests" / "test_engine.py").write_text(
                "import unittest\nfrom engine import eval_ops\nclass T(unittest.TestCase):\n    def test_all(self):\n        self.assertEqual(eval_ops(3, [3], False), 10)\n        self.assertEqual(eval_ops(3, [3], True), 0)\n        with self.assertRaises(ValueError):\n            eval_ops(-1, [], False)\n",
                encoding="utf-8",
            )
            self.assertEqual(elliott_main(["mutate", str(mut_proj / "engine.py")]), 0)

    def test_parameterized_class_init_fuzzing(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "param_cls.py"
            p.write_text(
                "class Cfg:\n    def __init__(self, base: int):\n        self.base = base\n\n"
                "class Calc:\n    def __init__(self, cfg: Cfg, label: str):\n        self.cfg = cfg\n        self.label = label\n"
                "    def compute(self, x: int) -> float:\n        return self.cfg.base / x\n",
                encoding="utf-8",
            )
            self.assertEqual(elliott_main(["fuzz", str(p)]), 1)
