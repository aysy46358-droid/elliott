import tempfile
import unittest
from pathlib import Path

from elliott.cli import main as elliott_main
from elliott.mutator import generate_mutated_variants, run_mutation_suite
from elliott.profiler import inspect_python_file, profile_callable
from elliott.tracks import (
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
            self.assertFalse(run_track_3_complexity(root, budget_ms=0.0001).passed)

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
                "    def test_ok(self):\n        self.assertTrue(check_positive(5))\n        self.assertFalse(check_positive(0))\n",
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
