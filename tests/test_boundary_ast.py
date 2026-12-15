import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.skill_bundle import apply_skill_bundle, verify_distributed_bundle

KIT = Path(__file__).resolve().parents[1]
CHECKER = KIT / "templates/check_boundary_ast.py"


def run_checker(root, rules_path, *, as_of=None, code=0):
    cmd = [sys.executable, "-X", "utf8", str(CHECKER), "--root", str(root), "--rules", str(rules_path)]
    if as_of is not None:
        cmd.extend(["--as-of", as_of])
    proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace")
    if proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return json.loads(proc.stdout), proc.stderr


class BoundaryAstTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-ast-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def _write_files(self, root, mapping):
        for rel, content in mapping.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

    def _base_rules(self, *, mode="transitive", debt=None, source_roots=None):
        cfg = {
            "version": 1,
            "source_roots": source_roots or ["src"],
            "rules": [
                {
                    "id": "no-ui-to-accounting",
                    "from": "ui",
                    "forbid": "accounting",
                    "mode": mode,
                    "require_modules_present": True,
                }
            ],
        }
        if debt is not None:
            cfg["baseline_debt"] = debt
        return cfg

    def test_positive_prefix_boundary_init_relative_direct_and_transitive_violations(self):
        # 1. Positive fixture: ui -> shared -> quote_api (with allowed ui <-> shared cycle),
        #    plus sibling ui_extra -> accounting proving exact segment-boundary prefix 'ui' does not match 'ui_extra'
        proj = self._make_dir("ast-pos-")
        self._write_files(proj, {
            "src/ui/__init__.py": "from . import page\n",
            "src/ui/page.py": "from shared.helper import quote_total\n",
            "src/shared/__init__.py": "",
            "src/shared/helper.py": "import ui.page\nfrom quote_api.client import fetch\n",
            "src/quote_api/__init__.py": "",
            "src/quote_api/client.py": "def fetch(): return 1\n",
            "src/accounting/__init__.py": "",
            "src/accounting/ledger.py": "def settle(): return 2\n",
            "src/ui_extra/__init__.py": "",
            "src/ui_extra/report.py": "import accounting.ledger\n",
        })
        rules = proj / "boundary-rules.json"
        rules.write_text(json.dumps(self._base_rules()), encoding="utf-8")

        ok_res, ok_err = run_checker(proj, rules, code=0)
        self.assertEqual(ok_res["status"], "PASS")
        self.assertEqual(ok_res["violations"], [])
        self.assertEqual(ok_err.strip(), "")
        self.assertGreaterEqual(ok_res["modules_scanned"], 9)

        # 2. Direct violation fixture (absolute import)
        self._write_files(proj, {"src/ui/page.py": "import accounting.ledger\n"})
        dir_res, dir_err = run_checker(proj, rules, code=1)
        self.assertEqual(dir_res["status"], "FAIL")
        page_viol = next(v for v in dir_res["violations"] if v["path"] == ["ui.page", "accounting.ledger"])
        self.assertEqual(page_viol["edges"][0]["file"], "src/ui/page.py")
        self.assertEqual(page_viol["edges"][0]["line"], 1)
        self.assertIn("ui.page -> accounting.ledger", dir_err)

        # 3. Direct violation via __init__.py relative import (pkg_parts = ['ui'], level=2 climbs to root -> accounting)
        self._write_files(proj, {
            "src/ui/page.py": "from shared.helper import quote_total\n",
            "src/ui/__init__.py": "from ..accounting import ledger\n",
        })
        init_res, _ = run_checker(proj, rules, code=1)
        self.assertEqual(init_res["status"], "FAIL")
        self.assertEqual(init_res["violations"][0]["path"], ["ui", "accounting.ledger"])

        # Relative import overflow from __init__.py (level=3 > len(['ui']) + 1) -> INCOMPLETE (exit 2)
        self._write_files(proj, {"src/ui/__init__.py": "from ... import outside\n"})
        esc_res, _ = run_checker(proj, rules, code=2)
        self.assertEqual(esc_res["status"], "INCOMPLETE")
        self.assertTrue(any("relative_import_escapes_root" in r for r in esc_res["incomplete_reasons"]))

        # 4. Transitive violation fixture (ui -> shared -> accounting), while mode="direct" ignores indirect-only path
        self._write_files(proj, {
            "src/ui/__init__.py": "from . import page\n",
            "src/ui/page.py": "from shared.helper import quote_total\n",
            "src/shared/helper.py": "from accounting.ledger import settle\n",
        })
        tr_res, tr_err = run_checker(proj, rules, code=1)
        self.assertEqual(tr_res["status"], "FAIL")
        self.assertTrue(any(v["path"] == ["ui.page", "shared.helper", "accounting.ledger"] for v in tr_res["violations"]))
        self.assertIn("ui.page -> shared.helper -> accounting.ledger", tr_err)

        direct_rules = proj / "direct-rules.json"
        direct_rules.write_text(json.dumps(self._base_rules(mode="direct")), encoding="utf-8")
        direct_only, _ = run_checker(proj, direct_rules, code=0)
        self.assertEqual(direct_only["status"], "PASS")

    def test_baselined_debt_exact_edge_expiry_new_path_and_incomplete_fail_closed(self):
        proj = self._make_dir("ast-debt-")
        self._write_files(proj, {
            "src/ui/__init__.py": "",
            "src/ui/page.py": "from shared.helper import run\n",
            "src/shared/__init__.py": "",
            "src/shared/helper.py": "from accounting.ledger import settle\n",
            "src/shared/other.py": "def noop(): return 0\n",
            "src/accounting/__init__.py": "",
            "src/accounting/ledger.py": "def settle(): return 1\n",
        })
        rules = proj / "debt-rules.json"
        debt_entry = {
            "from": "shared.helper",
            "to": "accounting.ledger",
            "owner": "checkout-team",
            "reason": "legacy invoice call scheduled for removal",
            "expires_on": "2027-06-30",
        }
        rules.write_text(json.dumps(self._base_rules(debt=[debt_entry])), encoding="utf-8")

        # 1. Active owner-attributed baseline debt suppresses only the exact legacy edge -> PASS
        res_ok, _ = run_checker(proj, rules, as_of="2026-12-15", code=0)
        self.assertEqual(res_ok["status"], "PASS")
        self.assertEqual(len(res_ok["baselined_debt_used"]), 1)
        self.assertEqual(res_ok["baselined_debt_used"][0]["owner"], "checkout-team")

        # 2. Expired baseline debt fails closed (exit 1, expired_debt populated, edge no longer suppressed)
        res_exp, _ = run_checker(proj, rules, as_of="2027-07-01", code=1)
        self.assertEqual(res_exp["status"], "FAIL")
        self.assertEqual(len(res_exp["expired_debt"]), 1)
        self.assertTrue(res_exp["violations"])

        # 3. Exact edge matching: sibling shared.other -> accounting.ledger is NOT suppressed by shared.helper debt
        self._write_files(proj, {
            "src/ui/page.py": "from shared.helper import run\nfrom shared.other import noop\n",
            "src/shared/other.py": "from accounting.ledger import settle\n",
        })
        res_new, _ = run_checker(proj, rules, as_of="2026-12-15", code=1)
        self.assertEqual(res_new["status"], "FAIL")
        self.assertTrue(any(v["path"] == ["ui.page", "shared.other", "accounting.ledger"] for v in res_new["violations"]))

        # 4. Incomplete fail-closed cases (exit 2): syntax error, missing module, 0 modules, invalid configs
        self._write_files(proj, {"src/shared/other.py": "def broken(:\n    pass\n"})
        res_syn, _ = run_checker(proj, rules, as_of="2026-12-15", code=2)
        self.assertEqual(res_syn["status"], "INCOMPLETE")
        self.assertTrue(any("syntax_error" in r for r in res_syn["incomplete_reasons"]))

        empty_proj = self._make_dir("ast-empty-")
        (empty_proj / "src").mkdir()
        e_rules = empty_proj / "rules.json"
        e_rules.write_text(json.dumps(self._base_rules()), encoding="utf-8")
        res_empty, _ = run_checker(empty_proj, e_rules, code=2)
        self.assertEqual(res_empty["status"], "INCOMPLETE")
        self.assertIn("no_python_modules_scanned", res_empty["incomplete_reasons"])

        for bad_cfg in (
            {"version": True, "rules": [{"id": "r1", "from": "ui", "forbid": "accounting"}]},
            {"version": 1, "rules": []},
            {"version": 1, "source_roots": ["../escape"], "rules": [{"id": "r1", "from": "ui", "forbid": "accounting"}]},
            {"version": 1, "rules": [{"id": "r1", "from": "ui", "forbid": "accounting", "require_modules_present": "yes"}]},
            {
                "version": 1,
                "rules": [{"id": "r1", "from": "ui", "forbid": "accounting"}],
                "baseline_debt": [{"from": "a", "to": "b", "owner": " ", "reason": "x"}],
            },
            {
                "version": 1,
                "rules": [{"id": "r1", "from": "ui", "forbid": "accounting"}],
                "baseline_debt": [{"from": "a", "to": "b", "owner": "team", "reason": "x", "expires_on": "20270630"}],
            },
        ):
            bad_p = empty_proj / "bad-rules.json"
            bad_p.write_text(json.dumps(bad_cfg), encoding="utf-8")
            res_bad, _ = run_checker(empty_proj, bad_p, code=2)
            self.assertEqual(res_bad["status"], "INCOMPLETE", bad_cfg)

    def test_gate_integration_ascii_sources_and_all_skills_bundle_hygiene(self):
        # 1. Live .agent-harness/verify.py integration executing templates/check_boundary_ast.py
        proj = self._make_dir("ast-gate-")
        out = self._make_dir("ast-gate-out-")
        plan_path = out / "plan.json"
        subprocess.run(
            [sys.executable, "-X", "utf8", str(KIT / "tools/kit.py"), "plan", str(proj), "--scaffold-only", "--plan-out", str(plan_path)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [sys.executable, "-X", "utf8", str(KIT / "tools/kit.py"), "apply", str(proj), "--plan", str(plan_path)],
            check=True,
            capture_output=True,
        )
        shutil.copyfile(CHECKER, proj / "check_boundary_ast.py")
        self._write_files(proj, {
            "src/ui/__init__.py": "",
            "src/ui/view.py": "from quote_api.q import price\n",
            "src/quote_api/__init__.py": "",
            "src/quote_api/q.py": "def price(): return 1\n",
            "src/accounting/__init__.py": "",
            "src/accounting/a.py": "def post(): return 2\n",
            "boundary-rules.json": json.dumps(self._base_rules()),
        })
        (proj / ".agent-harness/checks.json").write_text(
            json.dumps({
                "version": 1,
                "checks": [{
                    "id": "ast-boundary",
                    "argv": ["{python}", "check_boundary_ast.py", "--root", ".", "--rules", "boundary-rules.json"],
                }],
            }),
            encoding="utf-8",
        )
        r_pass = subprocess.run(
            [sys.executable, "-X", "utf8", str(proj / ".agent-harness/verify.py")],
            cwd=str(proj),
            capture_output=True,
            encoding="utf-8",
        )
        self.assertEqual(r_pass.returncode, 0, r_pass.stderr)
        self.assertEqual(json.loads(r_pass.stdout)["status"], "PASS")

        self._write_files(proj, {"src/ui/view.py": "import accounting.a\n"})
        r_fail = subprocess.run(
            [sys.executable, "-X", "utf8", str(proj / ".agent-harness/verify.py")],
            cwd=str(proj),
            capture_output=True,
            encoding="utf-8",
        )
        self.assertEqual(r_fail.returncode, 1)
        self.assertEqual(json.loads(r_fail.stdout)["status"], "FAIL")

        # 2. Templates stay 100% ASCII-only (Windows cp1252 safety)
        for rel in ("templates/verify.py", "templates/check_boundary_ast.py"):
            raw = (KIT / rel).read_text(encoding="utf-8")
            self.assertTrue(raw.isascii(), f"{rel} must stay 100% ASCII-only")

        # 3. Bundling architecture-guardrails stays .py-free and passes verify_distributed_bundle
        b_proj = self._make_dir("ast-bundle-")
        res = apply_skill_bundle(b_proj, skills=["architecture-guardrails"], apply=True)
        self.assertEqual(res["status"], "APPLIED")
        self.assertEqual(list((b_proj / ".agent-harness/kit").rglob("*.py")), [])
        self.assertEqual(verify_distributed_bundle(b_proj), {"valid": True, "errors": []})
