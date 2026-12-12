import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import mkdtemp
import unittest

from tools.kit import inspect_root

KIT = Path(__file__).resolve().parents[1]


def invoke_assess(target):
    proc = subprocess.run(
        [sys.executable, "-X", "utf8", str(KIT / "tools/kit.py"), "assess", str(target)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
    return json.loads(proc.stdout)


class PhpDiscoveryTests(unittest.TestCase):
    def _make_dir(self, prefix="kit-php-"):
        root = Path(mkdtemp(prefix=prefix))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_laravel_with_vite_no_vendor_and_no_secret_leak(self):
        root = self._make_dir()
        (root / "package.json").write_text(
            json.dumps({"scripts": {"build": "vite build", "test": "echo SECRET_NODE_CMD"}}),
            encoding="utf-8",
        )
        (root / "package-lock.json").write_text("{}", encoding="utf-8")
        (root / "artisan").write_text("#!/usr/bin/env php\n", encoding="utf-8")
        (root / "composer.json").write_text(
            json.dumps({
                "require": {"php": "^8.4", "laravel/framework": "^13.0"},
                "require-dev": {"laravel/pint": "^1.0", "larastan/larastan": "^3.0", "laravel/sail": "^1.0"},
                "scripts": {"test": "SECRET_PHP_SCRIPT_BODY php artisan test"},
                "config": {"bearer": {"example.com": "SECRET_TOKEN_VALUE"}},
            }),
            encoding="utf-8",
        )
        (root / "composer.lock").write_text("{}", encoding="utf-8")
        (root / "compose.yaml").write_text("services: {}\n", encoding="utf-8")

        before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
        data = invoke_assess(root)
        raw = json.dumps(data)

        self.assertEqual(before, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})
        self.assertNotIn("SECRET_NODE_CMD", raw)
        self.assertNotIn("SECRET_PHP_SCRIPT_BODY", raw)
        self.assertNotIn("SECRET_TOKEN_VALUE", raw)

        # Both Node and PHP visible together; PHP cannot be inferred from node-build
        self.assertIn("Node", data["stacks"])
        self.assertIn("PHP", data["stacks"])
        self.assertIn("node-build", data["candidates"])
        self.assertIn("composer-test", data["candidates"])
        self.assertEqual(data["php"]["kind"], "laravel-app")
        self.assertFalse(data["php"]["vendor_present"])
        self.assertFalse(data["php"]["required_stack_coverage"]["inferred_from_node_build"])
        self.assertIn("pint", data["php"]["quality_tools"])
        self.assertIn("phpstan", data["php"]["quality_tools"])
        self.assertIn("composer-audit", data["php"]["quality_tools"])
        self.assertIn("sail", data["php"]["container_context"])
        self.assertIn("docker", data["php"]["container_context"])

    def test_composer_library_pest_phpunit_and_ambiguous_runners(self):
        root = self._make_dir()
        (root / "composer.json").write_text(
            json.dumps({
                "type": "library",
                "require-dev": {
                    "pestphp/pest": "^3.0",
                    "vimeo/psalm": "^6.0",
                    "friendsofphp/php-cs-fixer": "^3.0",
                    "qossmic/deptrac": "^2.0",
                    "infection/infection": "^0.29",
                },
            }),
            encoding="utf-8",
        )
        (root / "phpunit.xml.dist").write_text("<phpunit/>\n", encoding="utf-8")
        (root / "tests" / "Arch").mkdir(parents=True)
        (root / "tests" / "Pest.php").write_text("<?php\n", encoding="utf-8")

        data = inspect_root(root)
        self.assertEqual(data["php"]["kind"], "composer-library")
        self.assertIn("pest", data["candidates"])
        self.assertIn("Multiple PHP test runners detected", " ".join(data["notes"]))
        for tool in ("psalm", "php-cs-fixer", "deptrac", "pest-arch", "infection"):
            self.assertIn(tool, data["php"]["quality_tools"])

    def test_monorepo_malformed_oversized_and_unrelated_artisan(self):
        # Unrelated artisan without composer/Laravel markers
        unrel = self._make_dir()
        (unrel / "artisan").write_text("unrelated\n", encoding="utf-8")
        d_unrel = inspect_root(unrel)
        self.assertNotIn("PHP", d_unrel["stacks"])
        self.assertNotIn("php", d_unrel)
        self.assertIn("standalone artisan", " ".join(d_unrel["notes"]))

        # Monorepo subproject + malformed composer.json
        mono = self._make_dir()
        (mono / "backend").mkdir()
        (mono / "backend" / "composer.json").write_text("{}", encoding="utf-8")
        d_mono = inspect_root(mono)
        self.assertEqual(d_mono["nested"], {"backend": ["PHP"]})

        bad = self._make_dir()
        (bad / "composer.json").write_text("{invalid", encoding="utf-8")
        d_bad = inspect_root(bad)
        self.assertIn("Review composer.json manually", " ".join(d_bad["notes"]))

        huge = self._make_dir()
        (huge / "composer.json").write_text("{" + (" " * (1024 * 1024 + 50)) + "}", encoding="utf-8")
        d_huge = inspect_root(huge)
        self.assertIn("Review composer.json manually", " ".join(d_huge["notes"]))
