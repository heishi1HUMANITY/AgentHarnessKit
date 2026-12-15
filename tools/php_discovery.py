"""Read-only PHP and Laravel stack, runner, quality-tool, and container discovery."""
from __future__ import annotations

import json
from pathlib import Path

MAX_MANIFEST_BYTES = 1024 * 1024


def _classify_composer_test_script(raw_script):
    """Return non-leaking booleans describing whether scripts.test configures JUnit output."""
    if isinstance(raw_script, str):
        joined = raw_script
    elif isinstance(raw_script, list):
        joined = " ".join(part for part in raw_script if isinstance(part, str))
    else:
        return False, False
    lowered = joined.lower().replace("\\", "/")
    has_junit = ("--log-junit" in lowered) or ("junit" in lowered)
    mentions_default = "build/junit-composer-test.xml" in lowered
    return has_junit, mentions_default


def read_composer_metadata(root, notes):
    """Safely read non-secret metadata keys from composer.json without executing anything."""
    path = root / "composer.json"
    if not path.is_file():
        return None
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ValueError("oversized")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not an object")
        req = data.get("require") if isinstance(data.get("require"), dict) else {}
        req_dev = data.get("require-dev") if isinstance(data.get("require-dev"), dict) else {}
        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        has_junit, mentions_default = _classify_composer_test_script(scripts.get("test"))
        return {
            "type": str(data.get("type", "")).lower() or None,
            "require": sorted(k for k in req.keys() if isinstance(k, str)),
            "require_dev": sorted(k for k in req_dev.keys() if isinstance(k, str)),
            "scripts": sorted(k for k, v in scripts.items() if isinstance(k, str) and (isinstance(v, str) or isinstance(v, list))),
            "test_script_has_junit": has_junit,
            "test_script_mentions_default_junit_path": mentions_default,
        }
    except (OSError, ValueError, UnicodeDecodeError):
        notes.append("Review composer.json manually (invalid, unreadable or larger than 1 MiB).")
        return {
            "invalid": True,
            "type": None,
            "require": [],
            "require_dev": [],
            "scripts": [],
            "test_script_has_junit": False,
            "test_script_mentions_default_junit_path": False,
        }


def discover_php(root, names, stacks, checks, notes):
    """Populate PHP/Laravel candidates, metadata, quality tools, and container context."""
    has_php_stack = "PHP" in stacks
    artisan_present = "artisan" in names and (root / "artisan").is_file()
    if not has_php_stack:
        if artisan_present:
            notes.append("Found standalone artisan file without Laravel composer markers; not classified as Laravel.")
        return None

    meta = read_composer_metadata(root, notes)
    req_all = set((meta or {}).get("require", [])) | set((meta or {}).get("require_dev", []))
    scripts = set((meta or {}).get("scripts", []))
    vendor_present = (root / "vendor").is_dir()

    is_laravel = (
        "laravel/framework" in req_all
        or (artisan_present and meta is not None and not meta.get("invalid") and (root / "bootstrap/app.php").is_file())
    )
    if is_laravel:
        php_kind = "laravel-app"
    elif meta is not None:
        php_kind = "composer-library" if meta.get("type") == "library" or not artisan_present else "composer-project"
    else:
        php_kind = "standalone-php"

    has_pest = "pestphp/pest" in req_all or "pest.php" in names or (root / "tests/Pest.php").is_file()
    has_phpunit = "phpunit/phpunit" in req_all or "phpunit.xml" in names or "phpunit.xml.dist" in names
    has_composer_test = "test" in scripts

    evidenced_runners = []
    if has_composer_test:
        evidenced_runners.append({
            "id": "composer-test",
            "argv": ["composer", "test"],
            "supporting_paths": ["composer.json"],
            "confidence": "high",
            "prerequisites": ["composer", "php"],
            "vendor_present": vendor_present,
        })
    if is_laravel:
        evidenced_runners.append({
            "id": "laravel-test",
            "argv": ["php", "artisan", "test"],
            "supporting_paths": [p for p in ("artisan", "composer.json") if p in names],
            "confidence": "high",
            "prerequisites": ["php", "vendor"] if not vendor_present else ["php"],
            "vendor_present": vendor_present,
        })
    if has_pest:
        evidenced_runners.append({
            "id": "pest",
            "argv": ["vendor/bin/pest"],
            "supporting_paths": [p for p in ("pest.php", "tests/Pest.php", "composer.json") if (root / p).exists()],
            "confidence": "medium" if not vendor_present else "high",
            "prerequisites": ["php", "vendor"],
            "vendor_present": vendor_present,
        })
    if has_phpunit:
        evidenced_runners.append({
            "id": "phpunit",
            "argv": ["vendor/bin/phpunit"],
            "supporting_paths": [p for p in ("phpunit.xml", "phpunit.xml.dist", "composer.json") if p in names],
            "confidence": "medium" if not vendor_present else "high",
            "prerequisites": ["php", "vendor"],
            "vendor_present": vendor_present,
        })

    if evidenced_runners:
        primary = evidenced_runners[0]
        checks[primary["id"]] = primary["argv"]
        if len(evidenced_runners) > 1:
            notes.append(
                "Multiple PHP test runners detected ("
                + ", ".join(r["id"] for r in evidenced_runners)
                + "); confirm the preferred runner."
            )
    if not vendor_present:
        notes.append("PHP vendor/ directory not present; install/verify prerequisites before running PHP checks.")

    tools = []
    if "pint.json" in names or "laravel/pint" in req_all:
        tools.append("pint")
    if "phpstan.neon" in names or "phpstan.neon.dist" in names or "phpstan/phpstan" in req_all or "larastan/larastan" in req_all:
        tools.append("phpstan")
    if "psalm.xml" in names or "psalm.xml.dist" in names or "vimeo/psalm" in req_all:
        tools.append("psalm")
    if ".php-cs-fixer.dist.php" in names or ".php-cs-fixer.php" in names or "friendsofphp/php-cs-fixer" in req_all:
        tools.append("php-cs-fixer")
    if "deptrac.yaml" in names or "deptrac.yml" in names or "qossmic/deptrac" in req_all or "deptrac/deptrac" in req_all:
        tools.append("deptrac")
    if has_pest and ((root / "tests/Arch").is_dir() or (root / "tests/Architecture").is_dir()):
        tools.append("pest-arch")
    if "composer.lock" in names:
        tools.append("composer-audit")
    if "infection.json" in names or "infection.json5" in names or "infection/infection" in req_all:
        tools.append("infection")

    containers = []
    if "laravel/sail" in req_all or (root / "vendor/bin/sail").exists():
        containers.append("sail")
    if names & {"docker-compose.yml", "compose.yaml", "Dockerfile"}:
        containers.append("docker")

    if "Node" in stacks:
        notes.append("PHP checks are required separately and cannot be inferred from Node build/test.")

    return {
        "kind": php_kind,
        "vendor_present": vendor_present,
        "candidate_details": evidenced_runners,
        "quality_tools": tools,
        "container_context": containers,
        "test_script_has_junit": bool((meta or {}).get("test_script_has_junit", False)),
        "test_script_mentions_default_junit_path": bool((meta or {}).get("test_script_mentions_default_junit_path", False)),
        "required_stack_coverage": {
            "PHP": "required_separately",
            "inferred_from_node_build": False,
        },
    }
