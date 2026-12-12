"""Exercise installation and a regression in a temporary project."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

KIT = Path(__file__).resolve().parents[1]


def expect(target, label, expected, code):
    proc = subprocess.run([sys.executable, ".agent-harness/verify.py"], cwd=target,
                          stdout=subprocess.PIPE, text=True)
    status = json.loads(proc.stdout)["status"]
    print(f"{label}: {status} (exit {proc.returncode})", flush=True)
    if status != expected or proc.returncode != code:
        sys.exit(f"Expected {expected} with exit {code}")


def demo(target):
    with tempfile.TemporaryDirectory(prefix="harness-plan-") as plan_dir:
        plan_path = Path(plan_dir) / "plan.json"
        subprocess.run(
            [sys.executable, str(KIT / "tools/kit.py"), "plan", str(target), "--scaffold-only", "--plan-out", str(plan_path)],
            check=True,
        )
        subprocess.run(
            [sys.executable, str(KIT / "tools/kit.py"), "apply", str(target), "--plan", str(plan_path)],
            check=True,
        )
    expect(target, "Empty gate", "NOT_RUN", 2)
    shutil.copyfile(KIT / "examples/check_boundary.py", target / "check_boundary.py")
    check = {"id": "dependency-boundary", "argv": ["{python}", "check_boundary.py"]}
    (target / ".agent-harness/checks.json").write_text(
        json.dumps({"version": 1, "checks": [check]}), encoding="utf-8")
    for label, edge, status, code in [
        ("Allowed", "quote-api", "PASS", 0),
        ("Injected violation", "accounting", "FAIL", 1),
        ("Restored", "quote-api", "PASS", 0),
    ]:
        graph = {"ui": ["shared"], "shared": ["ui", edge], "quote-api": [], "accounting": []}
        (target / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
        expect(target, label, status, code)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="harness-demo-") as directory:
        demo(Path(directory))
