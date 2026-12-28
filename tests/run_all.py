import base64
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = Path(__file__).resolve().parent
UNIT = [
    "test_unit_agent.py",
    "test_unit_server.py",
    "test_categories.py",
    "test_f2_nt6.py",
    "test_lock_timing.py",
    "test_agent_fixes.py",
    "test_block_notice.py",
    "test_usage_and_rename.py",
]


def run_file(path: Path) -> tuple[bool, int, int, str]:
    work = Path(tempfile.mkdtemp())
    env = dict(os.environ)
    env["OGK_DB_URL"] = f"sqlite:///{(work / 'ogk_server.db').as_posix()}"
    env["OGK_AUTH_STORE"] = str(work / "auth_store.json")
    env["OGK_ADMIN_STORE"] = str(work / "admin_store.json")
    env["OGK_DATA_KEY"] = base64.b64encode(os.urandom(32)).decode()
    env["PYTHONIOENCODING"] = "utf-8"
    command = [sys.executable, str(path)]
    done = subprocess.run(command, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=300)
    output: str = done.stdout + done.stderr
    ran = re.search(r"^Ran (\d+) tests?", output, re.MULTILINE)
    functions: int = int(ran.group(1)) if ran else 0
    checks: int = len(re.findall(r"^PASS ", output, re.MULTILINE))
    passed: bool = done.returncode == 0 and (functions + checks) > 0
    return passed, functions, checks, output


def run_group(title: str, paths: list[Path]) -> list[str]:
    print(f"\n===== {title} =====")
    failed: list[str] = []
    total_functions: int = 0
    total_checks: int = 0
    for path in paths:
        passed, functions, checks, output = run_file(path)
        total_functions += functions
        total_checks += checks
        status: str = "PASS" if passed else "FAIL"
        print(f"{status}  {path.name:<28} {functions:>3} test  {checks:>3} kiem tra")
        if not passed:
            failed.append(path.name)
            print(output[-3000:].encode("ascii", "replace").decode("ascii"))
    print(f"Tong: {total_functions} test unittest, {total_checks} kiem tra dang script")
    return failed


def main() -> None:
    files: list[Path] = sorted(TESTS.glob("test_*.py"))
    unit: list[Path] = [path for path in files if path.name in UNIT]
    integration: list[Path] = [path for path in files if path.name not in UNIT]
    failed: list[str] = run_group("UNIT TEST", unit)
    failed += run_group("KICH BAN TICH HOP", integration)
    if failed:
        print("\nKET QUA: THAT BAI - " + ", ".join(failed))
        raise SystemExit(1)
    print("\nKET QUA: TAT CA DEU DAT")


if __name__ == "__main__":
    main()
