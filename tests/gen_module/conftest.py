"""Shared fixtures for the gen_module test suite (stdlib + pytest only)."""

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_MODULE = REPO_ROOT / "tools" / "gen_module.py"
CONTRACT = REPO_ROOT / "modules" / "httpx-probe" / "contract.yaml"
GOLDEN = REPO_ROOT / "modules" / "httpx-probe" / "generated.module.yaml"

# The only allowed example URL (fixture lane, L6; see task boundaries).
FIXTURE_URL = "http://127.0.0.1:8099"


def run_gen(contract_path: Path, extra_args=()):
    """Run the generator the way CI does: isolated interpreter, own cwd."""
    return subprocess.run(
        [sys.executable, "-I", str(GEN_MODULE), str(contract_path), *extra_args],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=60,
    )


@pytest.fixture(scope="session")
def osmedeus_bin(tmp_path_factory):
    """Build upstream osmedeus once per session into a scratch dir (not committed)."""
    import shutil
    if shutil.which("go") is None:
        pytest.skip("go toolchain not available")
    binary = tmp_path_factory.mktemp("osmedeus-bin") / "osmedeus-l2"
    build = subprocess.run(
        ["go", "build", "-o", str(binary), "./cmd/osmedeus"],
        capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=900,
    )
    assert build.returncode == 0, f"go build failed:\n{build.stderr}"
    return binary


@pytest.fixture
def good_contract_text() -> str:
    return CONTRACT.read_text(encoding="utf-8")


@pytest.fixture
def scratch_contract(tmp_path, good_contract_text):
    """Factory: write a (mutated) contract into a scratch dir, return its path.

    ``mutation`` is either a ``(old, new)`` replacement tuple applied to the
    good contract, or a callable taking the good text and returning new text.
    """
    def _make(mutation) -> Path:
        text = good_contract_text
        if callable(mutation):
            text = mutation(text)
        else:
            old, new = mutation
            assert old in text, f"mutation target not found in contract: {old!r}"
            text = text.replace(old, new)
        path = tmp_path / "contract.yaml"
        path.write_text(text, encoding="utf-8")
        return path
    return _make


@pytest.fixture
def repo_copy(tmp_path):
    """Temp copy of modules/ + tools/ (B3): write-mode runs target ONLY this
    copy, so the committed golden is never rewritten by the suite."""
    import shutil
    root = tmp_path / "repo_copy"
    shutil.copytree(REPO_ROOT / "modules", root / "modules")
    shutil.copytree(REPO_ROOT / "tools", root / "tools",
                    ignore=shutil.ignore_patterns("__pycache__"))
    return root


def copy_contract(root: Path) -> Path:
    return root / "modules" / "httpx-probe" / "contract.yaml"


def copy_golden(root: Path) -> Path:
    return root / "modules" / "httpx-probe" / "generated.module.yaml"
