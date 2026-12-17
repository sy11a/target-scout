"""L2 gen_module tests — mirrors gatekit test style (pytest, subprocess-driven).

Covers (docs/specs/module-pack-l2.md §Tests):
  - good contract -> generation succeeds, key structures present;
  - each schema violation class -> exit 2 + ``contract: <path>: <reason>`` line;
  - PENDING digest -> TODO(L3) comment + exit 0;
  - golden-file determinism (byte-for-byte vs committed output);
  - integration: osmedeus workflow validate (skipped when `go` is absent).
"""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import CONTRACT, GOLDEN, REPO_ROOT, copy_contract, copy_golden, run_gen


# ---------------------------------------------------------------------------
# 1. good contract -> success + key structures
# ---------------------------------------------------------------------------

def test_generation_succeeds_and_structures_present(repo_copy):
    result = run_gen(copy_contract(repo_copy))
    assert result.returncode == 0, result.stderr

    generated = copy_golden(repo_copy).read_text(encoding="utf-8")
    # hooks pre/post calling the boxbroker stubs
    assert "boxbroker-provision" in generated and "boxbroker-teardown" in generated
    assert "pre_scan_steps:" in generated and "post_scan_steps:" in generated
    # lane env triple
    assert "TS_LANE:" in generated and "TS_RUN_ID:" in generated and "TS_BUDGET:" in generated
    # volumes from contract mounts: in read-only, out read-write
    assert "{{ts_jobdir}}/in:/job/in:ro" in generated
    assert "{{ts_jobdir}}/out:/job/out:rw" in generated
    # pre_condition wired to the slotctl_check function step
    assert "slotctl-check" in generated and "slotctl_check(" in generated
    assert 'pre_condition:' in generated and "slotctl_status" in generated
    # exit-code map consumed by decision routing (switch/case -> goto/_end)
    assert "decision:" in generated and "switch:" in generated
    for code in ("0", "2", "3", "4", "5", "6", "7", "8"):
        assert f'"{code}":' in generated
    assert "goto: _end" in generated
    # block-signal stdout lines acknowledged by a classifier stub step
    assert "block-signal-classifier" in generated
    assert "signal: block class=" in generated
    # lane network placeholder + image from the contract
    assert "lane-net-{{TS_RUN_ID}}" in generated
    assert "registry.local/ts/httpx@sha256:PENDING-L3" in generated
    # upstream workflow shape
    assert "kind: module" in generated
    assert f"name: httpx-probe" in generated
    # runtime-filling law (r8): per-step docker runner, NO top-level runner/runner_config
    assert "step_runner: docker" in generated and "step_runner_config:" in generated
    assert not re.search(r"^runner(_config)?:", generated, re.M)


def test_pending_digest_emits_todo_comment_and_exit_zero(repo_copy):
    result = run_gen(copy_contract(repo_copy))
    assert result.returncode == 0, result.stderr
    generated = copy_golden(repo_copy).read_text(encoding="utf-8")
    assert "# TODO(L3): pin digest" in generated
    # and the output is still written next to the contract
    assert copy_golden(repo_copy).is_file()


# ---------------------------------------------------------------------------
# 2. schema-violation probes -> exit 2 + line shape
# ---------------------------------------------------------------------------

def _assert_violation(result, tmp_path):
    assert result.returncode == 2, f"stdout={result.stdout} stderr={result.stderr}"
    assert result.stdout == ""
    err_lines = [l for l in result.stderr.splitlines() if l.strip()]
    assert err_lines, "expected at least one contract: <path>: <reason> line"
    for line in err_lines:
        assert line.startswith("contract: ") and ": " in line
        assert str(tmp_path) in line, f"error line must carry the contract path: {line}"


def test_unknown_key_rejected(scratch_contract, tmp_path):
    path = scratch_contract(("  browser: false", "  browser: false\n  phantom_cap: true"))
    _assert_violation(run_gen(path), tmp_path)
    result = run_gen(path)
    assert "unknown key capabilities.phantom_cap" in result.stderr


def test_missing_required_field_rejected(scratch_contract, tmp_path):
    path = scratch_contract(("  mode: passive\n", ""))
    result = run_gen(path)
    _assert_violation(result, tmp_path)
    assert "missing required field" in result.stderr and "risk.mode" in result.stderr


def test_active_without_authority_marker_rejected(scratch_contract, tmp_path):
    path = scratch_contract(("mode: passive", "mode: active"))
    result = run_gen(path)
    _assert_violation(result, tmp_path)
    assert "risk.mode=active requires the explicit marker risk.authority: pending" in result.stderr


def test_active_with_pending_authority_marker_accepted(scratch_contract, tmp_path):
    path = scratch_contract((
        "mode: passive",
        "mode: active\n  authority: pending",
    ))
    result = run_gen(path)
    # v0 generator accepts an explicitly marked active contract (slotctl seals
    # it at runtime); generation must not be a schema exit 2.
    assert result.returncode == 0, result.stderr


def test_wrong_type_rejected(scratch_contract, tmp_path):
    path = scratch_contract(("  cpu: 1", "  cpu: \"one\""))
    result = run_gen(path)
    _assert_violation(result, tmp_path)
    assert "wrong type at resources.cpu" in result.stderr


def test_non_canonical_exit_codes_rejected(scratch_contract, tmp_path):
    path = scratch_contract(("    0: ok", "    0: ok\n    9: novel_exit"))
    result = run_gen(path)
    _assert_violation(result, tmp_path)
    assert "canonical table" in result.stderr


def test_tag_pinned_image_rejected(scratch_contract, tmp_path):
    path = scratch_contract((
        "image: registry.local/ts/httpx@sha256:PENDING-L3",
        "image: registry.local/ts/httpx:latest",
    ))
    result = run_gen(path)
    _assert_violation(result, tmp_path)
    assert "digest-pinned" in result.stderr


def test_missing_contract_file_reports_exit2(tmp_path):
    result = run_gen(tmp_path / "nope.yaml")
    assert result.returncode == 2
    assert result.stderr.startswith("contract: ") and "no such file" in result.stderr


def test_malformed_yaml_reports_exit2(scratch_contract, tmp_path):
    path = scratch_contract(("id: httpx-probe\n", "\tid: httpx-probe\n"))
    result = run_gen(path)
    _assert_violation(result, tmp_path)
    assert "tabs are not allowed" in result.stderr


# ---------------------------------------------------------------------------
# 3. determinism: two runs byte-identical; golden file matches
# ---------------------------------------------------------------------------

def test_determinism_two_runs_byte_identical(repo_copy, tmp_path):
    import hashlib

    second_root = tmp_path / "repo_copy_2"
    shutil.copytree(repo_copy, second_root)  # independent second temp copy
    result_a = run_gen(copy_contract(repo_copy))
    assert result_a.returncode == 0, result_a.stderr
    first = copy_golden(repo_copy).read_bytes()
    sha_a = hashlib.sha256(first).hexdigest()

    result_b = run_gen(copy_contract(second_root))
    assert result_b.returncode == 0, result_b.stderr
    second = copy_golden(second_root).read_bytes()
    sha_b = hashlib.sha256(second).hexdigest()

    assert sha_a == sha_b, f"non-deterministic output: {sha_a} != {sha_b}"
    assert first == GOLDEN.read_bytes(), "temp-copy output differs from committed golden"
    # no timestamps or run-varying content
    assert b"BuildTime" not in second
    assert b"20" + b"26-" not in second


def test_golden_file_matches_regenerated_output():
    """Golden-file test: committed generated.module.yaml is exactly what the
    generator produces from the committed contract (regeneration determinism)."""
    result = run_gen(CONTRACT, extra_args=["--check"])
    assert result.returncode == 0, f"--check failed: {result.stderr}"


def test_check_flag_detects_stale_golden(scratch_contract):
    path = scratch_contract(("  cpu: 1", "  cpu: 2"))
    result = run_gen(path, extra_args=["--check"])
    # scratch contract has no committed golden next to it -> stale/absent -> exit 1
    assert result.returncode == 1


# ---------------------------------------------------------------------------
# 4. integration: upstream osmedeus workflow validate (skip if `go` absent)
# ---------------------------------------------------------------------------

def osmedeus_validate(generated: Path, tmp_path: Path):
    """Build osmedeus to a scratch path and run `workflow validate` on it."""
    binary = tmp_path / "osmedeus-l2"
    build = subprocess.run(
        ["go", "build", "-o", str(binary), "./cmd/osmedeus"],
        capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=600,
    )
    assert build.returncode == 0, f"go build failed:\n{build.stderr}"
    check = subprocess.run(
        [str(binary), "workflow", "validate", str(generated)],
        capture_output=True, text=True, cwd=str(tmp_path), timeout=120,
    )
    return check


@pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not available")
def test_osmedeus_workflow_validate_passes(tmp_path, repo_copy):
    assert run_gen(copy_contract(repo_copy)).returncode == 0
    check = osmedeus_validate(copy_golden(repo_copy), tmp_path)
    assert check.returncode == 0, (
        f"workflow validate failed (rc={check.returncode}):\n"
        f"stdout:\n{check.stdout}\nstderr:\n{check.stderr}"
    )
    # fix-7: ts_jobdir is a params default, so the linter sees every variable.
    # Clean output is "passed all lint checks" ("N error(s)" only prints on findings).
    assert "passed all lint checks" in check.stdout, check.stdout
    assert "[unused-variable]" not in check.stdout, check.stdout
