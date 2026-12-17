"""f10: runtime evaluation of the emitted pre_condition + bound/guard pins.

The meta-point of review r6: nothing evaluated the emitted pre_condition in
upstream's real evaluator, so an unquoted template value (ReferenceError at
runtime) shipped. These tests close that gap.
"""

import re
import shutil
import subprocess

import pytest

from conftest import CONTRACT, GEN_MODULE, GOLDEN, run_gen

GOOD = CONTRACT.read_text(encoding="utf-8")
needs_go = pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not available")


def sub(text, old, new):
    assert old in text, f"mutation target not found: {old!r}"
    return text.replace(old, new, 1)


def gen_in(tmp_path, text, name="work"):
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    c = d / "contract.yaml"
    c.write_text(text, encoding="utf-8")
    return run_gen(c), c, d / "generated.module.yaml"


def assert_violation(result, contract):
    assert result.returncode == 2, f"rc={result.returncode} stderr={result.stderr!r}"
    assert result.stdout == ""
    assert "Traceback" not in result.stderr
    lines = [l for l in result.stderr.splitlines() if l.strip()]
    assert lines
    for line in lines:
        assert line.startswith(f"contract: {contract}: "), line


def emitted_pre_conditions(gen):
    found = re.findall(r"^    pre_condition: '(.*)'$", gen, re.M)
    assert found, "no pre_condition emitted"
    return found


def run_eval(binary, script, status, cwd):
    return subprocess.run(
        [str(binary), "eval", "-e", script, "--params", f"slotctl_status={status}"],
        capture_output=True, text=True, cwd=str(cwd), timeout=120)


@needs_go
def test_emitted_pre_condition_evaluates_true_at_runtime(osmedeus_bin, tmp_path):
    """EXACT emitted string through upstream's evaluator: ok -> true, other -> false."""
    result, _, out = gen_in(tmp_path, GOOD)
    assert result.returncode == 0, result.stderr
    for cond in emitted_pre_conditions(out.read_text(encoding="utf-8")):
        ok = run_eval(osmedeus_bin, cond, "ok", tmp_path)
        text = ok.stdout + ok.stderr
        assert ok.returncode == 0, text
        assert "ReferenceError" not in text, text
        assert "true" in text.lower(), text
        bad = run_eval(osmedeus_bin, cond, "parked", tmp_path)
        btext = bad.stdout + bad.stderr
        assert "ReferenceError" not in btext, btext
        assert "false" in btext.lower() and "true" not in btext.lower(), btext


@needs_go
def test_eval_negative_control_unquoted_form_fails(osmedeus_bin, tmp_path):
    """Proves the eval pin can fail: the old unquoted form must not evaluate cleanly."""
    old = run_eval(osmedeus_bin, '{{slotctl_status}} == "ok"', "ok", tmp_path)
    text = old.stdout + old.stderr
    assert old.returncode != 0 or "ReferenceError" in text or "error" in text.lower(), text


@pytest.mark.parametrize("old,new", [
    ("  wall: 15m", "  wall: 0s"),
    ("  wall: 15m", "  wall: 99999999h"),
    ("    reqs: 2000", "    reqs: -5"),
    ("    reqs: 2000", "    reqs: 0"),
])
def test_bounds_rejected(tmp_path, old, new):
    result, c, out = gen_in(tmp_path, sub(GOOD, old, new))
    assert_violation(result, c)
    assert not out.exists()


def test_inline_duplicate_egress_key_rejected(tmp_path):
    dup = sub(GOOD, "    reqs: 2000", "    reqs: 2000\n    reqs: 999999")
    result, c, out = gen_in(tmp_path, dup)
    assert_violation(result, c)
    assert not out.exists()


def test_block_class_whitelist_guard_in_golden():
    gen = GOLDEN.read_text(encoding="utf-8")
    m = re.search(r"^      block_class: '(.*)'$", gen, re.M)
    assert m, "block_class export missing"
    guard = m.group(1)
    assert '"{{block_class_raw}}"' in guard
    for cls in ("captcha", "poisoning", "shadow_ban", "auth_wall", "unknown"):
        assert cls in guard, cls
    # raw untrusted value appears only inside the guard
    assert gen.count("{{block_class_raw}}") == 1
