"""f10: runtime evaluation of the emitted pre_condition + bound/guard pins.

The meta-point of review r6: nothing evaluated the emitted pre_condition in
upstream's real evaluator, so an unquoted template value (ReferenceError at
runtime) shipped. These tests close that gap.
"""

import os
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
    # fix-7: the raw untrusted value never enters source text at all; the
    # host-side classify-block reads ONLY the sealed artifact, treats it as data
    # (regex-extract -> exact taxonomy membership -> else unknown).
    assert "block_class_raw" not in gen and "TS_BLOCK_RAW" not in gen
    step = _classify_step()
    assert "type: function" in step and "type: bash" not in step
    assert '/verdict/raw-signal.txt' in step
    assert "class=([a-z0-9_]+)" in step
    assert 'var verdict = "unknown";' in step
    assert "m[1] === cs[i]" in step  # exact membership, no prefix/substring match
    for cls in ("transport", "geo", "hard_403", "rate_limit", "js_challenge",
                "captcha", "poisoning", "shadow_ban", "auth_wall"):
        assert f'"{cls}"' in step, cls


def _classify_step():
    gen = GOLDEN.read_text(encoding="utf-8")
    m = re.search(r"^  - name: classify-block\n(.*?)(?=^  # |^  - name: )", gen, re.M | re.S)
    assert m, "classify-block step missing"
    return m.group(1)


def _verdict_js(jobdir):
    m = re.search(r"^      block_class: \|-\n(.*?)(?=^\S|^  \S|\Z)", _classify_step_raw(), re.M | re.S)
    assert m, "block_class export missing"
    body = "".join(l[8:] if l.startswith("        ") else l for l in m.group(1).splitlines(True))
    return body.replace("{{ts_jobdir}}", str(jobdir))


def _classify_step_raw():
    return "    exports:\n" + _classify_step().split("    exports:\n", 1)[1]


def _run_verdict(binary, tmp_path, raw):
    (tmp_path / "verdict").mkdir(exist_ok=True)
    (tmp_path / "verdict" / "raw-signal.txt").write_text(raw, encoding="utf-8")
    return subprocess.run([str(binary), "eval", "-e", _verdict_js(tmp_path)],
                          capture_output=True, text=True, cwd=str(tmp_path), timeout=120)


@needs_go
def test_classify_hostile_value_is_neutralised(osmedeus_bin, tmp_path):
    pwned = tmp_path / "pwned"
    hostile = 'signal: block class=captcha"); exec_cmd("echo pwned > ' + str(pwned) + '"); ("'
    # hostile text is data: it can at most select a legal class, never execute
    r = _run_verdict(osmedeus_bin, tmp_path, hostile)
    assert "block verdict (host-normalized): " in r.stdout + r.stderr, r.stdout + r.stderr
    assert not pwned.exists()
    for raw in ("signal: block class=captcha_evil", "", "class=nonsense"):
        r = _run_verdict(osmedeus_bin, tmp_path, raw)
        assert "host-normalized): unknown" in r.stdout + r.stderr, r.stdout + r.stderr
        assert not pwned.exists()


@needs_go
def test_classify_legal_value_passes_through(osmedeus_bin, tmp_path):
    r = _run_verdict(osmedeus_bin, tmp_path, "signal: block class=captcha")
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "host-normalized): captcha" in text, text
