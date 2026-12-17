"""L2 gen_module audit tests (tests owner: schema coverage, determinism,
wiring shape, injection, osmedeus negative control).

Everything here works on scratch copies under tmp_path; nothing rewrites the
committed ``modules/httpx-probe/generated.module.yaml``. Tests marked
``xfail(strict=True)`` pin a tool bug (spec violation in tools/gen_module.py):
they must flip to passing when the tool is fixed, and the marker is then
removed.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import CONTRACT, GEN_MODULE, GOLDEN, REPO_ROOT, run_gen

GOOD = CONTRACT.read_text(encoding="utf-8")
EXIT_CODES = ["0", "2", "3", "4", "5", "6", "7", "8"]  # module-contract §1


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def gen_in(tmp_path, text, name="work", extra=()):
    """Write ``text`` as contract.yaml in tmp_path/name, run the generator."""
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    c = d / "contract.yaml"
    c.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return run_gen(c, extra), c, d / "generated.module.yaml"


def assert_violation(result, contract):
    """exit 2, nothing on stdout, every stderr line is `contract: <path>: <reason>`."""
    assert result.returncode == 2, f"rc={result.returncode} stderr={result.stderr!r}"
    assert result.stdout == ""
    assert "Traceback" not in result.stderr
    lines = [l for l in result.stderr.splitlines() if l.strip()]
    assert lines, "expected at least one contract: <path>: <reason> line"
    for line in lines:
        assert line.startswith(f"contract: {contract}: "), line
        assert line[len(f"contract: {contract}: "):].strip(), f"empty reason: {line!r}"


def drop_key(text, dotted):
    """Remove the key at dotted path (and its more-indented children)."""
    out, stack, skipping = [], [], None
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if skipping is not None:
            if stripped == "" or stripped.startswith("#") or indent > skipping:
                continue
            skipping = None
        m = re.match(r"( *)(\w+):", line)
        if m:
            ind = len(m.group(1))
            while stack and stack[-1][0] >= ind:
                stack.pop()
            stack.append((ind, m.group(2)))
            if ".".join(k for _, k in stack) == dotted:
                skipping = ind
                continue
        out.append(line)
    assert len(out) < len(text.splitlines()), f"{dotted} not found in good contract"
    return "".join(out)


def sub(text, old, new):
    assert old in text, f"mutation target not found: {old!r}"
    return text.replace(old, new)


def steps_section(text):
    return re.split(r"^steps:$", text, maxsplit=1, flags=re.M)[1]


def code_only(text):
    """Drop YAML comment text so prose like 'goto: upstream' is not parsed."""
    return "\n".join(re.sub(r"\s+#.*$", "", l) for l in text.splitlines()
                     if not l.lstrip().startswith("#"))


@pytest.fixture(scope="module")
def good_gen(tmp_path_factory):
    """Generate once from a scratch copy of the committed contract."""
    root = tmp_path_factory.mktemp("good")
    result, c, out = gen_in(root, GOOD)
    assert result.returncode == 0, result.stderr
    return out.read_text(encoding="utf-8"), result


# ---------------------------------------------------------------------------
# 1. schema: every required field is actually required
# ---------------------------------------------------------------------------

REQUIRED = [
    "id", "version", "image",
    "capabilities", "capabilities.network", "capabilities.filesystem",
    "capabilities.exec", "capabilities.browser", "capabilities.raw_sockets",
    "capabilities.identities",
    "risk", "risk.mode", "risk.invasive", "risk.destructive", "risk.oob_callbacks",
    "resources", "resources.cpu", "resources.mem", "resources.pids",
    "resources.disk", "resources.wall", "resources.egress",
    "resources.egress.reqs", "resources.egress.bytes",
    "contract", "contract.input", "contract.input.schema", "contract.input.mount",
    "contract.output", "contract.output.findings", "contract.output.artifacts",
    "contract.exit_codes", "contract.heartbeat", "contract.heartbeat.kind",
    "contract.heartbeat.stall_after",
    "probe", "probe.max_targets", "probe.wall", "probe.assert",
]


@pytest.mark.parametrize("dotted", REQUIRED)
def test_each_required_field_is_required(tmp_path, dotted):
    result, c, _ = gen_in(tmp_path, drop_key(GOOD, dotted))
    assert_violation(result, c)
    # top-level keys render with a leading '.' (path is empty) - tolerated
    assert re.search(rf"missing required field \.?{re.escape(dotted)}$",
                     result.stderr, re.M), result.stderr


@pytest.mark.parametrize("old,new,reason", [
    ("version: 1\n", "version: one\n", "wrong type at version"),
    ("  exec: false", '  exec: "no"', "wrong type at capabilities.exec"),
    ("  filesystem: [r:/job/in, w:/job/out]", "  filesystem: everything",
     "wrong type at capabilities.filesystem"),
    ("  mem: 512Mi", "  mem: 512", "wrong type at resources.mem"),
    ("  pids: 128", "  pids: lots", "wrong type at resources.pids"),
    ("    reqs: 2000", "    reqs: many", "wrong type at resources.egress.reqs"),
    ("    stall_after: 90s", "    stall_after: 90",
     "wrong type at contract.heartbeat.stall_after"),
    ("  max_targets: 5", "  max_targets: five", "wrong type at probe.max_targets"),
    ("  assert:\n    - http_200_ratio>0.5\n    - artifacts_nonempty",
     "  assert: nope", "wrong type at probe.assert"),
    ("  invasive: false", "  invasive: maybe", "wrong type at risk.invasive"),
])
def test_wrong_type_each_class(tmp_path, old, new, reason):
    result, c, _ = gen_in(tmp_path, sub(GOOD, old, new))
    assert_violation(result, c)
    assert reason in result.stderr


@pytest.mark.parametrize("old,new,reason", [
    ("network: egress-only", "network: ingress", "capabilities.network must be"),
    ("identities: none", "identities: broker", "capabilities.identities must be"),
    ("mode: passive", "mode: loud", "risk.mode must be passive|active"),
    ("version: 1\n", "version: 0\n", "version must be >= 1"),
    ("id: httpx-probe\n", "id: Httpx_Probe\n", "kebab-case"),
    ("[r:/job/in, w:/job/out]", "[/job/in]", "must be r:/path or w:/path"),
    ("@sha256:PENDING-L3", "@sha256:abc123", "64 hex"),
    ("@sha256:PENDING-L3", "@sha256:" + "A" * 64, "64 hex"),
    ("@sha256:PENDING-L3", "@sha256:" + "a" * 63, "64 hex"),
    ("image: registry.local/ts/httpx@sha256:PENDING-L3", "image: registry.local/ts/httpx",
     "digest-pinned"),
    ("    8: timeout\n", "", "canonical table"),
    ("5: blocked", "5: banned", "canonical table"),
    ("risk:\n  mode: passive", "risk:\n  mode: active\n  authority: approved",
     "requires the explicit marker risk.authority: pending"),
])
def test_value_constraint_each_class(tmp_path, old, new, reason):
    result, c, _ = gen_in(tmp_path, sub(GOOD, old, new))
    assert_violation(result, c)
    assert reason in result.stderr


@pytest.mark.parametrize("anchor,addition,dotted", [
    ("  oob_callbacks: disabled", "  phantom: 1", "risk.phantom"),
    ("  raw_sockets: false", "  phantom: 1", "capabilities.phantom"),
    ("    bytes: 50Mi", "    phantom: 1", "resources.egress.phantom"),
    ("  wall: 15m", "  phantom: 1", "resources.phantom"),
    ("    mount: /job/in:ro", "    phantom: 1", "contract.input.phantom"),
    ("    artifacts: /job/out/artifacts/", "    phantom: 1", "contract.output.phantom"),
    ("    stall_after: 90s", "    phantom: 1", "contract.heartbeat.phantom"),
    ("  wall: 120s", "  phantom: 1", "probe.phantom"),
])
def test_unknown_key_each_section(tmp_path, anchor, addition, dotted):
    result, c, _ = gen_in(tmp_path, sub(GOOD, anchor, anchor + "\n" + addition))
    assert_violation(result, c)
    assert f"unknown key {dotted}" in result.stderr


def test_unknown_top_level_key(tmp_path):
    result, c, _ = gen_in(tmp_path, GOOD.rstrip("\n") + "\nphantom: 1\n")
    assert_violation(result, c)
    assert re.search(r"unknown key \.?phantom$", result.stderr, re.M)


def test_duplicate_key_rejected(tmp_path):
    result, c, _ = gen_in(tmp_path, sub(GOOD, "version: 1\n", "version: 1\nversion: 2\n"))
    assert_violation(result, c)
    assert "duplicate key" in result.stderr


def test_all_violations_reported_not_just_first(tmp_path):
    text = sub(sub(GOOD, "  pids: 128", "  pids: lots"), "network: egress-only", "network: ingress")
    result, c, _ = gen_in(tmp_path, text)
    assert_violation(result, c)
    assert "resources.pids" in result.stderr and "capabilities.network" in result.stderr


@pytest.mark.parametrize("text", ["", "# only a comment\n", "just text\n"])
def test_degenerate_documents_exit2_clean(tmp_path, text):
    result, c, _ = gen_in(tmp_path, text)
    assert_violation(result, c)


def test_top_level_list_document_reports_contract_line(tmp_path):
    result, c, _ = gen_in(tmp_path, "- a\n- b\n")
    assert_violation(result, c)


def test_non_utf8_contract_exit2_clean(tmp_path):
    result, c, _ = gen_in(tmp_path, b"id: \xff\xfe\n")
    assert_violation(result, c)


def test_contract_path_is_directory_exit2(tmp_path):
    result = run_gen(tmp_path)
    assert result.returncode == 2
    assert result.stderr.startswith(f"contract: {tmp_path}: ")


@pytest.mark.parametrize("old,new", [
    ("  wall: 15m", "  wall: 15 minutes"),
    ("    bytes: 50Mi", "    bytes: 50MB"),
    ("    stall_after: 90s", "    stall_after: soon"),
    ("  wall: 120s", "  wall: 2 min"),
])
def test_unparsable_quantity_exit2(tmp_path, old, new):
    result, c, _ = gen_in(tmp_path, sub(GOOD, old, new))
    assert result.returncode == 2
    assert result.stdout == "" and "Traceback" not in result.stderr
    assert result.stderr.startswith("contract: ")


@pytest.mark.parametrize("old,new", [
    ("  wall: 15m", "  wall: 15 minutes"),
    ("    bytes: 50Mi", "    bytes: 50MB"),
])
def test_unparsable_quantity_line_carries_path(tmp_path, old, new):
    result, c, _ = gen_in(tmp_path, sub(GOOD, old, new))
    assert_violation(result, c)


def test_violation_writes_no_output_file(tmp_path):
    result, c, out = gen_in(tmp_path, sub(GOOD, "  pids: 128", "  pids: lots"))
    assert result.returncode == 2
    assert not out.exists()


# ---------------------------------------------------------------------------
# 2. risk / authority
# ---------------------------------------------------------------------------

def test_active_with_pending_authority_generates_and_is_labelled(tmp_path):
    text = sub(GOOD, "risk:\n  mode: passive", "risk:\n  mode: active\n  authority: pending")
    result, c, out = gen_in(tmp_path, text)
    assert result.returncode == 0, result.stderr
    gen = out.read_text(encoding="utf-8")
    assert "risk.mode=active" in gen
    assert "tags: targetscout, module, active" in gen


# ---------------------------------------------------------------------------
# 3. PENDING digest
# ---------------------------------------------------------------------------

def test_pending_digest_comment_precedes_document_and_exit0(good_gen):
    gen, result = good_gen
    assert result.returncode == 0
    lines = gen.splitlines()
    todo = [i for i, l in enumerate(lines) if "TODO(L3): pin digest" in l]
    assert len(todo) == 1
    assert lines[todo[0]].startswith("# TODO(L3): pin digest")
    assert todo[0] < lines.index("kind: module")


def test_real_digest_has_no_todo_and_exit0(tmp_path):
    image = "registry.local/ts/httpx@sha256:" + "a" * 64
    result, c, out = gen_in(tmp_path, sub(GOOD, "registry.local/ts/httpx@sha256:PENDING-L3", image))
    assert result.returncode == 0, result.stderr
    gen = out.read_text(encoding="utf-8")
    assert "TODO" not in gen and "PENDING" not in gen
    assert f"\n      image: {image}\n" in gen


# ---------------------------------------------------------------------------
# 4. determinism / golden
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("env_extra", [
    {"PYTHONHASHSEED": "1", "TZ": "UTC"},
    {"PYTHONHASHSEED": "4242", "TZ": "Pacific/Auckland"},
])
def test_regeneration_elsewhere_matches_golden_bytes(tmp_path, env_extra):
    """Different cwd, different contract dir name, different hash seed/TZ:
    output is byte-identical to the committed golden and leaks no path."""
    cdir = tmp_path / "zz_scratch_dir_unique" / "nested"
    cdir.mkdir(parents=True)
    (cdir / "contract.yaml").write_text(GOOD, encoding="utf-8")
    cwd = tmp_path / "elsewhere_cwd"
    cwd.mkdir()
    env = {**os.environ, **env_extra}
    result = subprocess.run(
        # -s, not -I: -I implies -E and would ignore PYTHONHASHSEED
        [sys.executable, "-s", str(GEN_MODULE), str(cdir / "contract.yaml")],
        capture_output=True, text=True, cwd=str(cwd), env=env, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    produced = (cdir / "generated.module.yaml").read_bytes()
    assert produced == GOLDEN.read_bytes(), "output differs from committed golden"
    assert list(cwd.iterdir()) == [], "generator must write only next to the contract"
    for leak in ("zz_scratch_dir_unique", str(tmp_path), str(cwd), str(REPO_ROOT)):
        assert leak.encode() not in produced
    assert b"\r" not in produced and produced.endswith(b"\n") and not produced.endswith(b"\n\n")
    # stdout reports the hash of exactly what was written
    assert hashlib.sha256(produced).hexdigest() in result.stdout


def test_relative_contract_path_from_other_cwd(tmp_path):
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "contract.yaml").write_text(GOOD, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-I", str(GEN_MODULE), "c/contract.yaml"],
        capture_output=True, text=True, cwd=str(tmp_path), timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "c" / "generated.module.yaml").read_bytes() == GOLDEN.read_bytes()


def test_check_flag_ok_stale_and_never_writes(tmp_path):
    result, c, out = gen_in(tmp_path, GOOD)
    assert result.returncode == 0
    ok = run_gen(c, ["--check"])
    assert ok.returncode == 0 and ok.stdout.startswith("ok: ")
    out.write_text(out.read_text(encoding="utf-8") + "# drift\n", encoding="utf-8")
    drifted = out.read_bytes()
    stale = run_gen(c, ["--check"])
    assert stale.returncode == 1 and "stale" in stale.stderr
    assert out.read_bytes() == drifted, "--check must not rewrite the file"


def test_check_on_absent_golden_fails_without_creating_it(tmp_path):
    d = tmp_path / "w"
    d.mkdir()
    c = d / "contract.yaml"
    c.write_text(GOOD, encoding="utf-8")
    result = run_gen(c, ["--check"])
    assert result.returncode == 1
    assert not (d / "generated.module.yaml").exists()


def test_committed_golden_is_current_check_only():
    """Read-only variant of the golden check (does not touch the repo)."""
    assert run_gen(CONTRACT, ["--check"]).returncode == 0


def test_stale_golden_in_temp_copy_fails_check(repo_copy):
    """B3 dead: the check path DOES fail on a stale golden (temp copy only)."""
    from conftest import copy_contract, copy_golden
    c, g = copy_contract(repo_copy), copy_golden(repo_copy)
    assert run_gen(c, ["--check"]).returncode == 0
    g.write_text(g.read_text(encoding="utf-8") + "# stale\n", encoding="utf-8")
    stale = run_gen(c, ["--check"])
    assert stale.returncode == 1 and "stale" in stale.stderr


def test_check_does_not_rewrite_committed_golden():
    before = GOLDEN.read_bytes()
    run_gen(CONTRACT, ["--check"])
    assert GOLDEN.read_bytes() == before


# ---------------------------------------------------------------------------
# fix-3 pins: overlap trio (B2) + unrolled routing (B1)
# ---------------------------------------------------------------------------

ARTIFACTS = "artifacts: /job/out/artifacts/"


@pytest.mark.parametrize("name,mut", [
    ("a", lambda t: sub(sub(t, ARTIFACTS, "artifacts: /job/in/artifacts/"),
                        FS, "[r:/job/in, w:/job/in]")),
    ("b", lambda t: sub(sub(t, ARTIFACTS, "artifacts: /job/artifacts/"),
                        FS, "[r:/job/in, w:/job]")),
    ("c", lambda t: sub(t, "mount: /job/in:ro", "mount: /job/out/in:ro")),
])
def test_overlap_trio_rejected_single_prefix(tmp_path, name, mut):
    result, c, out = gen_in(tmp_path, mut(GOOD), name=name)
    assert_violation(result, c)
    assert "overlap" in result.stderr, result.stderr
    for line in result.stderr.splitlines():
        assert line.count("contract:") == 1, line
    assert not out.exists()


def _step_block(gen, name):
    return steps_section(gen).split(f"  - name: {name}\n", 1)[1].split("\n\n", 1)[0]


def test_routing_unrolled_no_backward_goto_park_terminal(good_gen):
    gen, _ = good_gen
    steps = steps_section(gen)
    names = re.findall(r"^  - name: (\S+)$", steps, re.M)
    assert "run_retry_1" in names
    assert "httpx-probe-run" not in re.findall(r"goto: ([\w-]+)", code_only(steps)), "backward goto to run"
    pos = {n: i for i, n in enumerate(names)}
    for step in names:
        for t in re.findall(r"goto: ([\w-]+)", code_only(_step_block(gen, step))):
            if t != "_end":
                assert pos[t] > pos[step], f"{step} -> {t} is not forward"
    park = _step_block(gen, "park-blocked")
    assert "goto" not in park and "decision" not in park
    assert names[-1] == "park-blocked"


# ---------------------------------------------------------------------------
# 5. wiring shape (module-contract §2) - structural, not substring-only
# ---------------------------------------------------------------------------

def test_hooks_pre_before_post_before_steps(good_gen):
    gen, _ = good_gen
    pos = [gen.index(s) for s in (
        "\nhooks:\n", "  pre_scan_steps:\n", 'boxbroker_provision("httpx-probe")',
        "  post_scan_steps:\n", 'boxbroker_teardown("httpx-probe")')]
    assert pos == sorted(pos)
    assert re.search(r"^steps:$", gen, re.M).start() > pos[-1]
    assert gen.count("name: boxbroker-provision") == 1
    assert gen.count("name: boxbroker-teardown") == 1


def _run_cfg(gen):
    """step_runner_config block of the main run step."""
    run = steps_section(gen).split("  - name: httpx-probe-run\n", 1)[1].split("\n\n", 1)[0]
    return run.split("    step_runner_config:\n", 1)[1].split("    command:", 1)[0]


def test_env_quartet_inside_step_runner_config_before_volumes(good_gen):
    gen, _ = good_gen
    cfg = _run_cfg(gen)
    pos = [cfg.index(s) for s in (
        "      network: lane-net-{{TS_RUN_ID}}", "      env:\n", '        TS_LANE: "{{TS_LANE}}"',
        '        TS_RUN_ID: "{{TS_RUN_ID}}"', '        TS_JOBDIR: "{{ts_jobdir}}"',
        '        TS_BUDGET: "{{TS_BUDGET}}"', "      volumes:\n")]
    assert pos == sorted(pos)
    assert "      image: registry.local/ts/httpx@sha256:PENDING-L3\n" in cfg
    # every templated variable has a parameter definition (ts budget = reqs,bytes)
    assert '    default: "2000,52428800"' in gen
    for name in ("TS_LANE", "TS_RUN_ID", "TS_BUDGET", "ts_jobdir"):
        assert f"  - name: {name}\n" in gen


def test_volumes_exactly_ro_in_and_rw_out(good_gen):
    gen, _ = good_gen
    section = _run_cfg(gen).split("      volumes:\n", 1)[1].split("      workdir:", 1)[0]
    assert re.findall(r'^        - "([^"]*)"', section, re.M) == [
        "{{ts_jobdir}}/in:/job/in:ro", "{{ts_jobdir}}/out:/job/out:rw"]


def test_volumes_follow_contract_mounts(tmp_path):
    text = sub(sub(sub(GOOD, "mount: /job/in:ro", "mount: /data/in:ro"),
                   "artifacts: /job/out/artifacts/", "artifacts: /data/out/artifacts/"),
               "[r:/job/in, w:/job/out]", "[r:/data/in, w:/data/out]")
    result, c, out = gen_in(tmp_path, text)
    assert result.returncode == 0, result.stderr
    gen = out.read_text(encoding="utf-8")
    assert '"{{ts_jobdir}}/in:/data/in:ro"' in gen
    assert '"{{ts_jobdir}}/out:/data/out:rw"' in gen
    assert "      workdir: /data/out\n" in gen


def test_input_mount_is_always_read_only(tmp_path):
    """fix-round-2: an rw input mount is a contract error (was: silently emitted :ro)."""
    result, c, out = gen_in(tmp_path, sub(GOOD, "mount: /job/in:ro", "mount: /job/in:rw"))
    assert_violation(result, c)
    assert not out.exists()


def test_pre_condition_wired_to_slotctl_function_step(good_gen):
    gen, _ = good_gen
    steps = steps_section(gen)
    names = re.findall(r"^  - name: (\S+)$", steps, re.M)
    assert names.index("slotctl-check") < names.index("httpx-probe-run")
    check = steps.split("  - name: slotctl-check\n", 1)[1].split("\n\n", 1)[0]
    assert "type: function" in check
    assert "function: 'slotctl_check(\"httpx-probe\")'" in check
    assert '      slotctl_status: "ok"' in check
    run = steps.split("  - name: httpx-probe-run\n", 1)[1].split("\n\n", 1)[0]
    assert "    pre_condition: '\"{{slotctl_status}}\" == \"ok\"'" in run
    assert "    timeout: 900\n" in run  # resources.wall 15m
    # fix-4: no {{Target}}; fixed entrypoint, targets come from the ro /job/in file
    assert "    command: '/opt/ts/run-module httpx-probe'" in run
    assert "{{Target}}" not in run
    assert '      module_exit_code: "0"' in run


def test_decision_routing_covers_every_exit_code_once(good_gen):
    gen, _ = good_gen
    steps = steps_section(gen)
    # fix-3: two decisions (first run + unrolled retry); each covers every code once
    for block in ("exit-code-routing", "retry-exit-routing"):
        part = steps.split(f"  - name: {block}\n", 1)[1].split("\n\n", 1)[0]
        keys = re.findall(r'^\s+"(\d+)": \{', part, re.M)
        assert sorted(keys) == EXIT_CODES, f"{block}: each §1 exit code exactly once"
    routing = steps.split("  - name: exit-code-routing\n", 1)[1].split("\n\n", 1)[0]
    assert '      switch: "{{module_exit_code}}"' in routing
    assert re.search(r"^      default: \{ goto: _end \}$", routing, re.M)
    target = {c: re.search(rf'^\s+"{c}": \{{ goto: ([\w-]+) \}}', routing, re.M).group(1)
              for c in EXIT_CODES}
    # module-contract §1 routing table
    assert target["0"] == "_end"
    assert target["3"] == "run_retry_1"  # unrolled retry (fix-3); was retry-with-backoff
    assert target["5"] == target["6"] == "park-blocked"
    for c in ("2", "7", "8"):
        assert target[c] == "_end"
    assert target["4"] in ("_end",)  # identity broker queue is a stub in v0


def test_every_goto_target_is_a_defined_step(good_gen):
    gen, _ = good_gen
    steps = steps_section(gen)
    names = set(re.findall(r"^  - name: (\S+)$", steps, re.M))
    targets = set(re.findall(r"goto: ([\w-]+)", code_only(steps)))
    assert targets - {"_end"} <= names, targets - {"_end"} - names
    assert {"run_retry_1", "retry-exit-routing", "park-blocked"} <= names
    assert "retry-with-backoff" not in names


def test_block_signal_classifier_before_routing(good_gen):
    gen, _ = good_gen
    names = re.findall(r"^  - name: (\S+)$", steps_section(gen), re.M)
    assert names.index("block-signal-classifier") < names.index("exit-code-routing")
    assert "signal: block class=" in gen


def test_quantities_flow_from_contract(tmp_path):
    text = sub(sub(GOOD, "  wall: 15m", "  wall: 2h"), "    bytes: 50Mi", "    bytes: 1Gi")
    result, c, out = gen_in(tmp_path, text)
    assert result.returncode == 0, result.stderr
    gen = out.read_text(encoding="utf-8")
    # fix-3: unrolled retry = two identical run steps, no backoff slack
    assert gen.count("    timeout: 7200\n") == 2 and "7230" not in gen
    assert '    default: "2000,1073741824"' in gen


def test_generated_uses_no_tabs_and_ends_clean(good_gen):
    gen, _ = good_gen
    assert "\t" not in gen
    assert all(l == l.rstrip() for l in gen.splitlines())


# ---------------------------------------------------------------------------
# 6. injection: contract values flow into YAML
#    Policy pinned here: a hostile value must be rejected (exit 2 + contract:
#    line) or emitted as a JSON-quoted scalar. Template expressions ("{{") in
#    contract data are always rejected. Today the tool emits image/mount/
#    artifacts unquoted -> broken or attacker-shaped YAML (TOOL BUG).
#    Note: the contract parser is line-based, so a raw newline can never reach
#    a field; the comment-context tests below pin the `\n`-literal case.
# ---------------------------------------------------------------------------

HOSTILE_IMAGES = [
    "evil: x@sha256:PENDING-L3",
    "evil: x@sha256:" + "a" * 64,
    "*alias@sha256:PENDING-L3",
    "&anchor@sha256:PENDING-L3",
    "!tag@sha256:PENDING-L3",
    "reg/{{Target}}@sha256:PENDING-L3",
]


@pytest.mark.parametrize("hostile", HOSTILE_IMAGES)
def test_hostile_image_rejected_or_json_quoted(tmp_path, hostile):
    text = sub(GOOD, "registry.local/ts/httpx@sha256:PENDING-L3", hostile)
    result, c, out = gen_in(tmp_path, text)
    if result.returncode == 2:
        assert_violation(result, c)
        return
    assert result.returncode == 0, result.stderr
    assert "{{" not in hostile, "template expression in contract data must be rejected"
    value = re.search(r"^      image: (.*)$", out.read_text(encoding="utf-8"), re.M).group(1)
    assert value.startswith('"'), f"unquoted hostile scalar emitted: {value!r}"
    assert json.loads(value) == hostile


@pytest.mark.parametrize("old,new,needle", [
    ("mount: /job/in:ro", 'mount: /job/in"x:ro', '/job/in"x'),
    ("artifacts: /job/out/artifacts/", 'artifacts: /job/out"x/artifacts/', '/job/out"x'),
])
def test_hostile_quote_in_mount_rejected_or_escaped(tmp_path, old, new, needle):
    result, c, out = gen_in(tmp_path, sub(GOOD, old, new))
    if result.returncode == 2:
        assert_violation(result, c)
        return
    assert result.returncode == 0, result.stderr
    assert needle not in out.read_text(encoding="utf-8"), "raw quote reaches generated YAML"


@pytest.mark.parametrize("old,new", [
    ("mount: /job/in:ro", "mount: /job/{{Target}}/in:ro"),
    ("artifacts: /job/out/artifacts/", "artifacts: /job/{{Target}}/artifacts/"),
])
def test_template_expression_in_mount_rejected(tmp_path, old, new):
    result, c, _ = gen_in(tmp_path, sub(GOOD, old, new))
    assert_violation(result, c)


@pytest.mark.parametrize("old,new", [
    ("    - artifacts_nonempty", r'    - "x\ny: z"'),
])
def test_comment_context_values_cannot_change_structure(tmp_path, good_gen, old, new):
    """probe.assert only reaches comment lines: hostile content there must
    not add, remove or alter any non-comment line. (heartbeat.kind is now an
    enum: see test_heartbeat_kind_outside_enum_rejected.)"""
    result, c, out = gen_in(tmp_path, sub(GOOD, old, new))
    assert result.returncode == 0, result.stderr
    code = lambda t: [l for l in t.splitlines() if not l.lstrip().startswith("#")]
    assert code(out.read_text(encoding="utf-8")) == code(good_gen[0])


@pytest.mark.parametrize("bad_id", ["x: y", "x\\ny", "a b", "x'y", "{{Target}}", "../x", "X"])
def test_id_cannot_carry_yaml_or_shell_specials(tmp_path, bad_id):
    """id reaches bash command lines and the name field: kebab-case only."""
    result, c, out = gen_in(tmp_path, sub(GOOD, "id: httpx-probe\n", f"id: {bad_id}\n"))
    assert_violation(result, c)
    assert not out.exists()


# ---------------------------------------------------------------------------
# 7. osmedeus integration (real, not mocked; skipped when go is absent)
# ---------------------------------------------------------------------------

needs_go = pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not available")


@needs_go
def test_negative_control_validate_rejects_broken_workflow(osmedeus_bin, tmp_path):
    """Proves the integration test can fail: a truncated generated file must
    not validate (otherwise 'validate passes' would be vacuous)."""
    broken = tmp_path / "broken.module.yaml"
    broken.write_text("kind: module\nname: [unterminated\n", encoding="utf-8")
    check = subprocess.run([str(osmedeus_bin), "workflow", "validate", str(broken)],
                           capture_output=True, text=True, cwd=str(tmp_path), timeout=120)
    assert check.returncode != 0, check.stdout


@needs_go
def test_validate_passes_for_scratch_regeneration(osmedeus_bin, tmp_path):
    """Validate a freshly generated copy (not the committed file)."""
    result, c, out = gen_in(tmp_path, GOOD)
    assert result.returncode == 0, result.stderr
    check = subprocess.run([str(osmedeus_bin), "workflow", "validate", str(out)],
                           capture_output=True, text=True, cwd=str(tmp_path), timeout=120)
    assert check.returncode == 0, f"stdout:\n{check.stdout}\nstderr:\n{check.stderr}"
    # fix-7: clean lint output is "passed all lint checks" ("N error(s)" only
    # prints when findings exist).
    assert "passed all lint checks" in check.stdout, check.stdout
    assert "[unused-variable]" not in check.stdout, check.stdout


# ---------------------------------------------------------------------------
# 7. fix-round-2 cases: exact PENDING, degenerate mounts, fs cross-check,
#    input rw, heartbeat enum
# ---------------------------------------------------------------------------

IMG = "registry.local/ts/httpx@sha256:PENDING-L3"
FS = "[r:/job/in, w:/job/out]"


@pytest.mark.parametrize("digest", [
    "PENDING$(id);x", "PENDING: {x: y}", "PENDING'\"x", "PENDING x", "PENDING-",
])
def test_pending_digest_is_exact_match_not_substring(tmp_path, digest):
    result, c, out = gen_in(tmp_path, sub(GOOD, IMG, f"registry.local/ts/httpx@sha256:{digest}"))
    assert_violation(result, c)
    assert not out.exists()


@pytest.mark.parametrize("suffix", ["PENDING-L3", "PENDING-extra9", "PENDING"])
def test_pending_digest_variants_still_emit_todo(tmp_path, suffix):
    result, c, out = gen_in(tmp_path, sub(GOOD, IMG, f"registry.local/ts/httpx@sha256:{suffix}"))
    assert result.returncode == 0, result.stderr
    gen = out.read_text(encoding="utf-8")
    assert "TODO" in gen and f"@sha256:{suffix}" in gen


@pytest.mark.parametrize("artifacts", ["/artifacts/", "/job/../", "/job/./out/", "/job//out/"])
def test_degenerate_artifacts_path_rejected(tmp_path, artifacts):
    result, c, out = gen_in(tmp_path, sub(GOOD, "artifacts: /job/out/artifacts/", f"artifacts: {artifacts}"))
    assert_violation(result, c)
    assert not out.exists()


@pytest.mark.parametrize("mount", ["/..:ro", "/job/in/:ro", "/job/../in:ro", "/:ro"])
def test_degenerate_input_mount_rejected(tmp_path, mount):
    result, c, out = gen_in(tmp_path, sub(GOOD, "mount: /job/in:ro", f"mount: {mount}"))
    assert_violation(result, c)
    assert not out.exists()


@pytest.mark.parametrize("kind", ["cron", r'"a\nb: c # d"'])
def test_heartbeat_kind_outside_enum_rejected(tmp_path, kind):
    result, c, out = gen_in(tmp_path, sub(GOOD, "    kind: proxy-activity", f"    kind: {kind}"))
    assert_violation(result, c)
    assert not out.exists()


@pytest.mark.parametrize("fs", [
    "[r:/other/in, w:/job/out]",   # input mount uncovered
    "[r:/job/in, w:/other/out]",   # artifacts uncovered
    "[r:/job/in]",                 # no writable path
    "[w:/job/in, w:/job/out]",     # wrong mode for the input mount
])
def test_mounts_not_covered_by_capabilities_filesystem_rejected(tmp_path, fs):
    result, c, out = gen_in(tmp_path, sub(GOOD, FS, fs))
    assert_violation(result, c)
    assert "capabilities.filesystem" in result.stderr
    assert not out.exists()


@pytest.mark.parametrize("fs", [
    FS,
    "[r:/job/in, w:/job/out, w:/job/out/artifacts]",  # emitted mount + extra child
])  # ancestor w:/job is now an overlap (B2) -> see test_overlap_trio
def test_mounts_covered_by_capabilities_filesystem_accepted(tmp_path, fs):
    result, c, out = gen_in(tmp_path, sub(GOOD, FS, fs))
    assert result.returncode == 0, result.stderr
    assert out.exists()


# ---------------------------------------------------------------------------
# fix-4 pins: emitted rw mount validated, null version, no {{Target}}, gatekit
# ---------------------------------------------------------------------------

def test_version_null_rejected(tmp_path):
    result, c, out = gen_in(tmp_path, sub(GOOD, "version: 1\n", "version: null\n"))
    assert_violation(result, c)
    assert not out.exists()


def test_artifacts_child_only_rejected_emitted_mount_uncovered(tmp_path):
    """The emitted rw mount is the artifacts PARENT (/job/out); w:/job/out/artifacts
    alone does not cover it."""
    result, c, out = gen_in(tmp_path, sub(GOOD, FS, "[r:/job/in, w:/job/out/artifacts]"))
    assert_violation(result, c)
    assert "/job/out" in result.stderr and "capabilities.filesystem" in result.stderr
    assert not out.exists()


def test_rw_mount_always_declared_on_job_out(tmp_path):
    result, c, out = gen_in(tmp_path, sub(GOOD, FS, "[r:/job/in, w:/job/out]"))
    assert result.returncode == 0, result.stderr
    gen = out.read_text(encoding="utf-8")
    assert '"{{ts_jobdir}}/out:/job/out:rw"' in gen
    # exactly two rw entries (run + unrolled retry, identical); the classifier
    # mounts out read-only; volume lines carry a trailing "# ..." comment, so
    # match the quoted entry plus an optional comment only
    assert len(re.findall(r'^\s*- "[^"]*:rw"\s*(#.*)?$', gen, re.M)) == 2


def test_golden_and_fresh_generation_have_no_target_template(good_gen):
    gen, _ = good_gen
    for text in (GOLDEN.read_text(encoding="utf-8"), gen):
        assert "{{Target}}" not in text
        assert "{{Target}}" not in steps_section(text)


GATEKIT = "/home/admin/Repository_v2/sy11a_gatekit/bin/gatekit"


def test_gatekit_yaml_passes_on_golden():
    if not os.path.exists(GATEKIT):
        pytest.skip("gatekit binary not present")
    r = subprocess.run([GATEKIT, "yaml"], capture_output=True, text=True,
                       cwd=str(REPO_ROOT), timeout=120)
    # gatekit yaml scans the whole repo (upstream fixtures carry pre-existing
    # findings); the pin is that nothing is reported under modules/.
    out = r.stdout + r.stderr
    ours = [l for l in out.splitlines() if l.strip().startswith("modules/")]
    assert ours == [], "\n".join(ours)
