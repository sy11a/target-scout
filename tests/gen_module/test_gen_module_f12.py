"""f12: pins for the amended runtime-filling law (module-contract §2, review r8).

Upstream fills ``{{...}}`` templates only in a step's ``step_runner_config``;
hooks are host-side function steps; cross-boundary values travel via the
broker-set env (TS_JOBDIR); verdicts cross on a broker-owned mount the box
never gets. All pins are structural over the committed golden (no podman).
"""

import re

import pytest

from conftest import GOLDEN


def golden():
    return GOLDEN.read_text(encoding="utf-8")


def code_lines(text):
    """Non-comment lines with trailing ` # ...` comments dropped."""
    out = []
    for l in text.splitlines():
        if l.lstrip().startswith("#"):
            continue
        out.append(re.sub(r"\s+#.*$", "", l))
    return out


def step_blocks(text):
    """name -> block text for every `  - name:` step under steps:."""
    steps = re.split(r"^steps:$", text, maxsplit=1, flags=re.M)[1]
    parts = re.split(r"^  - name: ", steps, flags=re.M)[1:]
    return {p.split("\n", 1)[0].strip(): p for p in parts}


RUNNER_STEPS = ("httpx-probe-run", "block-signal-classifier", "run_retry_1")


def test_no_top_level_runner_or_runner_config():
    g = golden()
    assert not re.search(r"^runner(_config)?:", g, re.M)
    # and therefore no top-level template can sit in a raw-passed block
    top = re.split(r"^(?:params|hooks|steps):$", g, maxsplit=1, flags=re.M)[0]
    assert "{{" not in "\n".join(code_lines(top))


def test_hooks_are_function_steps_only():
    g = golden()
    hooks = re.search(r"^hooks:\n(.*?)^steps:$", g, re.M | re.S).group(1)
    code = "\n".join(code_lines(hooks))
    names = re.findall(r"^\s+- name: (\S+)$", code, re.M)
    assert names == ["boxbroker-provision", "boxbroker-teardown"]
    assert len(re.findall(r"^\s+type: function$", code, re.M)) == len(names)
    assert not re.search(r"type:\s*(bash|remote-bash)", code)
    assert not re.search(r"^\s+command:", code, re.M)
    assert 'boxbroker_provision("httpx-probe")' in code
    assert 'boxbroker_teardown("httpx-probe")' in code


def test_no_output_jobdir_target_templates_anywhere():
    g = golden()
    # count over the WHOLE file, comments included: zero occurrences
    for tok in ("{{Output}}", "{{jobdir}}", "{{Target}}"):
        assert g.count(tok) == 0, tok
    assert not re.search(r"\{\{\s*(Output|jobdir|Target)\s*\}\}", g)


def test_templates_only_in_allowed_places():
    """Templates may appear in step_runner_config values, params, pre_condition,
    log/function/decision strings, std_file and the verdict export - never in
    a bash/remote-bash command line other than the terminal park echo."""
    for name, block in step_blocks(golden()).items():
        for l in code_lines(block):
            m = re.match(r"^    command: (.*)$", l)
            if not m:
                continue
            if name == "park-blocked":
                assert set(re.findall(r"\{\{(\w+)\}\}", m.group(1))) <= {"TS_RUN_ID", "block_class"}
            else:
                assert "{{" not in m.group(1), (name, m.group(1))


def test_ts_jobdir_in_step_runner_config_env_of_both_run_steps():
    blocks = step_blocks(golden())
    for name in ("httpx-probe-run", "run_retry_1"):
        cfg = blocks[name].split("    step_runner_config:\n", 1)[1].split("    command:", 1)[0]
        env = cfg.split("      env:\n", 1)[1].split("      volumes:", 1)[0]
        assert re.search(r'^        TS_JOBDIR: "\{\{ts_jobdir\}\}"', env, re.M), name
        assert "{{ts_jobdir}}" in cfg


def test_runner_steps_use_docker_step_runner_with_all_templates_inside_config():
    blocks = step_blocks(golden())
    for name in RUNNER_STEPS:
        code = code_lines(blocks[name])
        assert "    type: remote-bash" in code and "    step_runner: docker" in code, name
        # every templated line of the step is inside step_runner_config, except
        # pre_condition / std_file / log which upstream renders host-side
        in_cfg = False
        for l in code:
            if l.startswith("    step_runner_config:"):
                in_cfg = True
                continue
            if in_cfg and not l.startswith("      "):
                in_cfg = False
            if "{{" in l and not in_cfg:
                assert re.match(r"^    (pre_condition|std_file|log): ", l), (name, l)


def test_verdict_path_is_broker_owned_verdict_dir():
    g = golden()
    code = "\n".join(code_lines(g))
    # the sealed raw artifact and its reader share ONE host path under verdict/
    paths = re.findall(r'"?(\{\{ts_jobdir\}\}/verdict/[\w.\-]+)"?', code)
    assert paths and set(paths) == {"{{ts_jobdir}}/verdict/raw-signal.txt"}
    assert len(paths) == 2  # std_file writer + classify-block reader
    # the container-side name of that dir is documented as /job/verdict ...
    assert "/job/verdict" in g
    # ... but no step ever mounts it (the box has no verdict mount)
    assert "/job/verdict" not in code


@pytest.mark.parametrize("name", RUNNER_STEPS)
def test_box_has_no_verdict_mount_only_job_out_is_writable(name):
    block = step_blocks(golden())[name]
    cfg = block.split("    step_runner_config:\n", 1)[1].split("    command:", 1)[0]
    vols = re.findall(r'^        - "([^"]*)"', cfg.split("      volumes:\n", 1)[1], re.M)
    assert vols, name
    assert not [v for v in vols if "verdict" in v], vols
    rw = [v for v in vols if v.endswith(":rw")]
    assert rw in ([], ["{{ts_jobdir}}/out:/job/out:rw"]), vols
    # every mount's host side is the broker jobdir (no Output-derived path)
    assert all(v.startswith("{{ts_jobdir}}/") for v in vols), vols


def test_every_docker_step_declares_an_explicit_network():
    """Round-9 blocker: upstream adds --network only when set
    (docker_runner.go:73,244), so a docker step without a `network` key lands
    on the DEFAULT bridge with DIRECT egress — hard requirement 3 broken.
    Every step_runner_config must therefore carry an explicit network; the
    lane steps use the broker lane, the classifier (local grep only) uses
    `none` — least privilege beats lane-uniformity in that one case."""
    blocks = step_blocks(golden())
    nets = {}
    for name in RUNNER_STEPS:
        cfg = blocks[name].split("    step_runner_config:\n", 1)[1].split("    command:", 1)[0]
        m = re.search(r"^      network: (\S+)", cfg, re.M)
        assert m, f"{name}: docker step without an explicit network key"
        nets[name] = m.group(1)
    assert nets["httpx-probe-run"] == "lane-net-{{TS_RUN_ID}}"
    assert nets["run_retry_1"] == "lane-net-{{TS_RUN_ID}}"
    assert nets["block-signal-classifier"] == "none"


def test_classifier_mounts_out_read_only_and_runs_network_none():
    block = step_blocks(golden())["block-signal-classifier"]
    cfg = block.split("    step_runner_config:\n", 1)[1].split("    command:", 1)[0]
    assert '"{{ts_jobdir}}/out:/job/out:ro"' in cfg
    assert re.search(r"^      network: none\b", cfg, re.M)
    assert "env:" not in cfg
    # reads the CONTAINER path, not a host path
    assert "/job/out/runner.log" in block and "{{" not in block.split("    command:", 1)[1].split("\n", 1)[0]


def test_bash_commands_never_expand_template_values():
    """r8 regression: {{Output}}-in-bash. No shell expansion syntax in any
    bash/remote-bash command, and no `${...}` / `$(...)` / backtick anywhere
    in the code lines of the golden except inside the JS verdict export."""
    for name, block in step_blocks(golden()).items():
        for l in code_lines(block):
            m = re.match(r"^    command: (.*)$", l)
            if m:
                cmd = m.group(1)
                assert "${" not in cmd and "$(" not in cmd and "`" not in cmd, (name, cmd)
    g_code = "\n".join(code_lines(golden()))
    assert "${{" not in g_code and not re.search(r"\$\{[^}]*\{\{", g_code)
    assert not re.search(r"\$\(?\s*\{\{", g_code)


def test_verdict_normalization_is_host_side_function_step():
    code = code_lines(step_blocks(golden())["classify-block"])
    assert "    type: function" in code
    text = "\n".join(code)
    assert "step_runner" not in text and "    command:" not in text
