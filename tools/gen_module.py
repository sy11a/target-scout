#!/usr/bin/env python3
"""gen_module.py — TargetScout module-contract -> Osmedeus engine-wiring generator.

Reads a module contract (docs/specs/module-contract.md §1 fields, verbatim
names), validates it strictly, and deterministically emits the engine wiring
(docs/specs/module-contract.md §2 shape) as ``generated.module.yaml`` next to
the contract. Python 3 standard library only.

Usage:
    python3 tools/gen_module.py <path/to/contract.yaml> [--check]

Behavior:
  - schema violation (unknown key / missing required field / wrong type,
    including risk.mode=active without the explicit ``authority: pending``
    marker): prints ``contract: <path>: <reason>`` lines to stderr, exit 2.
  - injection hardening: ``image`` must match the reference grammar
    ``registry/repo@sha256:<64hex>`` and contract-declared mounts must be
    absolute container paths without ``{{`` templates or quote/space
    characters — violations are rejected, never emitted.
  - mount-separation: the read-only tree (input mount + declared ``r:`` entries)
    and the read-write tree (the emitted output mount + declared ``w:`` entries)
    must not overlap — any rw path containing a ro path (or vice versa,
    component-wise) is rejected as ``mounts: overlap``.
  - runtime-filling law (review r8, module-contract §2): upstream fills
    ``{{…}}`` templates ONLY in a step's ``step_runner_config``
    (dispatcher.go:355), never in a module's top-level ``runner_config``
    (runner.go:149 passes it through raw) — so the generator emits NO
    top-level runner_config at all; every templated box value (network, env,
    volumes) lives in the in-box steps' ``step_runner_config``. Hooks are
    ``type: function`` (host-side; bash-stub hooks would run inside the
    untrusted image). The jobdir is broker-issued (the provision hook exports
    ``ts_jobdir``); no ``{{Output}}``/``{{jobdir}}`` template ever reaches a
    bash or JS string. The block verdict is normalized HOST-SIDE from a sealed
    stdout artifact under the broker-owned verdict dir; the box never receives
    that mount and can therefore plant nothing on the verdict path.
  - image digest still the PENDING marker: emits wiring with a
    ``# TODO(L3): pin digest`` comment and exits 0 (CI fails on PENDING once
    L3 lands).
  - otherwise writes ``modules/<id>/generated.module.yaml`` (byte-for-byte
    deterministic: no timestamps, fixed ordering) and exits 0.
  - ``--check`` re-generates in memory and exits 1 if the committed file
    differs (CI post-v0 uses this to keep the contract the only source).

The contract parser accepts the constrained YAML subset the contract files
are written in: nested block maps, block lists of scalars, inline maps/lists,
plain/int/bool scalars, and ``#`` comments (a ``#`` only starts a comment at
line start or after whitespace, so ``/job/out/findings.jsonl#finding.v1``
parses as a plain scalar).
"""

from __future__ import annotations

import argparse
import hashlib
import posixpath
import re
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_CONTRACT_VIOLATION = 2
EXIT_CHECK_MISMATCH = 1

PENDING_COMMENT = "# TODO(L3): pin digest"
# The only digest allowed besides 64 hex is the EXACT L3 pending marker
# (PENDING or PENDING-L3). A substring test would let any digest containing
# "PENDING" (e.g. "PENDING$(id);x") bypass the digest grammar and be written
# raw into the image scalar.
PENDING_DIGEST_RE = re.compile(r"^PENDING(-[A-Za-z0-9]+)?$")

KEBAB_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# image: registry/repo[@...], optional registry :port; no spaces/quotes/braces —
# anything else is rejected, never emitted as an unsafe plain YAML scalar.
IMAGE_REPO_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?::[0-9]+)?(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+$")
DIGEST_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
# contract-declared mounts: absolute container paths, no templates/quotes/spaces;
# the input mount is read-only by definition (an rw suffix is a contract error,
# never silently rewritten)
INPUT_MOUNT_RE = re.compile(r"^/[A-Za-z0-9._][A-Za-z0-9._/-]*:ro$")
OUTPUT_DIR_RE = re.compile(r"^/[A-Za-z0-9._][A-Za-z0-9._/-]*/$")
BAD_MOUNT_CHARS_RE = re.compile(r"""[{}"\\\s]""")
MOUNT_RE = re.compile(r"^[rw]:/.+")

# fix-round-5 (review r6): quantities must be positive AND bounded — a 0/negative
# wall renders `timeout: 0`, which upstream treats as NO timeout (step.go), and an
# absurd wall overflows Go's duration type.
MAX_WALL_SECONDS = 24 * 3600   # any wall budget <= 24h
MAX_PIDS = 512
MAX_EGRESS_REQS = 100000

# fix-round-5 (review r6), reworked round 6 (review r7): the block-class taxonomy.
# The raw class value scraped from module stdout is untrusted; it travels ONLY as
# an env value into the classify-block step (never inside shell/JS source text),
# and the bash case maps everything outside this list to "unknown" before the
# value can reach any bash/log string downstream.
BLOCK_CLASS_TAXONOMY = [
    "transport", "geo", "hard_403", "rate_limit", "js_challenge",
    "captcha", "poisoning", "shadow_ban", "auth_wall", "unknown",
]

CANONICAL_EXIT_CODES = {
    "0": "ok",
    "2": "bad_input",
    "3": "transient",
    "4": "auth_required",
    "5": "blocked",
    "6": "budget",
    "7": "crash",
    "8": "timeout",
}


class ContractError(Exception):
    """One schema violation, rendered as ``contract: <path>: <reason>``."""


# ---------------------------------------------------------------------------
# Minimal YAML-subset parser (block maps / block lists / inline maps+lists)
# ---------------------------------------------------------------------------

def _strip_comment(text: str) -> str:
    out = []
    in_quote = None
    for i, ch in enumerate(text):
        if in_quote:
            out.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            out.append(ch)
            continue
        if ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _parse_scalar(token: str, lineno: int, where: str):
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    if token == "true":
        return True
    if token == "false":
        return False
    if token in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    if token.startswith(("=", "{", "}", "[", "]", ", ", ": ", " &", "*!", "%", "@")):
        raise ContractError(f"line {lineno}: unsupported scalar {token!r} in {where}")
    return token


def _split_top_level(text: str, sep: str) -> list[str]:
    parts, depth, in_quote, cur = [], 0, None, []
    for ch in text:
        if in_quote:
            cur.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            cur.append(ch)
            continue
        if ch in ("{", "["):
            depth += 1
        elif ch in ("}", "]"):
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


def _parse_inline(text: str, lineno: int, where: str):
    text = text.strip()
    if text.startswith("{") and text.endswith("}"):
        result = {}
        for part in _split_top_level(text[1:-1], ","):
            part = part.strip()
            if not part:
                continue
            key, _, val = _split_kv(part, lineno, where)
            # fix-round-5 (review r6): block-style duplicate keys are rejected;
            # inline maps must be no looser (last-one-wins would silently raise
            # a budget: `{reqs: 2000, reqs: 999999}`).
            if key in result:
                raise ContractError(f"line {lineno}: duplicate key {key!r} in {where}")
            result[key] = _parse_inline(val, lineno, where) if val.strip()[:1] in ("{", "[") else _parse_scalar(val, lineno, where)
        return result
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        if not inner.strip():
            return []
        return [_parse_scalar(p, lineno, where) for p in _split_top_level(inner, ",")]
    return _parse_scalar(text, lineno, where)


def _split_kv(text: str, lineno: int, where: str) -> tuple[str, str, str]:
    m = re.match(r"(.+?):(?: |$)", text)
    if not m:
        raise ContractError(f"line {lineno}: expected 'key: value' in {where}, got {text!r}")
    return m.group(1).strip(), ":", text[m.end():].strip()


def _parse_block(lines: list[tuple[int, str]], start: int, indent: int, where: str):
    """Parse a block at exactly ``indent``; returns (value, next_index)."""
    # Block list? (lines carry their leading indentation — check the content)
    if lines[start][1].lstrip().startswith("- "):
        items = []
        i = start
        while i < len(lines):
            lineno, content = lines[i]
            cur_indent = len(content) - len(content.lstrip(" "))
            if cur_indent < indent or not content.lstrip().startswith("- "):
                break
            if cur_indent != indent:
                raise ContractError(f"line {lineno}: bad list indentation in {where}")
            item_text = content.lstrip()[2:].strip()
            if item_text:
                items.append(_parse_inline(item_text, lineno, where))
                i += 1
            else:
                # nested structure under the dash
                child, i = _parse_block(lines, i + 1, indent + 2, where)
                items.append(child)
        return items, i

    result: dict = {}
    i = start
    while i < len(lines):
        lineno, content = lines[i]
        cur_indent = len(content) - len(content.lstrip(" "))
        if cur_indent < indent:
            break
        if cur_indent != indent:
            raise ContractError(f"line {lineno}: unexpected indentation in {where}")
        key, _, rest = _split_kv(content.strip(), lineno, where)
        if key in result:
            raise ContractError(f"line {lineno}: duplicate key {key!r} in {where}")
        rest = rest.strip()
        if rest:
            result[key] = _parse_inline(rest, lineno, where)
            i += 1
        else:
            if i + 1 < len(lines):
                nxt_lineno, nxt = lines[i + 1]
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
            else:
                nxt_indent = -1
            if nxt_indent > indent:
                child, i = _parse_block(lines, i + 1, nxt_indent, f"{where}.{key}")
                result[key] = child
            else:
                raise ContractError(f"line {lineno}: key {key!r} in {where} has no value")
    return result, i


def parse_contract_yaml(text: str) -> dict:
    lines = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        if "\t" in stripped[: len(stripped) - len(stripped.lstrip())]:
            raise ContractError(f"line {idx}: tabs are not allowed for indentation")
        lines.append((idx, stripped))
    if not lines:
        raise ContractError("file is empty")
    value, nxt = _parse_block(lines, 0, len(lines[0][1]) - len(lines[0][1].lstrip(" ")), "document")
    if nxt != len(lines):
        raise ContractError(f"line {lines[nxt][0]}: trailing content after document root")
    return value


# ---------------------------------------------------------------------------
# Schema validation (module-contract §1, verbatim field names)
# ---------------------------------------------------------------------------

def _join(path: str, key: str) -> str:
    """Dotted field path without a leading dot at the document root."""
    return f"{path}.{key}" if path else key


def _require_keys(node, required, path, errs):
    for key in required:
        if key not in node:
            errs.append(f"missing required field {_join(path, key)}")


def _reject_unknown_keys(node, allowed, path, errs):
    for key in node:
        if key not in allowed:
            errs.append(f"unknown key {_join(path, key)}")


def _check_type(value, expected, path, errs):
    ok = {
        "string": lambda v: isinstance(v, str),
        "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "bool": lambda v: isinstance(v, bool),
        "map": lambda v: isinstance(v, dict),
        "list[str]": lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v),
    }[expected]
    if not ok(value):
        errs.append(f"wrong type at {path}: expected {expected}, got {type(value).__name__}")
        return False
    return True


def _check_contract_mount(value, path, errs, pattern, expected):
    """Contract-declared mounts: absolute container paths, machine-owned.

    Templates belong to the generated env, not the contract: ``{{`` is always
    rejected; quotes/backslashes/whitespace are rejected (they can never be
    embedded raw into the wiring's double-quoted volume strings).
    """
    if not isinstance(value, str):
        return  # wrong-type is already reported by _check_type
    if "{{" in value:
        errs.append(
            f"{path}: template expressions ({{) are not allowed in contract-declared "
            "mounts (templates belong to the generated env)")
        return
    if BAD_MOUNT_CHARS_RE.search(value):
        errs.append(
            f"{path}: invalid character in mount path {value!r} "
            "(quotes, backslashes and whitespace are not allowed)")
        return
    if not pattern.fullmatch(value):
        errs.append(f"{path}: must be {expected}, got {value!r}")


def _canonical_dir_error(path: str) -> str | None:
    """Canonical absolute dir: no empty, '.' or '..' segments.

    Degenerate paths are rejected, never normalized: '/artifacts/' derives an
    empty workdir; '/job/../' mounts out:rw over the job root and covers the
    read-only input mount.
    """
    segments = path.split("/")[1:]  # drop the leading '' of the absolute path
    if "" in segments:
        return "empty path segment ('//' or a trailing slash inside the path)"
    if "." in segments or ".." in segments:
        return "dot segments ('.'/'..') are not allowed; use a canonical absolute path"
    return None


def _path_contains(outer: str, inner: str) -> bool:
    """Component-wise prefix (same rule as the seam gate's ours-dirs check).

    ``/a/b`` contains ``/a/b`` and ``/a/b/c`` but not ``/a/bc``. Paths must be
    canonical (enforced upstream: input mount, artifacts dir, fs entries), so
    segment comparison is exact.
    """
    o = [s for s in outer.split("/") if s]
    i = [s for s in inner.split("/") if s]
    return len(o) <= len(i) and i[: len(o)] == o


def _fs_covers(entries: list, mode: str, mount: str) -> bool:
    """True if a declared r:/w: entry is the mount itself or an ancestor dir."""
    prefix = mode + ":"
    for entry in entries:
        if not isinstance(entry, str) or not entry.startswith(prefix):
            continue
        declared = entry[len(prefix):]
        if declared == mount or mount.startswith(declared.rstrip("/") + "/"):
            return True
    return False


def validate_contract(doc, contract_path: str) -> dict:
    errs: list[str] = []

    def err(reason):
        # errs entries are UNPREFIXED reasons; the print loop below applies the
        # `contract: <path>: ` prefix exactly once. (An earlier version prefixed
        # here too, double-prefixing every err()-sourced line.)
        errs.append(reason)

    top_allowed = ["id", "version", "image", "capabilities", "risk", "resources", "contract", "probe"]
    if not isinstance(doc, dict):
        print(f"contract: {contract_path}: top-level document must be a mapping",
              file=sys.stderr)
        sys.exit(EXIT_CONTRACT_VIOLATION)
    _reject_unknown_keys(doc, top_allowed, "", errs)
    _require_keys(doc, top_allowed, "", errs)

    if _check_type(doc.get("id"), "string", "id", errs):
        if not KEBAB_RE.fullmatch(doc["id"]):
            errs.append("id must be kebab-case ([a-z0-9-])")
    # fix-round-4: no None shortcut — `version: null`/`~` is not a contract
    # revision (None = missing required), it must never render as "contract vNone".
    if not _check_type(doc.get("version"), "int", "version", errs):
        pass
    elif isinstance(doc.get("version"), int) and doc["version"] < 1:
        errs.append("version must be >= 1")
    if _check_type(doc.get("image"), "string", "image", errs):
        image = doc["image"]
        repo, sep, digest = image.partition("@sha256:")
        if sep == "":
            errs.append("image must be digest-pinned (<repo>@sha256:<digest>), never :tag")
        else:
            if not PENDING_DIGEST_RE.fullmatch(digest) and not DIGEST_HEX_RE.fullmatch(digest):
                errs.append("image digest must be 64 hex chars after @sha256: "
                            "(or the exact PENDING/PENDING-L3 marker)")
            if "{{" in image:
                errs.append(
                    "image: template expressions ({{) are not allowed in contract fields")
            elif not IMAGE_REPO_RE.fullmatch(repo):
                errs.append(
                    f"image: invalid image reference {image!r}: expected "
                    "registry/repo@sha256:<64hex> ([A-Za-z0-9._-] components, "
                    "optional registry :port)")

    caps = doc.get("capabilities")
    if _check_type(caps, "map", "capabilities", errs):
        caps_allowed = ["network", "filesystem", "exec", "browser", "raw_sockets", "identities"]
        _reject_unknown_keys(caps, caps_allowed, "capabilities", errs)
        _require_keys(caps, caps_allowed, "capabilities", errs)
        if _check_type(caps.get("network"), "string", "capabilities.network", errs):
            if caps["network"] not in ("egress-only", "none"):
                errs.append("capabilities.network must be egress-only|none (never ingress)")
        if _check_type(caps.get("filesystem"), "list[str]", "capabilities.filesystem", errs):
            for entry in caps["filesystem"]:
                if not MOUNT_RE.fullmatch(entry):
                    errs.append(f"capabilities.filesystem entry {entry!r} must be r:/path or w:/path")
                else:
                    problem = _canonical_dir_error(entry[2:])
                    if problem:
                        errs.append(
                            f"capabilities.filesystem entry {entry!r}: {problem} "
                            "(the overlap check compares path components)")
        for flag in ("exec", "browser", "raw_sockets"):
            _check_type(caps.get(flag), "bool", f"capabilities.{flag}", errs)
        if _check_type(caps.get("identities"), "string", "capabilities.identities", errs):
            if caps["identities"] not in ("none", "injected"):
                errs.append("capabilities.identities must be none|injected (broker only)")

    risk = doc.get("risk")
    if _check_type(risk, "map", "risk", errs):
        risk_allowed = ["mode", "invasive", "destructive", "oob_callbacks", "authority"]
        _reject_unknown_keys(risk, risk_allowed, "risk", errs)
        _require_keys(risk, ["mode", "invasive", "destructive", "oob_callbacks"], "risk", errs)
        if _check_type(risk.get("mode"), "string", "risk.mode", errs):
            if risk["mode"] not in ("passive", "active"):
                errs.append("risk.mode must be passive|active")
            elif risk["mode"] == "active" and risk.get("authority") != "pending":
                errs.append(
                    "risk.mode=active requires the explicit marker risk.authority: pending "
                    "(active tiers sealed until slotctl authority)"
                )
        for flag in ("invasive", "destructive"):
            _check_type(risk.get(flag), "bool", f"risk.{flag}", errs)
        _check_type(risk.get("oob_callbacks"), "string", "risk.oob_callbacks", errs)
        if "authority" in risk:
            _check_type(risk.get("authority"), "string", "risk.authority", errs)

    res = doc.get("resources")
    if _check_type(res, "map", "resources", errs):
        res_allowed = ["cpu", "mem", "pids", "disk", "wall", "egress"]
        _reject_unknown_keys(res, res_allowed, "resources", errs)
        _require_keys(res, res_allowed, "resources", errs)
        if _check_type(res.get("cpu"), "int", "resources.cpu", errs):
            _check_positive_int(res["cpu"], "resources.cpu", errs)
        for field in ("mem", "disk", "wall"):
            _check_type(res.get(field), "string", f"resources.{field}", errs)
        _check_duration(res.get("wall"), "resources.wall", errs)
        if _check_type(res.get("pids"), "int", "resources.pids", errs):
            _check_positive_int(res["pids"], "resources.pids", errs, MAX_PIDS)
        egress = res.get("egress")
        if _check_type(egress, "map", "resources.egress", errs):
            _reject_unknown_keys(egress, ["reqs", "bytes"], "resources.egress", errs)
            _require_keys(egress, ["reqs", "bytes"], "resources.egress", errs)
            if _check_type(egress.get("reqs"), "int", "resources.egress.reqs", errs):
                _check_positive_int(egress["reqs"], "resources.egress.reqs", errs, MAX_EGRESS_REQS)
            if _check_type(egress.get("bytes"), "string", "resources.egress.bytes", errs):
                try:
                    egress_bytes = parse_bytes(egress["bytes"], "resources.egress.bytes")
                except ContractError as exc:
                    errs.append(str(exc))
                else:
                    if egress_bytes <= 0:
                        errs.append(f"resources.egress.bytes: must be a positive size, "
                                    f"got {egress['bytes']!r}")

    con = doc.get("contract")
    if _check_type(con, "map", "contract", errs):
        con_allowed = ["input", "output", "exit_codes", "heartbeat"]
        _reject_unknown_keys(con, con_allowed, "contract", errs)
        _require_keys(con, con_allowed, "contract", errs)
        for section in ("input", "output"):
            sub = con.get(section)
            if _check_type(sub, "map", f"contract.{section}", errs):
                sub_allowed = ["schema", "mount"] if section == "input" else ["findings", "artifacts"]
                _reject_unknown_keys(sub, sub_allowed, f"contract.{section}", errs)
                _require_keys(sub, sub_allowed, f"contract.{section}", errs)
                for field in sub_allowed:
                    _check_type(sub.get(field), "string", f"contract.{section}.{field}", errs)
        if _check_type(con.get("input"), "map", "contract.input", errs):
            _check_contract_mount(
                con["input"].get("mount"), "contract.input.mount", errs, INPUT_MOUNT_RE,
                "an absolute container path with read-only mode (/dir/in:ro)")
            in_val = con["input"].get("mount")
            if isinstance(in_val, str) and INPUT_MOUNT_RE.fullmatch(in_val):
                problem = _canonical_dir_error(in_val.rsplit(":", 1)[0])
                if problem:
                    errs.append(f"contract.input.mount: {problem}")
        if _check_type(con.get("output"), "map", "contract.output", errs):
            _check_contract_mount(
                con["output"].get("artifacts"), "contract.output.artifacts", errs,
                OUTPUT_DIR_RE, "an absolute directory path ending in / (/dir/out/artifacts/)")
            out_val = con["output"].get("artifacts")
            if isinstance(out_val, str) and OUTPUT_DIR_RE.fullmatch(out_val):
                out_path = out_val[:-1]
                problem = _canonical_dir_error(out_path)
                if problem:
                    errs.append(f"contract.output.artifacts: {problem}")
                elif "/" not in out_path[1:]:
                    errs.append(
                        "contract.output.artifacts: must live under a named parent "
                        "directory (dirname must not be '/')")
        codes = con.get("exit_codes")
        if _check_type(codes, "map", "contract.exit_codes", errs):
            got = {str(k): str(v) for k, v in codes.items()}
            if got != CANONICAL_EXIT_CODES:
                errs.append(
                    "contract.exit_codes must be exactly the canonical table "
                    "0:ok,2:bad_input,3:transient,4:auth_required,5:blocked,6:budget,7:crash,8:timeout"
                )
        hb = con.get("heartbeat")
        if _check_type(hb, "map", "contract.heartbeat", errs):
            _reject_unknown_keys(hb, ["kind", "stall_after"], "contract.heartbeat", errs)
            _require_keys(hb, ["kind", "stall_after"], "contract.heartbeat", errs)
            if _check_type(hb.get("kind"), "string", "contract.heartbeat.kind", errs):
                if hb["kind"] != "proxy-activity":
                    errs.append(
                        "contract.heartbeat.kind must be proxy-activity "
                        "(the only heartbeat kind in v0)")
            _check_type(hb.get("stall_after"), "string", "contract.heartbeat.stall_after", errs)
            _check_duration(hb.get("stall_after"), "contract.heartbeat.stall_after", errs)

    # Cross-check (untrusted-by-default): every contract mount must be covered
    # by a declared capabilities.filesystem entry — nothing is mounted that the
    # contract does not declare the box may touch. Mismatch = contract error.
    fs_entries = caps.get("filesystem") if isinstance(caps, dict) else None
    if isinstance(fs_entries, list) and isinstance(con, dict):
        in_map = con.get("input")
        out_map = con.get("output")
        if isinstance(in_map, dict) and isinstance(in_map.get("mount"), str):
            in_path = in_map["mount"].rsplit(":", 1)[0]
            if not _fs_covers(fs_entries, "r", in_path):
                errs.append(
                    f"contract.input.mount: {in_path} is not covered by "
                    f"capabilities.filesystem (need a declared r:{in_path})")
        if isinstance(out_map, dict) and isinstance(out_map.get("artifacts"), str):
            out_val = out_map["artifacts"]
            out_path = out_val[:-1] if out_val.endswith("/") else out_val
            # fix-round-4: check the EMITTED mount path — render_wiring mounts the
            # artifacts PARENT rw (`{{jobdir}}/out:/job/out:rw`), so the parent (not
            # the artifacts dir) is what capabilities.filesystem must declare.
            out_mount = posixpath.dirname(out_path)
            if not _fs_covers(fs_entries, "w", out_mount):
                errs.append(
                    f"contract.output.artifacts: the emitted rw mount {out_mount} "
                    "is not covered by capabilities.filesystem (need a declared "
                    f"w:{out_mount} or an ancestor w: directory)")

        # Cross-check (fix-round-3): the read-only and read-write mount trees
        # must be disjoint. The output volume is mounted rw at the artifacts
        # parent (see render_wiring), so that parent — not just the artifacts
        # dir — participates in the check. Any rw entry containing a ro entry
        # (or vice versa) would let the module write over its own untrusted
        # input, or mount rw over a path the contract declared read-only.
        ro_paths: list[tuple[str, str]] = []   # (label, path)
        rw_paths: list[tuple[str, str]] = []
        if isinstance(in_map, dict) and isinstance(in_map.get("mount"), str):
            in_val = in_map["mount"]
            if in_val.endswith(":ro"):
                ro_paths.append((f"in:{in_val[:-3]}", in_val[:-3]))
        if isinstance(out_map, dict) and isinstance(out_map.get("artifacts"), str):
            out_val = out_map["artifacts"]
            out_path = out_val[:-1] if out_val.endswith("/") else out_val
            rw_paths.append((f"out:{posixpath.dirname(out_path)}",
                             posixpath.dirname(out_path)))
        for entry in fs_entries:
            if isinstance(entry, str) and MOUNT_RE.fullmatch(entry):
                (ro_paths if entry[0] == "r" else rw_paths).append((entry, entry[2:]))
        seen: set[tuple[str, str]] = set()
        for rw_label, rw_path in rw_paths:
            for ro_label, ro_path in ro_paths:
                if not (_path_contains(rw_path, ro_path) or _path_contains(ro_path, rw_path)):
                    continue
                pair = (rw_label, ro_label)
                if pair not in seen:
                    seen.add(pair)
                    errs.append(f"mounts: overlap {rw_label} ⊃ {ro_label}")

    probe = doc.get("probe")
    if _check_type(probe, "map", "probe", errs):
        probe_allowed = ["max_targets", "wall", "assert"]
        _reject_unknown_keys(probe, probe_allowed, "probe", errs)
        _require_keys(probe, probe_allowed, "probe", errs)
        if _check_type(probe.get("max_targets"), "int", "probe.max_targets", errs):
            _check_positive_int(probe["max_targets"], "probe.max_targets", errs)
        _check_type(probe.get("wall"), "string", "probe.wall", errs)
        _check_duration(probe.get("wall"), "probe.wall", errs)
        _check_type(probe.get("assert"), "list[str]", "probe.assert", errs)

    if errs:
        for reason in errs:
            print(f"contract: {contract_path}: {reason}", file=sys.stderr)
        sys.exit(EXIT_CONTRACT_VIOLATION)
    return doc


# ---------------------------------------------------------------------------
# Value parsers for quantities the wiring needs as numbers
# ---------------------------------------------------------------------------

def parse_duration_seconds(text: str, path: str) -> int:
    m = re.fullmatch(r"(\d+)(ms|s|m|h)", text.strip())
    if not m:
        raise ContractError(f"{path}: unparsable duration {text!r} (expected <n>(ms|s|m|h))")
    n = int(m.group(1))
    return {"ms": (n + 999) // 1000, "s": n, "m": n * 60, "h": n * 3600}[m.group(2)]


def parse_bytes(text: str, path: str) -> int:
    m = re.fullmatch(r"(\d+)(B|Ki|Mi|Gi|Ti)?", text.strip())
    if not m:
        raise ContractError(f"{path}: unparsable byte size {text!r} (expected <n>(B|Ki|Mi|Gi|Ti))")
    factor = {"B": 1, None: 1, "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4}[m.group(2)]
    return int(m.group(1)) * factor


def _check_positive_int(value, path: str, errs: list, max_value: int | None = None) -> None:
    """fix-round-5: counts must be >= 1 and within the contract upper bound.

    Callers only invoke this after the type check passed (int, not bool), so a
    wrong type is never double-reported here."""
    if value <= 0:
        errs.append(f"{path}: must be a positive integer, got {value}")
    elif max_value is not None and value > max_value:
        errs.append(f"{path}: exceeds the upper bound of {max_value}, got {value}")


def _check_duration(value, path: str, errs: list,
                    max_seconds: int = MAX_WALL_SECONDS) -> None:
    """fix-round-5: durations must parse, be positive, and be bounded.

    A 0 wall renders `timeout: 0`, which upstream treats as "no timeout" (the
    box would run unbounded); an absurd value overflows Go's duration type.
    Unparsable values are reported with the field path (same shape the render
    path used before this check moved into validation)."""
    if not isinstance(value, str):
        return  # wrong type is already reported by _check_type
    try:
        seconds = parse_duration_seconds(value, path)
    except ContractError as exc:
        errs.append(str(exc))
        return
    if seconds <= 0:
        errs.append(f"{path}: must be a positive duration, got {value!r} "
                    "(0 renders timeout: 0, which upstream treats as no timeout)")
    elif seconds > max_seconds:
        errs.append(f"{path}: exceeds the {max_seconds // 3600}h upper bound "
                    f"(got {value!r} = {seconds}s)")


# ---------------------------------------------------------------------------
# Deterministic emitter (module-contract §2 shape)
# ---------------------------------------------------------------------------

def _dq(text: str) -> str:
    """Escape for embedding inside a double-quoted YAML scalar (never raw-embed)."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


# fix-round-7 (review r8): the block verdict path. The verdict no longer lives
# in the box-writable /job/out dir at all (a box could plant a symlink there
# and the host-side read_file would follow it — r8-B2a). The in-box classifier
# only prints matching signal lines to stdout; upstream writes that captured
# stdout HOST-SIDE to the std_file below, inside the broker-owned verdict dir
# (container-side name /job/verdict; the module boxes are NEVER given this
# mount). The host-side classify step then reads only that sealed artifact.
SEALED_RAW_SIGNAL_FILE = "raw-signal.txt"
VERDICT_DIR_NAME = "verdict"


def _block_class_verdict_export() -> list[str]:
    """Host-side JS normalization of the raw block-class value, as YAML lines.

    fix-round-7 (review r8, replacing the r7 bash-case/env shape): the raw
    value comes from box stdout, i.e. untrusted output. It is read back from
    the SEALED artifact (a file the orchestrator wrote host-side; the box has
    no mount for that dir, so it cannot plant a symlink or FIFO on the path —
    B2a), then handled purely as DATA inside the JS runtime: one regex
    extraction of ``class=<token>``, exact membership against the fixed
    taxonomy, anything else -> "unknown". The raw value never enters shell or
    JS source text (templates in this expression are only the broker-issued
    ``{{ts_jobdir}}``, a trusted host path — never the target-derived
    ``{{Output}}``). Built from the taxonomy constant so generator and wiring
    cannot drift.
    """
    classes = [v for v in BLOCK_CLASS_TAXONOMY if v != "unknown"]
    cs = ", ".join(f'"{c}"' for c in classes[:5])
    cs2 = ", ".join(f'"{c}"' for c in classes[5:])
    return [
        "(function () {",
        f'  var path = "{{{{ts_jobdir}}}}/{VERDICT_DIR_NAME}/{SEALED_RAW_SIGNAL_FILE}";',
        '  var raw = file_exists(path) ? trim(String(read_file(path))) : "";',
        "  var m = raw.match(/class=([a-z0-9_]+)/);",
        f"  var cs = [{cs},",
        f"          {cs2}];",
        '  var verdict = "unknown";',
        "  if (m) {",
        "    for (var i = 0; i < cs.length; i++) {",
        "      if (m[1] === cs[i]) { verdict = cs[i]; break; }",
        "    }",
        "  }",
        '  log_info("block verdict (host-normalized): " + verdict);',
        "  return verdict;",
        "})()",
    ]


def render_wiring(c: dict) -> str:
    module_id = c["id"]
    version = c["version"]
    image = c["image"]
    pending = ("@sha256:" in image
               and PENDING_DIGEST_RE.fullmatch(image.split("@sha256:", 1)[1]) is not None)
    wall_seconds = parse_duration_seconds(c["resources"]["wall"], "resources.wall")
    egress_budget = (
        f"{c['resources']['egress']['reqs']},"
        f"{parse_bytes(c['resources']['egress']['bytes'], 'resources.egress.bytes')}")
    stall = parse_duration_seconds(c["contract"]["heartbeat"]["stall_after"],
                                   "contract.heartbeat.stall_after")
    probe_wall = parse_duration_seconds(c["probe"]["wall"], "probe.wall")
    asserts = ", ".join(c["probe"]["assert"])
    in_mount = c["contract"]["input"]["mount"].split(":")[0]  # /job/in
    out_dir = posixpath.dirname(c["contract"]["output"]["artifacts"].rstrip("/"))  # /job/out
    out_mount = out_dir.rstrip("/")

    lines: list[str] = []
    add = lines.append

    add("# " + "=" * 77)
    add(f"# {module_id} — GENERATED engine wiring. Source of truth: contract.yaml (v{version}).")
    add("# Regenerate: python3 tools/gen_module.py " + f"modules/{module_id}/contract.yaml")
    add("# Do not hand-edit; CI re-generates and diffs (post-v0).")
    add("# " + "=" * 77)
    if pending:
        add(PENDING_COMMENT + " — wiring is provisional until the image digest lands.")
    add("kind: module")
    add(f"name: {module_id}")
    add(f"description: TargetScout module {module_id} (risk.mode={c['risk']['mode']}, generated from contract v{version})")
    add("tags: targetscout, module, " + c["risk"]["mode"])
    add("")
    add("# --- box wiring — runtime-filling law (review r8, module-contract §2) ---")
    add("# Upstream fills template expressions ONLY in a step's step_runner_config")
    add("# (dispatcher.go:355); a module's top-level runner_config is passed through")
    add("# RAW (runner.go:149), so the previous top-level block produced literal")
    add("# `--network lane-net-<TS_RUN_ID>` / `-v <jobdir>/in:...` argv elements")
    add("# and every docker step failed. The top-level runner_config (and the")
    add("# top-level runner selection) is therefore NOT emitted: every templated box")
    add("# value (network, env, volumes) lives in the in-box steps' step_runner_config")
    add("# below. In-box steps use type: remote-bash + step_runner: docker because")
    add("# the plain bash executor ignores step_runner_config (upstream bash_executor")
    add("# reads only the command fields); remote-bash is the documented per-step")
    add("# runner channel (HACKING.md). Host-side steps (hooks, slotctl, classify,")
    add("# park) run with the default local runner. Contract capabilities/resources")
    add("# remain enforced by the box broker + T1 proxy, not by this file.")
    add("")
    add("# --- parameters (the template variables referenced by step_runner_config)")
    add("# No Target param and no jobdir param: targets arrive via the ro /job/in")
    add("# file (a target value pasted into a shell line is injection), and the")
    add("# jobdir is broker-issued — the boxbroker-provision hook exports ts_jobdir")
    add("# (r8-B2b: the target-derived Output workspace name never enters shell source;")
    add("# sanitizeTargetSpace leaves $() and backticks alive, executor.go:532).")
    add("params:")
    add(f"  - name: ts_jobdir")
    add(f'    default: "/opt/ts/jobs/{module_id}"   # fallback default; the boxbroker-provision')
    add("    # hook export OVERRIDES this with the broker-issued path at runtime")
    add("    # (params and exports share the variable map; the later export wins)")
    add("  - name: TS_RUN_ID")
    add("    generator: uuid()")
    add("  - name: TS_LANE")
    add('    default: "http://127.0.0.1:8099"   # fixture lane (synthetic only)')
    add("  - name: TS_BUDGET")
    add(f'    default: "{egress_budget}"')
    add("")
    add("# --- hooks: box broker provisions the lane BEFORE, tears down AFTER.")
    add("# r8-B1: hooks are type: function — HOST-SIDE steps that never enter the")
    add("# box (bash-stub hooks would run inside the untrusted image BEFORE the")
    add("# lane exists). L3 seam: the .NET desk daemon over the 0700 unix socket")
    add("# (ADR 0011 pattern) — our Go stays zero (D7). Provision issues the")
    add("# broker-owned jobdir + verdict dirs and exports ts_jobdir (a trusted")
    add("# broker value; the in-box step_runner_config blocks reference it via")
    add("# {{ts_jobdir}}, which upstream fills there).")
    add("hooks:")
    add("  pre_scan_steps:")
    add("    - name: boxbroker-provision")
    add("      type: function")
    add(f"      function: 'boxbroker_provision(\"{module_id}\")'   # stub (L3): .NET desk daemon over the 0700 unix socket")
    add("      exports:")
    add(f'        ts_jobdir: "/opt/ts/jobs/{module_id}"   # stub (L3): broker-issued absolute jobdir (host path)')
    add("  post_scan_steps:")
    add("    - name: boxbroker-teardown")
    add("      type: function")
    add(f"      function: 'boxbroker_teardown(\"{module_id}\")'   # stub (L3)")
    add("")
    add("# --- steps")
    add("steps:")
    add("  # slotctl authority check: policy gate reads contract.yaml (risk/resources/identities)")
    add("  - name: slotctl-check")
    add("    type: function")
    add(f'    log: "slotctl check for {module_id}"')
    add(f"    function: 'slotctl_check(\"{module_id}\")'   # stub (L3)")
    add("    exports:")
    add('      slotctl_status: "ok"   # literal fallback; the real function exports the verdict')
    add("")
    add(f"  # heartbeat: {c['contract']['heartbeat']['kind']}, stall_after {c['contract']['heartbeat']['stall_after']} ({stall}s)")
    add("  # r8-B1/B2b: ALL templated values live in step_runner_config (they fill")
    add("  # there); the command line carries no template at all — in-box paths are")
    add("  # the fixed container paths, and the broker's host jobdir arrives only as")
    add("  # the TS_JOBDIR env value below. (No extra_args: upstream RunnerConfig has")
    add("  # no such field and unknown YAML keys are silently dropped by the non-strict")
    add("  # unmarshal — the broker injects its flags at provision time, L3.)")
    add("  - name: " + module_id + "-run")
    add("    type: remote-bash")
    add("    step_runner: docker")
    add('    log: "Running module via the lane proxy (targets from the ro /job/in file)"')
    # fix-round-5 (review r6): the template VALUE is quoted inside the JS
    # comparison — unquoted, `{{slotctl_status}}` renders to a bare identifier
    # and eval raises ReferenceError, failing the step forever (module-contract §2).
    add("    pre_condition: '\"{{slotctl_status}}\" == \"ok\"'")
    add(f"    timeout: {wall_seconds}")
    add("    step_runner_config:")
    add(f"      image: {image}")
    add("      network: lane-net-{{TS_RUN_ID}}   # per-run lane network (provisioned by the box broker)")
    add("      env:")
    add('        TS_LANE: "{{TS_LANE}}"        # the ONLY egress (mitmproxy lane)')
    add('        TS_RUN_ID: "{{TS_RUN_ID}}"')
    add('        TS_JOBDIR: "{{ts_jobdir}}"    # broker-set absolute path (provision export), never an Output-derived template')
    add(f'        TS_BUDGET: "{{{{TS_BUDGET}}}}"      # proxy-side token bucket: {egress_budget}')
    add("      volumes:")
    add(f'        - "{{{{ts_jobdir}}}}/in:{_dq(in_mount)}:ro"')
    add(f'        - "{{{{ts_jobdir}}}}/out:{_dq(out_mount)}:rw"   # the box\'s only writable path')
    add("      workdir: " + out_mount)
    add(f"    command: '/opt/ts/run-module {module_id}'   # fixed entrypoint; reads its target list from /job/in")
    add("    exports:")
    add('      module_exit_code: "0"   # stub (L3): wired to the run-module exit code')
    add("")
    add("  # block signals refine routing; exit codes decide it (contract.md §1).")
    add("  # The grep runs IN-BOX (docker step_runner_config) and reads the")
    add("  # box-produced log at the CONTAINER path /job/out/runner.log (r8: the old")
    add("  # host-side path never existed inside the box, and || true hid the miss).")
    add("  # Matching signal lines go to this step's stdout; upstream writes that")
    add("  # captured stdout HOST-SIDE to std_file below, sealing it into the")
    add("  # broker-owned verdict dir (/job/verdict is that dir's container-side")
    add("  # name; the module boxes are NEVER given this mount, so a box cannot")
    add("  # plant a symlink or FIFO on the verdict path). The out mount here is")
    add("  # READ-ONLY and the step runs with `network: none` — not merely off the")
    add("  # lane but off EVERY network (single-egress law, review round 9: upstream")
    add("  # adds --network only when the key is set, docker_runner.go:73,244, so an")
    add("  # omitted key would silently land the container on the default bridge with")
    add("  # DIRECT egress; an explicit key is therefore mandatory on every docker")
    add("  # step). `none` instead of the lane because this step greps a local file —")
    add("  # least privilege beats lane-uniformity in this one case.")
    add("  - name: block-signal-classifier")
    add("    type: remote-bash")
    add("    step_runner: docker")
    add("    timeout: 60   # r8 nit: bounded, so a planted FIFO cannot hang the run")
    add("    step_runner_config:")
    add(f"      image: {image}")
    add("      network: none   # local grep only — see the single-egress note above")
    add("      volumes:")
    add(f'        - "{{{{ts_jobdir}}}}/out:{_dq(out_mount)}:ro"')
    add("      workdir: /job/out")
    add("    command: 'grep -h \"signal: block class=\" /job/out/runner.log || true'")
    add('    std_file: "{{ts_jobdir}}/' + f"{VERDICT_DIR_NAME}/{SEALED_RAW_SIGNAL_FILE}"
        '"   # sealed HOST-side by the orchestrator')
    add("")
    add("  # verdict normalization (r8-B2a/B2b): a HOST-side function step — it never")
    add("  # enters the box. It reads ONLY the sealed raw-signal artifact (written by")
    add("  # the orchestrator from the in-box classifier's captured stdout) under the")
    add("  # broker-owned verdict dir, a path the box cannot influence. The raw")
    add("  # stdout value is handled purely as DATA inside the JS runtime: one regex")
    add("  # extraction of class=<token>, exact membership against the fixed taxonomy,")
    add("  # anything else -> \"unknown\" — it never enters shell or JS source text.")
    add("  # No verdict file is written anywhere the box can reach: the normalized")
    add("  # enum travels only in the orchestrator's export variable ({{block_class}}).")
    add("  - name: classify-block")
    add("    type: function")
    add("    timeout: 60   # r8 nit: bounded (the box cannot plant a FIFO here, belt and braces)")
    add('    log: "Normalizing block verdict host-side from the sealed raw-signal artifact"')
    add("    function: 'log_info(\"classify-block: verdict normalization over the sealed artifact (host-side)\")'")
    add("    exports:")
    add("      block_class: |-")
    for js_line in _block_class_verdict_export():
        add("        " + js_line)
    add("")
    add("  # decision routing: the module exit-code map -> goto/_end (upstream switch/case schema)")
    add("  # L3 seam (not wired yet): when module_exit_code is wired to a real")
    add("  # (stdout-derived) exit code, its value must stay numeric — the log_info")
    add("  # line embeds it into JS source, so a non-numeric value is an injection")
    add("  # seam (route it via env or a file like classify-block does). The decision")
    add("  # switch itself is only a string compare, never code execution.")
    add("  - name: exit-code-routing")
    add("    type: function")
    add('    log: "Routing {{ModuleName}} exit {{module_exit_code}}"')
    add("    function: 'log_info(\"exit={{module_exit_code}} class={{block_class}}\")'")
    add("    decision:")
    add(f'      switch: "{{{{module_exit_code}}}}"')
    add("      cases:")
    add('        "0": { goto: _end }                  # ok -> continue')
    add('        "2": { goto: _end }                  # bad_input -> fail visit, record, continue')
    add('        "3": { goto: run_retry_1 }           # transient -> attempt 2 of 2 (unrolled)')
    add('        "4": { goto: _end }                  # auth_required -> identity broker queue (stub: end)')
    add('        "5": { goto: park-blocked }          # blocked -> park + classifier verdict')
    add('        "6": { goto: park-blocked }          # budget -> park')
    add('        "7": { goto: _end }                  # crash -> fail visit')
    add('        "8": { goto: _end }                  # timeout -> fail visit')
    add("      default: { goto: _end }")
    add("")
    add("  # attempt 2 of 2: an identical run step. The retry is UNROLLED, not a backward")
    add("  # goto: upstream goto has no loop guard, so retry<->park gotos could loop forever.")
    add("  # A second exit 3 parks the visit — max 2 attempts total, then stop.")
    add("  - name: run_retry_1")
    add("    type: remote-bash")
    add("    step_runner: docker")
    add('    log: "Transient failure — attempt 2 of 2 (unrolled retry, no loop)"')
    add("    pre_condition: '\"{{slotctl_status}}\" == \"ok\"'")
    add(f"    timeout: {wall_seconds}")
    add("    step_runner_config:")
    add(f"      image: {image}")
    add("      network: lane-net-{{TS_RUN_ID}}   # per-run lane network (provisioned by the box broker)")
    add("      env:")
    add('        TS_LANE: "{{TS_LANE}}"        # the ONLY egress (mitmproxy lane)')
    add('        TS_RUN_ID: "{{TS_RUN_ID}}"')
    add('        TS_JOBDIR: "{{ts_jobdir}}"    # broker-set absolute path (provision export), never an Output-derived template')
    add(f'        TS_BUDGET: "{{{{TS_BUDGET}}}}"      # proxy-side token bucket: {egress_budget}')
    add("      volumes:")
    add(f'        - "{{{{ts_jobdir}}}}/in:{_dq(in_mount)}:ro"')
    add(f'        - "{{{{ts_jobdir}}}}/out:{_dq(out_mount)}:rw"   # the box\'s only writable path')
    add("      workdir: " + out_mount)
    add(f"    command: '/opt/ts/run-module {module_id}'   # fixed entrypoint; reads its target list from /job/in")
    add("    exports:")
    add('      module_exit_code: "0"   # stub (L3): wired to the run-module exit code')
    add("")
    add("  # decision after the retry attempt: a second transient parks the visit (terminal)")
    add("  - name: retry-exit-routing")
    add("    type: function")
    add('    log: "Routing retry exit {{module_exit_code}}"')
    add("    function: 'log_info(\"retry exit={{module_exit_code}} class={{block_class}}\")'")
    add("    decision:")
    add(f'      switch: "{{{{module_exit_code}}}}"')
    add("      cases:")
    add('        "0": { goto: _end }                  # ok -> continue')
    add('        "2": { goto: _end }                  # bad_input -> fail visit, record, continue')
    add('        "3": { goto: park-blocked }          # second transient -> park; NO jump back to run')
    add('        "4": { goto: _end }                  # auth_required -> identity broker queue (stub: end)')
    add('        "5": { goto: park-blocked }          # blocked -> park + classifier verdict')
    add('        "6": { goto: park-blocked }          # budget -> park')
    add('        "7": { goto: _end }                  # crash -> fail visit')
    add('        "8": { goto: _end }                  # timeout -> fail visit')
    add("      default: { goto: _end }")
    add("")
    add("  # terminal: the workflow ends here for 5/6 and for a parked second transient.")
    add("  # No decision, no goto — park-blocked cannot loop back to any run step.")
    add("  - name: park-blocked")
    add("    type: bash")
    add('    log: "Parking visit after block/budget/retry verdict"')
    add("    # no target value and no jobdir in the echo; {{block_class}} is the")
    add("    # normalized enum produced HOST-side by classify-block from the sealed")
    add("    # raw-signal artifact (the RAW stdout value never enters any source")
    add("    # text), so this line cannot carry untrusted text")
    add("    command: 'echo \"park: run={{TS_RUN_ID}} class={{block_class}}\"'")
    add("")
    add("# --- probe (canary) summary — enforced by the probe path, not this wiring")
    add(f"# probe: max_targets {c['probe']['max_targets']}, wall {c['probe']['wall']} ({probe_wall}s),")
    add(f"# asserts: {asserts}; probe failure exits 3 (transient).")
    add("# fixtures are synthetic and baked into the image — this wiring never aims at the target.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Generate Osmedeus engine wiring from a module contract.")
    ap.add_argument("contract", help="path to the module contract.yaml")
    ap.add_argument("--check", action="store_true",
                    help="do not write; exit 1 if the committed generated.module.yaml differs")
    args = ap.parse_args(argv)

    contract_path = Path(args.contract)
    if not contract_path.is_file():
        print(f"contract: {contract_path}: no such file", file=sys.stderr)
        return EXIT_CONTRACT_VIOLATION

    try:
        contract_text = contract_path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        print(f"contract: {contract_path}: not utf-8", file=sys.stderr)
        return EXIT_CONTRACT_VIOLATION
    try:
        doc = validate_contract(parse_contract_yaml(contract_text), str(contract_path))
        wiring = render_wiring(doc)
    except ContractError as e:
        print(f"contract: {contract_path}: {e}", file=sys.stderr)
        return EXIT_CONTRACT_VIOLATION
    except SystemExit as e:
        if isinstance(e.code, int):
            return e.code
        print(str(e.code), file=sys.stderr)
        return EXIT_CONTRACT_VIOLATION

    out_path = contract_path.parent / "generated.module.yaml"
    wiring_sha = hashlib.sha256(wiring.encode()).hexdigest()
    if args.check:
        committed = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""
        if committed != wiring:
            h_old = hashlib.sha256(committed.encode()).hexdigest() if committed else "absent"
            print(f"generated.module.yaml is stale (contract {wiring_sha} != committed {h_old}); "
                  f"re-run gen_module.py and commit", file=sys.stderr)
            return EXIT_CHECK_MISMATCH
        print(f"ok: {out_path} matches contract (sha256 {wiring_sha})")
        return EXIT_OK

    out_path.write_text(wiring, encoding="utf-8")
    digest = hashlib.sha256(wiring.encode()).hexdigest()
    print(f"wrote {out_path} (sha256 {digest})")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
