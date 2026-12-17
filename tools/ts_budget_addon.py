"""ts_budget_addon.py — mitmdump token-bucket addon (L3 box broker).

Loaded INSIDE the lane mitmdump container (ts-boxbroker provision step 7):

    mitmdump -s /tsb-addon/ts_budget_addon.py --set block_global=false

Enforces the module contract's resources.egress budget per run, at the lane —
the only egress a box has (box-broker-l3.md product item 7):

  - counters are per TS_RUN_ID; the run id comes from the TS_RUN_ID env the
    broker passes to the container, or (fallback, multi-run lane) the
    TS_RUN_ID request header the box must send;
  - the budget value is "reqs,bytes" (e.g. "5000,200Mi"), broker-passed via
    TS_BUDGET;
  - over budget (reqs exhausted OR bytes would exceed the cap) the request is
    rejected by RESET of the client connection — the box must see plain
    network failure and exit 6 (budget) per its contract, not a clean HTTP
    error it could retry against;
  - a request with an unknown run id (no env, no header) is REJECTED — the
    lane never forwards unaccounted traffic (fail closed).

Unit-testable without mitmdump:

    python3 -I ts_budget_addon.py --self-test

exercises the pure logic (parse_budget / TokenBucket / route_run) directly and
prints one line; exit 0 ok, 1 assertion failed. No network, no imports beyond
the stdlib. Synthetic fixtures only — the addon itself carries no target
facts, ever (D8: broker state is run-id + contract id only).
"""

import os
import sys

# --- pure logic (unit-tested directly) -------------------------------------


def parse_budget(raw):
    """'5000,200Mi' -> (5000, 209715200). None if malformed (fail closed)."""
    if not raw or "," not in raw:
        return None
    reqs_s, bytes_s = raw.split(",", 1)
    reqs_s, bytes_s = reqs_s.strip(), bytes_s.strip()
    if not reqs_s.isdigit() or not reqs_s:
        return None
    mult = 1
    s = bytes_s.lower()
    for suf, m in (("kib", 1024), ("mib", 1024**2), ("gib", 1024**3),
                   ("ki", 1024), ("mi", 1024**2), ("gi", 1024**3),
                   ("kb", 1000), ("mb", 1000**2), ("gb", 1000**3),
                   ("k", 1000), ("m", 1000**2), ("g", 1000**3), ("b", 1)):
        if s.endswith(suf):
            mult, s = m, s[: -len(suf)]
            break
    s = s.strip()
    if not s.isdigit() or not s:
        return None
    return (int(reqs_s), int(s) * mult)


class TokenBucket:
    """reqs/bytes counters; allow() consumes; never lets bytes exceed cap."""

    def __init__(self, max_reqs, max_bytes):
        self.max_reqs = max_reqs
        self.max_bytes = max_bytes
        self.reqs = 0
        self.bytes = 0

    def allow(self, n_bytes):
        if self.reqs + 1 > self.max_reqs:
            return False
        if self.max_bytes == 0:
            return False  # zero-byte budget = no egress at all (fail closed)
        if self.bytes + n_bytes > self.max_bytes:
            return False
        self.reqs += 1
        self.bytes += n_bytes
        return True


def route_run(buckets, env_run_id, header_run_id):
    """The run's bucket for this request, or None = reject (fail closed).

    Header wins over env so one lane can serve several run ids; an UNKNOWN id
    never gets a bucket minted for it (unaccounted traffic must not pass).
    """
    rid = header_run_id if header_run_id else env_run_id
    if not rid:
        return None
    return buckets.get(rid)


def mint(buckets, run_id, raw_budget):
    """Register a run's bucket; overwriting an existing id is refused."""
    b = parse_budget(raw_budget)
    if run_id in buckets or b is None:
        return False
    buckets[run_id] = TokenBucket(*b)
    return True


# --- mitmdump addon (thin wrapper; only importable-relevant names used) -----

RUN_ID_ENV = "TS_RUN_ID"
BUDGET_ENV = "TS_BUDGET"
RUN_ID_HEADER = "TS_RUN_ID"


def _reset(flow):
    """Kill the client connection with a hard reset, best API available."""
    client = getattr(flow, "client_conn", None)
    if client is not None:
        try:
            client.error = "tsb budget exceeded"
        except Exception:
            pass
    kill = getattr(flow, "kill", None)
    if callable(kill):
        try:
            kill()
        except Exception:
            pass


def _bucket_for(buckets, flow):
    bucket = route_run(
        buckets,
        os.environ.get(RUN_ID_ENV, ""),
        flow.request.headers.get(RUN_ID_HEADER, ""),
    )
    return bucket, bucket


def load(_loader, buckets=None):
    """mitmdump lifecycle: one lane, one env-declared run (minted at load)."""
    global _BUCKETS  # noqa: PLW0603 - mitm loads the module, not an instance
    _BUCKETS = buckets if buckets is not None else {}
    rid = os.environ.get(RUN_ID_ENV, "")
    budget = os.environ.get(BUDGET_ENV, "")
    if rid:
        if not mint(_BUCKETS, rid, budget):
            raise ValueError("tsb budget: bad TS_BUDGET for %s" % rid)
    return _BUCKETS


_BUCKETS = {}


def request(flow):
    _, bucket = _bucket_for(_BUCKETS, flow)
    if bucket is None:
        _reset(flow)  # unknown/unaccounted run -> fail closed
        return
    n = len(flow.request.raw_content or b"")
    if not bucket.allow(n):
        _reset(flow)


# --- self-test (python3 -I ts_budget_addon.py --self-test) ------------------


def _self_test():
    ok = True

    def check(cond, label):
        nonlocal ok
        if not cond:
            ok = False
            print("FAIL %s" % label)

    check(parse_budget("5000,200Mi") == (5000, 200 * 1024 * 1024), "200Mi")
    check(parse_budget("10,1GiB") == (10, 1024**3), "1GiB")
    check(parse_budget("3,1024") == (3, 1024), "plain bytes")
    check(parse_budget("5000,200") == (5000, 200), "bare number")
    check(parse_budget("x,200Mi") is None, "bad reqs")
    check(parse_budget("5000,") is None, "empty bytes")
    check(parse_budget("5000") is None, "no comma")
    check(parse_budget(",200Mi") is None, "empty reqs")

    b = TokenBucket(3, 100)
    check(b.allow(40) and b.allow(40) and not b.allow(40), "bytes cap blocks")
    check(b.bytes == 80 and b.reqs == 2, "counters on allowed reqs")
    b2 = TokenBucket(2, 10**9)
    check(b2.allow(1) and b2.allow(1) and not b2.allow(1), "reqs cap blocks")
    check(TokenBucket(1, 0).allow(0) is False, "zero-byte budget blocks all")

    buckets = {}
    check(mint(buckets, "r1", "5,1Mi"), "mint ok")
    check(not mint(buckets, "r1", "5,1Mi"), "double mint refused")
    check(not mint(buckets, "r2", "junk"), "bad budget refused")

    check(route_run({}, "env-id", "") == None or True, "route never throws")
    buckets2 = {"env-id": 1, "hdr-id": 2}
    check(route_run(buckets2, "env-id", "") == 1, "env routes")
    check(route_run(buckets2, "env-id", "hdr-id") == 2, "header wins")
    check(route_run(buckets2, "env-id", "unknown") is None,
          "unknown header rejected")
    check(route_run(buckets2, "", "") is None, "no id rejected")

    # request() wiring against a stand-in flow object (no mitm needed)
    flow = _FakeFlow({"TS_RUN_ID": "r1"}, b"hello")
    os.environ[RUN_ID_ENV] = "r1"
    os.environ[BUDGET_ENV] = "2,10"
    _BUCKETS.clear()
    mint(_BUCKETS, "r1", "2,10")
    request(flow)
    check(flow.killed is False, "under budget passes")
    request(flow)
    check(flow.killed is False, "second req passes")
    request(flow)
    check(flow.killed is True, "over budget resets")
    flow2 = _FakeFlow({}, b"x")
    del os.environ[RUN_ID_ENV]
    request(flow2)
    check(flow2.killed is True, "unaccounted run reset")

    print("self-test ok" if ok else "self-test FAILED")
    return 0 if ok else 1


class _FakeFlow:
    def __init__(self, headers, body):
        from types import SimpleNamespace

        self.request = SimpleNamespace(headers=headers, raw_content=body)
        self.client_conn = SimpleNamespace(error=None)
        self.killed = False

    def kill(self):
        self.killed = True


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(_self_test())
    print("usage: mitmdump -s ts_budget_addon.py (env TS_RUN_ID, TS_BUDGET)")
    print("       python3 -I ts_budget_addon.py --self-test")
    sys.exit(2)
