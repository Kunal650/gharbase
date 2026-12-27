#!/usr/bin/env python3
"""Seeded fuzzing harness (Wave 17, Task 135) — stdlib only.

Targets the parsers an attacker controls, through the real code paths:

  json_body       POST /api/v1/setup on a real loopback app (mutated
                  JSON bodies; a 5xx / dead connection / non-JSON reply
                  is a crash, any 4xx is a clean refusal)
  csv_parser      gharbase.csv_import.parse_csv_bytes + preview/coerce
                  + storage formula jail
  upload_headers  storage filename sanitiser + UploadJail.store with
                  mutated filename/content pairs (jail-escape invariant)
  query_filters   TableAPI.list_rows filters/sort/cursor/pagination
                  (owner + hidden-column invariants for a member)
  ledger_scanner  tools.ledger strict_loads/validate + tools.chain +
                  tools.scanner.scan_text (redaction invariant)

Crash = an exception outside the target's declared expected set, a
broken invariant, a 5xx, or a case slower than --slow-ms. Expected
refusals (ValidationError, CsvImportError, LedgerError, 4xx...) are
outcomes, not findings. Deterministic: same --seed, same cases.
Bounded: --iterations per target and a hard --deadline-seconds wall;
the run stops at whichever comes first and says so.

Usage:
  python3 tools/fuzz_harness.py [--seed N] [--iterations N]
      [--deadline-seconds S] [--targets a,b] [--json-out PATH]
Exit 0 = no crashes, 1 = crashes found (repro bytes in the report,
base64, capped), 2 = harness misuse.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import random
import sys
import tempfile
import time
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

# ----------------------------------------------------------------------
# Seeded corpus: valid-ish seeds per target, mutated deterministically.
# Fake data only; no real secret/PII shapes (scanner-clean by design).
# ----------------------------------------------------------------------

_NESTED = ("[" * 20000 + "]" * 20000).encode()
_NESTED_OBJ = ('{"a":' * 10000 + "1" + "}" * 10000).encode()

SEEDS: dict[str, list[bytes]] = {
    "json_body": [
        b'{"email":"a@example.com","password":"x","setup_token":"nope"}',
        b'{"email":123,"password":null,"setup_token":["x"]}',
        b'{"a":{"b":{"c":[1,2,{"d":"\xe0\xa4\x95\xe0\xa4\xbf"}]}}}',
        b'{"n":1e999,"m":-0,"big":123456789012345678901234567890}',
        b'{"dup":1,"dup":2}',
        b'{"s":"\\ud800 lone surrogate \\u0000 end"}',
        b'{"s":"' + b"A" * 5000 + b'"}',
        _NESTED,
        _NESTED_OBJ,
        b'[1,2,3]',
        b'"just a string"',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":01}',
        b'\xef\xbb\xbf{"a":1}',
        b'{"a":1} trailing',
        b'',
        b'\xff\xfe{\x00"\x00a\x00"\x00:\x001\x00}\x00',
    ],
    "csv_parser": [
        b"name,qty,price\nkitab,2,100\nchai,1,20\n",
        "नाम,मात्रा\nकिताब,१००\n".encode(),
        b'a;b;c\n"1;2";=SUM(A1:A2);@cmd\n',
        b"a\tb\n=cmd\t+2+2\n",
        b"a|b\n-cmd|safe\n",
        b'a,b\n"unclosed,2\n3,4\n',
        b"a,b\r\n1,2\r3,4\n",
        b",,\n,,\n",
        b"a,a\n1,2\n",
        b"id,owner_id,name\n1,9,x\n",
        b"a,b\n" + b"x" * 20000 + b",2\n",
        b"a\n" + b"1\n" * 5000,
        b"\xef\xbb\xbfname,qty\nx,1\n",
        b"name\n\x00binary\n",
        b'a,b\n"line1\nline2",2\n',
        b"qty,when,flag,data\n1,00,000,31/02/2026,haan,\"{\"\"a\"\":1}\"\n",
        ("h," * 100 + "h\n").encode(),
        b"",
        b"\xff\xfe\x00\x01",
    ],
    "upload_headers": [
        b"photo.png\x00\x89PNG\r\n\x1a\nrest",
        b"../../etc/evil.png\x00\x89PNG\r\n\x1a\nx",
        b"..\\..\\evil.html\x00<script>alert(1)</script>",
        b"CON.txt\x00hello",
        b"name.csv\x00a,b\n=cmd,2\n",
        b"name.csv\x00a\tb\n=cmd\t2\n",
        b"archive.zip\x00PK\x03\x04junk",
        b"doc.pdf\x00%PDF-1.4 body %%EOF",
        b"img.jpg\x00\xff\xd8\xff\xe0data",
        b"noext\x00data",
        b".png\x00\x89PNG\r\n\x1a\n",
        b"a" * 300 + b".txt\x00hello",
        "किताब.txt\x00नमस्ते".encode(),
        b"evil.txt\r\nInjected: yes\x00hello",
        b"file.txt\x00#!/bin/sh\necho hi\n",
        b"file.svg\x00<svg onload=alert(1)>",
        b"file.txt\x00\xff\xfe binary \x00",
        b"trailing.html \x00<script>x</script>",
        b"trailing.html.\x00<script>x</script>",
    ],
    "query_filters": [
        b'[["title","contains","kitab"]]',
        b'[["qty","gt",1],["qty","in",[1,2,3]]]',
        b'[["title","search","kitab chai"]]',
        b'[["title","search_hi","\xe0\xa4\x95\xe0\xa4\xbf\xe0\xa4\xa4\xe0\xa4\xbe\xe0\xa4\xac"]]',
        b'[["secret","eq","x"]]',
        b'[["qty","eq","1 OR 1=1"]]',
        b'[["title","contains","%_\\\\"]]',
        b'[["qty","is_null",true]]',
        b'[["nope","eq",1]]',
        b'[["qty","drop",1]]',
        b'[["qty","in",[]]]',
        b'[["qty","eq",null]]',
        b'[["qty","gt",1e999]]',
        b'{"sort":"-qty","limit":2,"offset":0}',
        b'{"sort":"secret","limit":-1,"offset":999999}',
        b'{"sort":"qty; DROP TABLE notes","limit":"2"}',
        b'{"cursor":"AAAA","limit":2}',
        b'{"cursor":"' + b"A" * 5000 + b'"}',
        _NESTED,
    ],
    "ledger_scanner": [
        b'{"seq":1,"entry_id":"L-000001","event":"ASSIGNED","task":1}',
        b'{"seq":1,"seq":2}',
        b'{"seq":NaN}',
        b'{"seq":1.5,"task":"1"}',
        b'{"event":"PASS","task":999999,"category":"core"}',
        b'{"note":"scan-allow: email-address because reasons"}',
        b'plain text with a@example.com inside',
        b'key = "not-a-real-secret-value-1234567890"',
        "मोबाइल ९८७६५४३२१०".encode(),
        b'&#115;k-' + b'a' * 24,  # entity-split key shape, built at runtime
        b'a' * 5000,
        _NESTED,
        b'{"hash":"' + b"0" * 64 + b'","prev_hash":"' + b"0" * 64 + b'"}',
        b'\x00\x01\x02 binary \xff',
        b'{"a":' + b'9' * 5000 + b'}',
    ],
}

_TOKENS = [b'"', b"\\", b"\x00", b"\xff", b"{{", b"}}", b"[[", b"]]",
           b",,,", b"\r\n", b"\t", b"|", b";", b"=", b"@", b"../",
           b"NaN", b"null", b"true", b"1e999", b"-0", b"%2f",
           "क़िला".encode(), b"\xe0\xa4", b"scan-allow:", b"owner_id"]


def mutate(rng: random.Random, data: bytes) -> bytes:
    """One deterministic mutation; size stays bounded."""
    if not data:
        return rng.choice(_TOKENS)
    buf = bytearray(data)
    op = rng.randrange(8)
    pos = rng.randrange(len(buf))
    if op == 0:      # byte flip
        buf[pos] = rng.randrange(256)
    elif op == 1:    # truncate
        buf = buf[:pos]
    elif op == 2:    # insert token
        tok = rng.choice(_TOKENS)
        buf[pos:pos] = tok
    elif op == 3:    # delete slice
        end = min(len(buf), pos + rng.randrange(1, 32))
        del buf[pos:end]
    elif op == 4:    # duplicate slice
        end = min(len(buf), pos + rng.randrange(1, 64))
        buf[pos:pos] = buf[pos:end]
    elif op == 5:    # swap two bytes
        other = rng.randrange(len(buf))
        buf[pos], buf[other] = buf[other], buf[pos]
    elif op == 6:    # repeat a byte run
        buf[pos:pos] = bytes([buf[pos]]) * rng.randrange(2, 200)
    else:            # splice another seed token region
        tok = rng.choice(_TOKENS) * rng.randrange(1, 8)
        buf[pos:pos + rng.randrange(0, 16)] = tok
    return bytes(buf[:65536])


def cases_for(target: str, seed: int, iterations: int):
    """Seeds first (unmutated), then seeded mutations of seeds."""
    rng = random.Random(f"gharbase-fuzz:{seed}:{target}")
    seeds = SEEDS[target]
    for i in range(iterations):
        base = seeds[i % len(seeds)]
        if i < len(seeds):
            yield i, base
        else:
            data = base
            for _ in range(rng.randrange(1, 4)):
                data = mutate(rng, data)
            yield i, data


class Crash(Exception):
    """Invariant broken / unexpected outcome (a finding)."""


# ----------------------------------------------------------------------
# Targets. Each returns an outcome label; expected refusals raise the
# declared exception types, anything else is recorded as a crash.
# ----------------------------------------------------------------------

def _target_csv(data: bytes) -> str:
    from gharbase.csv_import import (CsvImportError, coerce_cell,
                                     parse_csv_bytes, preview_csv)
    from gharbase.storage import UploadJail
    try:
        parsed = parse_csv_bytes(data)
    except CsvImportError:
        return "refused"
    # Exercise preview/coerce on whatever parsed.
    cols = [{"name": h if h.isidentifier() else "c%d" % i,
             "type": t}
            for i, (h, t) in enumerate(
                zip(parsed["headers"],
                    ["text", "int", "real", "bool", "json"] * 20))]
    try:
        preview_csv(data, cols,
                    {c["name"]: c["name"] for c in cols})
    except CsvImportError:
        pass
    for row_no, cells in parsed["rows"][:50]:
        for cell in cells[:10]:
            for col_type in ("int", "real", "bool", "date", "json"):
                try:
                    coerce_cell(cell, col_type, "c")
                except Exception as exc:  # cell errors are data
                    if type(exc).__name__ != "_CellError":
                        raise Crash(
                            f"coerce {col_type} raised "
                            f"{type(exc).__name__}: {exc}") from exc
    text = data.decode("utf-8-sig", errors="replace")
    UploadJail._csv_has_formula(text)  # must never raise
    return "parsed"


def _target_upload(data: bytes, jail) -> str:
    from gharbase.storage import (ALLOWED_EXTENSIONS, StorageError,
                                  _sanitise_display_name)
    name_raw, _, content = data.partition(b"\x00")
    name = name_raw.decode("utf-8", errors="replace")
    try:
        display, ext = _sanitise_display_name(name)
    except StorageError:
        return "name-refused"
    if "/" in display or "\\" in display or "\x00" in display:
        raise Crash(f"sanitised name still path-like: {display!r}")
    if any(ord(c) < 32 for c in display):
        raise Crash(f"sanitised name has controls: {display!r}")
    if ext not in ALLOWED_EXTENSIONS or len(display) > 200:
        raise Crash(f"sanitised name out of contract: {display!r}")
    try:
        record = jail.store("7", name, content or b"x")
    except StorageError:
        return "store-refused"
    # Invariant: stored file lives inside the jail root.
    stored = list(Path(jail.jail_dir).rglob("*"))
    outside = [p for p in stored
               if jail.jail_dir not in p.resolve().parents
               and p.resolve() != Path(jail.jail_dir).resolve()]
    if outside:
        raise Crash(f"file escaped jail: {outside}")
    jail.delete("7", record.id)
    return "stored"


def _target_query(data: bytes, api, member) -> str:
    from gharbase.table_api import GharBaseError
    try:
        spec = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        # Structured fallback: derive a filter spec from the mutated
        # bytes so list_rows itself is exercised, not just json.loads.
        cols = ["title", "qty", "secret", "nope", "id", "owner_id"]
        ops = ["eq", "ne", "gt", "gte", "lt", "lte", "contains",
               "search", "search_hi", "in", "is_null", "drop"]
        text = data.decode("utf-8", errors="replace")
        col = cols[data[0] % len(cols)] if data else "title"
        op = ops[data[1] % len(ops)] if len(data) > 1 else "eq"
        raw = text[2:40] if len(data) > 2 else "x"
        if op == "is_null":
            value = bool(data[2] % 2) if len(data) > 2 else True
        elif op == "in":
            value = [raw, 1, "kitab"] if col == "title" else [1, 2, raw]
        elif col in ("qty", "id") and op not in (
                "contains", "search", "search_hi"):
            value = (data[2] % 20) if len(data) > 2 else 1
        else:
            value = raw
        spec = [[col, op, value]]
    filters, sort, limit, offset, cursor = None, None, 50, 0, None
    if isinstance(spec, list):
        filters = spec
    elif isinstance(spec, dict):
        sort = spec.get("sort")
        limit = spec.get("limit", 50)
        offset = spec.get("offset", 0)
        cursor = spec.get("cursor")
        if isinstance(spec.get("filters"), list):
            filters = spec["filters"]
    else:
        return "spec-not-list-or-dict"
    try:
        out = api.list_rows("notes", member, filters=filters, sort=sort,
                            limit=limit, offset=offset, cursor=cursor)
    except GharBaseError:
        return "refused"
    if out["total"] > 3 or len(out["rows"]) > 3:
        raise Crash(f"member saw too much: total={out['total']}")
    for row in out["rows"]:
        if "secret" in row:
            raise Crash("hidden column leaked to member")
        if str(row.get("owner_id")) not in ("7", "None"):
            raise Crash(f"other owner row leaked: {row}")
    return "listed"


def _target_ledger_scanner(data: bytes) -> str:
    import chain as chain_mod
    import ledger as ledger_mod
    import scanner as scanner_mod
    text = data.decode("utf-8", errors="replace")
    findings = scanner_mod.scan_text(
        text, "<fuzz>", allow_exemptions=False, allow_fixtures=False)
    for f in findings:
        if len(f.redacted) > 80:
            raise Crash("scanner finding not redacted/bounded")
    for loads in (ledger_mod.strict_loads, chain_mod.strict_loads):
        try:
            entry = loads(text.strip() or "{}")
        except ValueError:
            continue
        if isinstance(entry, dict):
            try:
                ledger_mod.validate_ledger([entry])
            except ledger_mod.LedgerError:
                pass
            chain_mod.md_escape(text)
            chain_mod.md_code_escape(text)
    return "scanned"


class _HttpTarget:
    """Real app on loopback; fuzz POST /setup JSON bodies."""

    def __init__(self):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-")
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        self.app.start()

    def close(self):
        try:
            self.app.stop()
            self.app.close()
        finally:
            self.tmp.cleanup()

    def __call__(self, data: bytes) -> str:
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        try:
            conn.request("POST", "/api/v1/setup", body=data, headers={
                "Content-Type": "application/json",
                "Host": f"127.0.0.1:{self.app.port}"})
            resp = conn.getresponse()
            payload = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            raise Crash(f"connection died: {type(exc).__name__}") from exc
        finally:
            conn.close()
        if resp.status >= 500:
            raise Crash(f"HTTP {resp.status} on mutated JSON body")
        try:
            json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise Crash("non-JSON response to JSON body") from exc
        return f"http-{resp.status}"


def _build_targets(names):
    """Return {name: (callable, expected_exceptions, closer)}."""
    targets = {}
    closers = []
    if "json_body" in names:
        http_target = _HttpTarget()
        closers.append(http_target.close)
        targets["json_body"] = (http_target, ())
    if "csv_parser" in names:
        targets["csv_parser"] = (_target_csv, ())
    if "upload_headers" in names:
        from gharbase.storage import UploadJail
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-jail-")
        closers.append(tmp.cleanup)
        jail = UploadJail(Path(tmp.name) / "jail",
                          max_file_bytes=65536,
                          max_owner_bytes=4 * 1024 * 1024,
                          max_owner_files=10000)
        closers.append(jail.close)
        targets["upload_headers"] = (
            lambda data: _target_upload(data, jail), ())
    if "query_filters" in names:
        from gharbase.table_api import Actor, TableAPI
        api = TableAPI(":memory:")
        closers.append(api.close)
        admin = Actor(1, "admin")
        member = Actor(7, "member")
        api.create_table("notes", [
            {"name": "title", "type": "text", "required": True},
            {"name": "qty", "type": "int"},
            {"name": "secret", "type": "text", "hidden": True,
             "default": "hidden-value"},
        ], admin)
        api.set_permissions("notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        api.insert("notes", {"title": "kitab", "qty": 2}, member)
        api.insert("notes", {"title": "chai", "qty": 1}, member)
        api.insert("notes", {"title": "other", "qty": 9},
                   Actor(8, "member"))
        targets["query_filters"] = (
            lambda data: _target_query(data, api, member), ())
    if "ledger_scanner" in names:
        targets["ledger_scanner"] = (_target_ledger_scanner, ())
    return targets, closers


def run(seed=135, iterations=400, deadline_seconds=120.0,
        target_names=None, slow_ms=2000.0) -> dict:
    names = target_names or list(SEEDS)
    unknown = [n for n in names if n not in SEEDS]
    if unknown:
        raise ValueError(f"unknown targets: {unknown}")
    targets, closers = _build_targets(names)
    started = time.monotonic()
    report = {"seed": seed, "iterations_per_target": iterations,
              "deadline_seconds": deadline_seconds, "targets": {},
              "crashes": [], "deadline_hit": False}
    try:
        for name in names:
            fn, expected = targets[name]
            outcomes: dict[str, int] = {}
            runs = 0
            slowest = 0.0
            for i, data in cases_for(name, seed, iterations):
                if time.monotonic() - started > deadline_seconds:
                    report["deadline_hit"] = True
                    break
                t0 = time.monotonic()
                try:
                    outcome = fn(data)
                except expected:
                    outcome = "expected-refusal"
                except Crash as exc:
                    outcome = "CRASH"
                    report["crashes"].append({
                        "target": name, "case": i, "kind": "invariant",
                        "detail": str(exc)[:300],
                        "repro_b64": base64.b64encode(
                            data[:4096]).decode()})
                except BaseException as exc:  # crash = failure, by design
                    outcome = "CRASH"
                    report["crashes"].append({
                        "target": name, "case": i,
                        "kind": type(exc).__name__,
                        "detail": str(exc)[:300],
                        "traceback_tail": traceback.format_exc(
                            limit=3)[-600:],
                        "repro_b64": base64.b64encode(
                            data[:4096]).decode()})
                elapsed_ms = (time.monotonic() - t0) * 1000
                slowest = max(slowest, elapsed_ms)
                if elapsed_ms > slow_ms and outcome != "CRASH":
                    report["crashes"].append({
                        "target": name, "case": i, "kind": "slow",
                        "detail": f"{elapsed_ms:.0f}ms > {slow_ms:.0f}ms",
                        "repro_b64": base64.b64encode(
                            data[:4096]).decode()})
                    outcome = "CRASH"
                outcomes[outcome] = outcomes.get(outcome, 0) + 1
                runs += 1
            report["targets"][name] = {
                "runs": runs, "outcomes": outcomes,
                "slowest_ms": round(slowest, 1)}
            if report["deadline_hit"]:
                break
    finally:
        for close in reversed(closers):
            try:
                close()
            except Exception:
                pass
    report["elapsed_seconds"] = round(time.monotonic() - started, 2)
    report["total_runs"] = sum(t["runs"]
                               for t in report["targets"].values())
    report["crash_count"] = len(report["crashes"])
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=135)
    ap.add_argument("--iterations", type=int, default=400,
                    help="cases per target (seeds first)")
    ap.add_argument("--deadline-seconds", type=float, default=120.0)
    ap.add_argument("--slow-ms", type=float, default=2000.0)
    ap.add_argument("--targets", default="",
                    help="comma list; default all")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args(argv)
    if args.iterations < 1 or args.deadline_seconds <= 0:
        print("iterations/deadline must be positive", file=sys.stderr)
        return 2
    names = ([t.strip() for t in args.targets.split(",") if t.strip()]
             or None)
    try:
        report = run(seed=args.seed, iterations=args.iterations,
                     deadline_seconds=args.deadline_seconds,
                     target_names=names, slow_ms=args.slow_ms)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    for name, t in report["targets"].items():
        print(f"{name}: {t['runs']} runs, outcomes={t['outcomes']}, "
              f"slowest={t['slowest_ms']}ms")
    print(f"total {report['total_runs']} runs in "
          f"{report['elapsed_seconds']}s, crashes={report['crash_count']}"
          + (", DEADLINE HIT" if report["deadline_hit"] else ""))
    for crash in report["crashes"][:20]:
        print(f"CRASH {crash['target']} case {crash['case']} "
              f"{crash['kind']}: {crash['detail']}")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8")
        print(f"report written to {args.json_out}")
    return 1 if report["crashes"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
