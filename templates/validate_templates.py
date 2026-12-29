#!/usr/bin/env python3
"""Validate GharBase example templates (Task 22; relations v2, Task 133).

Checks, for every template directory next to this script that contains a
schema.json:
  1. schema.json / seed.json parse; template metadata present.
  2. Table/column identifiers match Task 12 rules (regex, reserved names).
  3. Column types are TableAPI types (text|int|real|bool|datetime|json|
     reference); column objects carry ONLY Column keys, so they can be
     passed straight to TableAPI.create_table(name, columns, admin).
     Reference columns name a target table earlier in the schema (or the
     same table), use on_delete restrict|set_null, and seed values point
     at seed rows that will exist (ids 1..N in insertion order).
     Highly sensitive columns (Aadhaar/PAN/diagnosis/medicine/bank/card/
     password/OTP/date-of-birth/address/blood/insurance) are absent.
  4. Permissions are safe: rules in admin|member|public; sensitive and
     internal tables are never public-read or public-write; NO table in
     these templates is public-write; a public-read catalogue must be
     admin-write with owner_only=False (deliberate opening); tables with
     personal-data columns (phone/email/address/date_of_birth/guardian)
     must be marked sensitive and must not be public-read.
  5. Seed data is labelled fake (fake_data=true + notices), covers exactly
     the schema tables, every row matches the schema (known columns only,
     required present, strict types mirroring Task 12, ISO datetimes,
     allowed_values respected, unique columns actually unique).
  6. Live integration (against gharbase.table_api in this repo): each template
     is loaded into a fresh in-memory TableAPI in schema order (master
     tables before the rows that reference them), seed rows inserted as
     admin, counts verified; anonymous actors are refused on every
     non-public table and can read the public catalogue; a member sees
     zero of the admin-seeded rows on owner-only member tables; every
     reference resolves, a bogus reference is refused, and a referenced
     master row cannot be deleted (restrict).
  7. Self-test: tampered copies (public-write on a sensitive table, bad
     seed column, bogus reference target, dangling seed reference,
     forbidden sensitive column) MUST be rejected.

Stdlib only. Exit code 0 = all templates valid, 1 = errors found.
Run:  python3 validate_templates.py
"""

import copy
import json
import math
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent

IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
COLUMN_TYPES = {"text", "int", "real", "bool", "datetime", "json", "reference"}
RULES = {"admin", "member", "public"}
SENSITIVITIES = {"public-catalogue", "internal", "sensitive"}
SYSTEM_COLUMNS = {"id", "owner_id", "created_at", "updated_at"}
COLUMN_KEYS = {"name", "type", "required", "unique", "writable", "hidden",
               "default", "indexed", "searchable", "references", "on_delete"}
ON_DELETE_RULES = {"restrict", "set_null"}
# Columns that must never appear in a starter template, however the table
# is permissioned. Operational contact (phone/email in a sensitive,
# admin/owner-only table) is allowed; identity/health/financial secrets
# and exact home address / date of birth are not starter-template data.
FORBIDDEN_COLUMN_PARTS = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis",
                          "disease", "medicine", "bank", "card_number",
                          "password", "otp", "date_of_birth", "address",
                          "blood", "insurance")
PERSONAL_HINTS = ("phone", "email", "address", "date_of_birth", "guardian")
MAX_TEXT_LEN = 10_000


def _encodable(text) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _json_seed_ok(value) -> bool:
    """Bounded strict-JSON walk (fuzz round 30).

    json.dumps alone accepted NaN/infinity and lone surrogates
    (the server refuses both at write time) and expanded a
    shared-reference DAG exponentially. Walk with a visit
    budget charging string bytes; over-budget is not ok."""
    budget = [10000]
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        budget[0] -= 1
        if budget[0] < 0 or depth > 32:
            return False
        if item is None or isinstance(item, bool):
            continue
        if isinstance(item, int):
            if not -(2 ** 63) <= item <= 2 ** 63 - 1:
                return False
            continue
        if isinstance(item, float):
            if not math.isfinite(item):
                return False
            continue
        if isinstance(item, str):
            budget[0] -= len(item) // 64
            if len(item) > MAX_TEXT_LEN or not _encodable(item) \
                    or "\x00" in item:
                return False
            continue
        if isinstance(item, (list, tuple)):
            stack.extend((child, depth + 1) for child in item)
            continue
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > 512 \
                        or not _encodable(key):
                    return False
                budget[0] -= len(key) // 64
                stack.append((child, depth + 1))
            continue
        return False
    return True


def type_ok(col_type, value):
    """Strict type check mirroring Task 12 _coerce (bool is not int)."""
    if col_type == "text":
        # Fuzz round 30: lone surrogates / NUL mirror the server.
        return isinstance(value, str) and len(value) <= MAX_TEXT_LEN \
            and _encodable(value) and "\x00" not in value
    if col_type == "reference":
        return isinstance(value, int) and not isinstance(value, bool) \
            and 1 <= value <= 2 ** 63 - 1
    if col_type == "int":
        return isinstance(value, int) and not isinstance(value, bool) \
            and -(2 ** 63) <= value <= 2 ** 63 - 1
    if col_type == "real":
        # Fuzz round 6: math.isfinite(10**400) OverflowErrors.
        if not isinstance(value, (int, float)) \
                or isinstance(value, bool):
            return False
        try:
            return math.isfinite(value)
        except OverflowError:
            return False
    if col_type == "bool":
        return isinstance(value, bool)
    if col_type == "datetime":
        if not isinstance(value, str) or len(value) > 64 \
                or not _encodable(value):
            return False
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return False
        return True
    if col_type == "json":
        return _json_seed_ok(value)
    return False

def validate_template(tpl_dir):
    """Return (errors, stats) for one template directory."""
    errors = []
    stats = {"tables": 0, "seed_rows": 0}
    # Fuzz round 30: an absurd directory shape crashed raw
    # (AttributeError/OSError) or echoed an unencodable name;
    # it is a validation error with bounded, encodable text.
    if not isinstance(tpl_dir, Path) or not tpl_dir.name \
            or len(str(tpl_dir)) > 4096 \
            or any(len(part) > 255 for part in tpl_dir.parts) \
            or not _encodable(str(tpl_dir)):
        return ["template: directory path sahi nahi hai"], stats
    name = tpl_dir.name

    def err(msg):
        text = f"{name}: {msg}"
        errors.append(
            text.encode("utf-8", "replace").decode("utf-8")[:1000])

    schema_path, seed_path = tpl_dir / "schema.json", tpl_dir / "seed.json"
    for p in (schema_path, seed_path, tpl_dir / "GUIDE-hi.md"):
        if not p.is_file():
            err(f"missing file {p.name}")
    if errors:
        return errors, stats
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        seed = json.loads(seed_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError,
            RecursionError, ValueError) as exc:
        # Fuzz round 6: invalid UTF-8 / huge-int JSON crashed raw.
        detail = str(exc).encode(
            "utf-8", "replace").decode("utf-8")[:500]
        return [f"{name}: JSON does not parse: {detail}"], stats
    if not isinstance(schema, dict) or not isinstance(seed, dict):
        return [f"{name}: schema and seed must be JSON objects"], stats

    if schema.get("template") != name:
        err(f"schema template {schema.get('template')!r} != directory {name!r}")
    if not isinstance(schema.get("version"), int) \
            or isinstance(schema.get("version"), bool):
        err("schema version must be an int")
    for field in ("title_hi", "title_en", "description_hi"):
        if not schema.get(field):
            err(f"schema missing {field}")

    tables = schema.get("tables")
    if not isinstance(tables, list) or not tables:
        err("schema tables must be a non-empty list")
        return errors, stats

    seen_tables = set()
    table_order = []
    for table in tables:
        if not isinstance(table, dict):
            err("table entry must be an object")
            continue
        tname = table.get("name")
        stats["tables"] += 1
        if not isinstance(tname, str) or not IDENTIFIER_RE.match(tname):
            err(f"bad table name {tname!r}")
            continue
        if tname.startswith(("gb_", "sqlite_")):
            err(f"table {tname}: reserved prefix")
        if tname in seen_tables:
            err(f"duplicate table {tname}")
        seen_tables.add(tname)
        table_order.append(tname)
        if not table.get("label_hi") or not table.get("permission_reason_hi"):
            err(f"table {tname}: label_hi and permission_reason_hi required")

        sensitivity = table.get("sensitivity")
        if sensitivity not in SENSITIVITIES:
            err(f"table {tname}: sensitivity {sensitivity!r} not in "
                f"{sorted(SENSITIVITIES)}")

        perms = table.get("permissions") or {}
        if not isinstance(perms, dict):
            err(f"table {tname}: permissions must be an object")
            perms = {}
        read_rule = perms.get("read_rule")
        write_rule = perms.get("write_rule")
        owner_only = perms.get("owner_only")
        if read_rule not in RULES or write_rule not in RULES:
            err(f"table {tname}: read/write rule must be one of {sorted(RULES)}")
        if not isinstance(owner_only, bool):
            err(f"table {tname}: owner_only must be a bool")

        # --- permission safety (the heart of this checker) ---
        if write_rule == "public":
            err(f"table {tname}: public-write is forbidden in templates")
        if sensitivity in ("sensitive", "internal"):
            if read_rule == "public":
                err(f"table {tname}: {sensitivity} table must not be public-read")
            if write_rule == "public":
                err(f"table {tname}: {sensitivity} table must not be public-write")
        if read_rule == "public":
            if sensitivity != "public-catalogue":
                err(f"table {tname}: public-read requires sensitivity "
                    f"public-catalogue")
            if write_rule != "admin":
                err(f"table {tname}: public-read catalogue must be admin-write")
            if owner_only is not False:
                err(f"table {tname}: public catalogue needs owner_only=false "
                    f"(anonymous is refused while owner_only is on)")

        columns = table.get("columns")
        if not isinstance(columns, list) or not columns:
            err(f"table {tname}: columns must be a non-empty list")
            continue
        seen_cols = set()
        for col in columns:
            if not isinstance(col, dict):
                err(f"table {tname}: column entry must be an object")
                continue
            cname = col.get("name")
            extra = set(col) - COLUMN_KEYS
            if extra:
                err(f"table {tname} column {cname!r}: non-Column keys "
                    f"{sorted(extra)} (columns must load as-is)")
            if not isinstance(cname, str) or not IDENTIFIER_RE.match(cname):
                err(f"table {tname}: bad column name {cname!r}")
                continue
            if cname in SYSTEM_COLUMNS or cname.startswith(("gb_", "sqlite_")):
                err(f"table {tname}: column {cname} is reserved")
            if cname in seen_cols:
                err(f"table {tname}: duplicate column {cname}")
            seen_cols.add(cname)
            if col.get("type") not in COLUMN_TYPES:
                err(f"table {tname} column {cname}: type {col.get('type')!r} "
                    f"not in {sorted(COLUMN_TYPES)}")
            for flag in ("required", "unique", "writable", "hidden"):
                if flag in col and not isinstance(col[flag], bool):
                    err(f"table {tname} column {cname}: {flag} must be bool")
            if col.get("default") is not None and col.get("type") in COLUMN_TYPES:
                if not type_ok(col["type"], col["default"]):
                    err(f"table {tname} column {cname}: default does not match type")
            if any(part in cname for part in FORBIDDEN_COLUMN_PARTS):
                err(f"table {tname}: forbidden sensitive column {cname} "
                    f"must be absent from starter templates")
            for flag in ("indexed", "searchable"):
                if flag in col and not isinstance(col[flag], bool):
                    err(f"table {tname} column {cname}: {flag} must be bool")
            if col.get("type") == "reference":
                target = col.get("references")
                if target not in seen_tables:
                    err(f"table {tname} column {cname}: reference target "
                        f"{target!r} must be this table or an earlier table "
                        f"in the schema (master before child)")
                if col.get("on_delete", "restrict") not in ON_DELETE_RULES:
                    err(f"table {tname} column {cname}: on_delete must be "
                        f"one of {sorted(ON_DELETE_RULES)}")
                if col.get("on_delete") == "set_null" and col.get("required"):
                    err(f"table {tname} column {cname}: set_null needs a "
                        f"non-required column")
                if col.get("searchable"):
                    err(f"table {tname} column {cname}: reference columns "
                        f"cannot be searchable")
            elif "references" in col or "on_delete" in col:
                err(f"table {tname} column {cname}: references/on_delete "
                    f"are only for reference columns")
            if any(hint in cname for hint in PERSONAL_HINTS):
                if sensitivity != "sensitive":
                    err(f"table {tname}: personal column {cname} requires "
                        f"sensitivity=sensitive")
                if read_rule == "public":
                    err(f"table {tname}: personal column {cname} in a "
                        f"public-read table")
        labels_hi = table.get("labels_hi") or {}
        if not isinstance(labels_hi, dict):
            err(f"table {tname}: labels_hi must be an object")
            labels_hi = {}
        for cname in labels_hi:
            if cname not in seen_cols:
                err(f"table {tname}: labels_hi for unknown column {cname}")
        allowed_map = table.get("allowed_values") or {}
        if not isinstance(allowed_map, dict):
            err(f"table {tname}: allowed_values must be an object")
            allowed_map = {}
        for cname, values in allowed_map.items():
            if cname not in seen_cols:
                err(f"table {tname}: allowed_values for unknown column {cname}")
            if not isinstance(values, list) or not values:
                err(f"table {tname}: allowed_values[{cname}] must be non-empty list")

    # --- seed data ---
    if seed.get("fake_data") is not True:
        err("seed fake_data must be true (demo data must be labelled fake)")
    if not seed.get("notice_hi") or not seed.get("notice_en"):
        err("seed needs notice_hi and notice_en labelling it fake")
    rows_by_table = seed.get("rows")
    if not isinstance(rows_by_table, dict):
        err("seed rows must be an object keyed by table name")
        return errors, stats
    if set(rows_by_table) != seen_tables:
        err(f"seed tables {sorted(rows_by_table)} != schema tables "
            f"{sorted(seen_tables)}")

    for table in tables:
        if not isinstance(table, dict) \
                or not isinstance(table.get("name"), str) \
                or not isinstance(table.get("columns"), list):
            continue
        tname = table["name"]
        colmap = {c["name"]: c for c in table["columns"]
                  if isinstance(c, dict)
                  and isinstance(c.get("name"), str)}
        allowed = table.get("allowed_values") or {}
        if not isinstance(allowed, dict):
            allowed = {}
        rows = rows_by_table.get(tname) or []
        if not isinstance(rows, list):
            err(f"table {tname}: seed rows must be a list")
            continue
        if not rows:
            err(f"table {tname}: seed has no rows")
        stats["seed_rows"] += len(rows)
        unique_seen = {c["name"]: set() for c in table["columns"]
                       if isinstance(c, dict) and c.get("unique")
                       and isinstance(c.get("name"), str)}
        for i, row in enumerate(rows):
            where = f"table {tname} seed row {i}"
            if not isinstance(row, dict):
                err(f"{where}: not an object")
                continue
            for key in row:
                if key not in colmap:
                    err(f"{where}: unknown column {key!r}")
                elif colmap[key].get("hidden") or \
                        colmap[key].get("writable") is False:
                    err(f"{where}: column {key} is not writable, seed cannot set it")
            for cname, col in colmap.items():
                if cname not in row or row[cname] is None:
                    if col.get("required") and col.get("default") is None:
                        err(f"{where}: required column {cname} missing")
                    continue
                value = row[cname]
                if not type_ok(col["type"], value):
                    err(f"{where}: column {cname} value {value!r} is not "
                        f"{col['type']}")
                if col["type"] == "reference" and type_ok("reference", value):
                    target_rows = rows_by_table.get(col.get("references")) or []
                    if value > len(target_rows):
                        err(f"{where}: column {cname} references "
                            f"{col.get('references')} seed row {value}, "
                            f"but only {len(target_rows)} seed rows exist")
                if cname in allowed and value not in allowed[cname]:
                    err(f"{where}: column {cname} value {value!r} not in "
                        f"allowed_values {allowed[cname]}")
                if cname in unique_seen:
                    try:
                        marker = json.dumps(value, sort_keys=True)
                    except (TypeError, ValueError):
                        marker = repr(value)[:200]
                    if marker in unique_seen[cname]:
                        err(f"{where}: duplicate unique value {value!r} "
                            f"for {cname}")
                    unique_seen[cname].add(marker)
    return errors, stats


def live_check(tpl_dir):
    """Load the template into Task 12 TableAPI and probe permissions."""
    errors = []
    name = tpl_dir.name
    sys.path.insert(0, str(REPO_ROOT))
    try:
        from gharbase.table_api import (Actor, ConflictError, PermissionDenied,
                                   TableAPI, ValidationError)
    except ImportError as exc:  # templates copied away from the repo
        return [f"{name}: live check skipped (table_api not importable: {exc})"], True
    finally:
        sys.path.pop(0)

    try:
        schema = json.loads(
            (tpl_dir / "schema.json").read_text(encoding="utf-8"))
        seed = json.loads(
            (tpl_dir / "seed.json").read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError, OSError) as exc:
        return [f"{name}: live check JSON does not parse: {exc}"], False
    if not isinstance(schema, dict) or not isinstance(seed, dict) \
            or not isinstance(schema.get("tables"), list) \
            or not isinstance(seed.get("rows"), dict):
        return [f"{name}: live check schema/seed shape invalid"], False
    admin = Actor("template-admin", "admin")
    member = Actor("template-member", "member")
    anon = Actor()
    api = TableAPI(":memory:")
    try:
        for table in schema["tables"]:
            api.create_table(table["name"], table["columns"], admin)
            p = table["permissions"]
            api.set_permissions(table["name"], admin, read_rule=p["read_rule"],
                                write_rule=p["write_rule"],
                                owner_only=p["owner_only"])
            for row in seed["rows"][table["name"]]:
                api.insert(table["name"], row, admin)
        for table in schema["tables"]:
            tname, p = table["name"], table["permissions"]
            expected = len(seed["rows"][tname])
            got = api.list_rows(tname, admin, limit=100)["total"]
            if got != expected:
                errors.append(f"{name}: live {tname} admin sees {got} rows, "
                              f"seed has {expected}")
            if p["read_rule"] == "public":
                got = api.list_rows(tname, anon, limit=100)["total"]
                if got != expected:
                    errors.append(f"{name}: live {tname} anonymous sees {got} "
                                  f"catalogue rows, expected {expected}")
            else:
                try:
                    api.list_rows(tname, anon, limit=100)
                    errors.append(f"{name}: live {tname} anonymous was NOT "
                                  f"refused on a non-public table")
                except PermissionDenied:
                    pass
            if p["read_rule"] == "member" and p["owner_only"]:
                got = api.list_rows(tname, member, limit=100)["total"]
                if got != 0:
                    errors.append(f"{name}: live {tname} member sees {got} "
                                  f"admin-owned rows; owner_only must hide them")
        # --- relation probes (Task 133) ---
        for table in schema["tables"]:
            for col in table["columns"]:
                if col["type"] != "reference":
                    continue
                target = col["references"]
                opts = api.reference_options(table["name"], col["name"], admin)
                if len(opts["options"]) != len(seed["rows"][target]):
                    errors.append(
                        f"{name}: live {table['name']}.{col['name']} picker "
                        f"shows {len(opts['options'])} options, target seed "
                        f"has {len(seed['rows'][target])}")
                # A bogus reference must be refused, never stored.
                bogus = dict(seed["rows"][table["name"]][0])
                bogus[col["name"]] = 999999
                # Avoid unique-column collisions masking the refusal.
                for other in table["columns"]:
                    if other.get("unique") and other["name"] in bogus and \
                            isinstance(bogus[other["name"]], str):
                        bogus[other["name"]] += "-BOGUS-PROBE"
                try:
                    api.insert(table["name"], bogus, admin)
                    errors.append(
                        f"{name}: live {table['name']}.{col['name']} bogus "
                        f"reference was NOT refused")
                except ValidationError:
                    pass
                # Restrict: a referenced master row cannot be deleted.
                if col.get("on_delete", "restrict") == "restrict":
                    referenced_id = seed["rows"][table["name"]][0][col["name"]]
                    try:
                        api.delete(target, referenced_id, admin)
                        errors.append(
                            f"{name}: live {target} row {referenced_id} was "
                            f"deleted while {table['name']}.{col['name']} "
                            f"references it (restrict must refuse)")
                    except ConflictError:
                        pass
    except Exception as exc:  # any Task 12 rejection is a template bug here
        errors.append(f"{name}: live load failed: {type(exc).__name__}: {exc}")
    finally:
        api.close()
    return errors, False


def self_test(tpl_dirs):
    """Tampered copies must be rejected; otherwise the checker is blind."""
    errors = []
    src = tpl_dirs[0]
    schema = json.loads((src / "schema.json").read_text(encoding="utf-8"))
    seed = json.loads((src / "seed.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / src.name
        bad.mkdir()
        (bad / "GUIDE-hi.md").write_text("x", encoding="utf-8")
        tampered = copy.deepcopy(schema)
        sensitive = next(t for t in tampered["tables"]
                         if t["sensitivity"] == "sensitive")
        sensitive["permissions"]["write_rule"] = "public"
        sensitive["permissions"]["read_rule"] = "public"
        (bad / "schema.json").write_text(json.dumps(tampered), encoding="utf-8")
        bad_seed = copy.deepcopy(seed)
        first_table = tampered["tables"][0]["name"]
        bad_seed["rows"][first_table][0]["__bogus_column__"] = 1
        (bad / "seed.json").write_text(json.dumps(bad_seed), encoding="utf-8")
        found, _ = validate_template(bad)
        if not any("public" in e for e in found):
            errors.append("self-test: public-write/read on sensitive table "
                          "was NOT caught")
        if not any("__bogus_column__" in e for e in found):
            errors.append("self-test: unknown seed column was NOT caught")
        # Relation + sensitive-column tampering, on a template that has a
        # reference column (all v2 templates do; find one to be safe).
        rel_src = next(
            (d for d in tpl_dirs
             if any(c["type"] == "reference"
                    for t in json.loads((d / "schema.json").read_text(
                        encoding="utf-8"))["tables"]
                    for c in t["columns"])), None)
        if rel_src is None:
            errors.append("self-test: no template has a reference column")
            return errors
        rel_schema = json.loads(
            (rel_src / "schema.json").read_text(encoding="utf-8"))
        rel_seed = json.loads(
            (rel_src / "seed.json").read_text(encoding="utf-8"))
        bad2 = Path(tmp) / rel_src.name
        bad2.mkdir(exist_ok=True)
        (bad2 / "GUIDE-hi.md").write_text("x", encoding="utf-8")
        tampered2 = copy.deepcopy(rel_schema)
        child = next(t for t in tampered2["tables"]
                     if any(c["type"] == "reference" for c in t["columns"]))
        ref_col = next(c for c in child["columns"]
                       if c["type"] == "reference")
        ref_col["references"] = "no_such_table"
        child["columns"].append(
            {"name": "aadhaar_no", "type": "text"})
        (bad2 / "schema.json").write_text(
            json.dumps(tampered2), encoding="utf-8")
        bad_seed2 = copy.deepcopy(rel_seed)
        bad_seed2["rows"][child["name"]][0][ref_col["name"]] = 999999
        (bad2 / "seed.json").write_text(json.dumps(bad_seed2), encoding="utf-8")
        found2, _ = validate_template(bad2)
        if not any("reference target" in e for e in found2):
            errors.append("self-test: bogus reference target was NOT caught")
        if not any("seed row 999999" in e for e in found2):
            errors.append("self-test: dangling seed reference was NOT caught")
        if not any("forbidden sensitive column" in e for e in found2):
            errors.append("self-test: forbidden sensitive column was NOT caught")
    return errors


def main():
    tpl_dirs = sorted(d for d in HERE.iterdir()
                      if d.is_dir() and (d / "schema.json").is_file())
    if not tpl_dirs:
        print("FAIL: no templates found next to this script")
        return 1
    all_errors = []
    for tpl_dir in tpl_dirs:
        errors, stats = validate_template(tpl_dir)
        # Fuzz round 6: live-loading a template that already failed
        # validation crashed on the same malformed shape.
        live_errors, skipped = ([], True) if errors \
            else live_check(tpl_dir)
        errors += [] if skipped else live_errors
        status = "PASS" if not errors else "FAIL"
        print(f"{status} {tpl_dir.name}: {stats['tables']} tables, "
              f"{stats['seed_rows']} seed rows"
              f"{' (live check skipped)' if skipped else ' (live TableAPI check)'}")
        for e in errors:
            print(f"  - {e}")
        all_errors += errors
    st_errors = self_test(tpl_dirs)
    print(f"{'PASS' if not st_errors else 'FAIL'} self-test: tampered "
          f"template is rejected")
    for e in st_errors:
        print(f"  - {e}")
    all_errors += st_errors
    print(f"\n{'ALL VALID' if not all_errors else 'INVALID'}: "
          f"{len(tpl_dirs)} templates, {len(all_errors)} error(s)")
    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(main())
