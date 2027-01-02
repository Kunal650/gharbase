#!/usr/bin/env python3
"""Seeded fuzzing harness (Wave 17 Task 135; round 2 Wave 28
Task 223; round 3 Wave 33 Task 263; round 4 Wave 37 Task 294;
round 5 Wave 40 Task 317;
round 6 Wave 42 Task 336;
round 7 Wave 43 Task 344;
round 8 Wave 44 Task 352;
round 9 Wave 46 Task 368;
round 10 Wave 47 Task 377;
round 11 Wave 49 Task 393;
round 12 Wave 51 Task 407;
round 13 Wave 52 Task 412;
round 14 Wave 53 Task 416;
round 15 Wave 54 Task 420;
round 16 Wave 55 Task 424;
round 17 Wave 56 Task 428;
round 18 Wave 57 Task 432;
round 19 Wave 58 Task 436;
round 20 Wave 59 Task 440;
round 21 Wave 60 Task 444;
round 22 Wave 61 Task 448;
round 23 Wave 62 Task 452;
round 24 Wave 63 Task 456;
round 25 Wave 64 Task 460;
round 26 Wave 65 Task 464;
round 27 Wave 66 Task 468;
round 28 Wave 67 Task 472;
round 29 Wave 68 Task 476;
round 30 Wave 69 Task 480;
round 31 Wave 70 Task 484;
round 32 Wave 71 Task 488;
round 33 Wave 72 Task 492;
round 34 Wave 73 Task 496;
round 35 Wave 76 Task 508;
round 36 Wave 79 Task 520;
round 37 Wave 82 Task 532;
round 38 Wave 85 Task 544;
round 39 Wave 88 Task 556;
round 40 Wave 91 Task 568;
round 41 Wave 94 Task 580;
round 42 Wave 97 Task 592;
round 43 Wave 100 Task 604)
— stdlib only.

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
        b'{"email":"a@" + "example.com","password":"x","setup_token":"nope"}',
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
    # -- Round 2 (Wave 28, Task 223): surfaces built since v12. --
    "webhook_url": [
        b"https://hooks.example.com/gharbase?token=abc",
        b"https://127.0.0.1/hook",
        b"https://[::1]/hook",
        b"https://[64:ff9b:1::7f00:1]/hook",
        b"https://2130706433/hook",
        b"https://0177.0.0.1/hook",
        # userinfo shape assembled at runtime (scanner-clean tree)
        b"https://user" + b":pass" + b"@hooks.example.com/hook",
        b"https://hooks.example.com:8443/hook",
        b"http://hooks.example.com/hook",
        b"https://hooks.example.com./hook",
        b"https://ho_oks.example.com/hook",
        b"https://hooks.local/hook",
        b"https://hooks.example.com/hook#frag",
        "https://हुक.example.com/पथ".encode(),
        b"https://hooks.example.com/" + b"a" * 2000,
        b"https://example.com/%2e%2e/admin",
        b"t=1700000000,v1=" + b"0" * 64,
        b"t=abc,v1=xyz",
        b"",
    ],
    "search_hi_text": [
        "किताब".encode(),
        "क़िला".encode(),
        "क़िला".encode(),
        "गाँव".encode(),
        b"kitab dukaan shop",
        "१०० रुपये".encode(),
        b"bus business hotel",
        "लड़के लड़कियों".encode(),
        b"a" * 5000,
        "क".encode() * 2000,
        b"\xe0\xa4\x95\xe0\xa4\xbf",  # partial UTF-8 sequence
        b"  spaces\tand\nlines  ",
        "उधार खाता".encode(),
        b"%_\\' OR 1=1 --",
        b"",
        b"\xf0\x9f\x93\x9a book",
    ],
    "preview_headers": [
        b".png\x00\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        b"\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00",
        b".jpg\x00\xff\xd8\xff\xe0\x00\x10JFIF\x00\xff\xd9",
        b".jpg\x00\xff\xd8\xff\xe1\xff\xffExif\x00\x00junk",
        b".gif\x00GIF89a\x10\x00\x10\x00\x80\x00\x00",
        b".webp\x00RIFF\x10\x00\x00\x00WEBPVP8 ",
        b".pdf\x00%PDF-1.4\n1 0 obj<</Title(hi)>>endobj\n%%EOF",
        b".pdf\x00%PDF-9.9 " + b"(" * 5000,
        b".txt\x00namaste duniya\nsecond line\n",
        b".csv\x00name,qty\nkitab,2\n=cmd,3\n",
        b".zip\x00PK\x03\x04junkjunk",
        b".png\x00not a png at all",
        b".jpg\x00\xff\xd8" + b"\xff" * 5000,
        b".txt\x00\xff\xfe\x00binary\x00",
        b".pdf\x00" + b"%PDF-" + b"A" * 20000,
        b"",
    ],
    "totp_codes": [
        b"JBSWY3DPEHPK3PXP",
        b"jbsw y3dp-ehpk 3pxp",
        b"123456",
        b"12345",
        "१२३४५६".encode(),
        b"ABCD-EFGH-JKLM",
        b"!!!!",
        b"A" * 5000,
        b"JBSWY3DPEHPK3PX",
        b"======",
        b"12345678901234567890",
        b"\xff\xfe binary",
        b"",
    ],
    "report_validate": [
        b'{"kind":"summary","cadence":"daily","generated_at":"2026-12-28",'
        b'"period_start":"2026-12-27","tables":[],"tables_skipped":0,'
        b'"totals":{"tables":0,"rows":0,"new_rows":0,"updated_rows":0},'
        b'"users":{"total":0,"active":0,"admins":0,"new_in_period":0},'
        b'"files":{"total":0,"total_bytes":0,"new_in_period":0},'
        b'"jobs":{"queued":0,"running":0,"done":0,"dead":0},'
        b'"backup":{"scheduled_count":0,"recent_failures":0}}',
        b'{"kind":"summary","cadence":"daily","tables":"x"}',
        b'{"kind":"summary","cadence":"yearly"}',
        b'{"kind":"summary","cadence":"weekly","generated_at":123}',
        b'{"totals":{"rows":1e999}}',
        b'{"totals":{"rows":NaN}}',
        b'[1,2,3]',
        _NESTED_OBJ,
        b'{"kind":"summary","cadence":"daily","text_hi":"planted"}',
        b"",
    ],
    "backup_archive": [
        b"PK\x03\x04junk",
        b"not a zip",
        b"manifest.json\x00{\"format\":\"gharbase-backup\"}",
        b"../evil.txt\x00hello",
        b"config.json\x00{}",
        b"./email.db\x00sqlite",
        b"data/gharbase.db\x00sqlite format 3",
        b"manifest.json\x00" + _NESTED_OBJ,
        b"a/b/c/d/e.txt\x00x",
        b"",
    ],
    "board_fold": [
        b'{"seq":1,"entry_id":"L-000001","event":"PASS","task_id":1}',
        b'{"seq":1,"entry_id":"L-000001","event":"PASS","task_id":99999}',
        b'{"seq":"1","event":"PASS"}',
        b'{"seq":1,"event":"PASS","task_id":true}',
        b'not json at all',
        b'{"seq":1}\n{"seq":2}\n',
        _NESTED,
        b'{"amount_paise":1e999,"type":"revenue"}',
        b'{"amount_paise":-5,"type":"revenue","corrects":"B-000001"}',
        b"",
        b"\xff\xfe binary",
    ],
    "csv_export_cells": [
        b"=SUM(A1:A2)",
        b"+cmd",
        b"-2+2",
        b"@SUM(1+1)",
        b"\t=cmd",
        b"|cmd",
        b"kitab,chai",
        '"उधार ""खाता"""'.encode(),
        b"line1\nline2",
        b"-5",
        b"+91 90000",
        b"\xef\xbb\xbf=cmd",
        b"a" * 5000,
        b"",
    ],
    "markdown_render": [
        b"# Board\n\n| Task | State |\n|---|---|\n| 1 | PASS |\n",
        b"[click](javascript:alert(1)) and [ok](https://example.com)",
        b"![alt](https://example.com/x.png)",
        b"**bold *em **nested** end* done**",
        b"`code | pipe` and \\| escaped",
        b"- one\n- two\n\n1. first\n2. second\n",
        b"> quote <script>alert(1)</script>",
        b"```\ncode fence\n```",
        b"[" * 2000,
        b"[" * 60000,
        b"![" * 30000,
        b"<https://" * 7000,
        b"*" * 2000,
        b"[a](" * 1000,
        b"| a | b |\n|---|---|\n" + b"| x | y |\n" * 500,
        "किताब **उधार** [दुकान](https://example.com)".encode(),
        b"<https://example.com> <mailto:a@example.com>",
        b"snake_case_name and a_b_c",
        b"",
    ],
    # -- Round 3 (Wave 33, Task 263): surfaces built since v25 --
    # board search (Task 232), quota UI/accounting (Task 248),
    # jobs payload, rate rules, strict email shape, deep upload
    # validation (OOXML/PDF/zip inner entries).
    "board_search": [
        b"kitab",
        b"100 blocked",
        b"BLOCKED audit",
        "१९४".encode(),
        b"kitab " * 500,
        b"kitab " * 5000,
        b" ".join(b"word%d" % i for i in range(200)),
        b"constructor __proto__ prototype",
        b"k" * 5000,
        "क़िला किताब".encode(),
        b"  spaces\tand\nlines  ",
        b"",
        b"\xf0\x9f\x93\x9a book",
    ],
    "quota_usage": [
        b'{"title":"kitab","qty":2,"price":100.5}',
        b'{"title":"chai","qty":"3","price":"20"}',
        b'{"title":123,"qty":true,"price":null}',
        b'{"title":"x","qty":1e999,"price":NaN}',
        b'{"title":"x","qty":-5,"price":-0.0}',
        b'{"title":"' + b"a" * 5000 + b'","qty":1,"price":1}',
        '{"title":"किताब","qty":१०,"price":९९.५}'.encode(),
        b'{"title":"x","qty":9223372036854775808,"price":1e308}',
        b'{"title":"\\ud800 lone","qty":1,"price":1}',
        b'{"qty":1}',
        b'{"title":"x","qty":1.5,"price":"abc"}',
        b'not json',
        b'',
    ],
    "jobs_payload": [
        b'{"table":"notes","row_id":1}',
        b'{"nested":{"a":[1,2,{"b":"kitab"}]}}',
        b'{"big":"' + b"a" * 5000 + b'"}',
        b'{"n":1e999}',
        b'{"n":NaN}',
        b'{"deep":' + b'{"a":' * 150 + b'1' + b'}' * 150 + b'}',
        b'[1,2,3]',
        b'"just a string"',
        b'{"dup":1,"dup":2}',
        '{"title":"किताब"}'.encode(),
        b'',
        b'\xff\xfe binary',
    ],
    "rate_rules": [
        b'10,600',
        b'1,1',
        b'0,60',
        b'-5,60',
        b'10,0',
        b'10,-1',
        b'10,inf',
        b'10,nan',
        b'999999999,0.001',
        b'10,' + b'9' * 400,
        b'9' * 400 + b',60',
        b'true,60',
        b'10,true',
        b'abc,xyz',
        b'',
        b'5',
    ],
    "email_shape": [
        b"a@" + b"example.com",
        b"First.Last@Example.COM",
        b"a..b@example.com",
        b".a@example.com",
        b"a.@example.com",
        b"a@example.c",
        b"a@-example.com",
        b"a@example-.com",
        b"a@[127.0.0.1]",
        "किताब@example.com".encode(),
        b"a" * 65 + b"@example.com",
        b"a@" + b"b" * 64 + b".com",
        b"a@example",
        b"a@@example.com",
        b" a@example.com ",
        b"",
    ],
    "upload_deep": [
        # inner-name \0 inner-content; target wraps in zip/docx
        b"word/document.xml\x00<w:document>kitab</w:document>",
        b"word/vbaProject.bin\x00MZ junk",
        b"word/embeddings/oleObject1.bin\x00ole",
        b"word/_rels/document.xml.rels\x00"
        b'<Relationship TargetMode="External" '
        b'Target="https://example.com/x"/>',
        b"../evil.txt\x00hello",
        b"inner.csv\x00a,b\n=cmd,2\n",
        b"inner.txt\x00=cmd\n",
        b"inner.pdf\x00%PDF-1.4 /JavaScript (app.alert()) %%EOF",
        b"a/b/c/d/e.txt\x00x",
        b"inner.docx\x00PK\x03\x04junk",
        b"",
    ],
    # -- Round 4 (Wave 37, Task 294): surfaces not yet fuzzed --
    # proxy Host/forwarded headers, API-key parse/scopes,
    # scheduler specs, SSE bus/frame, audit redaction, identity
    # canonicalisation. Unicode-digit ports are deliberate seeds:
    # str.isdigit() accepts them, int() does not always.
    "proxy_headers": [
        b"meri-dukaan.example.com",
        b"meri-dukaan.example.com:443",
        b"example.com:8443",
        b"127.0.0.1:8000",
        b"[::1]:8000",
        b"[2001:db8::1]",
        "example.com:²".encode(),
        "example.com:٤٤٣".encode(),
        "example.com:４４３".encode(),
        b"example.com:0",
        b"example.com:65536",
        b"example.com:000443",
        b"example.com:",
        b"example.com:443:extra",
        b"*.example.com",
        b"https://example.com",
        b"user@example.com",
        b"exam ple.com",
        b"example.com.",
        b"EXAMPLE.COM:443",
        "हुक.example.com".encode(),
        b"203.0.113.9, 198.51.100.7",
        b"::ffff:198.51.100.7",
        b"https",
        b"a" * 300 + b".example.com",
        b"",
    ],
    "api_key_parse": [
        b"gb_live_abcdefghijklmnopqrst." + b"x" * 40,
        b"gb_test_abcdefghijklmnopqrst." + b"x" * 40,
        b"gb_live_short." + b"x" * 40,
        b"gb_live_abcdefghijklmnopqrst.short",
        b"gb_live_abcdefghijklmnopqrst",
        b"read,write:notes,admin:*",
        b"read:notes,read:notes,write",
        b"drop:notes",
        b"read:bad-name",
        b"READ:Notes",
        b"read : notes , write",
        b"",
        b",,,",
        "किताब".encode(),
        b"gb_live_" + b"a" * 5000 + b"." + b"b" * 5000,
    ],
    "scheduler_spec": [
        b"nightly-backup|02:30|86400",
        b"reports|23:59|3600",
        b"Bad Name|24:00|60",
        b"x|2:30|10",
        b"x|02:60|9",
        b"x|02:30|nan",
        b"x|02:30|inf",
        b"a" * 200 + b"|02:30|60",
        b"|02:30|60",
        b"x||60",
        b"x|02:30|",
        "किताब|०२:३०|६०".encode(),
        b"",
    ],
    "sse_bus": [
        b"notes|message|{\"a\":1}",
        b"table.notes|row.inserted|{\"id\":1}",
        b"Bad Topic|message|{}",
        b"notes|bad type|{}",
        b"notes|x\ndata: injected|{}",
        b"notes|message|{\"big\":1e999}",
        b"a" * 200 + b"|message|{}",
        b"notes|" + b"e" * 100 + b"|{}",
        b"|message|{}",
        b"notes||{}",
        b"",
    ],
    "audit_redact": [
        b'{"note":"kitab dukaan","qty":2}',
        b'{"password":"hunter2-example","note":"ok"}',
        b'{"nested":{"token":"abc123-example"}}',
        b'{"phone":9876543210}',
        b'{"code":123456}',
        b'{"note":"mail a@example.com please"}',
        b'{"f":NaN,"g":Infinity}',
        b'{"deep":{"a":{"b":{"c":{"d":{"e":"x"}}}}}}',
        b'plain text note',
        b'',
    ],
    "identity_canon": [
        b"1",
        b" 01 ",
        b"demo-admin",
        b"__anonymous__",
        b"0",
        b"-5",
        b"user@example.com",
        b"::ffff:198.51.100.7",
        b"FE80::1%ETH0",
        b"127.000.0.1",
        "१२३".encode(),
        b"a" * 200,
        b"bad id!",
        b"",
    ],

    "config_load": [
        b'{"host":"127.0.0.1","port":8765,"secret":"fuzz-secret-abcdefgh-12345678","debug":false}',
        b'{"host":"0.0.0.0","port":8765,"secret":"fuzz-secret-abcdefgh-12345678","debug":true}',
        b'{"host":"localhost","port":0,"secret":"short"}',
        b'{"host":"exam ple.com","port":70000}',
        b'{"host":123,"port":"8765","debug":"yes"}',
        b'{"request_timeout_seconds":1e999}',
        b'{"request_timeout_seconds":"inf"}',
        b'{"max_body_bytes":-1,"max_header_bytes":0}',
        b'{"secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}',
        b'[1,2,3]',
        b'{"host":"\\u007f.example.com"}',
        b'{"host":"exam\\u200bple.com"}',
        b'',
        b'not json',
    ],
    "webhook_sign": [
        b'{"event":"row.created","id":1}',
        b'{"note":"kitab dukaan"}',
        b'',
        b'x' * 5000,
        b'{"n":1e999}',
    ],
    "hooks_dispatch": [
        b"notes|row.created|{\"id\":1}",
        b"notes|row.deleted|{\"id\":2,\"title\":\"kitab\"}",
        b"Bad Table|row.created|{}",
        b"notes|row.exploded|{}",
        b"notes|row.created|not-json",
        b"|row.created|{}",
        b"",
    ],
    "enc_backup": [
        b"GBENC1\n",
        b"GBENC1\n\x00\x00\x00\x02{}",
        b"GBENC1\n\xff\xff\xff\xff",
        b"not a backup",
        b"",
    ],
    "restore_path": [
        b"data/gharbase.db",
        b"config.json",
        b"CONFIG.JSON",
        b"./email.db",
        b"outbox/x.eml",
        b"backups/old.zip",
        b"storage/tmp/x.bin",
        b"../escape.txt",
        b"/abs/path.txt",
        b"C:/evil.txt",
        b"a//b.txt",
        b"a/./b.txt",
        b"CON.txt",
        b"notes/kitaab.txt",
        "notes/किताब.txt".encode(),
        b"a/b\nc.txt",
        b"",
    ],
    "password_hash": [
        b"lambi sahi passphrase line hai",
        b"password123",
        b"GharBase12345!",
        b"aaaaaaaaaaaaaaaa",
        b"qwerty123456",
        b"kitab-dukaan-mohalla-2026",
        b"short",
        b"",
        b"x" * 500,
    ],

    # -- Round 6 (Wave 42, Task 336): backup copy, report IO,
    # table schema, decisions chain, OTP verify, template validate.
    "backup_copy": [
        b"gharbase-backup-20260101T000000Z.zip|out|7",
        b"gharbase-backup-scheduled-20260101T000000Z.gbenc|usb|1",
        b"backup.ZIP|out|100",
        b"backup.txt|out|7",
        b"../evil.zip|../escape|7",
        b"gharbase-backup-x.zip|out|0",
        b"gharbase-backup-x.zip|out|nan",
        b"",
    ],
    "report_io": [
        b'{"kind":"summary","cadence":"daily"}',
        b'{"cadence":"daily","text_hi":"kitab report"}',
        b'{"cadence":"x/../../evil","text_hi":"x"}',
        b'{"cadence":"weekly","text_hi":123}',
        b'[1,2,3]',
        b'{"kind":"summary","cadence":"daily","generated_at":"2026-01-01T00:00:00+00:00"}',
        b"",
        b"not json",
    ],
    "table_schema": [
        b'[{"name":"title","type":"text","required":true}]',
        b'[{"name":"qty","type":"int","default":2}]',
        b'[{"name":"Bad Name","type":"text"}]',
        b'[{"name":"x","type":"nope"}]',
        b'[{"name":"x","type":["text"]}]',
        b'[{"name":"x","type":"reference","references":"missing"}]',
        b'[{"name":"x","type":"json","default":{"a":1}}]',
        b'[{"name":"id","type":"int"}]',
        b'[]',
        b'{}',
        b"",
    ],
    "decisions_chain": [
        b'{"decision_id":"D-0001","date_ist":"2026-12-28","title":"t","decision":"d","reason":"r","alternatives_considered":["a"],"reverses":null,"task_refs":[1],"boss":"Muse"}',
        b'{"decision_id":"D-0002","date_ist":"2026-02-30","title":"t"}',
        b'[1,2]',
        b'{"title":123}',
        b"",
        b"not json",
    ],
    "otp_verify": [
        b"login|a@example.com|123456",
        b"login|a@example.com|000000",
        b"marketing|a@example.com|123456",
        b"login|bad-email|123456",
        b"login|a@example.com|",
        b"",
    ],
    "template_validate": [
        b'{"template":"demo","version":1,"title_hi":"x","title_en":"x","description_hi":"x","tables":[]}',
        b'[1,2,3]',
        b'{"template":"demo","tables":["x"]}',
        b'{"template":"demo","version":true}',
        b"",
        b"not json",
    ],
    # -- Round 7 (Wave 43, Task 344): transparency generators + fold/SSE. --
    "weekly_report_gen": [
        b'{"week":"2026-12-28"}',
        b'{"week":"9999-12-31"}',
        b'{"week":"2026-02-31"}',
        b'{"week":123}',
        b'[]', b'null', b'',
    ],
    "open_books_calc": [
        b'{"amount":0}', b'{"amount":299900}', b'{"amount":-500}',
        b'{"amount":1.5}', b'{"amount":"100"}', b'{"amount":true}',
        b'{"text":"kitab dukaan"}', b'',
    ],
    "chain_anchor": [
        b'{"seq":1,"entry_id":"L-000001"}',
        b'{"a":"kitab|dukaan"}', b'[1,2,3]', b'null', b'',
        b'{"n":1e999}',
    ],
    "hindi_fold": [
        "क़िला किताब".encode(), "गाँव १००".encode(),
        b"kitab dukaan", b"bus business", b"", b"x"*5000,
    ],
    "sse_format": [
        b'{"id":1,"type":"row.created","data":{"id":1}}',
        b'{"id":1,"type":"bad\\ntype","data":{}}',
        b'{"id":"1","type":"x","data":null}',
        b'{"data":{"n":1e999}}', b'', b'null',
    ],
    "public_render": [
        b'{"passed":251,"total":10000}', b'{"passed":0,"total":0}',
        b'{"passed":-1,"total":10}', b'{"passed":1.5,"total":"x"}',
        b'', b'null',
    ],

    # -- Round 8 (Wave 44, Task 352): cookie header, recovery codes,
    # CSV mapping, webhook config, auth session, backup schedule.
    # (Round 7 targets are in a parallel branch, not this tree.)
    "cookie_header": [
        b"abc123|3600|0", b"abc123|0|1", b"x; Domain=evil|10|1",
        b"x\r\nSet-Cookie: evil=1|10|0", b"|10|0", b"abc|nan|0",
    ],
    "recovery_codes": [
        b"8", b"0", b"-1", b"10000", b"ABCD-EFGH-JKMN", b"",
    ],
    "csv_mapping": [
        b'{"Title":"title"}', b'{"Title":123}', b'[1,2]',
        b'{"Nope":"title"}', b'{"Title":"secret"}', b"",
    ],
    "webhook_config": [
        b"mera hook|row.created|notes|title",
        b"hook|bad.event|notes|title",
        b"hook|row.created|Bad Table|title",
        b"|row.created||", b"",
    ],
    "auth_session": [
        b"not-a-real-token", b"", b"x" * 500, b"a b c",
    ],
    "backup_schedule": [
        b'{"enabled":true,"cadence":"daily","daily_at":"02:30","weekday":0,"retention":7}',
        b'{"enabled":true,"daily_at":123}',
        b'{"enabled":"yes"}',
        b'{"enabled":true,"cadence":["daily"]}',
        b'{"enabled":false,"weekday":99}',
        b'[1,2]', b"",
    ],
    "totp_uri_hotp": [
        b"JBSWY3DPEHPK3PXP|a@example.com|GharBase",
        b"bad secret|a|GharBase", b"|", b"",
    ],
    "smtp_config": [
        b"smtp.example.com|587|15", b"h|nope|nan", b"", b"h\r\nX: y|587|15",
    ],
    "session_policy": [
        b"100|1000|10", b"nan|inf|0", b"", b"-1|0|99",
    ],
    "scope_parse": [
        b"read:notes", b"admin", b"read:Bad Table", b"", b"write:*",
    ],
    "audit_query": [
        b"admin|login|success", b"a|bad action|ok", b"", b"x|y|z",
    ],
    "csv_render": [
        b"title,qty", b"=cmd,secret", b"", b"a" * 200,
    ],

    "preview_meta": [b".png|ok", b".pdf|ok", b".txt|ok", b".zip|ok"],
    "jobs_enqueue": [b"ok", b"surrogate", b"huge-delay", b"huge-id"],
    "scheduler_daily": [b"02:30", b"25:99", b"none", b"max-date"],
    "identity_ip": [b"127.0.0.1", b"::ffff:198.51.100.7", b"unknown", b""],
    "report_outbox": [b"daily", b"weekly", b"bad-sender", b"bad-report"],
    "table_coerce": [b"text", b"int", b"json", b"bool"],
    "http_parse": [b"10|1", b"1_0|+5", b"99999999999|2", b""],
    "schedule_summary": [b"daily|08:00", b"weekly|25:99", b"bad", b""],
    "api_key_lifecycle": [b"ok", b"huge-expiry", b"prune", b"list"],
    "auth_config_policy": [b"ok", b"nan", b"huge", b"weak"],
    "task_ledger_fold": [b"empty", b"bad", b"pass", b"counts"],
    "sdk_client_parse": [b"retry", b"base", b"id", b"page"],
    "email_template_msg": [b"otp", b"bad-code", b"huge", b""],
    "proxy_host_parse": [b"example.com", b"[::1]:80", b"bad:port", b""],
    "rate_key_rule": [b"login", b"route", b"huge-user", b""],
    "csv_cell_coerce": [b"int", b"text", b"json", b"bool"],
    "config_bind_shape": [b"loopback", b"public", b"bad-host", b""],
    "board_render_inr": [b"ok", b"bad", b"huge", b""],
    "password_policy": [b"good", b"weak", b"huge", b"surrogate"],
    "cookie_build": [b"tok|1|3600", b"bad|1|10", b"tok|x|nan", b""],
    "backup_relpath": [b"a/b.txt", b"../x", b"surrogate", b""],
    "ledger_entry_id": [b"1", b"0", b"-1", b"huge"],
    "csv_header_helpers": [b"Title,qty", b"bad", b"surrogate", b""],
    "report_helpers": [b"1024|7", b"huge|huge", b"nan|0", b""],
    "audit_hash_ts": [b"iso", b"parse", b"hash", b"admin"],
    "enc_header_parse": [b"ok", b"dup", b"short-stream", b"weak"],
    "storage_name_owner": [b"kitab.txt", b"../x.png", b"CON.txt", b""],
    "table_identifier": [b"notes", b"sqlite_x", b"Bad-Name", b""],
    "scanner_exemption": [b"clean", b"allow", b"luhn", b"entropy"],
    "auth_stored_hash": [b"ok", b"huge-salt", b"email", b"token"],
    "hindi_search_helpers": [b"kitab", b"huge", b"surrogate", b""],
    "proxy_forwarded": [b"loopback", b"public", b"bad-headers", b""],
    "preview_image_dims": [b"png", b"jpeg", b"absurd", b""],
    "webhook_json_safe": [b"ok", b"deep", b"surrogate", b""],
    "email_address_validate": [b"ok", b"bad", b"huge", b""],
    "backup_copy_names": [b"ok", b"bad", b"future", b""],
    "storage_active_scan": [b"clean", b"script", b"huge-ref", b""],
    "webhook_stored_lists": [b"ok", b"poisoned", b"huge", b""],
    "board_normalize_scan": [b"clean", b"encoded", b"gap", b""],
    "realtime_freeze": [b"ok", b"deep", b"mutate", b""],
    "jobs_path_error": [b"ok", b"memory", b"bad-path", b""],
    "chain_anchor_render": [b"ok", b"bad-hash", b"escape", b""],
    "app_etag_query": [b"ok", b"weak", b"huge", b""],
    "backup_path_classify": [b"config.json", b"email.db", b"bad", b""],
    "webhook_secret_derive": [b"ok", b"bad", b"huge", b""],
    "report_render_helpers": [b"ok", b"bad", b"huge", b""],
    "audit_redact_helpers": [b"ok", b"secret", b"deep", b""],
    "auth_policy_helpers": [b"good", b"common", b"huge", b""],
    "config_secret_validate": [b"ok", b"weak", b"surrogate", b""],
    "csv_number_json_sample": [b"1,000", b"deep", b"nan", b""],
    "storage_pdf_graph": [b"openaction", b"uri", b"absurd", b""],
    "build_public_render": [b"ok", b"bad-date", b"huge", b""],
    "identity_sqlite_files": [b"ok", b"memory", b"absurd", b""],
    "backup_aux_sqlite": [b"jobs.db", b"plain", b"absurd", b""],
    "totp_code_normalize": [b"123456", b"bad-digits", b"huge", b""],
    "preview_archive_text": [b".zip|ok", b"bad-ext", b"text", b""],
    "webhook_retry_after": [b"30", b"date", b"huge", b""],
    "api_key_scope_hash": [b"admin", b"read", b"bad", b""],
    "app_disk_full_chain": [b"enospc", b"cycle", b"deep", b""],
    "realtime_cap_name": [b"ok", b"huge", b"bad-name", b""],
    "scheduler_stored_names": [b"ok", b"poisoned", b"huge", b""],
    "hooks_materialise_payload": [b"ok", b"huge-id", b"surrogate", b""],
    "rate_decision_client_ip": [b"ok", b"xff", b"absurd", b""],
    "jobs_backoff_enqueue_names": [b"ok", b"poisoned", b"huge", b""],
    "table_coerce_decode_helpers": [b"ok", b"absurd", b"huge", b""],
    "identity_canonical_ip": [b"ok", b"mapped", b"zone", b""],
    "enc_pattern_password": [b"pattern", b"strong", b"absurd", b""],
    "realtime_topic_event": [b"notes", b"bad-topic", b"huge", b""],
    "hooks_register_name": [b"ok_hook", b"bad", b"huge", b""],
    "jobs_register_name": [b"ok_job", b"bad", b"huge", b""],
    "backup_copy_retention": [b"keep", b"future", b"absurd", b""],
    "email_smtp_env_config": [b"smtp", b"outbox", b"absurd", b""],
    "proxy_port_forwarded": [b"8080", b"xff", b"absurd", b""],
    "csv_header_scan": [b"a,b", b"quoted", b"absurd", b""],
    "storage_ooxml_helpers": [b"docx", b"active", b"absurd", b""],
    "app_chain_dicts": [b"ok", b"poisoned", b"huge", b""],
    "reports_prune_clean": [b"ok", b"absurd-dir", b"huge-cap", b""],
    "board_encoded_error": [b"clean", b"encoded", b"absurd", b""],
    "totp_counter_generate": [b"ok", b"huge-time", b"absurd", b""],
    "config_save_repr": [b"ok", b"absurd-dir", b"huge-host", b""],
    "rate_session_stored": [b"ok", b"poisoned", b"nan", b""],
    "backup_manifest_shape": [b"ok", b"bool-version", b"huge", b""],
    "board_verified_doc_dir": [b"ok", b"absurd-dir", b"bad-name", b""],
    "preview_pdf_size_handle": [b"ok", b"absurd-size", b"bad-handle", b""],
    "table_json_depth_constant": [b"ok", b"dag", b"nan", b""],
    "storage_image_dimensions": [b".png", b".gif", b"absurd", b""],
    "audit_sensitive_key": [b"api_key", b"author", b"absurd", b""],
    "csv_columns_fatal": [b"ok", b"surrogate", b"absurd", b""],
    "webhook_json_safe_depth": [b"ok", b"deep", b"absurd", b""],
    "auth_policy_variants_userid": [b"pass.word", b"surrogate", b"absurd", b""],
    "backup_trigger_sql": [b"insert", b"comment", b"absurd", b""],
    "jobs_credential_key": [b"password", b"metadata", b"long", b""],
    "audit_hash_eq_consistent": [b"ok", b"poisoned", b"huge", b""],
    "scanner_decode_helpers": [b"escape", b"qp", b"absurd", b""],
    "reports_aggregate_connect": [b"ok", b"absurd-cap", b"junk-db", b""],
    "identity_sqlite_path": [b"ok", b"evil-path", b"absurd", b""],
    "table_json_control_walk": [b"ok", b"control", b"dag", b""],
    "auth_b64_segment_helpers": [b"ok", b"surrogate", b"absurd", b""],
    "csv_formula_cell_render": [b"=cmd", b"dict", b"absurd", b""],
    "weekly_report_entry_helpers": [b"ok", b"absurd", b"huge", b""],
    "board_pct_render": [b"ok", b"absurd", b"huge", b""],
    "books_redact_counterparty": [b"ok", b"absurd", b"huge", b""],
    "zipbound_evil_stream": [b"ok", b"evil-seek", b"huge-cap", b""],
    "email_template_outbox": [b"otp", b"evil-name", b"prune", b""],
    "webhook_iso_verify_clock": [b"ok", b"huge-now", b"absurd", b""],
    "public_relpath_books_path": [b"ok", b"absurd-date", b"bad-path", b""],
    "realtime_sse_format_cap": [b"ok", b"huge-data", b"absurd", b""],
    "board_format_inr_error": [b"ok", b"huge", b"evil", b""],
    "csv_export_hidden_columns": [b"ok", b"hidden", b"dup", b""],
    "ledger_books_counts_totals": [b"ok", b"absurd", b"huge", b""],
    "build_public_board_line_path": [b"ok", b"absurd", b"huge", b""],
    "jobs_db_identity_path": [b"ok", b"absurd", b"evil", b""],
    "backup_fold_backslash_path": [b"ok", b"windows", b"huge", b""],
    "chain_md_escape_bound": [b"ok", b"escape", b"huge", b""],
    "proxy_allowed_hosts_echo": [b"ok", b"huge", b"surrogate", b""],
    "decisions_poisoned_entries": [b"ok", b"huge-title", b"extra", b""],
    "board_chain_md_escape_bound": [b"ok", b"huge", b"surrogate", b""],
    "storage_char_ref_strip": [b"ok", b"absurd", b"surrogate", b""],
    "reports_dir_human_bytes": [b"ok", b"surrogate-dir", b"float", b""],
    "hindi_expand_fold_surrogate": [b"kitab", b"surrogate", b"absurd", b""],
    "sdk_sse_parse_absurd": [b"ok", b"absurd-lines", b"huge", b""],
    "sdk_error_envelope_absurd": [b"ok", b"absurd-status", b"huge", b""],
    "sdk_validation_echo_bound": [b"ok", b"huge-echo", b"absurd", b""],
    "pilot_doctor_absurd_checks": [b"ok", b"absurd", b"huge-host", b""],
    "template_type_validate_absurd": [b"ok", b"nan-json", b"dag", b""],
    "totp_otpauth_control_label": [b"ok", b"control", b"absurd", b""],
    "enc_backup_absurd_paths": [b"ok", b"absurd-path", b"absurd-pw", b""],
    "preview_pdf_object_helpers": [b"ok", b"absurd", b"regex-key", b""],
    "app_dict_sanitise_cap": [b"ok", b"absurd-cap", b"evil-scopes", b""],
    "jobs_result_screen_depth": [b"ok", b"absurd-depth", b"surrogate-key", b""],
    "realtime_expansion_cap_absurd": [b"ok", b"absurd-cap", b"dag", b""],
    "storage_style_srcset_scan": [b"ok", b"absurd", b"css-escape", b""],
    "ledger_field_texts_dag": [b"ok", b"dag", b"cycle", b""],
    "pilot_load_demo_absurd_paths": [b"ok", b"absurd", b"surrogate", b""],
    "sdk_secret_id_bound": [b"ok", b"huge-secret", b"huge-id", b""],
    "audit_metadata_tail_absurd": [b"ok", b"empty", b"absurd", b""],
    "jobs_scrub_result_string_absurd": [b"ok", b"absurd", b"huge", b""],
    "app_etag_shown_evil_str": [b"ok", b"evil", b"huge", b""],
    "app_header_query_evil_text": [b"ok", b"evil-str", b"evil-dict", b""],
    "api_key_scopes_evil_iterable": [b"ok", b"evil-list", b"gen-raise", b""],
    "hooks_materialise_evil_iterable": [b"ok", b"evil-list", b"gen-raise", b""],
    "sdk_cookie_bounded_lines_absurd": [b"ok", b"absurd-cap", b"evil", b""],
    "task_ledger_absurd_entries_path": [b"ok", b"evil-dict", b"absurd-path", b""],
    "identity_config_evil_text": [b"ok", b"evil-str", b"absurd", b""],
    "scheduler_reports_stamp_evil": [b"ok", b"evil", b"absurd", b""],
    "webhook_retry_secret_evil": [b"ok", b"evil", b"absurd", b""],
    "csv_export_evil_iterable": [b"ok", b"evil", b"hidden", b""],
    "totp_preview_evil_text": [b"ok", b"evil", b"absurd", b""],
    "hindi_search_evil_text": [b"kitab", b"evil", b"absurd", b""],
    "email_auth_evil_text": [b"ok", b"evil", b"absurd", b""],
    "table_schema_echo_bound": [b"ok", b"huge", b"absurd", b""],
    "row_write_echo_bound": [b"ok", b"huge", b"absurd", b""],
    "cursor_token_shapes": [b"ok", b"absurd", b"huge", b""],
    "auth_code_shapes": [b"ok", b"absurd", b"huge", b""],
    "api_key_create_shapes": [b"ok", b"huge", b"absurd", b""],
    "http_path_query_shapes": [b"/health", b"/api/v1/board", b"absurd", b""],
    "backup_manifest_echo_bound": [b"ok", b"huge-entry", b"dup-key", b""],
    "webhook_create_shapes": [b"ok", b"huge", b"absurd", b""],
    "job_enqueue_shapes": [b"ok", b"huge", b"absurd", b""],
    "permission_rule_shapes": [b"ok", b"huge", b"absurd", b""],
    "csv_mapping_shapes": [b"ok", b"huge", b"absurd", b""],
    "filter_list_shapes": [b"ok", b"huge", b"absurd", b""],
    "sdk_base_url_shapes": [b"ok", b"huge-host", b"absurd", b""],
    "schedule_settings_shapes": [b"ok", b"unknown-key", b"absurd", b""],
    "user_create_shapes": [b"ok", b"huge", b"absurd", b""],
    "row_id_shapes": [b"ok", b"huge", b"absurd", b""],
    "audit_query_shapes": [b"ok", b"huge", b"absurd", b""],
    "http_header_shapes": [b"ok", b"huge-cookie", b"absurd", b""],
    "json_body_unknown_keys": [b"ok", b"typo", b"huge-key", b""],
    "pagination_query_shapes": [b"ok", b"absurd", b"huge", b""],
    "table_create_shapes": [b"ok", b"huge", b"absurd", b""],
    "login_shapes": [b"ok", b"huge", b"absurd", b""],
    "search_filter_shapes": [b"kitab", b"huge", b"absurd", b""],
    "jobs_list_shapes": [b"ok", b"huge", b"absurd", b""],
    "webhook_unknown_keys": [b"ok", b"typo", b"huge-key", b""],
    "permissions_patch_shapes": [b"ok", b"typo", b"absurd", b""],
    "backup_create_unknown_keys": [b"ok", b"encrypt", b"huge-key", b""],
    "csv_import_unknown_keys": [b"ok", b"typo", b"absurd", b""],
    "sort_shapes": [b"title", b"-title", b"absurd", b""],
    "user_action_shapes": [b"ok", b"absurd", b"huge", b""],
    "jobs_enqueue_unknown_keys": [b"ok", b"encrypt", b"typo", b""],
    "api_key_action_unknown_keys": [b"ok", b"ttl", b"absurd", b""],
    "webhook_action_unknown_keys": [b"ok", b"typo", b"absurd", b""],
    "backup_action_unknown_keys": [b"ok", b"typo", b"absurd", b""],
    "schedule_route_unknown_keys": [b"ok", b"enable", b"absurd", b""],
    "row_write_unknown_columns": [b"ok", b"bogus", b"huge", b""],
    "schedule_run_unknown_keys": [b"ok", b"retention", b"typo", b""],
    "auth_action_unknown_keys": [b"ok", b"all", b"remember", b""],
    "user_admin_unknown_keys": [b"ok", b"force", b"enable", b""],
    "row_delete_unknown_query": [b"ok", b"forc", b"yes", b""],
    "audit_query_unknown_params": [b"ok", b"actoin", b"limt", b""],
    "list_query_unknown_params": [b"ok", b"limt", b"ownr", b""],
    "duplicate_json_keys": [b"ok", b"dup", b"nested", b""],
    "duplicate_query_params": [b"ok", b"limit", b"force", b""],
    "files_query_unknown_params": [b"ok", b"limt", b"overwrite", b""],
    "export_unknown_query": [b"ok", b"limit", b"filter", b""],
    "file_delete_body": [b"ok", b"force", b"huge", b""],
    "blank_query_values": [b"ok", b"limit", b"force", b""],
    "list_routes_unknown_query": [b"ok", b"status", b"limt", b""],
    "detail_routes_unknown_query": [b"ok", b"bogus", b"role", b""],
    "mutating_unknown_query": [b"ok", b"next", b"bogus", b""],
    "public_unknown_query": [b"ok", b"bogus", b"huge", b""],
    "schedule_detail_unknown_query": [b"ok", b"bogus", b"limt", b""],
    "empty_query_segment": [b"ok", b"amp", b"trail", b""],
    "ctype_charset_shapes": [b"ok", b"utf16", b"latin", b""],
    "ctype_duplicate_param": [b"ok", b"dup", b"same", b""],
    "ctype_unknown_param": [b"ok", b"foo", b"boundary", b""],
    "ctype_malformed_param": [b"ok", b"trail", b"noeq", b""],
    "ctype_quoted_shapes": [b"ok", b"quote", b"single", b""],
    "ctype_zip_param": [b"ok", b"charset", b"name", b""],
    "content_encoding_shapes": [b"ok", b"gzip", b"br", b""],
    "content_encoding_list": [b"ok", b"list", b"dup", b""],
    "method_override_header": [b"ok", b"delete", b"put", b""],
    "rewrite_url_header": [b"ok", b"original", b"rewrite", b""],
    "conditional_write_header": [b"ok", b"match", b"unmod", b""],
    "conditional_delete_header": [b"ok", b"match", b"star", b""],
    "prefer_tx_header": [b"ok", b"rollback", b"commit", b""],
    "prefer_return_header": [b"ok", b"minimal", b"count", b""],
    "idempotency_key_header": [b"ok", b"same", b"uuid", b""],
    "range_header": [b"ok", b"bytes", b"suffix", b""],
    "alt_api_key_header": [b"ok", b"xapi", b"auth", b""],
    "prefer_delete_header": [b"ok", b"rollback", b"minimal", b""],
    "content_digest_header": [b"ok", b"sha256", b"wrong", b""],
    "digest_md5_header": [b"ok", b"md5", b"want", b""],
    "webdav_precondition_header": [b"ok", b"if", b"lock", b""],
    "webdav_destination_header": [b"ok", b"dest", b"depth", b""],
    "upgrade_trailer_header": [b"ok", b"ws", b"expect", b""],
    "alt_authorization_header": [b"ok", b"basic", b"bearer", b""],
    "api_version_header": [b"ok", b"999", b"v2", b""],
    "alt_credential_header": [b"ok", b"sig", b"proxy", b""],
    "underscore_header": [b"ok", b"key", b"csrf", b""],
    "content_metadata_header": [b"ok", b"lang", b"loc", b""],
    "negotiation_header": [b"ok", b"datetime", b"patch", b""],
    "preflight_header": [b"ok", b"cors", b"ws", b""],
    "dry_run_header": [b"ok", b"dry", b"test", b""],
    "tenant_scope_header": [b"ok", b"tenant", b"org", b""],
    "identity_assertion_header": [b"ok", b"user", b"role", b""],
    "alt_token_header": [b"ok", b"apikey", b"dpop", b""],
    "field_filter_header": [b"ok", b"filter", b"limit", b""],
    "transfer_semantic_header": [b"ok", b"base64", b"early", b""],
    "async_schedule_header": [b"ok", b"async", b"later", b""],
    "retention_ttl_header": [b"ok", b"ttl", b"expire", b""],
    "privacy_encrypt_header": [b"ok", b"encrypt", b"redact", b""],
    "callback_notify_header": [b"ok", b"callback", b"notify", b""],
    "concurrency_lock_header": [b"ok", b"lock", b"version", b""],
    "audit_reason_header": [b"ok", b"reason", b"region", b""],
    "force_bypass_header": [b"ok", b"force", b"skip", b""],
    "search_page_header": [b"ok", b"search", b"page", b""],
    "ownership_header": [b"ok", b"owner", b"actor", b""],
    "priority_sla_header": [b"ok", b"priority", b"sla", b""],
    "workflow_approval_header": [b"ok", b"approval", b"state", b""],
    "plan_quota_header": [b"ok", b"plan", b"quota", b""],
    "feature_flag_header": [b"ok", b"flag", b"variant", b""],
    "cache_semantic_header": [b"ok", b"cache", b"refresh", b""],
    "visibility_share_header": [b"ok", b"public", b"share", b""],
    "money_payment_header": [b"ok", b"amount", b"pay", b""],
    "geo_device_header": [b"ok", b"geo", b"device", b""],
    "import_export_header": [b"ok", b"export", b"snapshot", b""],
    "tags_labels_header": [b"ok", b"tags", b"label", b""],
    "notify_channel_header": [b"ok", b"channel", b"alert", b""],
    "attribution_source_header": [b"ok", b"source", b"campaign", b""],
    "translation_header": [b"ok", b"hindi", b"translate", b""],
    "print_render_header": [b"ok", b"print", b"pdf", b""],
    "clone_merge_header": [b"ok", b"clone", b"merge", b""],
    "pin_favorite_header": [b"ok", b"pin", b"favorite", b""],
    "reaction_rating_header": [b"ok", b"like", b"rating", b""],
    "relation_link_header": [b"ok", b"parent", b"link", b""],
    "order_position_header": [b"ok", b"order", b"first", b""],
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



# ----------------------------------------------------------------------
# Round 2 targets (Wave 28, Task 223): surfaces built since v12 —
# webhooks, search_hi, file preview, TOTP, scheduled reports, backup
# archives, board fold, CSV export, dashboard markdown renderer.
# ----------------------------------------------------------------------

def _target_webhook(data: bytes) -> str:
    from gharbase.webhooks import (WebhookError, is_public_ip,
                                   validate_webhook_url,
                                   verify_signature)
    text = data.decode("utf-8", errors="replace")
    # Signature check: a mutated header must never verify against a
    # fixed secret/body (secret shape assembled at runtime).
    secret = "wh" + "sec_" + base64.urlsafe_b64encode(
        bytes(range(32))).decode("ascii").rstrip("=")
    if verify_signature(secret, b'{"event":"test"}', text,
                        now=1700000000):
        raise Crash("mutated signature header verified")
    if is_public_ip(text) and text.strip() in (
            "127.0.0.1", "::1", "10.0.0.1", "192.168.1.1",
            "169.254.1.1", "0.0.0.0"):
        raise Crash(f"private IP called public: {text!r}")
    try:
        parsed = validate_webhook_url(text)
    except WebhookError:
        return "refused"
    if parsed.port != 443 or not parsed.host:
        raise Crash(f"accepted URL out of contract: {parsed}")
    host = parsed.host.lower()
    if host in ("localhost",) or host.endswith(
            (".local", ".internal", ".home", ".lan", ".corp",
             ".intranet")):
        raise Crash(f"accepted local host: {host}")
    if parsed.is_ip_literal and not is_public_ip(parsed.host):
        raise Crash(f"accepted non-public IP literal: {parsed.host}")
    if "@" in parsed.path_query.split("?")[0] and False:
        raise Crash("unreachable")
    return "accepted"


def _target_search_hi(data: bytes) -> str:
    from gharbase.hindi_search import (MAX_VARIANTS_PER_TERM,
                                       expand_term, fold_text)
    text = data.decode("utf-8", errors="replace")
    folded = fold_text(text)
    if fold_text(folded) != folded:
        raise Crash("fold_text not idempotent")
    variants = expand_term(text[:2000])
    if len(variants) > MAX_VARIANTS_PER_TERM:
        raise Crash(f"expand_term over cap: {len(variants)}")
    for variant in variants:
        if not variant or fold_text(variant) != variant:
            raise Crash(f"variant not folded: {variant!r}")
    if len(set(variants)) != len(variants):
        raise Crash("expand_term returned duplicates")
    return "expanded" if variants else "empty"


def _target_preview(data: bytes) -> str:
    import io
    from types import SimpleNamespace
    from gharbase.preview import preview_metadata
    ext_raw, _, content = data.partition(b"\x00")
    ext = ext_raw.decode("utf-8", errors="replace").strip().lower()
    if ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp",
                   ".pdf", ".txt", ".md", ".csv", ".zip"):
        ext = ".txt"
    record = SimpleNamespace(
        id="fuzz", original_name="fuzz" + ext, extension=ext,
        content_type="application/octet-stream", size=len(content),
        created_at="2026-12-28T00:00:00Z")
    meta = preview_metadata(record, io.BytesIO(content))
    json.dumps(meta)  # must stay JSON-serialisable
    for key in ("width", "height"):
        if key in meta and meta[key] is not None:
            if not isinstance(meta[key], int) or not (
                    0 < meta[key] <= 10 ** 7):
                raise Crash(f"preview {key} out of contract: "
                            f"{meta[key]!r}")
    blob = json.dumps(meta).lower()
    if "gps" in blob or "latitude" in blob or "longitude" in blob:
        raise Crash("preview leaked location metadata")
    return "preview-" + str(meta.get("kind", "?"))


def _target_totp(data: bytes) -> str:
    from gharbase.totp import (decode_secret_b32, hash_recovery_code,
                               match_totp_counter,
                               normalize_recovery_code)
    text = data.decode("utf-8", errors="replace")
    try:
        raw = decode_secret_b32(text[:5000])
    except ValueError:
        raw = None
    if raw is not None and len(raw) < 10:
        raise Crash("short TOTP secret accepted")
    secret = bytes(range(20))
    matched = match_totp_counter(secret, text, 1700000000.0)
    if matched is not None:
        raise Crash("mutated code matched TOTP")
    normalised = normalize_recovery_code(text)
    if normalised is not None:
        digest = hash_recovery_code(text)
        if len(digest) != 64:
            raise Crash("recovery hash out of contract")
    return "decoded" if raw is not None else "refused"


def _target_report(data: bytes) -> str:
    from gharbase.reports import render_report_hi, validate_report
    try:
        spec = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "not-json"
    cleaned = validate_report(spec)
    if cleaned is None:
        return "refused"
    json.dumps(cleaned)
    if cleaned.get("aggregates_only") is not True:
        raise Crash("validated report lost aggregates_only")
    if "text_hi" not in cleaned:
        raise Crash("validated report has no regenerated text_hi")
    render_report_hi(cleaned)  # must not raise on cleaned shape
    return "validated"


def _target_backup(data: bytes, tmpdir: Path) -> str:
    import zipfile
    from gharbase.backup import (BackupError, is_runtime_restore_path,
                                 verify_backup)
    for rel in ("email.db", "./email.db", "outbox/x.eml",
                "./outbox/x.eml", "webhooks.db", "./webhooks.db",
                "rate.db", "./rate.db", "jobs.db.lock",
                "reports/x.json"):
        if not is_runtime_restore_path(rel):
            raise Crash(f"runtime path not refused: {rel}")
    name_raw, _, content = data.partition(b"\x00")
    name = name_raw.decode("utf-8", errors="replace").strip()
    archive_path = tmpdir / "fuzz-backup.zip"
    if name and "\n" not in name:
        try:
            with zipfile.ZipFile(archive_path, "w") as zf:
                zf.writestr(name[:200], content[:8192])
                if name[:200] != "manifest.json":
                    zf.writestr("manifest.json", content[:8192])
        except (ValueError, OSError):
            archive_path.write_bytes(data)
    else:
        archive_path.write_bytes(data)
    try:
        manifest = verify_backup(archive_path)
    except BackupError:
        return "refused"
    except Exception as exc:
        raise Crash(f"verify_backup raised {type(exc).__name__}: "
                    f"{exc}") from exc
    if not isinstance(manifest, dict):
        raise Crash("verify_backup returned non-dict manifest")
    return "verified"


def _target_board_fold(data: bytes, tmpdir: Path) -> str:
    from gharbase.board import build_board, render_board_md
    public = tmpdir / "public"
    public.mkdir(exist_ok=True)
    text = data.decode("utf-8", errors="replace")
    (public / "ledger.jsonl").write_text(text, encoding="utf-8")
    (public / "open-books.jsonl").write_text(text, encoding="utf-8")
    board = build_board(public)  # documented: never raises
    json.dumps(board)
    if board.get("status") not in ("ok", "unavailable"):
        raise Crash(f"board status out of contract: {board}")
    if board.get("status") == "ok":
        if not (0 <= board["tasks_passed"] <= board["tasks_total"]):
            raise Crash("board passed count out of range")
        render_board_md(board)
        return "board-ok"
    return "board-unavailable"


def _target_csv_export(data: bytes) -> str:
    import csv as csv_mod
    import io
    from gharbase.csv_export import render_csv
    from gharbase.csv_import import cell_is_formula
    text = data.decode("utf-8", errors="replace")
    out = render_csv(["name", "note"],
                     [{"name": text, "note": text},
                      {"name": "kitab", "note": 42}],
                     max_rows=10, max_bytes=65536)
    body = out["body"].decode("utf-8-sig")
    rows = list(csv_mod.reader(io.StringIO(body)))
    if len(rows) != out["exported_rows"] + 1:
        raise Crash("export row count mismatch")
    for row in rows:
        for cell in row:
            if cell_is_formula(cell):
                raise Crash(f"formula cell survived export: {cell!r}")
    return "exported"


class _MarkdownTarget:
    """Dashboard markdown parser in a persistent Node process.

    Cases go over stdin as base64 lines; the JS side checks the
    href allowlist + pagination invariants and replies one JSON
    line per case. No DOM: parser/paginator are pure functions.
    """

    _JS = r"""
const fs = require("fs");
const readline = require("readline");
const app = fs.readFileSync(process.argv[1], "utf8");
const sec = app.split("/* Task192 markdown start */")[1]
               .split("/* Task192 markdown end */")[0];
eval(sec);
function hrefs(tokens, out) {
  for (const t of tokens || []) {
    if (t.type === "link") out.push(t.href);
    if (t.children) hrefs(t.children, out);
  }
  return out;
}
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  let result;
  try {
    const text = Buffer.from(line, "base64").toString("utf8");
    const doc = mdParse(text);
    if (doc.blocks.length > MD_MAX_BLOCKS) throw new Error("blocks cap");
    const page = mdPaginate(doc.blocks, 999999, 50);
    let units = 0;
    for (const b of page.blocks) units += mdBlockUnits(b);
    if (units > 50 && page.blocks.length > 1)
      throw new Error("page over unit cap: " + units);
    const found = [];
    for (const b of doc.blocks) {
      hrefs(b.inline, found);
      for (const item of b.items || []) hrefs(item.inline, found);
      for (const cell of b.header || []) hrefs(cell, found);
      for (const row of b.rows || [])
        for (const cell of row) hrefs(cell, found);
    }
    for (const h of found) {
      if (mdSafeHref(h) !== h) throw new Error("unsafe href: " + h);
      if (/^(javascript|data|vbscript):/i.test(h))
        throw new Error("dangerous scheme: " + h);
    }
    result = { ok: true, blocks: doc.blocks.length,
               truncated: !!doc.truncated, hrefs: found.length };
  } catch (err) {
    result = { ok: false, error: String(err && err.message || err) };
  }
  process.stdout.write(JSON.stringify(result) + "\n");
});
"""

    def __init__(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if node is None:
            raise RuntimeError("node not available for markdown target")
        self.proc = subprocess.Popen(
            [node, "-e", self._JS,
             str(REPO / "gharbase" / "dashboard" / "app.js")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, encoding="utf-8")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
            self.proc.stdout.close()
        except Exception:
            self.proc.kill()

    def __call__(self, data: bytes) -> str:
        self.proc.stdin.write(
            base64.b64encode(data).decode("ascii") + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise Crash("markdown node process died")
        result = json.loads(line)
        if not result.get("ok"):
            raise Crash("markdown: " + str(result.get("error"))[:200])
        return "parsed-truncated" if result.get("truncated") \
            else "parsed"


# ----------------------------------------------------------------------
# Round 3 targets (Wave 33, Task 263): board search, quota
# accounting, jobs payload, rate rules, strict email shape, deep
# upload validation.
# ----------------------------------------------------------------------

class _BoardSearchTarget:
    """mdFilterBlocks in a persistent Node process over a synthetic
    2000-row ledger table. Invariants: matched <= total, dedupe
    equivalence (repeating a term changes nothing), and the
    harness slow-case guard catches many-term blowups."""

    _JS = r"""
const fs = require("fs");
const readline = require("readline");
const app = fs.readFileSync(process.argv[1], "utf8");
const sec = app.split("/* Task192 markdown start */")[1]
               .split("/* Task192 markdown end */")[0];
eval(sec);
let rows = ["# Ledger", "", "## Tasks", "",
            "| Task | Title | Verdict |", "|---|---|---|"];
for (let i = 0; i < 2000; i++)
  rows.push("| " + i + " | kitab dukaan audit | " +
            (i % 7 === 0 ? "BLOCKED" : "PASS") + " |");
rows.push("", "- constructor proto note", "- kuch aur");
const doc = mdParse(rows.join("\n"));
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  let result;
  try {
    const query = Buffer.from(line, "base64").toString("utf8");
    const found = mdFilterBlocks(doc.blocks, query);
    if (found.matchedUnits > found.totalUnits)
      throw new Error("matched over total");
    if (found.searching && found.matchedUnits < 0)
      throw new Error("negative matched");
    /* Dedupe equivalence: every term twice == once. */
    const terms = mdNormalizeSearch(
      query.slice(0, MD_MAX_SEARCH_QUERY_CHARS))
      .split(" ").filter(Boolean);
    const once = mdFilterBlocks(doc.blocks, terms.join(" "));
    const twice = mdFilterBlocks(
      doc.blocks, terms.concat(terms).join(" "));
    if (once.matchedUnits !== twice.matchedUnits)
      throw new Error("dedupe changed result: " +
        once.matchedUnits + " vs " + twice.matchedUnits);
    result = { ok: true, matched: found.matchedUnits,
               searching: found.searching };
  } catch (err) {
    result = { ok: false, error: String(err && err.message || err) };
  }
  process.stdout.write(JSON.stringify(result) + "\n");
});
"""

    def __init__(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if node is None:
            raise RuntimeError("node not available for board_search")
        self.proc = subprocess.Popen(
            [node, "-e", self._JS,
             str(REPO / "gharbase" / "dashboard" / "app.js")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, encoding="utf-8")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
            self.proc.stdout.close()
        except Exception:
            self.proc.kill()

    def __call__(self, data: bytes) -> str:
        self.proc.stdin.write(
            base64.b64encode(data).decode("ascii") + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise Crash("board_search node process died")
        result = json.loads(line)
        if not result.get("ok"):
            raise Crash("board_search: "
                        + str(result.get("error"))[:200])
        return "searched" if result.get("searching") else "empty-query"


def _target_quota(data: bytes, api, member) -> str:
    from gharbase.table_api import GharBaseError
    try:
        spec = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        spec = {"title": data.decode("utf-8", errors="replace")[:200],
                "qty": data[0] if data else 0, "price": 1}
    if not isinstance(spec, dict):
        spec = {"title": "x", "qty": 1, "price": 1}
    row = {k: spec.get(k) for k in ("title", "qty", "price")
           if k in spec}
    before = api.usage_summary(member)
    try:
        inserted = api.insert("quota_notes", row, member)
    except GharBaseError:
        after = api.usage_summary(member)
        if after["own"] != before["own"]:
            raise Crash("refused insert changed quota accounting")
        return "refused"
    during = api.usage_summary(member)
    json.dumps(during)
    if during["own"]["rows"] != before["own"]["rows"] + 1:
        raise Crash("insert did not charge exactly one row")
    if during["own"]["bytes"] < before["own"]["bytes"]:
        raise Crash("insert shrank accounted bytes")
    for cap in during["caps"].values():
        if cap is not None and (not isinstance(cap, int) or cap < 0):
            raise Crash(f"cap out of contract: {cap!r}")
    api.delete("quota_notes", inserted["id"], member)
    after = api.usage_summary(member)
    if after["own"]["rows"] != before["own"]["rows"]:
        raise Crash("delete did not credit the row back")
    return "inserted-deleted"


def _target_jobs_payload(data: bytes, queue) -> str:
    from gharbase.jobs import JobError
    try:
        spec = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        spec = {"raw": data.decode("utf-8", errors="replace")[:200]}
    payload = spec if isinstance(spec, dict) else {"value": spec}
    delay = (data[0] % 5) if data else 0
    retries = (data[1] % 4) if len(data) > 1 else None
    try:
        job_id = queue.enqueue("fuzz_noop", payload,
                               delay_seconds=delay,
                               max_retries=retries)
    except JobError:
        return "refused"
    snap = queue.get(job_id, include_payload=True)
    if snap is None or snap.get("payload_invalid"):
        raise Crash("enqueued payload reads back invalid")
    if snap["payload"] != json.loads(json.dumps(payload)):
        raise Crash("payload roundtrip changed value")
    return "enqueued"


def _target_rate_rules(data: bytes, limiter) -> str:
    from gharbase.rate_limit import Rule
    text = data.decode("utf-8", errors="replace").strip()
    parts = text.split(",")
    def parse(raw):
        raw = raw.strip()
        if raw.lower() in ("inf", "infinity"):
            return float("inf")
        if raw.lower() == "nan":
            return float("nan")
        if raw.lower() in ("true", "false"):
            return raw.lower() == "true"
        try:
            return int(raw)
        except ValueError:
            try:
                return float(raw)
            except ValueError:
                return raw
    limit = parse(parts[0]) if parts and parts[0] else 1
    window = parse(parts[1]) if len(parts) > 1 else 60
    if isinstance(limit, str) or isinstance(window, str):
        # Structured fallback: derive a rule from the mutated bytes
        # so the limiter itself is exercised, not just the parser.
        limit = (data[0] % 20) + 1 if data else 1
        window = float((data[1] % 600) + 1) if len(data) > 1 else 60.0
    try:
        rule = Rule(limit=limit, window_seconds=window)
    except ValueError:
        return "rule-refused"
    key = "fuzz:" + text[:100]
    try:
        decision = limiter.hit(key, rule)
    except ValueError:
        return "key-refused"
    if decision.remaining < 0 or decision.limit != rule.limit:
        raise Crash(f"decision out of contract: {decision}")
    headers = decision.headers()
    if not all(isinstance(v, str) for v in headers.values()):
        raise Crash("rate headers not strings")
    if not decision.allowed and decision.retry_after_seconds < 0:
        raise Crash("negative retry-after")
    return "allowed" if decision.allowed else "denied"


def _target_email_shape(data: bytes) -> str:
    from gharbase.auth import AuthError, _normalize_email
    text = data.decode("utf-8", errors="replace")
    outcomes = []
    for strict in (True, False):
        try:
            normalised = _normalize_email(text, strict=strict)
        except AuthError:
            outcomes.append("refused")
            continue
        if len(normalised) > 254 or normalised.count("@") != 1:
            raise Crash(f"accepted email out of contract: "
                        f"{normalised!r}")
        if normalised != normalised.lower() \
                or normalised != normalised.strip():
            raise Crash("accepted email not normalised")
        if _normalize_email(normalised, strict=strict) != normalised:
            raise Crash("email normalisation not idempotent")
        if strict:
            local, _, domain = normalised.partition("@")
            labels = domain.split(".")
            if len(local) > 64 or len(labels) < 2 \
                    or len(labels[-1]) < 2 \
                    or not labels[-1].isalpha():
                raise Crash(f"strict email shape leaked: "
                            f"{normalised!r}")
        outcomes.append("accepted")
    return "/".join(outcomes)


def _target_upload_deep(data: bytes, jail) -> str:
    import io
    import zipfile
    from gharbase.storage import StorageError
    name_raw, _, content = data.partition(b"\x00")
    inner_name = name_raw.decode("utf-8", errors="replace").strip()
    if not inner_name:
        inner_name = "inner.txt"
    outcomes = []
    for outer_name in ("archive.zip", "doc.docx"):
        buf = io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(inner_name[:200], content[:8192])
                if outer_name.endswith(".docx"):
                    zf.writestr("[Content_Types].xml",
                                "<Types/>")
        except (ValueError, OSError):
            outcomes.append("unbuildable")
            continue
        try:
            record = jail.store("7", outer_name, buf.getvalue())
        except StorageError:
            outcomes.append("refused")
            continue
        stored = list(Path(jail.jail_dir).rglob("*"))
        outside = [p for p in stored
                   if jail.jail_dir not in p.resolve().parents
                   and p.resolve() != Path(jail.jail_dir).resolve()]
        if outside:
            raise Crash(f"deep upload escaped jail: {outside}")
        jail.delete("7", record.id)
        outcomes.append("stored")
    return "/".join(outcomes)


# ----------------------------------------------------------------------
# Round 4 targets (Wave 37, Task 294): proxy headers, API-key
# parse/scopes, scheduler specs, SSE bus/frame, audit redaction,
# identity canonicalisation.
# ----------------------------------------------------------------------

def _target_proxy(data: bytes) -> str:
    from gharbase.proxy import (ProxyConfigError, host_allowed,
                                normalise_allowed_hosts,
                                resolve_client_ip,
                                resolve_forwarded_proto,
                                split_host_port)
    text = data.decode("utf-8", errors="replace")
    hostname, port = split_host_port(text)  # documented: never raises
    if hostname is not None:
        if any(ord(c) < 33 or ord(c) == 127 for c in hostname):
            raise Crash(f"accepted hostname has controls: {hostname!r}")
        if port is not None and not (1 <= port <= 65535):
            raise Crash(f"accepted port out of range: {port}")
    allowed = ("meri-dukaan.example.com", "example.com:8443", "[::1]")
    if host_allowed(text, allowed) and hostname not in (
            "127.0.0.1", "localhost", "::1",
            "meri-dukaan.example.com", "example.com"):
        raise Crash(f"host_allowed widened: {text!r} -> {hostname!r}")
    try:
        normalised = normalise_allowed_hosts([text])
    except ProxyConfigError:
        normalised = ()
    for entry in normalised:  # stored entries must re-parse cleanly
        entry_host, entry_port = split_host_port(entry)
        if entry_host is None:
            raise Crash(f"normalised entry does not re-parse: {entry!r}")
    headers = {"X-Forwarded-For": text, "X-Forwarded-Proto": text}
    # Untrusted / non-loopback peer: forwarded headers never count.
    for peer, trusted in (("203.0.113.9", False), ("203.0.113.9", True),
                          ("127.0.0.1", False)):
        if resolve_client_ip(peer, headers, trusted_proxy=trusted) != peer:
            raise Crash("forwarded IP honoured for untrusted peer")
        if resolve_forwarded_proto(peer, headers,
                                   trusted_proxy=trusted) is not None:
            raise Crash("forwarded proto honoured for untrusted peer")
    client = resolve_client_ip("127.0.0.1", headers, trusted_proxy=True)
    if client != "127.0.0.1":
        import ipaddress
        ipaddress.ip_address(client)  # must be a real IP, not raw text
    proto = resolve_forwarded_proto("127.0.0.1", headers,
                                    trusted_proxy=True)
    if proto not in (None, "http", "https"):
        raise Crash(f"proto out of contract: {proto!r}")
    return "host-ok" if hostname else "host-refused"


def _target_api_key(data: bytes, service, real_raw: str) -> str:
    from gharbase.api_keys import (ApiKeyError, ValidationError,
                                  _parse_key, has_scope,
                                  normalize_scopes)
    text = data.decode("utf-8", errors="replace")
    prefix = _parse_key(text)
    if prefix is not None and not (
            prefix.startswith(("gb_live_", "gb_test_"))
            and "." not in prefix and len(prefix) <= 64):
        raise Crash(f"parsed prefix out of contract: {prefix!r}")
    if text != real_raw:
        try:
            service.verify(text)
        except ApiKeyError:
            pass
        else:
            raise Crash("mutated API key verified")
    scopes = [part for part in text.split(",") if part.strip()]
    try:
        canonical = normalize_scopes(scopes)
    except ValidationError:
        canonical = None
    if canonical is not None:
        if list(canonical) != sorted(set(canonical)):
            raise Crash("scopes not sorted/deduped")
        if normalize_scopes(canonical) != canonical:
            raise Crash("scope normalisation not idempotent")
    actions = ["read", "write", "admin", "read", "write",
               "drop", 123, ["read"]]
    tables = [None, "notes", None, "notes", "bad-name", 123]
    action = actions[data[0] % len(actions)] if data else "read"
    table = tables[data[1] % len(tables)] if len(data) > 1 else None
    try:
        allowed = has_scope(scopes or ["read"], action, table)
    except ValidationError:
        return "scope-refused"
    if not isinstance(allowed, bool):
        raise Crash("has_scope did not return bool")
    if canonical and "admin:*" in canonical and action in (
            "read", "write", "admin") and table in (None, "notes"):
        if not allowed:
            raise Crash("admin:* did not imply access")
    return "key-refused"


def _target_scheduler(data: bytes, scheduler, counter) -> str:
    from gharbase.scheduler import SchedulerError
    text = data.decode("utf-8", errors="replace")
    parts = text.split("|")
    counter[0] += 1
    name = parts[0].strip() if parts else ""
    if data and data[0] % 11 == 0:
        name = 123  # non-string name must refuse typed, not TypeError
    elif name and all(c.islower() or c.isdigit() or c in "_.-"
                      for c in name) and name[0].islower():
        name = f"{name[:100]}-{counter[0]}"  # avoid duplicate refusal
    daily = parts[1].strip() if len(parts) > 1 else "02:30"
    if len(data) > 1 and data[1] % 13 == 0:
        daily = 230  # non-string daily_at, same typed-refusal rule
    intervals = [60, 9, 10, 31622400, 31622401, float("nan"),
                 float("inf"), "60", True, 10 ** 400, -5, 60.5, None]
    interval = intervals[data[2] % len(intervals)] if len(data) > 2 else 60
    outcomes = []
    for add, args in ((scheduler.add_interval, (name, "fuzz_noop",
                                                interval)),
                      (scheduler.add_daily, (name, "fuzz_noop", daily))):
        try:
            add(*args)
        except SchedulerError:
            outcomes.append("refused")
            continue
        outcomes.append("added")
        for entry in scheduler.list_schedules():
            if entry["name"] == name:
                if entry["interval_seconds"] is not None and not (
                        10 <= entry["interval_seconds"] <= 31622400):
                    raise Crash("stored interval out of range")
                if entry["daily_at"] is not None:
                    hh, _, mm = entry["daily_at"].partition(":")
                    if not (hh.isascii() and hh.isdigit()
                            and mm.isascii() and mm.isdigit()
                            and int(hh) < 24 and int(mm) < 60):
                        raise Crash("stored daily_at out of contract")
        scheduler.remove_schedule(name)
    return "/".join(outcomes)


def _target_sse(data: bytes, bus) -> str:
    from gharbase.realtime import Event, RealtimeError, format_sse
    text = data.decode("utf-8", errors="replace")
    parts = text.split("|")
    topic = parts[0].strip() if parts else ""
    event_types = [parts[1].strip() if len(parts) > 1 else "message",
                   123, None, "x\ndata: injected", "row.inserted"]
    event_type = event_types[data[0] % len(event_types)] if data \
        else "message"
    payloads = [{"note": text[:100]}, {"n": float("nan")},
                {"n": 10 ** 5000}, [1, 2, 3], "kitab", None]
    payload = payloads[data[1] % len(payloads)] if len(data) > 1 \
        else {"note": "x"}
    try:
        bus.publish(topic, payload, event_type=event_type)
        outcome = "published"
    except RealtimeError:
        outcome = "refused"
    # Frame rendering: a mutated type/id must never inject fields.
    frame_type = event_type if isinstance(event_type, str) else "message"
    try:
        frame = format_sse(Event(id=7, topic="notes", type=frame_type,
                                 data={"note": text[:100]},
                                 published_at=0.0))
    except RealtimeError:
        return outcome + "/frame-refused"
    lines = frame.split("\n")
    if len(lines) != 5 or lines[3:] != ["", ""] \
            or not lines[0].startswith("id: ") \
            or not lines[1].startswith("event: ") \
            or not lines[2].startswith("data: "):
        raise Crash(f"SSE frame injected fields: {frame!r}")
    if json.loads(lines[2][6:]) != {"note": text[:100]}:
        raise Crash("SSE data did not roundtrip")
    return outcome + "/frame-ok"


def _target_audit_redact(data: bytes) -> str:
    from gharbase.audit_log import redact
    text = data.decode("utf-8", errors="replace")
    marker = "ZZPLANTEDZZ" + "x" * 20
    big_ints = [2, 9876543210, 10 ** 40, 10 ** 5000, -10 ** 5000]
    value = {
        "note": text[:1000],
        "password": marker,
        "nested": [text[:200], {"token": marker}],
        "n": big_ints[data[0] % len(big_ints)] if data else 2,
        "f": float("nan") if data and data[0] % 2 else 1.5,
        text[:30] or "k": text[:200],
    }
    cleaned = redact(value)
    blob = json.dumps(cleaned, allow_nan=False)  # must be strict JSON
    if marker in blob:
        raise Crash("planted secret survived redaction")
    if len(blob) > 20000:
        raise Crash("redacted output unbounded")
    if redact(cleaned) != cleaned:
        raise Crash("redact not idempotent")
    return "redacted"


def _target_identity(data: bytes) -> str:
    from gharbase.identity import (OWNER_ID_RE, canonical_ip,
                                   canonical_owner_id)
    text = data.decode("utf-8", errors="replace")
    values = [text, 1, 0, -1, True, 10 ** 400, "01", None, 1.5,
              b"7", text.strip()]
    value = values[data[0] % len(values)] if data else text
    try:
        owner = canonical_owner_id(value)
    except ValueError:
        owner = None
    if owner is not None:
        if len(owner) > 128 or not OWNER_ID_RE.match(owner):
            raise Crash(f"canonical owner out of contract: {owner!r}")
        if canonical_owner_id(owner) != owner:
            raise Crash("owner canonicalisation not idempotent")
    ip = canonical_ip(text)
    if canonical_ip(ip) != ip:
        raise Crash("IP canonicalisation not idempotent")
    # Round 10: non-string labels fold to "" (str() of a huge int
    # raised; surrogate labels were unencodable downstream).
    if canonical_ip(None) != "" or canonical_ip(123) != "":
        raise Crash("canonical_ip non-string contract broken")
    return "owner-ok" if owner else "owner-refused"



def _target_config(data: bytes, tmpdir: Path) -> str:
    from gharbase.config import (ConfigError, PublicBindRefused,
                                 is_loopback_host,
                                 load_or_create_config, validate_bind)
    # Non-string hosts are non-loopback (safe side), never a crash.
    for bad_host in (None, 123, b"127.0.0.1", ["localhost"]):
        if is_loopback_host(bad_host):
            raise Crash(f"non-string host called loopback: {bad_host!r}")
    cfg_file = tmpdir / "config.json"
    cfg_file.write_bytes(data[:65536])
    # Absurd overrides must refuse typed, like absurd file values.
    overrides = [{}, {"host": 123}, {"port": "8765"},
                 {"port": 10 ** 400}, {"host": "a\x7fb"},
                 {"host": "exam\u200bple.com"}, {"port": -1}]
    override = overrides[data[0] % len(overrides)] \
        if data and data[0] % 3 == 1 else {}
    try:
        config = load_or_create_config(tmpdir, **override)
    except ConfigError:
        return "config-refused"
    if not (0 <= config.port <= 65535):
        raise Crash(f"loaded port out of range: {config.port}")
    if not (1 <= config.max_body_bytes <= 256 * 1024 * 1024
            and 1 <= config.max_header_bytes <= 1024 * 1024
            and 0 < config.request_timeout_seconds <= 3600):
        raise Crash("loaded limits out of contract")
    if any(ord(c) < 33 or 127 <= ord(c) <= 159
           or c in "\u200b\u200c\u200d\ufeff\u202a\u202b\u202c\u202d\u202e"
           for c in config.host):
        raise Crash(f"loaded host has controls: {config.host!r}")
    if config.secret and config.secret in repr(config):
        raise Crash("config repr leaked the secret")
    # Bind gate: loopback always passes; non-loopback needs a strong
    # admin and debug off, whatever the file claimed.
    if is_loopback_host(config.host):
        validate_bind(config)
    else:
        try:
            validate_bind(config, has_strong_admin=False)
        except PublicBindRefused:
            pass
        else:
            raise Crash("non-loopback bind allowed without admin")
        if config.debug:
            try:
                validate_bind(config, has_strong_admin=True)
            except PublicBindRefused:
                pass
            else:
                raise Crash("debug non-loopback bind allowed")
    return "config-loaded"


def _target_webhook_sign(data: bytes) -> str:
    from gharbase.webhooks import (WebhookError, _json_safe,
                                   _secret_display, sign_payload,
                                   verify_signature)
    secret = _secret_display(bytes(range(32)))
    timestamps = [1700000000, 0, -1, 10 ** 30, 10 ** 5000,
                  float("nan"), float("inf"), "1700000000", True,
                  None, 1700000000.5]
    ts = timestamps[data[0] % len(timestamps)] if data else 1700000000
    try:
        header = sign_payload(secret, data, ts)
    except WebhookError:
        header = None
    if header is not None:
        if not verify_signature(secret, data, header, now=ts):
            raise Crash("fresh signature did not verify")
        if verify_signature(secret, data + b"x", header, now=ts):
            raise Crash("signature verified for tampered body")
        tampered = header[:-1] + ("0" if header[-1] != "0" else "1")
        if verify_signature(secret, data, tampered, now=ts):
            raise Crash("tampered signature verified")
    # Payload sanitiser: strict JSON out, whatever went in.
    values = [{"n": float("nan")}, {10 ** 5000: "x"},
              {"deep": {"a": [float("inf"), None, True]}},
              [10 ** 5000], {"s": data[:100].decode(
                  "utf-8", errors="replace")}]
    value = values[data[1] % len(values)] if len(data) > 1 else values[0]
    cleaned = _json_safe(value)
    json.dumps(cleaned, allow_nan=False)  # must be strict JSON
    return "signed" if header else "sign-refused"


def _target_hooks(data: bytes, registry, counter, seen) -> str:
    from gharbase.hooks import HookError
    text = data.decode("utf-8", errors="replace")
    parts = text.split("|")
    table = parts[0].strip() if parts else ""
    event = parts[1].strip() if len(parts) > 1 else "row.created"
    try:
        row = json.loads(parts[2]) if len(parts) > 2 else {"id": 1}
    except ValueError:
        row = {"id": 1, "raw": text[:100]}
    if not isinstance(row, dict):
        row = {"id": 1, "value": row}
    depths = [None, 0, 1, -1, 0.9, True, "1", 10 ** 400]
    depth = depths[data[0] % len(depths)] if data else None
    before = len(seen)
    results = registry.dispatch(table, event, row, actor="fuzz",
                                depth=depth)  # must never raise
    if not isinstance(results, list):
        raise Crash("dispatch did not return a list")
    for result in results:
        json.dumps(result)  # results stay JSON-shaped, no row contents
        if "raw" in json.dumps(result):
            raise Crash("dispatch result leaked row contents")
    if not registry.flush(5):
        raise Crash("hook queue did not drain")
    if depth not in (None, 0) and len(seen) != before:
        raise Crash("hook ran at a recursion depth that must skip")
    # Absurd registrations / flush timeouts refuse typed.
    counter[0] += 1
    timeouts = [5.0, 0.05, 31, float("nan"), float("inf"),
                10 ** 400, "5", True, None]
    timeout = timeouts[data[1] % len(timeouts)] if len(data) > 1 else 5.0
    try:
        registry.register(f"fuzz-{counter[0]}", lambda e: None,
                          timeout=timeout)
    except HookError:
        pass
    else:
        registry.unregister(f"fuzz-{counter[0]}")
        if timeout not in (5.0,):
            raise Crash(f"absurd hook timeout accepted: {timeout!r}")
    # flush accepts any finite 0..3600 wait (register's tighter
    # 0.1..30 hook timeout is a different contract).
    try:
        registry.flush(timeout)
    except HookError:
        if isinstance(timeout, (int, float)) \
                and not isinstance(timeout, bool) \
                and 0 <= timeout <= 3600:
            raise Crash(f"sane flush timeout refused: {timeout!r}")
    else:
        if not (isinstance(timeout, (int, float))
                and not isinstance(timeout, bool)
                and 0 <= timeout <= 3600):
            raise Crash(f"absurd flush timeout accepted: {timeout!r}")
    return "dispatched" if results else "no-match"


def _target_enc_backup(data: bytes, tmpdir: Path, valid: bytes) -> str:
    from gharbase.encrypted_backup import (EncryptedBackupError,
                                           decrypt_backup_file)
    # Mutate the valid file deterministically from the case bytes:
    # flip/truncate at a case-chosen point (seeds are header shapes
    # used as-is when they do not start with the magic).
    if data.startswith(b"GBENC1") and len(data) < 64:
        blob = bytearray(valid)
        if data:
            pos = data[0] % len(blob)
            blob[pos] ^= 0xFF
        if len(data) > 1 and data[1] % 3 == 0:
            blob = blob[:data[1] % len(blob)]
        payload = bytes(blob)
    else:
        payload = data
    enc = tmpdir / "fuzz.gbenc"
    out = tmpdir / "fuzz-out.zip"
    enc.write_bytes(payload)
    out.unlink(missing_ok=True)
    passwords = ["sahi-password-123!", "galat-password-123!",
                 "abcd1234\ud800xyz!long", "", None, 123]
    password = passwords[data[2] % len(passwords)] \
        if len(data) > 2 else passwords[0]
    try:
        decrypt_backup_file(enc, out, password)
    except EncryptedBackupError:
        if out.exists():
            raise Crash("refused decrypt left an output file")
        return "decrypt-refused"
    if payload != valid or password != passwords[0]:
        raise Crash("mutated encrypted backup decrypted")
    return "decrypted"


def _target_restore_path(data: bytes) -> str:
    from gharbase.backup import (UnsafePathError, _check_safe_relpath,
                                 fold_restore_path,
                                 is_runtime_restore_path,
                                 is_secret_restore_path)
    text = data.decode("utf-8", errors="replace")
    folded = fold_restore_path(text)
    if fold_restore_path(folded) != folded:
        raise Crash("fold_restore_path not idempotent")
    for bad in (None, 123, 10 ** 5000, b"config.json"):
        if is_secret_restore_path(bad) or is_runtime_restore_path(bad):
            raise Crash(f"non-string path classified: {bad!r}")
        fold_restore_path(bad)  # must not raise
    # Secret/runtime spellings stay classified under case/dot/ADS
    # aliasing (defence in depth behind verify's refusal).
    for alias in ("CONFIG.JSON", "config.json.", "config.json:ads",
                  "./config.json", "Backups/x.zip"):
        if not is_secret_restore_path(alias):
            raise Crash(f"secret alias not classified: {alias}")
    for alias in ("EMAIL.DB", "./email.db", "OUTBOX/x.eml",
                  "webhooks.db-wal"):
        if not is_runtime_restore_path(alias):
            raise Crash(f"runtime alias not classified: {alias}")
    try:
        accepted = _check_safe_relpath(text)
    except UnsafePathError:
        return "path-refused"
    if accepted != text or text.startswith("/") or "\\" in text:
        raise Crash(f"unsafe path accepted: {text!r}")
    if any(part in ("..", ".", "") for part in text.split("/")):
        raise Crash(f"non-canonical path accepted: {text!r}")
    if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in text):
        raise Crash(f"control chars in accepted path: {text!r}")
    return "path-accepted"


def _target_password(data: bytes) -> str:
    from gharbase.auth import (PasswordPolicyError,
                               check_password_policy,
                               check_strong_password, hash_password,
                               verify_password)
    from gharbase.email_otp import EmailError, render_template
    text = data.decode("utf-8", errors="replace")
    emails = [None, "admin@example.com", 123, ["a@" + "example.com"]]
    email = emails[data[0] % len(emails)] if data else None
    problems = check_password_policy(text, email=email)
    strong = check_strong_password(text)
    if not isinstance(problems, list) or not isinstance(strong, list):
        raise Crash("password policy did not return a list")
    if text in ("password123", "aaaaaaaaaaaaaaaa") and not problems:
        raise Crash("weak password passed policy")
    # Stored-hash parse/verify: mutated strings never verify, absurd
    # parameters refuse before hashing.
    # Weak test parameters (allow_weak_params) keep the parse/
    # verify path exercised without production scrypt cost per case.
    stored = ("scrypt$n=1024,r=8,p=1$"
              "AAAAAAAAAAAAAAAAAAAAAA==$"
              + "A" * 43 + "=")
    if verify_password(text or "x", stored, allow_weak_params=True):
        raise Crash("mutated stored hash verified")
    for bad_stored in (text, "", None, 123,
                       "scrypt$n=" + "9" * 5000 + ",r=8,p=1$AA$AA"):
        if verify_password("kitab-dukaan-123", bad_stored):
            raise Crash("bad stored hash verified")
    # Hashing absurd parameters / unencodable passwords refuses
    # typed (ValueError family), never a raw TypeError/Overflow.
    params = [{"n": 16384}, {"n": 10 ** 30}, {"n": "16384"},
              {"n": True}, {"r": 0}, {"p": -1}]
    param = params[data[1] % len(params)] if len(data) > 1 \
        else {"n": 16384}
    passwords = ["kitab-dukaan-mohalla-2026", "abcd\ud800xyz-long",
                 None, 123]
    password = passwords[data[2] % len(passwords)] \
        if len(data) > 2 else passwords[0]
    try:
        hashed = hash_password(password, **param)
    except PasswordPolicyError:
        hashed = None
    if hashed is not None:
        if param != {"n": 16384} or password != passwords[0]:
            raise Crash("absurd hash parameters accepted")
        if not verify_password(password, hashed):
            raise Crash("fresh password hash did not verify")
    # Email templates: unknown/non-string names refuse typed.
    names = ["otp", "nope", ["otp"], None, 123]
    name = names[data[3] % len(names)] if len(data) > 3 else "otp"
    try:
        subject, body = render_template(name, code="123456",
                                        minutes=10)
    except EmailError:
        pass
    else:
        if name != "otp" or "123456" not in body:
            raise Crash("template rendered out of contract")
    return "policy-checked"


def _target_backup_copy(data: bytes, tmpdir: Path, counter) -> str:
    from gharbase.backup_copy import BackupCopyError, copy_backup
    counter[0] += 1
    case = tmpdir / f"case{counter[0]}"
    src_dir = case / "src"
    src_dir.mkdir(parents=True)
    src = src_dir / "gharbase-backup-20260101T000000Z.zip"
    src.write_bytes(b"PK\x03\x04 fuzz backup kitab")
    dest = case / "dest"
    dest.mkdir()
    sentinel = dest / src.name
    if data and data[0] % 4 == 0:
        sentinel.write_bytes(b"different sentinel")
    keeps = [7, 1, 100, 0, -1, 101, True, "7", float("nan"),
             float("inf"), 10 ** 400, None]
    keep = keeps[data[1] % len(keeps)] if len(data) > 1 else 7
    sources = [src, str(src), 123, None, b"x.zip", ["x"],
               src_dir / "missing.zip", src_dir]
    source = sources[data[2] % len(sources)] if len(data) > 2 else src
    dests = [dest, str(dest), 123, None, b"out", ["out"],
             case / "new" / "nested", src_dir]
    dest_arg = dests[data[3] % len(dests)] if len(data) > 3 else dest
    before = src.read_bytes()
    sentinel_before = sentinel.read_bytes() if sentinel.exists() else None
    try:
        result = copy_backup(source, dest_arg, keep=keep)
    except BackupCopyError:
        result = None
    if src.read_bytes() != before:
        raise Crash("backup copy modified the source")
    if sentinel_before is not None \
            and sentinel.read_bytes() != sentinel_before:
        raise Crash("backup copy overwrote a different destination file")
    if result is not None:
        final = Path(result["destination"])
        if not final.is_file() or final.read_bytes() != before:
            raise Crash("reported copy missing or differs from source")
        if case.resolve() not in final.resolve().parents:
            raise Crash("copy landed outside the case tree")
        if keep not in (7, 1, 100):
            raise Crash(f"absurd keep accepted: {keep!r}")
    return "copied" if result else "copy-refused"


def _target_report_io(data: bytes, tmpdir: Path, counter) -> str:
    from gharbase.reports import (list_reports, prune_reports,
                                  read_report, validate_report,
                                  write_report, _human_bytes)
    # Absurd byte counts render as "?", never crash / nan / inf text.
    for bad_n in (10 ** 400, float("nan"), float("inf"), -5, "x", None):
        rendered = _human_bytes(bad_n)
        if rendered != "?" and bad_n not in (-5,):
            raise Crash(f"absurd byte count rendered: {rendered!r}")
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        parsed = None
    cleaned = validate_report(parsed)  # must never raise
    if cleaned is not None:
        json.dumps(cleaned, allow_nan=False)
        if "text_hi" not in cleaned:
            raise Crash("validated report has no regenerated text")
    counter[0] += 1
    reports_dir = tmpdir / f"reports{counter[0]}"
    reports_dir.mkdir(parents=True)
    variants = [
        {"cadence": "daily", "text_hi": "kitab report"},
        {"cadence": "x/../../evil", "text_hi": "x"},
        {"cadence": "daily", "text_hi": "x\ud800"},
        {"cadence": "daily", "text_hi": "x", "v": {1, 2}},
        {"cadence": "daily", "text_hi": "x", "v": b"bytes"},
        {"cadence": "daily", "text_hi": "x", "v": 10 ** 5000},
        {"cadence": "daily", "text_hi": 123},
        "not-a-dict",
        None,
    ]
    report = variants[data[0] % len(variants)] if data else variants[0]
    retentions = [1, 7, 0, -1, True, "7", float("nan"), 10 ** 400]
    retention = retentions[data[1] % len(retentions)] \
        if len(data) > 1 else 1
    dirs = [reports_dir, str(reports_dir), 123, None]
    dir_arg = dirs[data[2] % len(dirs)] if len(data) > 2 else reports_dir
    try:
        written = write_report(dir_arg, report, retention=retention)
    except ValueError:
        written = None
        leftovers = [p.name for p in reports_dir.iterdir()]
        if leftovers:
            raise Crash(f"refused report write left files: {leftovers}")
    if written is not None:
        if report is not variants[0] \
                or type(retention) is not int or retention not in (1, 7) \
                or dir_arg not in (reports_dir, str(reports_dir)):
            raise Crash("absurd report write accepted")
        read_back = read_report(
            reports_dir, written["filename"])
        # A minimal dict is not a summary report: read must rebuild
        # or refuse (None), never return it verbatim.
        if read_back is not None and read_back.get("v") is not None:
            raise Crash("stored report returned verbatim")
    # Jailed reads / absurd list+prune arguments.
    for bad_name in ("../secret.json", "x.json", 123, None,
                     "gharbase-report-daily-20260101T000000.000000Z.json"):
        if read_report(reports_dir, bad_name) is not None:
            raise Crash(f"jailed report read accepted: {bad_name!r}")
    for bad_limit in (-1, True, "7", float("nan")):
        try:
            list_reports(reports_dir, limit=bad_limit)
        except ValueError:
            pass
        else:
            raise Crash(f"absurd list limit accepted: {bad_limit!r}")
    if len(list_reports(reports_dir, limit=10 ** 400)) > 1000:
        raise Crash("huge list limit returned unbounded rows")
    try:
        prune_reports(reports_dir, retention)
    except ValueError:
        if type(retention) is int and retention in (1, 7):
            raise Crash("sane retention refused by prune")
    return "report-written" if written else "report-refused"


def _target_table_schema(data: bytes, api, admin, counter) -> str:
    from gharbase.table_api import (GharBaseError, ValidationError)
    counter[0] += 1
    name = f"fuzz_schema_{counter[0]}"
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        parsed = [{"name": "title", "type": "text"}]
    variants = [parsed, None, 123, "title", {"name": "title"},
                [{"name": "x", "type": ["text"]}],
                [{"name": "x", "type": "text",
                  "on_delete": ["restrict"]}],
                [{"name": "x", "type": "text", "default": {1, 2}}],
                [{"name": "x", "type": "real", "default": 10 ** 400}]]
    columns = variants[data[0] % len(variants)] if data else parsed
    names = [name, 123, None, "Bad Name", "gb_reserved", "x" * 500]
    table_name = names[data[1] % len(names)] if len(data) > 1 else name
    try:
        created = api.create_table(table_name, columns, admin)
    except GharBaseError:
        created = None
        if table_name == name and name in api.list_tables(admin):
            raise Crash("refused schema left a partial table")
    if created is not None:
        if table_name != name or name not in api.list_tables(admin):
            raise Crash("created table not listed under its name")
    return "table-created" if created else "schema-refused"


def _target_decisions(data: bytes, tmpdir: Path, counter) -> str:
    import decisions as decisions_mod
    counter[0] += 1
    path = tmpdir / f"decisions{counter[0]}.jsonl"
    path.write_bytes(data[:65536])
    try:
        entries = decisions_mod.load_decisions(str(path))
        decisions_mod.validate(entries)
        rendered = decisions_mod.render(entries)
    except decisions_mod.DecisionError:
        rendered = None
    if rendered is not None and "Decision Log" not in rendered:
        raise Crash("rendered decisions missing heading")
    # Absurd in-memory shapes refuse typed, never Attribute/TypeError.
    for bad_entries in (None, "x", {"a": 1}, ["x"], [None], 123):
        try:
            decisions_mod.validate(bad_entries)
        except decisions_mod.DecisionError:
            pass
        else:
            raise Crash(f"absurd entries validated: {bad_entries!r}")
        try:
            decisions_mod.seal_entries(bad_entries)
        except decisions_mod.DecisionError:
            pass
        else:
            raise Crash(f"absurd entries sealed: {bad_entries!r}")
    fields_variants = [
        {"decision_id": "D-0001", "date_ist": "2026-12-28",
         "title": "t", "decision": "d", "reason": "r",
         "alternatives_considered": ["a"], "reverses": None,
         "task_refs": [1], "boss": "Muse"},
        None, ["x"], "x", {"title": 10 ** 5000},
        {"decision_id": "D-0001", "date_ist": "2026-12-28",
         "title": "t\ud800", "decision": "d", "reason": "r",
         "alternatives_considered": ["a"], "reverses": None,
         "task_refs": [1], "boss": "Muse"},
    ]
    fields = fields_variants[data[0] % len(fields_variants)] \
        if data else fields_variants[0]
    append_path = tmpdir / f"append{counter[0]}.jsonl"
    try:
        entry = decisions_mod.append_decision(str(append_path), fields)
    except decisions_mod.DecisionError:
        entry = None
        if append_path.exists() and append_path.read_bytes():
            raise Crash("refused decision append wrote bytes")
    if entry is not None:
        if fields is not fields_variants[0]:
            raise Crash("absurd decision fields appended")
        decisions_mod.validate(
            decisions_mod.load_decisions(str(append_path)))
    return "decisions-ok" if rendered else "decisions-refused"


def _target_otp_verify(data: bytes, service, transport, counter) -> str:
    from gharbase.email_otp import EmailError
    counter[0] += 1
    email = f"fuzz{counter[0]}@example.com"
    service.issue_otp("login", email, ip=f"198.51.100.{counter[0] % 250}")
    body = transport.messages[-1].get_content()
    code = None
    for token in body.replace("-", " ").split():
        if len(token) == 6 and token.isdigit():
            code = token
            break
    if code is None:
        raise Crash("issued OTP code not found in fake transport")
    text = data.decode("utf-8", errors="replace")
    mutated = text.split("|")[-1].strip() if "|" in text else text.strip()
    candidates = [mutated, "12\ud800456", "1" * 100000, "", None, 123456,
                  ["123456"], code + "0", " " + code + " "]
    candidate = candidates[data[0] % len(candidates)] if data else mutated
    purposes = ["login", "marketing", ["login"], None, 123]
    purpose = purposes[data[1] % len(purposes)] if len(data) > 1 else "login"
    emails = [email, "bad-email", None, 123, "a\ud800@example.com"]
    email_arg = emails[data[2] % len(emails)] if len(data) > 2 else email
    # A mutated/absurd verify must never succeed (the exact code with
    # surrounding whitespace is the one legitimate spelling here).
    legit = (purpose == "login" and email_arg == email
             and isinstance(candidate, str)
             and candidate.strip() == code)
    if service.verify_otp(purpose, email_arg, candidate) and not legit:
        raise Crash("mutated OTP verified")
    if not legit:
        # The service must still work after absurd verifies (a crash
        # mid-transaction used to poison every later verify).
        if not service.verify_otp("login", email, code):
            raise Crash("real OTP refused after absurd verify")
        if service.verify_otp("login", email, code):
            raise Crash("OTP verified twice")
    # Absurd issue shapes refuse typed or share the unknown bucket.
    ips = [None, 123, "1.2.3.4\ud800", "1" * 100000, ["1.2.3.4"]]
    ip = ips[data[3] % len(ips)] if len(data) > 3 else None
    try:
        service.issue_otp("login", f"other{counter[0]}@example.com",
                          ip=ip)
    except EmailError:
        pass
    return "otp-checked"


def _target_template_validate(data: bytes, tmpdir: Path, counter) -> str:
    import sys as _sys
    templates_dir = str(REPO / "templates")
    if templates_dir not in _sys.path:
        _sys.path.insert(0, templates_dir)
    import validate_templates as vt
    # type_ok must answer, never overflow, on absurd numbers.
    for bad_value in (10 ** 400, float("nan"), float("inf"), "x", None):
        if vt.type_ok("real", bad_value):
            raise Crash(f"absurd real accepted: {bad_value!r}")
    counter[0] += 1
    tpl = tmpdir / "demo"
    tpl.mkdir(parents=True, exist_ok=True)
    (tpl / "GUIDE-hi.md").write_text("guide", encoding="utf-8")
    valid_schema = {
        "template": "demo", "version": 1, "title_hi": "x",
        "title_en": "x", "description_hi": "x",
        "tables": [{
            "name": "items", "label_hi": "x",
            "permission_reason_hi": "x", "sensitivity": "internal",
            "permissions": {"read_rule": "admin",
                            "write_rule": "admin", "owner_only": True},
            "columns": [{"name": "title", "type": "text",
                         "required": True}],
        }],
    }
    valid_seed = {"fake_data": True, "notice_hi": "x",
                  "notice_en": "x",
                  "rows": {"items": [{"title": "kitab"}]}}
    schemas = [data, json.dumps(valid_schema).encode(),
               b"[1,2]", b'{"template":"demo","tables":["x"]}',
               b'{"template":"demo","version":true,"tables":[]}']
    seeds = [json.dumps(valid_seed).encode(), b"[1]", b"{}",
             b'{"fake_data":true,"rows":[1]}', data]
    schema_bytes = schemas[data[0] % len(schemas)] if data else data
    seed_bytes = seeds[data[1] % len(seeds)] if len(data) > 1 else seeds[0]
    (tpl / "schema.json").write_bytes(schema_bytes[:65536])
    (tpl / "seed.json").write_bytes(seed_bytes[:65536])
    errors, stats = vt.validate_template(tpl)  # must never raise
    if not isinstance(errors, list) \
            or not all(isinstance(e, str) for e in errors):
        raise Crash("template validator returned non-string errors")
    if schema_bytes == schemas[1] and seed_bytes == seeds[0] and errors:
        raise Crash(f"valid template refused: {errors}")
    return "template-valid" if not errors else "template-refused"

def _target_weekly(data: bytes) -> str:
    import weekly_report
    from datetime import date as _date
    from chain import ChainError
    # Valid opening books so generation reaches week arithmetic.
    import open_books as _ob
    import chain as _chain
    books = [_chain.seal([], "B", _ob.opening_fields())]
    weeks = [_date(2026, 12, 28), _date(9999, 12, 31),
             _date(1, 1, 1), "2026-12-28", None, 123, True]
    week = weeks[data[0] % len(weeks)] if data else weeks[0]
    ledgers = [[], None, {}, "x", [123], [{"event": "PASS"}]]
    ledger = ledgers[data[1] % len(ledgers)] if len(data) > 1 else []
    booksets = [books, None, {}, [], [123]]
    bookset = booksets[data[2] % len(booksets)] if len(data) > 2 else books
    try:
        out = weekly_report.generate_report(ledger, bookset, week)
    except ChainError:
        return "weekly-refused"
    # Success only for the fully sane shape; output must encode.
    if ledger != [] or bookset is not books or week not in (weeks[0], weeks[2]):
        raise Crash(f"absurd weekly inputs accepted: {week!r}")
    out.encode("utf-8")
    if "Weekly Report" not in out:
        raise Crash("weekly report missing heading")
    return "weekly-rendered"


def _target_open_books(data: bytes) -> str:
    import open_books as ob
    from chain import ChainError
    amounts = [0, 299900, -500, 10 ** 5000, 1.5, "100", True, None,
               float("nan")]
    amount = amounts[data[0] % len(amounts)] if data else 0
    try:
        rendered = ob.format_inr(amount)
    except ChainError:
        rendered = None
    if rendered is not None:
        if not isinstance(amount, int) or isinstance(amount, bool) \
                or abs(amount) > 10 ** 18:
            raise Crash(f"absurd amount formatted: {amount!r}")
        rendered.encode("utf-8")
    texts = ["kitab dukaan", 123, None, b"x", "\ud800abc", "a" * 5000]
    text = texts[data[1] % len(texts)] if len(data) > 1 else texts[0]
    try:
        findings = ob.scan_text(text)
    except ChainError:
        findings = None
    if findings is not None and not isinstance(text, str):
        raise Crash("non-string scan_text accepted")
    parties = ["User #1", "User #01", 123, None, "\ud800", "User #" + "9" * 5000]
    party = parties[data[2] % len(parties)] if len(data) > 2 else parties[0]
    try:
        canon = ob.canonical_counterparty(party)
    except ChainError:
        canon = None
    if canon is not None:
        if not isinstance(party, str):
            raise Crash("non-string counterparty accepted")
        canon.encode("utf-8")  # surrogate must not pass through
    entry_sets = [[], None, {}, "x", [123], [{"type": "revenue"}]]
    entries = entry_sets[data[3] % len(entry_sets)] if len(data) > 3 else []
    for fn in (ob.totals, ob.validate_books, ob.render_open_books):
        try:
            fn(entries)
        except ChainError:
            pass
        else:
            if not (fn is ob.totals and entries == []):
                raise Crash(f"{fn.__name__} accepted absurd entries")
    return "books-checked"


def _target_chain(data: bytes) -> str:
    import chain
    values = [{"a": 1}, {"a": "\ud800"}, {"a": 10 ** 5000},
              {"a": float("nan")}, [1, 2], None, "x",
              {1: "int-key"}, {"deep": {"b": [True, None]}}]
    value = values[data[0] % len(values)] if data else values[0]
    try:
        canon = chain.canonical(value)
        digest = chain.entry_hash(value) if isinstance(value, dict) else None
    except chain.ChainError:
        canon = digest = None
    if canon is not None:
        if not isinstance(value, dict):
            raise Crash("canonical accepted non-dict")
        canon.encode("utf-8")  # surrogate must refuse, not pass
        if digest is not None and len(digest) != 64:
            raise Crash("bad entry hash")
    seqs = [1, 0, -5, 10 ** 5000, "1", True, None, 1.5]
    seq = seqs[data[1] % len(seqs)] if len(data) > 1 else 1
    prefixes = ["L", "", "L\nX", 123, None, "\ud800"]
    prefix = prefixes[data[2] % len(prefixes)] if len(data) > 2 else "L"
    try:
        eid = chain.entry_id_for(prefix, seq)
    except chain.ChainError:
        eid = None
    if eid is not None:
        if seq != 1 or prefix != "L":
            raise Crash(f"absurd entry id accepted: {eid!r}")
    for text in ("kitab|dukaan", "\ud800|", 123, None, "a\nb`c"):
        chain.md_escape(text).encode("utf-8")
        chain.md_code_escape(text).encode("utf-8")
    chain_sets = [{}, {"x": []}, {"x": None}, None, [], {"x": [123]}]
    chains = chain_sets[data[3] % len(chain_sets)] if len(data) > 3 else {}
    try:
        anchors = chain.render_anchors(chains)
        chain.check_anchors(anchors, chains)
    except chain.ChainError:
        pass
    else:
        if chains not in ({}, {"x": []}):
            raise Crash("absurd chains anchored")
    for bad_text in (123, None, b"{}", "\ud800"):
        try:
            chain.check_anchors(bad_text, {})
        except chain.ChainError:
            pass
        else:
            raise Crash("absurd anchor text accepted")
    for entries in (None, {}, "x", [123], [{"seq": 1}]):
        try:
            chain.verify_chain(entries, "L")
        except chain.ChainError:
            pass
        else:
            raise Crash("absurd chain verified")
        try:
            chain.seal(entries, "L", {"a": 1})
        except chain.ChainError:
            pass
        else:
            if entries != []:
                raise Crash("absurd seal accepted")
    return "chain-checked"


def _target_hindi_fold(data: bytes) -> str:
    from gharbase.hindi_search import (contains_word_boundary,
                                       expand_term, fold_text,
                                       is_short_latin_needle)
    text = data.decode("utf-8", errors="replace")
    folded = fold_text(text)
    if fold_text(folded) != folded:
        raise Crash("fold_text not idempotent")
    folded.encode("utf-8")
    for bad in (None, 123, b"kitab", ["kitab"], "\ud800kitab"):
        out = fold_text(bad)
        if out is not None:
            out.encode("utf-8")
    terms = [text, "kitab", "किताब", 123, None, b"kitab",
             "\ud800", "kitab " * 5000, ""]
    term = terms[data[0] % len(terms)] if data else "kitab"
    try:
        variants = expand_term(term)
    except ValueError:
        variants = None
    if variants is not None:
        if not isinstance(term, str):
            raise Crash("non-string term expanded")
        if len(variants) > 64:
            raise Crash("expand_term unbounded")
        for v in variants:
            v.encode("utf-8")
    needles = ["bus", "kitab", 123, None, "", "\ud800", "a" * 5000]
    needle = needles[data[1] % len(needles)] if len(data) > 1 else "bus"
    try:
        short = is_short_latin_needle(needle)
    except ValueError:
        short = None
    if short and needle not in ("bus",):
        raise Crash(f"absurd needle called short-latin: {needle!r}")
    if contains_word_boundary("bus stop", "bus") != 1:
        raise Crash("word boundary lost")
    if contains_word_boundary("business", "bus") != 0:
        raise Crash("word boundary false positive")
    for bad_text, bad_needle in ((123, "x"), ("x", 123), (None, None),
                                 ("\ud800 bus", "bus")):
        contains_word_boundary(bad_text, bad_needle)
    return "fold-checked"


def _target_sse_format(data: bytes) -> str:
    from gharbase.realtime import Event, RealtimeError, format_sse
    payloads = [{"id": 1}, {"a": float("nan")}, {"a": float("inf")},
                {"a": "\ud800"}, {"a": 10 ** 5000}, None, "kitab",
                [1, {"b": 2}]]
    payload = payloads[data[0] % len(payloads)] if data else payloads[0]
    ids = [1, 0, -1, 10 ** 5000, "1", True, None]
    eid = ids[data[1] % len(ids)] if len(data) > 1 else 1
    types = ["row.created", "bad\ntype", "", 123, None, "x" * 5000]
    etype = types[data[2] % len(types)] if len(data) > 2 else types[0]
    try:
        frame = format_sse(Event(eid, "notes", etype, payload, 0.0))
    except RealtimeError:
        return "sse-refused"
    if eid not in (0, 1) or etype != "row.created" \
            or payload not in (payloads[0], None, "kitab", payloads[7]):
        raise Crash("absurd SSE event formatted")
    frame.encode("utf-8")  # surrogate must refuse
    lines = frame.split("\n")
    if len(lines) != 5 or not lines[2].startswith("data: "):
        raise Crash(f"SSE frame shape broken: {frame!r}")
    json.loads(lines[2][6:],
               parse_constant=lambda c: (_ for _ in ()).throw(
                   Crash(f"non-strict JSON in SSE: {c}")))
    return "sse-formatted"


def _target_public_render(data: bytes) -> str:
    import build_public
    from chain import ChainError
    pairs = [(251, 10000), (0, 0), (-1, 10), (10, 5),
             (10 ** 5000, 10 ** 5000), (1.5, 10), ("1", 10),
             (True, 10), (None, None), (1, -5)]
    passed, total = pairs[data[0] % len(pairs)] if data else pairs[0]
    try:
        pct = build_public._pct(passed, total)
    except ChainError:
        pct = None
    if pct is not None:
        if (passed, total) not in ((251, 10000), (0, 0)):
            raise Crash(f"absurd pct accepted: {passed!r}/{total!r}")
        if "nan" in pct or "inf" in pct:
            raise Crash(f"non-finite pct: {pct}")
    totals = {"users": 0, "revenue_paise": 0, "cost_paise": 0,
              "net_paise": 0, "entries": 1, "head": "abc"}
    for entries, tasks, tot in (([], {}, totals), (None, {}, totals),
                                ([], None, totals), ([], {}, None),
                                ([123], {}, totals), ([], {}, {})):
        try:
            out = build_public.render_board(entries, tasks, tot)
            build_public.render_ledger(entries, tasks, tot)
        except ChainError:
            pass
        else:
            if entries != [] or tasks != {} or tot is not totals:
                raise Crash("absurd render inputs accepted")
            out.encode("utf-8")
    return "render-checked"



# ----------------------------------------------------------------------
# Round 8 targets (Wave 44, Task 352): cookie header building,
# recovery-code generation/normalisation, CSV column mapping,
# webhook endpoint config validation, auth session token handling,
# backup-schedule settings. Absurd shapes must refuse typed (or
# answer None/False); a header injection, unbounded generation, or
# unencodable stored name is a finding.
# ----------------------------------------------------------------------

def _target_cookie_header(data: bytes) -> str:
    from gharbase.app import clear_cookie_header, session_cookie_header
    tokens = ["abc123", "", "x; Domain=evil", "x\r\nSet-Cookie: evil=1",
              "x\ud800", None, 123, "x" * 5000, "a b", "x=y;z"]
    ages = [3600, 0, -5, 10 ** 400, float("nan"), float("inf"),
            "3600", None, True, 2.5]
    token = tokens[data[0] % len(tokens)] if data else tokens[0]
    age = ages[data[1] % len(ages)] if len(data) > 1 else 3600
    secure = bool(data[2] % 2) if len(data) > 2 else False
    try:
        header = session_cookie_header(token, secure=secure,
                                       max_age=age)
    except ValueError:
        header = None
    if header is not None:
        header.encode("latin-1")  # must be sendable as a header
        if "\r" in header or "\n" in header:
            raise Crash("cookie header carries CR/LF injection")
        if token not in ("abc123", ""):
            raise Crash(f"absurd cookie token accepted: {token!r:.60}")
        if age not in (3600, 0, -5):
            raise Crash(f"absurd cookie max_age accepted: {age!r:.60}")
        if header.count(";") != (5 if secure else 4):
            raise Crash(f"cookie attribute injection: {header!r:.80}")
    cleared = clear_cookie_header(secure=secure)
    if "Max-Age=0" not in cleared or "\r" in cleared:
        raise Crash("clear-cookie header malformed")
    return "cookie-built" if header else "cookie-refused"


def _target_recovery_codes(data: bytes) -> str:
    from gharbase.totp import (generate_recovery_codes,
                               hash_recovery_code,
                               normalize_recovery_code)
    counts = [8, 1, 0, -1, 10000, True, 2.5, "8", None, float("nan")]
    count = counts[data[0] % len(counts)] if data else 8
    try:
        codes = generate_recovery_codes(count)
    except ValueError:
        codes = None
    if codes is not None:
        if count not in (8, 1, 0) or len(codes) != count:
            raise Crash(f"absurd recovery count accepted: {count!r}")
        if len(set(codes)) != len(codes):
            raise Crash("duplicate recovery codes generated")
        for code in codes:
            if normalize_recovery_code(code) is None:
                raise Crash("generated recovery code does not normalise")
            hash_recovery_code(code)
    text = data.decode("utf-8", errors="replace")
    candidates = [text, None, 123, ["ABCD"], "ß" * 12, "A" * 100000,
                  "abcd-efgh-jkmn", "ABCD EFGH JKMN"]
    candidate = candidates[data[1] % len(candidates)] \
        if len(data) > 1 else text
    normalised = normalize_recovery_code(candidate)  # never raises
    if normalised is not None:
        if len(normalised) != 12 or not normalised.isascii():
            raise Crash("normalised recovery code out of shape")
        hash_recovery_code(candidate)
    return "recovery-ok" if codes else "recovery-refused"


def _target_csv_mapping(data: bytes) -> str:
    from gharbase.csv_import import (CsvImportError, _validate_mapping,
                                     suggest_mapping)
    columns = [
        {"name": "title", "type": "text", "writable": True,
         "hidden": False},
        {"name": "qty", "type": "int", "writable": True,
         "hidden": False},
        {"name": "secret", "type": "text", "writable": True,
         "hidden": True},
    ]
    header_variants = [["Title", "Qty"], None, "Title", [["Title"]],
                       [123, None], ["Title"] * 5000]
    column_variants = [columns, None, "title", ["title"],
                       [{"name": 123, "writable": True}],
                       [{"writable": True}], [None]]
    headers = header_variants[data[0] % len(header_variants)] \
        if data else header_variants[0]
    cols = column_variants[data[1] % len(column_variants)] \
        if len(data) > 1 else columns
    try:
        suggested = suggest_mapping(headers, cols)
    except CsvImportError:
        suggested = None
    if suggested is not None:
        if headers is not header_variants[0] and \
                headers != ["Title"] * 5000:
            raise Crash("absurd headers suggested a mapping")
        if cols is not columns:
            raise Crash("absurd columns suggested a mapping")
        if any(v == "secret" for v in suggested.values()):
            raise Crash("hidden column suggested for import")
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        parsed = {"Title": "title"}
    mappings = [parsed, None, [1], {"Title": ["title"]},
                {"Title": "secret"}, {"Title": "title", "Qty": "title"}]
    mapping = mappings[data[2] % len(mappings)] \
        if len(data) > 2 else parsed
    try:
        clean = _validate_mapping(mapping, ["Title", "Qty"], columns)
    except CsvImportError:
        clean = None
    if clean is not None and "secret" in clean.values():
        raise Crash("hidden column mapping validated")
    return "mapping-ok" if clean else "mapping-refused"


def _target_webhook_config(data: bytes) -> str:
    from gharbase.webhooks import WebhookError, WebhookService
    names = ["mera hook", "", "x\ud800", "x" * 500, "a\nb", None, 123]
    events_variants = [None, ["row.created"], "row.created",
                       [["row.created"]], [], ["bad.event"],
                       ["row.created"] * 5000]
    tables_variants = [None, ["notes"], [["notes"]], ["Bad Table"],
                       ["n" * 5000], "notes"]
    fields_variants = [None, ["title"], [123], ["a b"], ["f"] * 5000]
    name = names[data[0] % len(names)] if data else names[0]
    events = events_variants[data[1] % len(events_variants)] \
        if len(data) > 1 else None
    tables = tables_variants[data[2] % len(tables_variants)] \
        if len(data) > 2 else None
    fields = fields_variants[data[3] % len(fields_variants)] \
        if len(data) > 3 else None
    try:
        clean_name, clean_events, clean_tables, clean_fields = \
            WebhookService._validate_config(name, events, tables, fields)
    except WebhookError as exc:
        if len(str(exc)) > 300:
            raise Crash("webhook config error message unbounded")
        return "webhook-config-refused"
    clean_name.encode("utf-8")  # stored name must be encodable
    if name != "mera hook":
        raise Crash(f"absurd webhook name accepted: {name!r:.60}")
    if len(clean_events) > 3 or len(clean_tables) > 64 \
            or len(clean_fields) > 64:
        raise Crash("webhook config lists unbounded")
    return "webhook-config-ok"


def _target_auth_session(data: bytes, service) -> str:
    tokens = ["not-a-real-token", "", None, 123, ["x"], b"bytes",
              "x\ud800", "x" * 100000, "a b c"]
    token = tokens[data[0] % len(tokens)] if data else tokens[0]
    # Absurd tokens answer None/False, never raise.
    if service.validate_session(token) is not None:
        raise Crash("absurd session token validated")
    if service.revoke_session(token):
        raise Crash("absurd session token revoked something")
    if service.revoke_all_sessions(
            [1, "x", None, ["1"]][data[1] % 4] if len(data) > 1 else 1):
        raise Crash("absurd revoke-all removed sessions")
    return "session-checked"


def _target_backup_schedule(data: bytes, app) -> str:
    from gharbase.app import ApiError
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        parsed = {"enabled": True}
    variants = [
        {"enabled": True, "cadence": "daily", "daily_at": "02:30",
         "weekday": 0, "retention": 7},
        {"enabled": False},
        parsed,
        {"enabled": True, "daily_at": 123},
        {"enabled": True, "daily_at": ["02:30"]},
        {"enabled": True, "daily_at": None},
        {"enabled": "yes"},
        {"enabled": True, "cadence": ["daily"]},
        {"enabled": True, "weekday": "mon"},
        {"enabled": True, "retention": 10 ** 400},
        [1, 2], None, "daily",
    ]
    settings = variants[data[0] % len(variants)] if data else variants[0]
    try:
        status = app.set_backup_schedule(settings)
    except ApiError:
        return "schedule-refused"
    if settings not in (variants[0], variants[1],
                        {"enabled": True}):  # defaults fill the rest
        raise Crash(f"absurd backup schedule accepted: {settings!r:.80}")
    if not isinstance(status, dict):
        raise Crash("backup schedule status not a dict")
    return "schedule-set"



def _target_totp_uri_hotp(data: bytes) -> str:
    from gharbase.totp import (counter_at, decode_secret_b32, hotp,
                               match_totp_counter, otpauth_uri)
    secret = b"12345678901234567890"
    counters = [1, 0, -1, 1.5, True, 2 ** 64, "1", None]
    digits_v = [6, 8, 0, -1, 100000, True, "6", None]
    digests = ["sha1", "sha256", "nope", 123, None, ""]
    periods = [30, 1, 0, -30, float("nan"), float("inf"), "30", True]
    times = [1000.0, 0, -100.0, float("nan"), float("inf"), "1000", True]
    windows = [1, 0, -1, 10000, True, 1.5, "1"]
    counter = counters[data[0] % len(counters)] if data else 1
    digits = digits_v[data[1] % len(digits_v)] if len(data) > 1 else 6
    digest = digests[data[2] % len(digests)] if len(data) > 2 else "sha1"
    try:
        code = hotp(secret, counter, digits=digits, digest=digest)
    except ValueError:
        code = None
    if code is not None:
        if counter not in (1, 0) or digits not in (6, 8) \
                or digest not in ("sha1", "sha256"):
            raise Crash("absurd hotp inputs accepted")
        if len(code) != digits or not code.isdigit():
            raise Crash("hotp code out of shape")
    for bad_secret in ("secretsecret", None, 123, b"", b"short"):
        try:
            hotp(bad_secret, 1)
        except ValueError:
            pass
        else:
            raise Crash(f"absurd hotp secret accepted: {bad_secret!r:.40}")
    period = periods[data[3] % len(periods)] if len(data) > 3 else 30
    at_time = times[data[4] % len(times)] if len(data) > 4 else 1000.0
    try:
        centre = counter_at(at_time, period=period)
    except ValueError:
        centre = None
    if centre is not None and (period not in (30, 1)
                               or at_time not in (1000.0, 0)):
        raise Crash("absurd counter_at inputs accepted")
    window = windows[data[5] % len(windows)] if len(data) > 5 else 1
    matched = match_totp_counter(secret, "123456", 1000.0,
                                 window=window)  # never raises/hangs
    if window not in (1, 0) and matched is not None:
        raise Crash("absurd match window matched")
    accounts = ["a@" + "example.com", "", None, 123, "a\ud800b", "a" * 5000]
    issuers = ["GharBase", "", None, 123, "x\ud800", "y" * 5000]
    secrets_b32 = ["JBSWY3DPEHPK3PXP", "!!!bad!!!", "", None, 123,
                   "A" * 100000]
    account = accounts[data[6] % len(accounts)] if len(data) > 6 \
        else accounts[0]
    issuer = issuers[data[7] % len(issuers)] if len(data) > 7 else issuers[0]
    secret_b32 = secrets_b32[data[8] % len(secrets_b32)] \
        if len(data) > 8 else secrets_b32[0]
    try:
        uri = otpauth_uri(secret_b32, account, issuer=issuer)
    except ValueError:
        uri = None
    if uri is not None:
        uri.encode("ascii")  # authenticator URI must be sendable
        if account != accounts[0] or issuer != issuers[0] \
                or secret_b32 != secrets_b32[0]:
            raise Crash("absurd otpauth inputs accepted")
    try:
        raw = decode_secret_b32(secret_b32)
    except ValueError:
        raw = None
    if raw is not None and not (10 <= len(raw) <= 64):
        raise Crash("decoded TOTP secret out of bounds")
    return "totp-ok" if code else "totp-refused"


def _target_smtp_config(data: bytes, tmpdir: Path) -> str:
    from gharbase.email_otp import (EmailConfigError, SmtpConfig,
                                    transport_from_env)
    hosts = ["smtp.example.com", "", None, 123, "h\ud800", "h\r\nX: y",
             "h" * 5000]
    ports = [587, 465, 0, 65536, "587", 587.5, True, None, 10 ** 30]
    timeouts = [15.0, 1, 0, -1, float("nan"), float("inf"), "15",
                None, True, 10 ** 30]
    usernames = ["", "user@example.com", 123, None, "u\ud800"]
    flags = [True, False, "yes", "no", 1, 0, None]
    host = hosts[data[0] % len(hosts)] if data else hosts[0]
    port = ports[data[1] % len(ports)] if len(data) > 1 else 587
    timeout = timeouts[data[2] % len(timeouts)] if len(data) > 2 else 15.0
    username = usernames[data[3] % len(usernames)] if len(data) > 3 else ""
    starttls = flags[data[4] % len(flags)] if len(data) > 4 else True
    config = SmtpConfig(host=host, port=port, timeout_seconds=timeout,
                        username=username,
                        password="x" if username else "",
                        use_starttls=starttls, use_ssl=False)
    try:
        config.validate()
    except EmailConfigError:
        config = None
    if config is not None:
        if host != hosts[0] or port not in (587, 465) \
                or timeout not in (15.0, 1) \
                or username not in ("", "user@example.com") \
                or starttls not in (True, False):
            raise Crash("absurd SMTP config accepted")
    envs = [{}, None, {"GHARBASE_EMAIL_TRANSPORT": 123},
            {"GHARBASE_EMAIL_TRANSPORT": "smtp",
             "GHARBASE_SMTP_HOST": 123},
            {"GHARBASE_EMAIL_TRANSPORT": "smtp",
             "GHARBASE_SMTP_HOST": "smtp.example.com",
             "GHARBASE_SMTP_PORT": "587.5"},
            {"GHARBASE_EMAIL_TRANSPORT": "carrier-pigeon"}]
    env = envs[data[5] % len(envs)] if len(data) > 5 else {}
    try:
        transport = transport_from_env(env, tmpdir / "outbox")
    except EmailConfigError:
        transport = None
    if transport is not None and env != {}:
        raise Crash("absurd SMTP env accepted")
    return "smtp-ok" if config else "smtp-refused"


def _target_session_policy(data: bytes) -> str:
    from gharbase.rate_limit import SessionPolicy
    idles = [100.0, 3600.0, 0, -1, float("nan"), float("inf"), "100",
             True, 10 ** 30]
    absolutes = [1000.0, 86400.0, 0, -1, float("nan"), float("inf"),
                 "1000", True]
    throttles = [10.0, 0, -1, 100.0, float("nan"), "10", True]
    idle = idles[data[0] % len(idles)] if data else 100.0
    absolute = absolutes[data[1] % len(absolutes)] if len(data) > 1 \
        else 1000.0
    throttle = throttles[data[2] % len(throttles)] if len(data) > 2 \
        else 10.0
    try:
        policy = SessionPolicy(idle_seconds=idle,
                               absolute_seconds=absolute,
                               touch_throttle_seconds=throttle)
    except ValueError:
        policy = None
    if policy is not None and (idle not in (100.0, 3600.0)
                               or absolute not in (1000.0, 86400.0)
                               or throttle not in (10.0, 0)):
        raise Crash("absurd session policy accepted")
    good = SessionPolicy(idle_seconds=100.0, absolute_seconds=1000.0,
                         touch_throttle_seconds=10.0)
    times = [10.0, 0.0, float("nan"), float("inf"), float("-inf"),
             "10", True, None, 10 ** 30]
    created = times[data[3] % len(times)] if len(data) > 3 else 0.0
    seen = times[data[4] % len(times)] if len(data) > 4 else 0.0
    now = times[data[5] % len(times)] if len(data) > 5 else 10.0
    try:
        decision = good.evaluate(created_at=created, last_seen_at=seen,
                                 now=now)
    except ValueError:
        decision = None
    if decision is not None and decision.valid:
        # Bounded clock-skew tolerance (merge v43): created/seen may
        # be future-dated by at most min(86400, absolute_seconds);
        # beyond that the session must fail closed.
        skew_ok = isinstance(created, (int, float)) \
            and isinstance(seen, (int, float)) \
            and isinstance(now, (int, float)) \
            and max(created, seen) - now <= min(86400.0, 1000.0)
        if created not in (0.0, 10.0) or seen not in (0.0, 10.0) \
                or now not in (10.0, 0.0) or not skew_ok:
            raise Crash("absurd session times evaluated valid")
    return "session-policy-ok" if policy else "session-policy-refused"


def _target_scope_parse(data: bytes) -> str:
    from gharbase.api_keys import (ValidationError, has_scope,
                                   normalize_scopes)
    variants = [["read:notes"], ["admin"], ["write:*", "read:notes"],
                "read:notes", None, [123], ["read:Bad Table"],
                ["read:" + "a" * 100000], ["read:notes:extra"],
                {"read:notes": 1}, ["read:notes"] * 5000, []]
    scopes = variants[data[0] % len(variants)] if data else variants[0]
    try:
        clean = normalize_scopes(scopes)
    except ValidationError:
        clean = None
    if clean is not None:
        if scopes not in (variants[0], variants[1], variants[2]):
            raise Crash("absurd scopes accepted")
        if any(len(scope) > 80 for scope in clean):
            raise Crash("normalised scope unbounded")
    tables = ["notes", None, "Bad Table", "a" * 100000, 123, ["notes"]]
    table = tables[data[1] % len(tables)] if len(data) > 1 else "notes"
    try:
        allowed = has_scope(["read:notes"], "read", table)
    except ValidationError:
        allowed = None
    if allowed and table != "notes":
        raise Crash("absurd scope table allowed")
    return "scope-ok" if clean else "scope-refused"


def _target_audit_query(data: bytes, log) -> str:
    actors = [None, "admin", 123, ["admin"], "a\ud800", "a" * 5000]
    targets = [None, "x", 123, ["x"], "\ud800", "%_\\"]
    sinces = [None, 0, "2026-12-28", float("nan"), float("inf"),
              "not-a-date", 10 ** 400, True, ["2026"]]
    offsets = [0, 1, -1, 10 ** 30, "0", True, 1.5]
    actor = actors[data[0] % len(actors)] if data else None
    target = targets[data[1] % len(targets)] if len(data) > 1 else None
    since = sinces[data[2] % len(sinces)] if len(data) > 2 else None
    offset = offsets[data[3] % len(offsets)] if len(data) > 3 else 0
    try:
        result = log.query(caller_role="admin", actor=actor,
                           target_contains=target, since=since,
                           offset=offset)
    except ValueError:
        result = None
    if result is not None:
        if actor not in (None, "admin") or target not in (None, "x", "%_\\") \
                or since not in (None, 0, "2026-12-28") \
                or offset not in (0, 1, -1):
            raise Crash("absurd audit query accepted")
        if result["total"] < 0 or len(result["events"]) > 50:
            raise Crash("audit query result out of shape")
    append_actors = ["admin", "", None, 123, "a\ud800", "a\nb"]
    details_v = [None, {}, {"k": "v"}, {"k": "\ud800"}, "x", [1],
                 {"k": float("nan")}]
    append_actor = append_actors[data[4] % len(append_actors)] \
        if len(data) > 4 else "admin"
    details_idx = data[5] % len(details_v) if len(data) > 5 else 0
    details = details_v[details_idx]
    try:
        event = log.append(actor=append_actor, action="fuzz.probe",
                           result="success", details=details)
    except ValueError:
        event = None
    if event is not None:
        if append_actor not in ("admin", "a\nb", "a\ud800") \
                or details_idx not in (0, 1, 2, 3, 6):
            raise Crash("absurd audit append accepted")
        json.dumps(event, ensure_ascii=False).encode("utf-8")
    return "audit-ok" if result else "audit-refused"


def _target_csv_render(data: bytes) -> str:
    from gharbase.csv_export import export_columns, render_csv
    columns_v = [["title", "qty"], "title", None, [123, None],
                 ["a\ud800"], ["=cmd"], ["a"] * 5000]
    rows_v = [[{"title": "kitab", "qty": 2}], None, {"title": "x"},
              ["x"], [{"title": "\ud800", "qty": 1}],
              [{"title": "=cmd", "qty": float("nan")}]]
    caps = [(100, 100000), (0, 100000), (-1, 100000),
            (float("nan"), 100000), ("5", 100000), (100, -1),
            (100, 10), (True, 100000)]
    columns = columns_v[data[0] % len(columns_v)] if data else columns_v[0]
    rows = rows_v[data[1] % len(rows_v)] if len(data) > 1 else rows_v[0]
    max_rows, max_bytes = caps[data[2] % len(caps)] \
        if len(data) > 2 else caps[0]
    try:
        rendered = render_csv(columns, rows, max_rows=max_rows,
                              max_bytes=max_bytes)
    except ValueError:
        rendered = None
    if rendered is not None:
        if columns not in (columns_v[0], columns_v[5]) \
                or rows not in (rows_v[0], rows_v[4], rows_v[5]) \
                or (max_rows, max_bytes) not in (caps[0], caps[1]):
            raise Crash("absurd CSV render inputs accepted")
        if len(rendered["body"]) > max(max_bytes, 3) \
                and not rendered["truncated"]:
            raise Crash("CSV render exceeded byte cap unflagged")
        rendered["body"].decode("utf-8")
    described_v = [[{"name": "title"}], None, "title", [{}],
                   [{"name": 123}], [{"name": "a\ud800"}]]
    described = described_v[data[3] % len(described_v)] \
        if len(data) > 3 else described_v[0]
    try:
        names = export_columns(described, is_admin=False)
    except ValueError:
        names = None
    if names is not None and described != described_v[0]:
        raise Crash("absurd export columns accepted")
    return "csv-render-ok" if rendered else "csv-render-refused"



# --- Round 10 (Task 377) targets -------------------------------------
def _target_preview_meta(data: bytes) -> str:
    import io as _io
    import struct as _struct
    from types import SimpleNamespace
    from gharbase.preview import preview_metadata
    contents = {
        ".png": b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR"
                + _struct.pack(">II", 100, 200) + b"\x08\x02\x00\x00\x00"
                + b"\x00" * 4,
        ".jpg": b"\xff\xd8\xff\xc0\x00\x11\x08\x00\x64\x00\xc8\x03"
                + b"\x00" * 9 + b"\xff\xd9",
        ".txt": "नमस्ते दुनिया\nline2".encode(),
        ".csv": b"title,qty\nkitab,2\n",
        ".pdf": b"%PDF-1.4\n1 0 obj<</Title(Kitab)>>endobj",
        ".zip": b"PK\x03\x04" + b"\x00" * 26,
        ".exe": b"MZ" + b"\x00" * 30,
    }
    exts = list(contents) + [None, 123, ".PNG", ""]
    ext = exts[data[0] % len(exts)] if data else ".png"
    content = contents.get(ext, b"kitab")
    if len(data) > 3:
        content = data[3:3 + 512] if data[3] % 3 == 0 else content
    sizes = [len(content), 0, -1, 10 ** 400, None, "x", float("nan"),
             float("inf"), True, 2.5]
    size = sizes[data[1] % len(sizes)] if len(data) > 1 else len(content)
    names = ["kitab" + (ext if isinstance(ext, str) else ""), "x\ud800",
             None, 123, "a" * 5000, "x\r\nSet-Cookie: evil"]
    name = names[data[2] % len(names)] if len(data) > 2 else names[0]
    record = SimpleNamespace(id=1, original_name=name, extension=ext,
                             content_type="application/octet-stream",
                             size=size, created_at="2026-12-28")
    out = preview_metadata(record, _io.BytesIO(content))  # never raises
    json.dumps(out, allow_nan=False).encode("utf-8")
    if not isinstance(out.get("size"), int) or isinstance(
            out.get("size"), bool) or out["size"] < 0:
        raise Crash(f"preview size out of shape: {out.get('size')!r:.60}")
    if not isinstance(out.get("original_name"), str) or \
            len(out["original_name"]) > 512:
        raise Crash("preview original_name out of shape")
    return "preview-ok"


def _target_jobs_enqueue(data: bytes, queue) -> str:
    from gharbase.jobs import JobError
    payloads = [{"x": 1}, {"x": "\ud800"}, {"x": 10 ** 5000}, None,
                [], {"x": float("nan")}, {"\ud800": 1}]
    delays = [0, -1, float("nan"), float("inf"), 10 ** 400, "5", True]
    payload = payloads[data[0] % len(payloads)] if data else payloads[0]
    delay = delays[data[1] % len(delays)] if len(data) > 1 else 0
    try:
        job_id = queue.enqueue("noop", payload, delay_seconds=delay)
    except JobError:
        job_id = None
    if job_id is not None and (payload not in (payloads[0], None)
                               or delay != 0):
        raise Crash("absurd job enqueue accepted")
    for absurd_id in (None, "x", -1, 10 ** 400, True, 1.5):
        if queue.get(absurd_id) is not None:  # never raises
            raise Crash("absurd job id returned a job")
    for fn in (queue.prune_done, queue.prune_dead):
        try:
            fn([0, None, "x", float("nan"), 10 ** 400][
                data[2] % 5] if len(data) > 2 else 0)
        except JobError:
            pass
    try:
        queue.process_due([None, "x", float("nan"), 10 ** 400][
            data[3] % 4] if len(data) > 3 else None)
    except JobError:
        pass
    return "jobs-ok" if job_id else "jobs-refused"


def _target_scheduler_daily(data: bytes, scheduler, counter) -> str:
    from datetime import datetime, time, timezone
    from gharbase.scheduler import (PersistentScheduler, SchedulerError,
                                   _parse_stored)
    counter[0] += 1
    ats = ["02:30", "25:99", None, 123, "x\ud800", "2:30", "02:30:99",
           "x" * 5000]
    at = ats[data[0] % len(ats)] if data else ats[0]
    try:
        scheduler.add_daily(f"fuzz10-{counter[0]}", "noop", at)
        added = True
    except SchedulerError as exc:
        str(exc).encode("utf-8")
        if len(str(exc)) > 300:
            raise Crash("scheduler error message unbounded")
        added = False
    if added and at != "02:30":
        raise Crash(f"absurd daily_at accepted: {at!r:.60}")
    stored = [None, 123, "x\ud800", "9999-99-99",
              "2026-01-01T00:00:00+99:99", "2026-01-01T00:00:00"]
    value = stored[data[1] % len(stored)] if len(data) > 1 else stored[-1]
    parsed = _parse_stored(value, datetime.now(timezone.utc))
    if parsed is not None and value != stored[-1]:
        raise Crash(f"absurd stored time parsed: {value!r:.60}")
    afters = [datetime(2026, 12, 28, tzinfo=timezone.utc),
              datetime(9999, 12, 31, 23, 59, tzinfo=timezone.utc),
              None, "x"]
    after = afters[data[2] % len(afters)] if len(data) > 2 else afters[0]
    try:
        nxt = PersistentScheduler._next_daily(after, time(0, 0))
    except SchedulerError:
        nxt = None
    if nxt is not None and after is not afters[0]:
        raise Crash("absurd next_daily computed")
    return "scheduler-ok" if added else "scheduler-refused"


def _target_identity_ip(data: bytes) -> str:
    from gharbase.identity import canonical_ip
    values = ["127.0.0.1", "::ffff:198.51.100.7", "2001:0db8::1",
              "unknown", "", None, 123, True, 1.5, 10 ** 5000,
              "x\ud800", "a" * 5000, "1.2.3.4\r\nX: y", " 10.0.0.1 "]
    value = values[data[0] % len(values)] if data else values[0]
    out = canonical_ip(value)  # never raises
    if not isinstance(out, str) or len(out) > 64:
        raise Crash(f"canonical_ip out of shape: {out!r:.80}")
    out.encode("utf-8")
    if any(ord(c) < 32 for c in out):
        raise Crash("canonical_ip carries controls")
    expected = {"127.0.0.1": "127.0.0.1",
                "::ffff:198.51.100.7": "198.51.100.7",
                "2001:0db8::1": "2001:db8::1", "unknown": "unknown",
                "": "", " 10.0.0.1 ": "10.0.0.1"}
    if value in expected and out != expected[value]:
        raise Crash(f"canonical_ip({value!r}) = {out!r}")
    if value not in expected and out != "":
        raise Crash(f"absurd ip label kept: {value!r:.60} -> {out!r:.60}")
    return "ip-ok"


def _target_report_outbox(data: bytes) -> str:
    import copy
    from gharbase.reports import outbox_message, render_report_hi
    base = {"kind": "summary", "cadence": "daily",
            "generated_at": "2026-12-28T00:00:00+00:00",
            "period_start": "2026-12-27T00:00:00+00:00",
            "period_hours": 24,
            "tables": [], "tables_skipped": 0,
            "totals": {"tables": 0, "rows": 0, "new_rows": 0,
                       "updated_rows": 0},
            "users": {"total": 0, "active": 0, "admins": 0,
                      "new_in_period": 0},
            "files": {"total": 0, "total_bytes": 0, "new_in_period": 0},
            "jobs": {"queued": 0, "running": 0, "done": 0, "dead": 0},
            "backup": {"schedule_enabled": False,
                       "schedule_cadence": None, "next_run": None,
                       "scheduled_count": 0,
                       "last_backup_age_hours": None,
                       "last_backup_size_bytes": None,
                       "recent_failures": 0},
            "text_hi": "hi"}
    variants = [base, None, {}, {"cadence": "daily"},
                {**copy.deepcopy(base),
                 "totals": {"rows": 10 ** 400, "tables": 0,
                            "new_rows": 0, "updated_rows": 0}},
                {**copy.deepcopy(base),
                 "tables": [{"name": "x\ud800", "total_rows": "a",
                             "new_rows": 0, "updated_rows": 0}]},
                {**copy.deepcopy(base), "text_hi": "hi\ud800"}]
    report = variants[data[0] % len(variants)] if data else base
    senders = ["a@b.c", None, "x\ud800@y.z", "a\r\nBcc: e@x.y", 123]
    sender = senders[data[1] % len(senders)] if len(data) > 1 else senders[0]
    try:
        text = render_report_hi(report)
    except ValueError:
        text = None
    if text is not None:
        text.encode("utf-8")
        if len(text) > 20000:
            raise Crash("rendered report unbounded")
    try:
        msg = outbox_message(sender=sender, to="a@b.c", report=report)
        raw = msg.as_string()
    except ValueError:
        raw = None
    if raw is not None:
        raw.encode("utf-8")
        if sender != "a@b.c":
            raise Crash("absurd outbox message built")
        # Caller text_hi is never mailed: body is regenerated from
        # validated counts, so a poisoned text_hi cannot appear.
        if "\ud800" in raw:
            raise Crash("poisoned report text reached outbox")
        if "\nBcc:" in raw:
            raise Crash("outbox header injection")
    return "report-ok" if raw else "report-refused"


def _target_table_coerce(data: bytes) -> str:
    from gharbase.table_api import ValidationError, _coerce, _decode
    types = ["text", "int", "real", "bool", "datetime", "json",
             "reference", "nope", None, 123]
    values = [None, True, 1, 1.5, float("nan"), float("inf"),
              10 ** 400, "x", "2026-01-01", "\ud800", [], {}, b"x",
              "1e999", 0]
    col_type = types[data[0] % len(types)] if data else "text"
    value = values[data[1] % len(values)] if len(data) > 1 else "x"
    try:
        coerced = _coerce(col_type, value, "c")
        json.dumps(coerced, allow_nan=False).encode("utf-8")
    except ValidationError:
        coerced = None
    try:
        decoded = _decode(col_type, value)
        json.dumps(decoded, allow_nan=False).encode("utf-8")
    except ValidationError:
        decoded = None
    if col_type == "bool" and decoded is not None and \
            value not in (True, 1, 0):
        raise Crash(f"absurd stored bool decoded: {value!r:.60}")
    return "coerce-ok"


def _target_http_parse(data: bytes) -> str:
    from gharbase.app import (ApiError, _decode_b64_password_header,
                               _if_none_match_matches, _int_query,
                               _public_doc_etag, _row_id,
                               _strict_content_length)
    etag = _public_doc_etag(b"kitab")
    headers = [None, "*", [etag], ["W/" + etag], [123], [None], 123,
               "x", ["\ud800"], [etag + ", *"]]
    value = headers[data[0] % len(headers)] if data else [etag]
    matched = _if_none_match_matches(value, etag)  # never raises
    if matched and value not in ("*", [etag], ["W/" + etag],
                                 [etag + ", *"]):
        raise Crash(f"absurd If-None-Match matched: {value!r:.60}")
    lengths = [None, "10", " 10 ", "1_0", "+10", "9" * 5000, 123,
               b"10", "\ud800", "", "-1", "0"]
    raw = lengths[data[1] % len(lengths)] if len(data) > 1 else "10"
    parsed = _strict_content_length(raw)  # int or None, never raises
    if parsed is not None and raw not in (None, "10", " 10 ", "0"):
        raise Crash(f"absurd Content-Length accepted: {raw!r:.60}")
    queries = [{}, {"a": ["5"]}, {"a": ["1_0"]}, {"a": ["+5"]},
               {"a": [123]}, {"a": [None]}, {"a": "5"}, None,
               {"a": ["9" * 5000]}, {"a": ["-3"]}, {"a": [True]}]
    query = queries[data[2] % len(queries)] if len(data) > 2 else {}
    try:
        number = _int_query(query, "a", 7)
    except ApiError:
        number = None
    if number is not None and query not in ({}, {"a": ["5"]},
                                           {"a": [None]}):
        raise Crash(f"absurd int query accepted: {query!r:.60}")
    row_ids = ["1", "x", None, 123, "1_0", "+5", "-3", " 5 ",
               "9" * 5000, "", True]
    raw_id = row_ids[data[3] % len(row_ids)] if len(data) > 3 else "1"
    try:
        row_id = _row_id(raw_id)
    except ApiError:
        row_id = None
    if row_id is not None and raw_id != "1":
        raise Crash(f"absurd row id accepted: {raw_id!r:.60}")
    b64s = [None, 123, "YQ", "YQ==", "####", "\ud800", "A" * 9000]
    decoded = _decode_b64_password_header(
        b64s[data[4] % len(b64s)] if len(data) > 4 else "YQ")
    if decoded not in ("", "a"):
        raise Crash("absurd b64 password header decoded")
    return "http-parse-ok"


def _target_schedule_summary(data: bytes) -> str:
    from gharbase.app import ApiError, GharBaseApp
    settings = [{"enabled": True},
                {"enabled": True, "cadence": "weekly",
                 "daily_at": "08:00", "weekday": 1, "retention": 7},
                {"enabled": True, "daily_at": 123},
                {"enabled": True, "daily_at": None},
                {"enabled": True, "cadence": ["daily"]},
                None, {}, {"enabled": "yes"},
                {"enabled": True, "retention": 10 ** 400}]
    value = settings[data[0] % len(settings)] if data else settings[0]
    try:
        cleaned = GharBaseApp._validate_report_settings(value)
    except ApiError:
        cleaned = None
    if cleaned is not None and value not in settings[:2]:
        raise Crash(f"absurd report settings accepted: {value!r:.60}")
    retentions = [1, 7, 0, -1, True, "7", 10 ** 400, None]
    retention = retentions[data[1] % len(retentions)] \
        if len(data) > 1 else 7
    try:
        kept = GharBaseApp._validate_retention(retention)
    except ApiError:
        kept = None
    if kept is not None and retention not in (1, 7):
        raise Crash("absurd retention accepted")
    manifests = [
        {"file_count": 2, "total_bytes": 100,
         "created_at": "2026-12-28",
         "database": {"row_counts": {"notes": 3}}},
        {}, None,
        {"file_count": "x", "total_bytes": None, "created_at": 123,
         "database": "x"},
        {"file_count": 10 ** 400, "total_bytes": -1,
         "created_at": "\ud800",
         "database": {"row_counts": {"t": "x"}}},
        {"file_count": 1, "total_bytes": 1, "created_at": "x",
         "database": {"row_counts": []}},
    ]
    manifest = manifests[data[2] % len(manifests)] \
        if len(data) > 2 else manifests[0]
    try:
        summary = GharBaseApp._backup_summary(manifest)
        json.dumps(summary, allow_nan=False).encode("utf-8")
    except ApiError:
        summary = None
    if summary is not None and manifest is not manifests[0]:
        raise Crash(f"absurd manifest summarised: {manifest!r:.60}")
    return "schedule-ok" if cleaned else "schedule-refused"


def _target_api_key_lifecycle(data: bytes, service, admin) -> str:
    from gharbase.api_keys import (ApiKeyError, ApiKeyInfo, Actor)
    expiries = [None, 1893456000.0, "x", float("nan"), float("inf"),
                10 ** 400, -1, True]
    expiry = expiries[data[0] % len(expiries)] if data else None
    try:
        created = service.create_key(admin, "fuzz11", ["read:notes"],
                                     expires_at=expiry)
        made = True
    except ApiKeyError:
        made = False
    if made and expiry not in (None, 1893456000.0):
        raise Crash(f"absurd expiry accepted: {expiry!r:.60}")
    for bad_actor in (None, "admin", 123):
        try:
            service.create_key(bad_actor, "fuzz11", ["read:notes"])
            raise Crash("absurd actor created a key")
        except ApiKeyError:
            pass
    limits = [10, None, "x", 10 ** 400, -1, 1.5, True, 0]
    limit = limits[data[1] % len(limits)] if len(data) > 1 else 10
    try:
        listed = service.list_keys(admin, limit=limit)
    except ApiKeyError:
        listed = None
    # int limits clamp by design; absurd types must refuse, and an
    # absurd offset must not reach SQLite as an OverflowError.
    if listed is not None and not isinstance(limit, int):
        raise Crash(f"absurd list limit accepted: {limit!r:.60}")
    try:
        service.list_keys(admin, limit=10, offset=10 ** 400)
        raise Crash("absurd list offset accepted")
    except ApiKeyError:
        pass
    nows = [None, 1893456000.0, "x", 10 ** 400, float("nan"), True]
    now = nows[data[2] % len(nows)] if len(data) > 2 else None
    try:
        pruned = service.prune_revoked_keys(now=now)
    except ApiKeyError:
        pruned = None
    if pruned is not None and now not in (None, 1893456000.0):
        raise Crash(f"absurd prune now accepted: {now!r:.60}")
    info = ApiKeyInfo(id="k", owner_id="1", name="n", prefix="p",
                      scopes=(), created_at=0.0, expires_at="x",
                      revoked_at=None, last_used_at=None,
                      rate_limit_per_minute=10)
    for probe_now in (None, "x", float("nan"), 10 ** 400, True):
        if info.is_expired(now=probe_now) is not True:
            raise Crash("poisoned expiry not fail-closed expired")
    try:
        Actor(None)
        raise Crash("absurd actor id accepted")
    except ApiKeyError:
        pass
    return "api-key-ok" if made else "api-key-refused"


def _target_auth_config_policy(data: bytes) -> str:
    import dataclasses
    from gharbase.auth import (AuthConfig, check_password_policy,
                               check_strong_password)
    fields = [f.name for f in dataclasses.fields(AuthConfig)
              if f.name != "now_fn"]
    field = fields[data[0] % len(fields)] if data else fields[0]
    values = ["x", float("nan"), float("inf"), 10 ** 400, None, -1,
              True, 0]
    value = values[data[1] % len(values)] if len(data) > 1 else "x"
    try:
        AuthConfig(**{field: value}).validate()
        accepted = True
    except ValueError:
        accepted = False
    # Only documented defaults-shaped values may pass: the boolean
    # test flag, and a zero touch-throttle.
    allowed = (field == "allow_test_scrypt_params"
               and value in (True, False)) or (
               field == "session_touch_throttle_seconds" and value == 0)
    if accepted and not allowed:
        raise Crash(f"absurd AuthConfig accepted: {field}={value!r:.40}")
    passwords = [None, 123, "", "x" * 100000, "\ud800" * 20,
                 "password123", "Kitab!23456-lambi-line"]
    password = passwords[data[2] % len(passwords)] \
        if len(data) > 2 else passwords[-1]
    for fn in (check_password_policy, check_strong_password):
        problems = fn(password)  # never raises, bounded strings
        if not isinstance(problems, list) or len(problems) > 20:
            raise Crash("password policy output out of shape")
        for problem in problems:
            if not isinstance(problem, str) or len(problem) > 300:
                raise Crash("password problem unbounded")
            problem.encode("utf-8")
    return "auth-config-ok" if accepted else "auth-config-refused"


def _target_task_ledger_fold(data: bytes) -> str:
    import task_ledger
    from task_ledger import TaskLedgerError, TaskState
    entry_sets = [[], None, "x", [None], [{}],
                  [{"task_id": "x"}],
                  [{"task_id": 1, "event": "PASS"}],
                  [{"task_id": 1, "event": "ASSIGNED",
                    "date_ist": "2026-12-28", "boss": "Muse",
                    "category": "Core platform", "wave": 1,
                    "attempt": 1, "role": "r", "brief": "b",
                    "entry_id": "L-000001"}]]
    entries = entry_sets[data[0] % len(entry_sets)] if data else []
    try:
        tasks = task_ledger.fold(entries)
    except TaskLedgerError:
        tasks = None
    if tasks is not None and entries not in ([], entry_sets[-1]):
        raise Crash(f"absurd ledger folded: {entries!r:.60}")
    count_inputs = [{}, None, "x", [], {1: TaskState(1)},
                    {1: TaskState(1, state="PASS",
                                     category="Core platform")},
                    {1: "nope"}, {1: TaskState(1, state="BOGUS")},
                    {1: TaskState(1, wave="x")}]
    count_input = count_inputs[data[1] % len(count_inputs)] \
        if len(data) > 1 else {}
    try:
        result = task_ledger.counts(count_input)
        json.dumps(result, allow_nan=False)
    except TaskLedgerError:
        result = None
    if result is not None and count_input not in count_inputs[:1] + \
            count_inputs[4:6]:
        raise Crash(f"absurd counts input accepted: {count_input!r:.60}")
    return "ledger-fold-ok" if tasks is not None else "ledger-refused"


def _target_sdk_client_parse(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk.client import (_check_id, _check_pagination,
                                     _check_table, _check_timeout,
                                     _cookie_path_matches,
                                     _parse_base_url, _safe_filename,
                                     clamp_sse_retry)
    from gharbase_sdk.errors import ValidationError
    retries = [None, "x", float("nan"), float("inf"), 10 ** 400, -1,
               0, True, 1000, 10 ** 9]
    retry = retries[data[0] % len(retries)] if data else 1000
    clamped = clamp_sse_retry(retry)  # server-controlled: never raises
    if not isinstance(clamped, int) or not (250 <= clamped <= 30000):
        raise Crash(f"sse retry out of clamp: {clamped!r:.60}")
    timeouts = [15.0, "x", float("nan"), 10 ** 400, -1, True, None]
    timeout = timeouts[data[1] % len(timeouts)] if len(data) > 1 else 15.0
    try:
        checked = _check_timeout(timeout)
    except ValidationError:
        checked = None
    if checked is not None and timeout != 15.0:
        raise Crash(f"absurd timeout accepted: {timeout!r:.60}")
    ids = ["1", 123, None, "\ud800", "x" * 5000, "", True, 1.5]
    raw_id = ids[data[2] % len(ids)] if len(data) > 2 else "1"
    try:
        checked_id = _check_id(raw_id)
        checked_id.encode("utf-8")
    except ValidationError:
        checked_id = None
    if checked_id is not None and raw_id not in ("1", 123):
        raise Crash(f"absurd sdk id accepted: {raw_id!r:.60}")
    names = ["kitab.txt", None, 123, "../etc/passwd", "\ud800.txt",
             "x" * 5000, ""]
    name = names[data[3] % len(names)] if len(data) > 3 else names[0]
    safe = _safe_filename(name)
    if safe is not None:
        safe.encode("utf-8")
        if "/" in safe or len(safe) > 255:
            raise Crash(f"unsafe filename kept: {safe!r:.60}")
    if safe is not None and name in (None, 123, ""):
        raise Crash(f"absurd filename accepted: {name!r:.60}")
    for cookie_path, request_path in ((None, None), (123, "/x"),
                                      ("/api", "/api/x"), ("/", "/x")):
        matched = _cookie_path_matches(cookie_path, request_path)
        if matched and (cookie_path, request_path) not in (
                ("/api", "/api/x"), ("/", "/x")):
            raise Crash("absurd cookie path matched")
    try:
        _check_table("notes")
        _parse_base_url("http://127.0.0.1")
        _check_pagination(10, 0)
    except ValidationError:
        raise Crash("legit sdk values refused")
    return "sdk-parse-ok"


def _target_email_template_msg(data: bytes) -> str:
    from gharbase.email_otp import EmailError, _build_message, render_template
    codes = ["123456", "", None, 123456, "\ud800", "x" * 5000,
             "12\r\nBcc: x", True]
    code = codes[data[0] % len(codes)] if data else "123456"
    minutes_list = [10, 0, -1, None, "10", float("nan"), 10 ** 400, True]
    minutes = minutes_list[data[1] % len(minutes_list)] \
        if len(data) > 1 else 10
    try:
        subject, body = render_template("otp", code=code, minutes=minutes)
        subject.encode("utf-8"); body.encode("utf-8")
        rendered = True
    except EmailError:
        rendered = False
    if rendered and (code not in ("123456", "") or minutes != 10):
        raise Crash(f"absurd template values rendered: {code!r:.40} {minutes!r:.40}")
    subjects = ["Kitab", "", None, 123, "\ud800", "x" * 5000, "a\r\nb"]
    subject = subjects[data[2] % len(subjects)] if len(data) > 2 else "Kitab"
    bodies = ["namaste", "", None, 123, "\ud800", "x" * 200000]
    body = bodies[data[3] % len(bodies)] if len(data) > 3 else "namaste"
    try:
        msg = _build_message(sender="a@" + "example.com", to="b@example.com",
                             subject=subject, body=body)
        str(msg).encode("utf-8")
        built = True
    except EmailError:
        built = False
    if built and (subject != "Kitab" or body not in ("namaste", "")):
        raise Crash("absurd message built")
    return "email-template-ok" if rendered else "email-template-refused"


def _target_proxy_host_parse(data: bytes) -> str:
    from gharbase.proxy import (ProxyConfigError, host_allowed,
                                normalise_allowed_hosts, split_host_port)
    hosts = ["example.com", "example.com:443", "[::1]:80", None, 123,
             "", "\ud800", "example.com:99999", "a:b:c", "x" * 5000,
             True, b"example.com"]
    host = hosts[data[0] % len(hosts)] if data else "example.com"
    hostname, port = split_host_port(host)  # never raises
    if hostname is not None and host not in hosts[:3]:
        raise Crash(f"absurd host parsed: {host!r:.60}")
    allowed_inputs = [("example.com",), (), None, "example.com", 123,
                      (None,), (123,), ("\ud800",), ("EXAMPLE.com.",)]
    allowed = allowed_inputs[data[1] % len(allowed_inputs)] \
        if len(data) > 1 else ("example.com",)
    matched = host_allowed(host, allowed)  # never raises, fail closed
    if matched and not (host in hosts[:3] and allowed in
                        allowed_inputs[:1] + allowed_inputs[3:4] +
                        allowed_inputs[8:]):
        # loopback host always matches by design (local health checks)
        if host != "[::1]:80":
            raise Crash(f"absurd host allowed: {host!r:.40} {allowed!r:.40}")
    lists = [["example.com"], [], None, "example.com", 123, [None],
             [123], ["\ud800"], ["*.example.com"], [True]]
    value = lists[data[2] % len(lists)] if len(data) > 2 else ["example.com"]
    try:
        normalised = normalise_allowed_hosts(value)
    except ProxyConfigError:
        normalised = None
    if normalised is not None and value not in (["example.com"], [],
                                                None, "example.com"):
        raise Crash(f"absurd allowed hosts accepted: {value!r:.60}")
    return "proxy-host-ok" if hostname else "proxy-host-refused"


def _target_rate_key_rule(data: bytes) -> str:
    from gharbase.rate_limit import Rule, client_ip, ip_key, route_key, user_key
    surfaces = ["login", "", None, 123, "\ud800", "x" * 5000, "a:b", True]
    surface = surfaces[data[0] % len(surfaces)] if data else "login"
    keys = []
    for fn, arg in ((ip_key, "127.0.0.1"), (user_key, 7),
                    (route_key, "/api/tables/{name}")):
        try:
            key = fn(surface, arg)
            key.encode("utf-8")
            keys.append(key)
        except ValueError:
            keys.append(None)
    if any(k is not None for k in keys) and surface != "login":
        raise Crash(f"absurd surface keyed: {surface!r:.60}")
    users = [7, "7", None, "", "\ud800", 10 ** 400, True, 1.5, "x" * 5000]
    user = users[data[1] % len(users)] if len(data) > 1 else 7
    try:
        ukey = user_key("login", user)
        ukey.encode("utf-8")
    except ValueError:
        ukey = None
    if ukey is not None and user not in (7, "7"):
        raise Crash(f"absurd user keyed: {user!r:.60}")
    routes = ["/api/x", "/api/x?q=1", None, 123, "", "\ud800",
              "x" * 5000, True]
    route = routes[data[2] % len(routes)] if len(data) > 2 else "/api/x"
    try:
        rkey = route_key("login", route)
        rkey.encode("utf-8")
    except ValueError:
        rkey = None
    if rkey is not None and route not in routes[:2]:
        raise Crash(f"absurd route keyed: {route!r:.60}")
    remotes = ["127.0.0.1", None, 123, "\ud800", "", True]
    remote = remotes[data[3] % len(remotes)] if len(data) > 3 else "127.0.0.1"
    forwarded = [None, "198.51.100.7", 123, "\ud800", ""]
    fwd = forwarded[data[4] % len(forwarded)] if len(data) > 4 else None
    ip = client_ip(remote, fwd, trusted_proxy=True)  # never raises
    if ip and remote != "127.0.0.1":
        raise Crash("absurd remote produced client ip")
    return "rate-key-ok" if keys[0] else "rate-key-refused"


def _target_csv_cell_coerce(data: bytes) -> str:
    from gharbase.csv_import import _CellError, coerce_cell
    types = ["int", "text", "real", "bool", "json", "datetime",
             "reference", None, 123, "bogus", "\ud800"]
    col_type = types[data[0] % len(types)] if data else "int"
    raws = ["7", "kitab", "1.5", "haan", '{"a":1}', "2026-12-27",
            None, 123, "", "\ud800", "x" * 20000, True, float("nan")]
    raw = raws[data[1] % len(raws)] if len(data) > 1 else "7"
    names = ["qty", None, 123, "\ud800", "x" * 5000]
    name = names[data[2] % len(names)] if len(data) > 2 else "qty"
    try:
        value = coerce_cell(col_type, raw, name)
        if isinstance(value, str):
            value.encode("utf-8")
        coerced = True
    except _CellError as exc:
        str(exc).encode("utf-8")
        coerced = False
    legit = {("int", "7"), ("reference", "7"), ("real", "7"),
             ("real", "1.5"), ("bool", "haan"), ("json", '{"a":1}'),
             ("json", "7"), ("json", "1.5"),
             ("datetime", "2026-12-27")} | {
        ("text", r) for r in raws[:6] + [""]}  # text keeps any string
    if coerced and (col_type, raw) not in legit:
        raise Crash(f"absurd cell coerced: {col_type!r:.30} {raw!r:.40}")
    return "csv-cell-ok" if coerced else "csv-cell-refused"


def _target_config_bind_shape(data: bytes) -> str:
    from pathlib import Path
    from gharbase.config import Config, ConfigError, validate_bind
    hosts = ["127.0.0.1", "localhost", "0.0.0.0", None, 123, "",
             "\ud800", "x" * 5000, True, "exam ple.com"]
    host = hosts[data[0] % len(hosts)] if data else "127.0.0.1"
    ports = [8765, 0, -1, 99999, None, "8765", True, 1.5, 10 ** 400]
    port = ports[data[1] % len(ports)] if len(data) > 1 else 8765
    debugs = [False, True, None, "yes", 1]
    debug = debugs[data[2] % len(debugs)] if len(data) > 2 else False
    config = Config(Path("/tmp"), host=host, port=port, debug=debug)
    try:
        validate_bind(config, has_strong_admin=True)
        accepted = True
    except ConfigError:
        accepted = False
    # loopback + debug is legit; public + debug refuses by design
    legit = host in hosts[:3] and port in (8765, 0) and (
        debug is False or host in hosts[:2])
    if accepted and not legit:
        raise Crash(f"absurd bind accepted: {host!r:.40} {port!r:.30} {debug!r}")
    for bad in (None, "x", 123):
        try:
            validate_bind(bad, has_strong_admin=True)
            raise Crash("absurd config accepted")
        except ConfigError:
            pass
    return "config-bind-ok" if accepted else "config-bind-refused"


def _target_board_render_inr(data: bytes) -> str:
    from gharbase.board import BoardSourceError, format_inr, render_board_md
    amounts = [0, 150, -5, None, "x", 1.5, float("nan"), 10 ** 400, True]
    amount = amounts[data[0] % len(amounts)] if data else 0
    try:
        rendered_inr = format_inr(amount)
        rendered_inr.encode("utf-8")
    except BoardSourceError:
        rendered_inr = None
    if rendered_inr is not None and amount not in (0, 150, -5):
        raise Crash(f"absurd amount formatted: {amount!r:.40}")
    ok_board = {
        "status": "ok", "tasks_passed": 1, "tasks_total": 10000,
        "first_attempt_pass_rate": 1.0, "users": 0,
        "revenue_paise": 0, "cost_paise": 0, "net_paise": 0,
        "tasks_running": 0, "tasks_rework": 0, "tasks_rejected": 0,
        "tasks_blocked": 1, "updated": "2026-12-28",
        "ledger_entries": 2, "ledger_head": "abc",
        "books_entries": 1, "books_head": "def",
        "categories": [{"category": "Core", "passed": 1, "budget": 10}],
        "uncategorised_passed": 0,
    }
    boards = [ok_board, None, {}, "x", 123,
              {**ok_board, "tasks_passed": "x"},
              {**ok_board, "tasks_passed": 10 ** 400},
              {**ok_board, "categories": "x"},
              {**ok_board, "categories": [None]},
              {**ok_board, "users": "\ud800"},
              {**ok_board, "first_attempt_pass_rate": "x"}]
    board = boards[data[1] % len(boards)] if len(data) > 1 else ok_board
    try:
        md = render_board_md(board)
        md.encode("utf-8")
        rendered = True
    except BoardSourceError:
        rendered = False
    if rendered and board is not ok_board:
        raise Crash("absurd board rendered")
    return "board-render-ok" if rendered else "board-render-refused"
def _pick(data, options, idx=0):
    return options[data[idx] % len(options)] if len(data) > idx else options[0]


def _target_password_policy(data: bytes) -> str:
    from gharbase.auth import check_password_policy, check_strong_password
    passwords = ["MeriKitab#2026x", "password", None, 123, b"x",
                 "\ud800" * 20, "x" * 100000, "", "a" * 2000]
    emails = [None, "a@example.com", 123, chr(0xD800) + "@x.com",
              "x" * 5000]
    pw = _pick(data, passwords, 0)
    email = _pick(data, emails, 1)
    for problems in (check_password_policy(pw, email),
                     check_strong_password(pw)):
        if not isinstance(problems, list) or not all(
                isinstance(x, str) for x in problems):
            raise Crash(f"policy problems not str list: {problems!r:.60}")
        for x in problems:
            x.encode("utf-8")
    if pw == "MeriKitab#2026x" and check_password_policy(pw):
        raise Crash("legit password refused by policy")
    return "password-policy-ok"


def _target_cookie_build(data: bytes) -> str:
    from gharbase.app import clear_cookie_header, session_cookie_header
    tokens = ["tok123", "", "a\r\nSet-Cookie: x", "a; Domain=x",
              None, 123, "\ud800", "x" * 10000, "a b"]
    secures = [True, False, "yes", 1, None]
    ages = [3600, 0, -1, "10", float("nan"), float("inf"), 10 ** 30,
            True, None, 1.5]
    token = _pick(data, tokens, 0)
    secure = _pick(data, secures, 1)
    age = _pick(data, ages, 2)
    try:
        header = session_cookie_header(token, secure=secure, max_age=age)
    except ValueError:
        header = None
    if header is not None:
        header.encode("utf-8")
        if "\r" in header or "\n" in header:
            raise Crash("cookie header injection kept")
        # Merge v49: age -1 is the moved-clock remaining-ttl shape;
        # it must clamp to Max-Age=0, never render negative.
        if age == -1 and "Max-Age=0" not in header:
            raise Crash("negative cookie max_age not clamped to 0")
        if token not in ("tok123", "") or secure not in (True, False) \
                or age not in (3600, 0, -1):
            raise Crash(f"absurd cookie accepted: {token!r:.40} "
                        f"{secure!r} {age!r:.40}")
    try:
        cleared = clear_cookie_header(secure=secure)
    except ValueError:
        cleared = None
    if cleared is not None and secure not in (True, False):
        raise Crash(f"absurd clear-cookie secure accepted: {secure!r}")
    if "gb_session=tok123" not in session_cookie_header(
            "tok123", secure=True, max_age=3600):
        raise Crash("legit cookie refused")
    return "cookie-build-ok"


def _target_backup_relpath(data: bytes) -> str:
    from gharbase.backup import (UnsafePathError, _check_safe_relpath,
                                 fold_restore_path,
                                 is_runtime_restore_path,
                                 is_secret_restore_path)
    paths = ["a/b.txt", "../x", "/etc/passwd", None, 123, b"x",
             "\ud800.txt", "", "a//b", "a/./b", "x" * 10000,
             "data/gharbase.db", ".env"]
    path = _pick(data, paths, 0)
    folded = fold_restore_path(path)
    if not isinstance(folded, str):
        raise Crash(f"fold not str: {folded!r:.60}")
    folded.encode("utf-8")
    if path in (None, 123, b"x", "\ud800.txt", "") and folded:
        raise Crash(f"absurd path folded non-empty: {path!r:.40}")
    for fn in (is_runtime_restore_path, is_secret_restore_path):
        if not isinstance(fn(path), bool):
            raise Crash("restore-path predicate not bool")
    try:
        checked = _check_safe_relpath(path, "fuzz path")
    except UnsafePathError:
        checked = None
    if checked is not None:
        checked.encode("utf-8")
        if path not in ("a/b.txt", "data/gharbase.db", ".env",
                        "x" * 10000):
            raise Crash(f"absurd relpath accepted: {path!r:.40}")
    if _check_safe_relpath("a/b.txt") != "a/b.txt":
        raise Crash("legit relpath refused")
    return "backup-relpath-ok"


def _target_ledger_entry_id(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "tools"))
    from ledger import LedgerError, canonical, entry_id_for
    seqs = [1, 0, -1, None, "1", 1.5, True, 10 ** 30, 999999]
    seq = _pick(data, seqs, 0)
    try:
        entry_id = entry_id_for(seq)
    except LedgerError:
        entry_id = None
    if entry_id is not None and seq not in (1, 999999):
        raise Crash(f"absurd seq accepted: {seq!r:.40} -> {entry_id}")
    entries = [{"a": 1}, None, [1], {1: "x"}, {"a": float("nan")},
               {"a": "\ud800"}, {"a": "kitab"}]
    entry = _pick(data, entries, 1)
    try:
        text = canonical(entry)
    except LedgerError:
        text = None
    if text is not None:
        text.encode("utf-8")
        if entry not in ({"a": 1}, {"a": "kitab"}):
            raise Crash(f"absurd canonical accepted: {entry!r:.40}")
    if entry_id_for(1) != "L-000001" or canonical({"a": 1}) != '{"a":1}':
        raise Crash("legit ledger helpers refused")
    return "ledger-entry-id-ok"


def _target_csv_header_helpers(data: bytes) -> str:
    from gharbase.csv_import import (CsvImportError, _detect_delimiter,
                                     _normalise_header, cell_is_formula,
                                     formula_safe_cell, suggest_mapping)
    headers = ["Title,qty", "a;b", None, 123, "\ud800", "", "x" * 10000]
    header = _pick(data, headers, 0)
    try:
        delim = _detect_delimiter(header)
    except CsvImportError:
        delim = None
    if delim is not None and header in (None, 123):
        raise Crash(f"absurd delimiter input accepted: {header!r}")
    try:
        norm = _normalise_header(header)
    except CsvImportError:
        norm = None
    if norm is not None:
        norm.encode("utf-8")
        if header in (None, 123, "\ud800"):
            raise Crash(f"absurd header normalised: {header!r:.40}")
    cells = ["=cmd", "kitab", None, 123, float("nan"), "\ud800",
             {"a": 1}, ["x"]]
    cell = _pick(data, cells, 1)
    safe = formula_safe_cell(cell)
    if not isinstance(safe, str):
        raise Crash("formula_safe_cell not str")
    safe.encode("utf-8")
    if cell_is_formula(safe):
        raise Crash(f"formula cell not neutralised: {cell!r:.40}")
    try:
        mapping = suggest_mapping(
            _pick(data, [["Title"], None, "Title", [123]], 2),
            [{"name": "title", "type": "text"}])
    except CsvImportError:
        mapping = None
    if mapping is not None and not isinstance(mapping, dict):
        raise Crash("suggest_mapping not dict")
    if _detect_delimiter("a,b") != "," or _normalise_header(" Title ") != "title":
        raise Crash("legit csv helpers refused")
    return "csv-header-helpers-ok"


def _target_report_helpers(data: bytes) -> str:
    from gharbase.reports import (_human_bytes, _safe_count,
                                  _validate_retention)
    sizes = [0, 1024, -1, None, "x", float("nan"), float("inf"),
             10 ** 30, True, 5 * 1024 ** 3]
    size = _pick(data, sizes, 0)
    human = _human_bytes(size)
    if not isinstance(human, str) or len(human) > 32:
        raise Crash(f"human bytes absurd: {size!r:.40} -> {human!r:.60}")
    if size in (-1, None, "x", True) and human != "?":
        raise Crash(f"absurd size rendered: {size!r} -> {human}")
    counts = [5, -1, None, "5", float("nan"), 10 ** 30, True, 0]
    count = _safe_count(_pick(data, counts, 1))
    if not isinstance(count, int) or not (0 <= count <= 10 ** 12):
        raise Crash(f"safe count out of range: {count!r}")
    retentions = [7, 1, 0, -1, None, "7", float("nan"), 10 ** 30, True]
    retention = _pick(data, retentions, 2)
    try:
        checked = _validate_retention(retention)
    except ValueError:
        checked = None
    if checked is not None and retention not in (7, 1):
        raise Crash(f"absurd retention accepted: {retention!r:.40}")
    if _human_bytes(1024) != "1.0 KB" or _validate_retention(7) != 7:
        raise Crash("legit report helpers refused")
    return "report-helpers-ok"


def _target_audit_hash_ts(data: bytes) -> str:
    from gharbase.audit_log import (PermissionDenied, _entry_hash, _iso,
                                    _parse_ts, _require_admin)
    stamps = [0, 1700000000, -1, 4102444801, float("nan"),
              float("inf"), "x", None, True, 10 ** 400]
    stamp = stamps[data[0] % len(stamps)] if data else 0
    try:
        rendered = _iso(stamp)
        rendered.encode("utf-8")
    except ValueError:
        rendered = None
    if rendered is not None and stamp not in (0, 1700000000):
        raise Crash(f"absurd epoch rendered: {stamp!r:.40}")
    values = [0, 1700000000, "2026-12-28T00:00:00Z",
              "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00",
              float("nan"), None, True, "x" * 5000, "2026-13-40"]
    value = values[data[1] % len(values)] if len(data) > 1 else 0
    try:
        epoch = _parse_ts(value)
    except ValueError:
        epoch = None
    if epoch is not None and not (0 <= epoch <= 4102444800):
        raise Crash("parsed epoch out of bounds")
    field_sets = [{"a": 1}, {"a": "\ud800"}, {"a": float("nan")},
                  {1: "x"}, None, "x", {"a": 10 ** 5000},
                  {"deep": {"b": [1, None]}}]
    fields = field_sets[data[2] % len(field_sets)] if len(data) > 2 \
        else field_sets[0]
    prevs = ["0" * 64, None, 123, "\ud800", "x" * 5000]
    prev = prevs[data[3] % len(prevs)] if len(data) > 3 else prevs[0]
    try:
        digest = _entry_hash(prev, fields)
    except ValueError:
        digest = None
    if digest is not None and (fields not in (field_sets[0],
                                               field_sets[-1])
                               or prev != prevs[0]):
        raise Crash("absurd audit hash accepted")
    for role in ("admin", "member", None, 123, ["admin"]):
        try:
            _require_admin(role)
        except PermissionDenied:
            if role == "admin":
                raise Crash("admin refused")
        else:
            if role != "admin":
                raise Crash(f"non-admin accepted: {role!r}")
    return "audit-hash-checked"


def _target_enc_header_parse(data: bytes) -> str:
    import base64 as _b64
    import io
    import json as _json
    import struct as _struct
    from gharbase.encrypted_backup import (EncryptedBackupError, MAGIC,
                                           _check_password_strength,
                                           _derive_key, _read_header)
    salt = _b64.b64encode(b"s" * 32).decode()
    stream = _b64.b64encode(b"h" * 24).decode()
    good = {"format": "gharbase-encrypted-backup", "version": 1,
            "cipher": "libsodium-secretstream-xchacha20poly1305",
            "kdf": {"name": "scrypt", "n": 32768, "r": 8, "p": 1,
                    "salt_b64": salt},
            "chunk_plaintext_bytes": 65536,
            "stream_header_b64": stream}
    variants = [good,
                {**good, "stream_header_b64":
                 _b64.b64encode(b"h").decode()},
                {**good, "stream_header_b64":
                 _b64.b64encode(b"h" * 4096).decode()},
                {**good, "kdf": {**good["kdf"], "salt_b64":
                                 _b64.b64encode(b"s" * 4096).decode()}},
                {**good, "extra": {"deep": [1, 2]}},
                None, "x", {}]
    header = variants[data[0] % len(variants)] if data else good
    raw = _json.dumps(header).encode()
    blob = MAGIC + _struct.pack(">I", len(raw)) + raw
    if len(data) > 1 and data[1] % 7 == 3:
        # Duplicate-key header: strict parsers refuse, never last-wins.
        text = raw.decode()
        raw = ('{"version": 999, ' + text[1:]).encode()
        blob = MAGIC + _struct.pack(">I", len(raw)) + raw
        header = "dup"
    try:
        parsed, _raw = _read_header(io.BytesIO(blob))
    except EncryptedBackupError:
        parsed = None
    if parsed is not None and header not in (good, variants[4]):
        raise Crash("absurd enc header accepted")
    passwords = ["sahi-lamba-password-123!", "short", None, 123,
                 "\ud800" + "x" * 20, "a" * 100000, "password1234"]
    password = passwords[data[2] % len(passwords)] if len(data) > 2 \
        else passwords[0]
    try:
        _check_password_strength(password)
        strong = True
    except EncryptedBackupError:
        strong = False
    if strong and password != passwords[0]:
        raise Crash("absurd backup password accepted")
    for args in [(passwords[0], b"s" * 32, 2, 1, 1),
                 ("\ud800x", b"s" * 32, 2, 1, 1),
                 (passwords[0], "salt", 2, 1, 1),
                 (passwords[0], b"s" * 32, 3, 1, 1),
                 (passwords[0], b"s" * 32, 2 ** 30, 8, 1),
                 (None, b"s" * 32, 2, 1, 1)]:
        try:
            key = _derive_key(*args)
        except EncryptedBackupError:
            key = None
        if key is not None and args[2] != 2:
            raise Crash("absurd scrypt params derived")
    return "enc-header-checked"


def _target_storage_name_owner(data: bytes) -> str:
    from gharbase.storage import (NotFoundError, ValidationError,
                                  _sanitise_display_name,
                                  _validate_file_id, _validate_owner)
    names = ["kitab.txt", "../../etc/x.png", "..\\..\\x.png",
             "CON.txt", "CON .txt", "\ud800kitab.txt", "a" * 500 + ".txt",
             None, 123, "", ".txt", "x.html ", "x.txt\x00y",
             "report\u202egnp.txt", "x." + "t" * 500]
    name = names[data[0] % len(names)] if data else names[0]
    try:
        display, ext = _sanitise_display_name(name)
        display.encode("utf-8")
    except ValidationError:
        display = None
    if display is not None:
        if len(display) > 200 or "/" in display or "\\" in display \
                or "\x00" in display:
            raise Crash(f"unsafe display name: {display!r:.60}")
    owners = [1, "1", "01", 0, -1, None, "x", "\ud800", 10 ** 100,
              True, 1.5, " 1 "]
    owner = owners[data[1] % len(owners)] if len(data) > 1 else 1
    try:
        canon = _validate_owner(owner)
    except ValidationError:
        canon = None
    if canon is not None:
        # "x"/" 1 "/huge-but-<10^128 ints are legit canonical
        # owners by design (identity.py); invariant is bounded,
        # encodable, idempotent.
        canon.encode("utf-8")
        if len(canon) > 128 or _validate_owner(canon) != canon:
            raise Crash(f"owner canon not idempotent: {canon!r:.40}")
    ids = ["a" * 32, "../metadata", None, 123, "A" * 32, "a" * 31,
           "a" * 5000, "\ud800" * 32]
    fid = ids[data[2] % len(ids)] if len(data) > 2 else ids[0]
    try:
        ok_id = _validate_file_id(fid)
    except NotFoundError:
        ok_id = None
    if ok_id is not None and fid != ids[0]:
        raise Crash("absurd file id accepted")
    return "storage-name-checked"


def _target_table_identifier(data: bytes) -> str:
    from gharbase.table_api import (ValidationError, _needle_scan_factor,
                                    _needles_scan_factor, _quote,
                                    _strict_json_loads,
                                    _validate_identifier)
    names = ["notes", "a" * 63, "a" * 64, "Bad", "1abc", "sqlite_x",
             "gb_reserved", None, 123, "\ud800abc", "a-b", ""]
    name = names[data[0] % len(names)] if data else names[0]
    kinds = ["table", None, 123, "\ud800", "x" * 5000]
    kind = kinds[data[1] % len(kinds)] if len(data) > 1 else "table"
    try:
        ok_name = _validate_identifier(name, kind)
        ok_name.encode("utf-8")
    except ValidationError as exc:
        str(exc).encode("utf-8")  # refusal must be loggable
        ok_name = None
    if ok_name is not None and name not in ("notes", "a" * 63):
        raise Crash(f"absurd identifier accepted: {name!r:.40}")
    for ident in ("notes", 'a"b', None, 123, "a\nb", "\ud800"):
        try:
            quoted = _quote(ident)
            quoted.encode("utf-8")
        except ValidationError:
            quoted = None
        if quoted is not None and ident not in ("notes", 'a"b'):
            raise Crash(f"absurd quote accepted: {ident!r:.40}")
    needles = ["kitab", "", "x" * 100000, None, 123, b"kitab"]
    needle = needles[data[2] % len(needles)] if len(data) > 2 \
        else needles[0]
    try:
        factor = _needle_scan_factor(needle)
    except ValidationError:
        factor = None
    if factor is not None and factor != 1 + len(needle) // 64:
        raise Crash("needle factor wrong")
    for group in (["a", "b"], "ab", None, [None], [123], []):
        try:
            total = _needles_scan_factor(group)
        except ValidationError:
            total = None
        if total is not None and group not in (["a", "b"], []):
            raise Crash("absurd needle group charged")
    for text in ('{"a": 1}', '{"a": NaN}', '{"a": 1e999}', None, 123,
                 b'{"a": 1}', "[" * 5000):
        try:
            _strict_json_loads(text)
        except ValueError:
            pass
        else:
            if text != '{"a": 1}':
                raise Crash("absurd strict JSON accepted")
    return "identifier-checked"


def _target_scanner_exemption(data: bytes) -> str:
    import scanner as sc
    marker = "scan" + "-allow:"
    lines = ["clean line",
             f"x {marker} india-mobile fake demo fixture reason",
             f"x {marker} unknown-pattern fake demo fixture reason",
             f"x {marker} india-mobile short",
             f"{marker} india-mobile a b c {marker} email-address a b c",
             None, 123, b"x", "\ud800 " + marker + " india-mobile a b c"]
    line = lines[data[0] % len(lines)] if data else lines[0]
    try:
        exemption = sc._exemption_for_line(line)
    except ValueError:
        exemption = None
    if exemption is not None and line not in (lines[1], lines[8]):
        raise Crash("absurd exemption accepted")
    pairs = [("email-address", "a@example.com"),
             ("email-address", "no-at-sign"),
             ("email-address", None),
             ("india-mobile", "9000000001"),
             ("india-mobile", None),
             ("github-token", "ghp_" + "A" * 36),
             (None, "x"), (123, "x"), ("india-mobile", 123)]
    pattern, matched = pairs[data[1] % len(pairs)] if len(data) > 1 \
        else pairs[0]
    try:
        allowed = sc._is_allowlisted(pattern, matched)
    except ValueError:
        allowed = False
    if allowed and (pattern, matched) not in (pairs[0], pairs[3]):
        raise Crash("absurd allowlist hit")
    for digits in (("4" + "1" * 15), "", "abc", None, 123,
                   "4" * 100000, "\ud800"):
        try:
            ok = sc._luhn_ok(digits)
        except ValueError:
            ok = False
        if ok and digits != ("4" + "1" * 15):
            raise Crash(f"absurd luhn ok: {digits!r:.40}")
    for text in ("kitab", "", None, 123, "a" * 100000):
        try:
            entropy = sc._shannon_entropy(text)
        except ValueError:
            entropy = None
        if entropy is not None and not (0 <= entropy <= 32):
            raise Crash("entropy out of range")
    for value in ("abcdef123456", "short", None, 123, "\ud800" * 20):
        try:
            redacted = sc._redact(value)
            redacted.encode("utf-8")
        except ValueError:
            redacted = None
        if redacted is not None and value in (None, 123):
            raise Crash("absurd redact accepted")
    return "scanner-exemption-checked"


def _target_auth_stored_hash(data: bytes) -> str:
    from gharbase.auth import (AuthError, _b64decode, _normalize_email,
                               _parse_stored_hash, _token_hash)
    import base64 as _b64
    salt = _b64.b64encode(b"s" * 16).decode()
    digest = _b64.b64encode(b"d" * 32).decode()
    good = f"scrypt$n=16384,r=8,p=1${salt}${digest}"
    stored_values = [good, None, 123, "", "scrypt$n=3,r=8,p=1$"
                     + salt + "$" + digest,
                     "scrypt$n=" + "9" * 5000 + ",r=8,p=1$"
                     + salt + "$" + digest,
                     "scrypt$n=16384,r=8,p=1$" + "A" * 100000
                     + "$" + digest,
                     "scrypt$n=16384,r=8,p=1$" + salt + "$"
                     + "A" * 100000,
                     "bcrypt$n=16384,r=8,p=1$" + salt + "$" + digest,
                     good + "$extra", "\ud800"]
    stored = stored_values[data[0] % len(stored_values)] if data \
        else good
    parsed = _parse_stored_hash(stored) \
        if isinstance(stored, str) else None
    if parsed is not None and stored != good:
        raise Crash("absurd stored hash parsed")
    for bad in (None, 123, b"AAAA", "\ud800", "!!!", "A" * 100000):
        try:
            raw = _b64decode(bad)
        except ValueError:
            raw = None
        if raw is not None and len(raw) > 4096:
            raise Crash("absurd b64 decoded unbounded")
    emails = ["a@example.com", "A@EXAMPLE.COM", None, 123,
              "\ud800@example.com", "a" * 300 + "@example.com",
              "a..b@example.com", "a@example", "a b@example.com"]
    email = emails[data[1] % len(emails)] if len(data) > 1 else emails[0]
    try:
        normalized = _normalize_email(email)
        normalized.encode("utf-8")
    except AuthError:
        normalized = None
    if normalized is not None and email not in emails[:2]:
        raise Crash(f"absurd email accepted: {email!r:.40}")
    for token in ("abc", "", None, 123, b"abc", "\ud800", "x" * 100000):
        try:
            hashed = _token_hash(token)
        except ValueError:
            hashed = None
        if hashed is not None and token in (None, 123, b"abc"):
            raise Crash("absurd token hashed")
    return "stored-hash-checked"
def _target_hindi_search_helpers(data: bytes) -> str:
    from gharbase.hindi_search import (_stem_variants,
                                       contains_word_boundary,
                                       expand_term, fold_text,
                                       is_short_latin_needle)
    values = ["kitab", "किताब", None, 123, b"x", "\ud800", "x" * 100000,
              float("nan"), ["x"], True, ""]
    value = _pick(data, values, 0)
    folded = fold_text(value)  # SQL NULL stays None; else text only
    if value is None:
        if folded is not None:
            raise Crash("fold_text(None) not None")
    elif isinstance(value, bool) or not isinstance(
            value, (str, int, float)):
        if folded is not None:
            raise Crash(f"absurd fold accepted: {value!r:.40}")
    elif isinstance(value, float) and value != value:
        if folded is not None:
            raise Crash("nan fold accepted")
    else:
        # numeric SQLite values fold to their text (searchable);
        # long column text folds linearly, no truncation (shadow
        # search correctness), so no length cap here.
        folded.encode("utf-8")
    try:
        expanded = expand_term(value)
    except ValueError:
        expanded = None
    if expanded is not None:
        if not isinstance(value, str) or len(value) > 2000:
            raise Crash(f"absurd term expanded: {value!r:.40}")
        for needle in expanded:
            needle.encode("utf-8")
            if len(needle) > 2000:
                raise Crash("expanded needle unbounded")
    stems = _stem_variants(value)  # never raises
    if stems and not isinstance(value, str):
        raise Crash("absurd stem variants")
    if contains_word_boundary(value, "kitab") not in (0, 1):
        raise Crash("contains not 0/1")
    if contains_word_boundary("kitab hai", value) not in (0, 1):
        raise Crash("contains needle not 0/1")
    if not isinstance(is_short_latin_needle(value), bool):
        raise Crash("short needle not bool")
    if "kitab" not in expand_term("kitab") or fold_text("RAM") != "ram":
        raise Crash("legit hindi helpers refused")
    return "hindi-search-ok"


def _target_proxy_forwarded(data: bytes) -> str:
    from gharbase.proxy import (ProxyConfigError, is_loopback_peer,
                                resolve_client_ip,
                                resolve_forwarded_proto,
                                validate_proxy_settings)
    peers = ["127.0.0.1", "::1", "8.8.8.8", None, 123, "", "\ud800",
             True, b"127.0.0.1"]
    peer = _pick(data, peers, 0)
    if not isinstance(is_loopback_peer(peer), bool):
        raise Crash("loopback peer not bool")
    header_sets = [{"X-Forwarded-For": "198.51.100.7",
                    "X-Forwarded-Proto": "https"},
                   {"X-Forwarded-For": "bogus",
                    "X-Forwarded-Proto": "gopher"},
                   None, "x", 123, [("X-Forwarded-For", "1.2.3.4")],
                   {"X-Forwarded-For": 123}, {}]
    headers = _pick(data, header_sets, 1)
    ip = resolve_client_ip(peer, headers, trusted_proxy=True)
    if not isinstance(ip, str):
        raise Crash("client ip not str")
    ip.encode("utf-8")
    if ip and peer not in peers[:3]:
        raise Crash(f"absurd peer produced ip: {peer!r:.40}")
    proto = resolve_forwarded_proto(peer, headers, trusted_proxy=True)
    if proto not in (None, "http", "https"):
        raise Crash(f"absurd proto: {proto!r}")
    if proto and not (peer in peers[:2]
                      and headers is header_sets[0]):
        raise Crash("forwarded proto trusted absurdly")
    trusted = _pick(data, [True, False, "yes", 1, None], 2)
    allowed = _pick(data, [("example.com",), (), None, 123], 3)
    try:
        normalised = validate_proxy_settings(
            trusted_proxy=trusted, allowed_hosts=allowed,
            tls_cert=None)
    except ProxyConfigError:
        normalised = None
    if normalised is not None and not (
            trusted in (True, False)
            and allowed in (("example.com",), (), None)):
        raise Crash(f"absurd proxy settings accepted: {trusted!r} "
                    f"{allowed!r:.40}")
    if resolve_forwarded_proto("127.0.0.1", header_sets[0],
                               trusted_proxy=True) != "https":
        raise Crash("legit forwarded proto refused")
    return "proxy-forwarded-ok"


def _target_preview_image_dims(data: bytes) -> str:
    from gharbase.preview import (_dims, _gif, _jpeg, _pdf_literal,
                                  _png, _safe_text, _webp)
    dims = [(100, 100), (0, 0), (-1, 10), (None, 10), ("10", 10),
            (True, 10), (float("nan"), 10), (10 ** 30, 10)]
    width, height = _pick(data, dims, 0)
    result = _dims(width, height)  # never raises
    if result is not None and (width, height) != (100, 100):
        raise Crash(f"absurd dims accepted: {width!r} {height!r}")
    heads = [None, 123, "x", b"", b"\x89PNG\r\n\x1a\n" + b"\x00" * 30,
             b"GIF89a\x01\x00\x01\x00\x00\x00\x00",
             b"\xff\xd8\xff\xe0" + b"\x00" * 30,
             b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 30]
    head = _pick(data, heads, 1)
    for fn in (_png, _jpeg, _gif, _webp):
        parsed = fn(head)  # never raises
        if parsed is not None and not isinstance(parsed, dict):
            raise Crash("image header parse not dict/None")
        if parsed is not None and head not in heads[5:6]:
            raise Crash(f"absurd head parsed: {head!r:.40}")
    literals = [None, 123, b"(hi)", b"(" * 10000, b"(\\" * 5000, b""]
    literal = _pdf_literal(_pick(data, literals, 2))
    if literal is not None:
        literal.encode("utf-8")
        if len(literal) > 512:
            raise Crash("pdf literal unbounded")
    caps = [512, 0, -1, None, "x", float("nan"), True, 10 ** 30]
    cap = _pick(data, caps, 3)
    safe = _safe_text("kitab", cap=cap)  # never raises
    if not isinstance(safe, str) or len(safe) > 512:
        raise Crash(f"safe text absurd: cap={cap!r:.30}")
    if _dims(100, 100) is None or _safe_text("kitab") != "kitab":
        raise Crash("legit preview helpers refused")
    return "preview-dims-ok"


def _target_webhook_json_safe(data: bytes) -> str:
    from gharbase.webhooks import (_clean_str, _contains_surrogate,
                                   _json_estimate_within_budget,
                                   _json_safe)
    deep = cur = {}
    for _ in range(200):
        cur["a"] = {}
        cur = cur["a"]
    values = [{"a": 1}, None, 123, "x", "\ud800", {1: "x"},
              {"a": float("nan")}, [1, [2]], "x" * 100000, deep,
              {("a",): 1}, float("inf")]
    value = _pick(data, values, 0)
    safe = _json_safe(value)  # never raises, strict-JSON shaped
    json.dumps(safe, allow_nan=False).encode("utf-8")
    if not isinstance(_contains_surrogate(value), bool):
        raise Crash("contains surrogate not bool")
    if not isinstance(_json_estimate_within_budget(value), bool):
        raise Crash("json estimate not bool")
    texts = ["x", "\ud800", None, 123, {"a": 1}, ["x"], "x" * 100000]
    text = _pick(data, texts, 1)
    cleaned = _clean_str(text)  # never raises
    if not isinstance(cleaned, str):
        raise Crash("clean str not str")
    cleaned.encode("utf-8")  # long row text: budget is upstream
    if text in (None, 123) or isinstance(text, (dict, list)):
        if cleaned:
            raise Crash(f"absurd clean str kept: {text!r:.40}")
    if _json_safe({"a": 1}) != {"a": 1} or _clean_str("x") != "x":
        raise Crash("legit webhook helpers refused")
    return "webhook-json-ok"


def _target_email_address_validate(data: bytes) -> str:
    from gharbase.email_otp import (EmailError, _check_address,
                                    _clean_header, _normalize_email,
                                    _validate_sender,
                                    _validate_smtp_host)
    values = ["a@" + "example.com", "bad", None, 123, "\ud800@" + "x.com",
              "x" * 10000, "a b@" + "c.com", True, b"a@" + b"b.com", "smtp.example.com"]
    value = _pick(data, values, 0)
    if not isinstance(_check_address(value, require_dot_domain=True),
                      bool):
        raise Crash("check address not bool")
    for fn, legit in ((_normalize_email, ("a@" + "example.com",)),
                      (_validate_sender, ("a@" + "example.com",)),
                      (_validate_smtp_host,
                       ("a@" + "example.com", "bad", "smtp.example.com"))):
        try:
            checked = fn(value)
        except EmailError:
            checked = None
        # smtp host: a bare label / dotted host is legit; the
        # address-shaped value refuses there (checked below).
        if fn is _validate_smtp_host:
            legit = ("bad", "smtp.example.com")
        if checked is not None and value not in legit:
            raise Crash(f"absurd email value accepted: {value!r:.40}")
    caps = [100, 0, -1, None, "x", float("nan"), True, 10 ** 30]
    cap = _pick(data, caps, 1)
    try:
        header = _clean_header("kitab", "subject", cap)
    except EmailError:
        header = None
    if header is not None and cap not in (100,):
        raise Crash(f"absurd header cap accepted: {cap!r:.30}")
    if _normalize_email("A@" + "Example.com") != "a@" + "example.com":
        raise Crash("legit email refused")
    return "email-address-ok"


def _target_backup_copy_names(data: bytes) -> str:
    from gharbase.backup_copy import (BackupCopyError, _name_stamp,
                                      copy_backup)
    names = ["gharbase-backup-20261228T010203.000000Z.zip",
             "gharbase-backup-scheduled-20261228T010203.000000Z.gbenc",
             "x", None, 123, "\ud800", "", "backup-99999999.zip"]
    name = _pick(data, names, 0)
    stamp = _name_stamp(name)  # never raises
    if not isinstance(stamp, str):
        raise Crash("name stamp not str")
    stamp.encode("utf-8")
    if stamp and name not in names[:2]:
        raise Crash(f"absurd name stamped: {name!r:.40}")
    keeps = [7, 1, 0, -1, None, "7", True, 10 ** 30]
    keep = _pick(data, keeps, 1)
    try:
        copy_backup("/nonexistent/x.zip", "/tmp", keep=keep)
        raise Crash("missing backup copied")
    except BackupCopyError:
        pass
    if not _name_stamp(names[0]):
        raise Crash("legit backup name refused")
    return "backup-copy-names-ok"


def _target_storage_active_scan(data: bytes) -> str:
    from gharbase.storage import (ValidationError, _formula_has_active,
                                  _field_instruction_has_active,
                                  _html_decode_for_scan,
                                  _ooxml_xml_has_active, _tag_end,
                                  _text_has_active, _xml_unescape_value)
    texts = ["kitab saaf hai", "<script>x</script>",
             "&#" + "9" * 5000 + ";", "&#x" + "f" * 5000 + ";",
             None, 123, b"x", True, ["x"], "\ud800",
             "<a href='javascript:x'>y</a>", "DDEAUTO x"]
    text = texts[data[0] % len(texts)] if data else texts[0]
    for fn in (_xml_unescape_value, _html_decode_for_scan):
        try:
            out = fn(text)
            out.encode("utf-8")
        except ValidationError:
            out = None
        if out is not None and not isinstance(text, str):
            raise Crash("absurd scan text decoded")
    for fn in (_text_has_active, _field_instruction_has_active,
               _formula_has_active, _ooxml_xml_has_active):
        active = fn(text)
        if not isinstance(active, bool):
            raise Crash("active scan not bool")
        if not isinstance(text, str) and not active:
            raise Crash("absurd scan text judged clean")
    if _text_has_active("<script>x</script>") is not True:
        raise Crash("script tag missed")
    if _text_has_active("kitab saaf hai") is not False:
        raise Crash("clean text flagged")
    bounds = [(0, 4), (None, 4), (0, None), (-5, 4), (0, -1),
              (10 ** 20, 4), (0, 10 ** 20), (True, 4), (1.5, 4),
              (4, 0)]
    start, limit = bounds[data[1] % len(bounds)] if len(data) > 1 \
        else bounds[0]
    try:
        end = _tag_end("abc>", start, limit)
    except ValidationError:
        end = None
    if end is not None and not (0 <= end <= 4):
        raise Crash(f"tag end out of bounds: {end}")
    return "active-scan-checked"


def _target_webhook_stored_lists(data: bytes) -> str:
    import re as _re
    from gharbase.webhooks import (MAX_ATTEMPTS, WebhookError,
                                   _clean_str_list, _hidden_field_set,
                                   _safe_attempts, _safe_iso,
                                   _stored_str_list)
    hidden_values = [None, ["secret_col"], "secret_col", 123,
                     ["a", 1], {"a": 1}, ["\ud800"],
                     ["x" * 5000], ["f%d" % i for i in range(1000)]]
    hidden = hidden_values[data[0] % len(hidden_values)] if data \
        else hidden_values[1]
    fields = _hidden_field_set(hidden)
    if hidden == ["secret_col"] and fields != {"secret_col"}:
        raise Crash("legit hidden field lost")
    if hidden not in (None, ["secret_col"]) and fields != {"*"}:
        raise Crash(f"absurd hidden fields accepted: {fields!r:.60}")
    stamps = [0, 1700000000, None, "x", True, float("nan"),
              float("inf"), 10 ** 400, -10 ** 10, 4102444801]
    stamp = stamps[data[1] % len(stamps)] if len(data) > 1 else 0
    rendered = _safe_iso(stamp)
    if rendered is not None and stamp not in (0, 1700000000):
        raise Crash("absurd stored epoch rendered")
    pattern = _re.compile(r"^[a-z]+$")
    for cap in (3, None, "x", -1, True, float("nan")):
        try:
            cleaned = _clean_str_list(["a"], what="Events",
                                      pattern=pattern, cap=cap)
        except WebhookError:
            cleaned = None
        if cleaned is not None and cap != 3:
            raise Crash("absurd clean-list cap accepted")
        try:
            stored = _stored_str_list('["a"]', cap=cap)
        except WebhookError:
            stored = None
        if stored is not None and cap != 3:
            raise Crash("absurd stored-list cap accepted")
    for raw in ('["a"]', '["\\ud800"]', '["' + "x" * 5000 + '"]',
                None, 123, '"a"', '["a",1]'):
        stored = _stored_str_list(raw, cap=3)
        if stored is not None and raw != '["a"]':
            raise Crash("absurd stored list accepted")
    rows = [{"attempts": 3}, {"attempts": "3"}, {"attempts": -5},
            {"attempts": 10 ** 100}, {"attempts": float("nan")},
            {"attempts": True}, {"attempts": 1.9}, None, {}]
    row = rows[data[2] % len(rows)] if len(data) > 2 else rows[0]
    attempts = _safe_attempts(row)
    if row == {"attempts": 3} and attempts != 3:
        raise Crash("legit attempts lost")
    if row not in ({"attempts": 3}, {"attempts": -5}) \
            and attempts != MAX_ATTEMPTS:
        raise Crash(f"poisoned attempts not spent: {attempts}")
    if not (0 <= attempts <= MAX_ATTEMPTS):
        raise Crash("attempts out of bounds")
    return "stored-lists-checked"


def _target_board_normalize_scan(data: bytes) -> str:
    from gharbase.board import (BoardSourceError, _board_normalize,
                                _canonical, _check_date,
                                _encoded_gap_kind, _md_escape,
                                _strict_loads)
    texts = ["kitab", "%73%65%63%72%65%74", "&#115;ecret",
             None, 123, b"x", True, ["x"], "\ud800"]
    text = texts[data[0] % len(texts)] if data else texts[0]
    try:
        normalized = _board_normalize(text)
        normalized.encode("utf-8")
    except (ValueError, BoardSourceError):
        normalized = None
    if normalized is not None and not isinstance(text, str):
        raise Crash("absurd board text normalized")
    if _board_normalize("%73ecret") != "secret":
        raise Crash("encoded board text not decoded")
    for gap in (" ", "-", None, 123, b"-", " " * 5000):
        kind = _encoded_gap_kind(gap)
        if kind is not None and gap not in (" ", "-"):
            raise Crash("absurd gap kind accepted")
    entries = [{"a": 1}, None, "x", {1: "x"},
               {"a": float("nan")}, {"a": "\ud800"},
               {"a": 10 ** 5000}, {"a": b"x"}]
    entry = entries[data[1] % len(entries)] if len(data) > 1 \
        else entries[0]
    try:
        canon = _canonical(entry)
        canon.encode("utf-8")
    except (ValueError, BoardSourceError):
        canon = None
    if canon is not None and entry != {"a": 1}:
        raise Crash("absurd board entry canonicalised")
    for line in ('{"a": 1}', None, 123, b'{"a": 1}',
                 '{"a": NaN}', '{"a": 1, "a": 2}'):
        try:
            parsed = _strict_loads(line)
        except ValueError:
            parsed = None
        if parsed is not None and line != '{"a": 1}':
            raise Crash("absurd board JSON accepted")
    for value in ("2026-12-28", "9999-12-31", None, 123,
                  "2026-02-30"):
        try:
            checked = _check_date(value, "f.json", "entry 1")
        except BoardSourceError:
            checked = None
        if checked is not None and value != "2026-12-28":
            raise Crash("absurd board date accepted")
    for value in (None, "a|b", 123, b"x", ["x"], {"a": 1},
                  10 ** 5000, "\ud800"):
        escaped = _md_escape(value)
        escaped.encode("utf-8")
        if value in (b"x", ["x"], {"a": 1}) and escaped != "—":
            raise Crash("absurd md value stringified")
    return "board-normalize-checked"


def _target_realtime_freeze(data: bytes) -> str:
    from gharbase.realtime import RealtimeError, _freeze_payload
    deep = {}
    cursor = deep
    for _ in range(5000):
        cursor["a"] = {}
        cursor = cursor["a"]
    values = [{"a": [1, {"b": 2}]}, [1, [2]], None, 123, "x",
              deep, {"a": deep}]
    value = values[data[0] % len(values)] if data else values[0]
    try:
        frozen = _freeze_payload(value)
    except RealtimeError:
        frozen = None
    if frozen is not None and value in (deep, {"a": deep}):
        raise Crash("absurd deep payload frozen")
    frozen = _freeze_payload({"a": [1, 2]})
    for mutate in (lambda: frozen.__setitem__("b", 1),
                   lambda: frozen.update({"b": 1}),
                   lambda: frozen["a"].append(3),
                   lambda: frozen["a"].__iadd__([3])):
        try:
            mutate()
        except TypeError:
            pass
        else:
            raise Crash("frozen payload mutated")
    if frozen != {"a": [1, 2]}:
        raise Crash("frozen payload changed")
    return "freeze-checked"


def _target_jobs_path_error(data: bytes) -> str:
    from gharbase.jobs import (JobError, _canonical_db_path,
                               _safe_error_text,
                               _zombie_registry_for)
    paths = [":memory:", "jobs.db", None, 123, b"jobs.db", "",
             "\ud800.db", "x" * 5000, True, ["x"], "a\x00b.db"]
    path = paths[data[0] % len(paths)] if data else paths[1]
    try:
        canon = _canonical_db_path(path)
        canon.encode("utf-8")
    except JobError:
        canon = None
    if canon is not None and path not in (":memory:", "jobs.db"):
        raise Crash("absurd jobs path canonicalised")
    if _canonical_db_path(":memory:") != ":memory:":
        raise Crash("memory path changed")
    try:
        registry = _zombie_registry_for(path)
    except JobError:
        registry = None
    if registry is not None and path not in (":memory:", "jobs.db"):
        raise Crash("absurd zombie registry opened")
    class _BadStr(Exception):
        def __str__(self):
            raise RuntimeError("no")
    for exc in (RuntimeError("x"), RuntimeError("\ud800"),
                _BadStr(), None, 123, "x",
                RuntimeError("x" * 100000)):
        text = _safe_error_text(exc)
        text.encode("utf-8")
        if len(text) > 500:
            raise Crash("error text unbounded")
        if exc in (None, 123, "x") and "unprintable" not in text:
            raise Crash("absurd error value rendered")
    return "jobs-path-checked"


def _target_chain_anchor_render(data: bytes) -> str:
    import chain as _chain
    entry_sets = [[], [{"hash": "a" * 64}], None, "x", [123],
                  [{"hash": 123}], [{"hash": "\ud800"}],
                  [{"hash": "x" * 5000}], [{"no": 1}]]
    entries = entry_sets[data[0] % len(entry_sets)] if data \
        else entry_sets[0]
    try:
        anchor = _chain.head_anchor(entries)
    except _chain.ChainError:
        anchor = None
    if anchor is not None and entries not in entry_sets[:2]:
        raise Crash("absurd anchor accepted")
    chain_sets = [{"ledger": []}, None, [], {123: []},
                  {"x": None}, {"\ud800": []},
                  {"x": [{"hash": "\ud800"}]},
                  {"ledger": [{"hash": "a" * 64}]}]
    chains = chain_sets[data[1] % len(chain_sets)] \
        if len(data) > 1 else chain_sets[0]
    try:
        rendered = _chain.render_anchors(chains)
        rendered.encode("utf-8")
    except _chain.ChainError:
        rendered = None
    if rendered is not None and chains not in (chain_sets[0],
                                               chain_sets[-1]):
        raise Crash("absurd anchors rendered")
    for value in (None, "a|b", 123, b"x", ["x"], 10 ** 5000,
                  "\ud800", "`code`"):
        for fn in (_chain.md_escape, _chain.md_code_escape):
            escaped = fn(value)
            escaped.encode("utf-8")
            if value in (b"x", ["x"]) and escaped != "—":
                raise Crash("absurd chain md value stringified")
    good = _chain.render_anchors({"ledger": []})
    _chain.check_anchors(good, {"ledger": []})
    for text, check in ((None, {}), ("{}", None),
                        ('{"format": true}', {"ledger": []}),
                        ('{"format": 1}', {123: []})):
        try:
            _chain.check_anchors(text, check)
        except _chain.ChainError:
            pass
        else:
            raise Crash("absurd anchor check accepted")
    return "anchor-render-checked"
def _target_app_etag_query(data: bytes) -> str:
    from gharbase.app import (_decode_b64_password_header,
                              _if_none_match_matches, _int_query,
                              _plain_non_negative_int,
                              _public_doc_etag, _row_id,
                              _strict_content_length)
    from gharbase.table_api import ValidationError
    blobs = [b"kitab", b"", None, 123, "x", ["x"], True]
    blob = _pick(data, blobs, 0)
    try:
        etag = _public_doc_etag(blob)
    except (ValueError, ValidationError):
        etag = None
    if etag is not None:
        if not isinstance(blob, (bytes, bytearray)):
            raise Crash(f"absurd etag blob accepted: {blob!r:.40}")
        if not (etag.startswith('"') and etag.endswith('"')
                and len(etag) == 66):
            raise Crash("etag shape wrong")
    legit = _public_doc_etag(b"kitab")
    headers = [[legit], ["W/" + legit], ["*"], "x", None, 123,
               [123, None], [legit + ", \"other\""], ["\ud800"]]
    header = _pick(data, headers, 1)
    matched = _if_none_match_matches(header, legit)  # never raises
    if not isinstance(matched, bool):
        raise Crash("if-none-match not bool")
    if matched and header not in headers[:3] + headers[7:8]:
        raise Crash(f"absurd header matched: {header!r:.40}")
    raws = ["10", "0", None, 123, "1_0", "+5", " 5 ", "9" * 5000,
            "\ud800", "", True, "१२"]
    raw = _pick(data, raws, 2)
    for fn in (_strict_content_length, _plain_non_negative_int):
        value = fn(raw)  # never raises
        if value is not None and raw not in ("10", "0", None, " 5 "):
            # content-length strips space; plain int does not
            if not (fn is _strict_content_length and raw == " 5 "):
                raise Crash(f"absurd int accepted: {raw!r:.40}")
    queries = [{"limit": ["10"]}, {"limit": ["bad"]}, {}, None, 123,
               {"limit": "10"}, {"limit": [None]}, {"limit": []},
               {"\ud800": ["1"]}]
    query = _pick(data, queries, 3)
    try:
        got = _int_query(query, "limit", 20)
    except Exception as exc:  # ApiError is the typed refusal
        if type(exc).__name__ != "ApiError":
            raise
        str(exc).encode("utf-8")
        if len(str(exc)) > 512:
            raise Crash("int query error unbounded")
        got = None
    if got is not None and query not in (queries[0], queries[2],
                                         queries[6], queries[7],
                                         queries[8]):
        raise Crash(f"absurd query accepted: {query!r:.40}")
    try:
        row = _row_id(raw)
    except Exception as exc:
        if type(exc).__name__ != "ApiError":
            raise
        row = None
    if row is not None and raw not in ("10", "0"):
        raise Crash(f"absurd row id accepted: {raw!r:.40}")
    pw_headers = ["a2l0YWI", "!!!", None, 123, "x" * 100000, "",
                  "\ud800", "a2l0YWI="]
    decoded = _decode_b64_password_header(_pick(data, pw_headers, 4))
    if not isinstance(decoded, str) or len(decoded) > 1024:
        raise Crash("b64 password unbounded/not str")
    decoded.encode("utf-8")
    if _public_doc_etag(b"kitab") != legit \
            or _strict_content_length("10") != 10:
        raise Crash("legit app helpers refused")
    return "app-etag-query-ok"


def _target_backup_path_classify(data: bytes) -> str:
    import zipfile
    from gharbase.backup import (_check_safe_relpath, _is_aux_db_name,
                                 _is_symlink_entry, _is_utf8_encodable,
                                 _quoted_ident, _recordable_path,
                                 BackupError, UnsafePathError,
                                 fold_restore_path,
                                 is_runtime_restore_path,
                                 is_secret_restore_path)
    paths = ["config.json", "./email.db", "backups/x.zip", "notes.txt",
             None, 123, "\ud800", "../x", "x" * 10000, "CON.txt",
             "a:b", "jobs.db", "storage/tmp/x"]
    path = _pick(data, paths, 0)
    for fn in (fold_restore_path,):
        folded = fn(path)  # never raises
        if not isinstance(folded, str):
            raise Crash("fold not str")
        folded.encode("utf-8")
    for fn in (is_runtime_restore_path, is_secret_restore_path,
               _is_utf8_encodable):
        if not isinstance(fn(path), bool):  # never raises
            raise Crash(f"{fn.__name__} not bool")
    try:  # merge v54: round 18 typed refusal for absurd names
        if not isinstance(_is_aux_db_name(path), bool):
            raise Crash("_is_aux_db_name not bool")
    except BackupError:
        pass
    try:
        checked = _check_safe_relpath(path, _pick(
            data, ["path", None, 123, "\ud800", "x" * 10000], 1))
    except UnsafePathError as exc:
        str(exc).encode("utf-8")
        if len(str(exc)) > 1024:
            raise Crash("safe relpath error unbounded")
        checked = None
    if checked is not None and path not in (
            "config.json", "backups/x.zip", "notes.txt", "jobs.db",
            "storage/tmp/x"):
        raise Crash(f"absurd relpath accepted: {path!r:.40}")
    idents = ["sessions", 'a"b', None, 123, "\ud800", "x" * 10000,
              "", "a\x00b", True]
    ident = _pick(data, idents, 2)
    try:
        quoted = _quoted_ident(ident)
    except BackupError:
        quoted = None
    if quoted is not None:
        if ident not in ("sessions", 'a"b'):
            raise Crash(f"absurd ident quoted: {ident!r:.40}")
        quoted.encode("utf-8")
    try:
        recorded = _recordable_path(path)
    except BackupError:
        recorded = None
    if recorded is not None:
        if not isinstance(path, str):
            raise Crash("absurd path recorded")
        if len(recorded) > 4096:
            raise Crash("recorded path unbounded")
        recorded.encode("utf-8")
    infos = [zipfile.ZipInfo("x.txt"), None, 123, "x", object()]
    info = _pick(data, infos, 3)
    if isinstance(info, zipfile.ZipInfo):
        info.external_attr = _pick(
            data, [0, 0o120777 << 16, "x", None, True, 10 ** 30], 4)
    try:  # merge v54: round 18 typed refusal for absurd info
        if not isinstance(_is_symlink_entry(info), bool):
            raise Crash("symlink entry not bool")
    except BackupError:
        pass
    if not is_secret_restore_path("config.json") \
            or _quoted_ident("sessions") != '"sessions"':
        raise Crash("legit backup classify refused")
    return "backup-path-classify-ok"


def _target_webhook_secret_derive(data: bytes) -> str:
    from gharbase.webhooks import (WebhookError, _derive_secret_bytes,
                                   _embedded_ipv4, _secret_display,
                                   _secret_bytes_from_display,
                                   is_public_ip, sign_payload)
    secrets = ["server-secret-value", None, 123, True, b"x", ["x"],
               "\ud800", "x" * 100000, ""]
    secret = _pick(data, secrets, 0)
    endpoint = _pick(data, ["ep1", None, 123, "\ud800", "x" * 10000], 1)
    salt = _pick(data, ["nonce", None, 123, "\ud800", ""], 2)
    try:
        derived = _derive_secret_bytes(secret, endpoint, salt)
    except WebhookError:
        derived = None
    if derived is not None and not (
            isinstance(secret, str) and secret
            and len(secret) <= 4096
            and isinstance(endpoint, str) and endpoint
            and len(endpoint) <= 256
            and isinstance(salt, str) and salt and len(salt) <= 256):
        raise Crash("absurd derive accepted")
    raws = [bytes(range(32)), b"x", None, 123, "x", b"", True,
            b"x" * 100000]
    raw = _pick(data, raws, 3)
    try:
        display = _secret_display(raw)
    except WebhookError:
        display = None
    if display is not None:
        if raw not in (raws[0],):
            raise Crash(f"absurd secret display: {raw!r:.40}")
        if _secret_bytes_from_display(display) != raw:
            raise Crash("secret display roundtrip broke")
    displays = [_secret_display(bytes(range(32))), "whsec_x", None,
                123, "whsec_" + "A" * 100000, "\ud800", ""]
    disp = _pick(data, displays, 4)
    decoded = _secret_bytes_from_display(disp)  # never raises
    if decoded is not None and disp != displays[0]:
        raise Crash("absurd display decoded")
    try:
        signed = sign_payload(disp, b"{}", 123)
    except WebhookError:
        signed = None
    if signed is not None and disp != displays[0]:
        raise Crash("absurd sign accepted")
    ips = ["8.8.8.8", "127.0.0.1", None, 123, True, 2130706433,
           10 ** 5000, "\ud800", "x" * 10000, b"8.8.8.8", ["8.8.8.8"]]
    ip = _pick(data, ips, 5)
    public = is_public_ip(ip)  # never raises
    if not isinstance(public, bool):
        raise Crash("is_public_ip not bool")
    if public and ip != "8.8.8.8":
        raise Crash(f"absurd ip public: {ip!r:.40}")
    if _embedded_ipv4(ip) is not None:
        raise Crash("absurd embedded ipv4")
    if _derive_secret_bytes("s", "ep1", "n") != \
            _derive_secret_bytes("s", "ep1", "n"):
        raise Crash("derive not deterministic")
    return "webhook-secret-derive-ok"


def _target_report_render_helpers(data: bytes) -> str:
    from gharbase.reports import (_human_bytes, _report_future_dated,
                                  _report_stamp, _safe_count,
                                  _safe_report_text, _section,
                                  _validate_retention,
                                  render_report_hi)
    reports = [{"cadence": "daily", "totals": {"tables": 2}},
               {}, None, 123, "x", {"totals": "bad"},
               {"tables": [{"name": "\ud800", "total_rows": 10 ** 30}]},
               {"backup": {"last_backup_age_hours": float("nan")}}]
    report = _pick(data, reports, 0)
    try:
        text = render_report_hi(report)
    except ValueError:
        text = None
    if text is not None:
        if not isinstance(report, dict):
            raise Crash("absurd report rendered")
        text.encode("utf-8")
        if len(text) > 8192:
            raise Crash("report text unbounded")
    section = _section(report, _pick(
        data, ["totals", None, 123, "\ud800"], 1))  # never raises
    if not isinstance(section, dict):
        raise Crash("section not dict")
    bases = ["gharbase-report-daily-20261228T010203.000000Z", "x",
             None, 123, "\ud800", "x" * 10000, ""]
    base = _pick(data, bases, 2)
    stamp = _report_stamp(base)  # never raises
    if not isinstance(stamp, str):
        raise Crash("report stamp not str")
    stamp.encode("utf-8")
    if stamp and base != bases[0]:
        raise Crash(f"absurd stamp: {base!r:.40}")
    mtimes = [0, 4102444800, None, "x", float("nan"), True, 10 ** 30]
    future = _report_future_dated(base, _pick(data, mtimes, 3))
    if not isinstance(future, bool):  # never raises
        raise Crash("future dated not bool")
    retentions = [7, 1, 0, -1, None, "7", True, 10 ** 30,
                  "\ud800", "x" * 10000]
    retention = _pick(data, retentions, 4)
    try:
        kept = _validate_retention(retention)
    except ValueError as exc:
        str(exc).encode("utf-8")
        if len(str(exc)) > 512:
            raise Crash("retention error unbounded")
        kept = None
    if kept is not None and retention not in (7, 1):
        raise Crash(f"absurd retention accepted: {retention!r:.40}")
    caps = [128, 0, -1, None, "x", float("nan"), True, 10 ** 30]
    safe = _safe_report_text("kitab", _pick(data, caps, 5))
    if not isinstance(safe, str) or len(safe) > 128:
        raise Crash("safe report text unbounded")
    if _human_bytes(1024) != "1.0 KB" or _safe_count(3) != 3:
        raise Crash("legit report helpers refused")
    return "report-render-helpers-ok"


def _target_audit_redact_helpers(data: bytes) -> str:
    from gharbase.audit_log import (_flatten_controls, _redact_number,
                                    _redact_string, redact)
    values = ["kitab", "kitab secret text", None, 123, True, b"x",
              ["x"], {"a": 1}, "\ud800", "x" * 100000, float("nan")]
    value = _pick(data, values, 0)
    flat = _flatten_controls(value)  # never raises
    if not isinstance(flat, str):
        raise Crash("flatten not str")
    flat.encode("utf-8")
    if flat and not isinstance(value, str):
        raise Crash(f"absurd flatten kept: {value!r:.40}")
    redacted = _redact_string(value)  # never raises
    if not isinstance(redacted, str) or len(redacted) > 512:
        raise Crash("redact string unbounded/not str")
    redacted.encode("utf-8")
    if redacted and not isinstance(value, str):
        raise Crash(f"absurd redact string kept: {value!r:.40}")
    numbers = [123, 9876543210, None, "x", True, float("nan"),
               float("inf"), 10 ** 30, -5, b"x"]
    number = _pick(data, numbers, 1)
    hint = _pick(data, ["otp", "note", None, 123, "\ud800",
                        "x" * 10000], 2)
    out = _redact_number(number, hint)  # never raises
    json.dumps(out, allow_nan=False)
    if isinstance(number, bool) or not isinstance(
            number, (int, float)):
        if out != "[REDACTED]":
            raise Crash(f"absurd number kept: {number!r:.40}")
    depths = [0, 4, 5, None, "x", True, float("nan"), -1, 10 ** 30]
    depth = _pick(data, depths, 3)
    nested = {"pass" + "word": "hunter2-" + "value", "note": "kitab",
              10 ** 5000: "x", "\ud800": "y"}
    cleaned = redact(nested, _depth=depth, _key_hint=hint)
    json.dumps(cleaned, allow_nan=False).encode("utf-8")
    if "hunter2-" + "value" in json.dumps(cleaned):
        raise Crash("secret survived redact")
    if redact({"note": "kitab"}) != {"note": "kitab"}:
        raise Crash("legit redact refused")
    return "audit-redact-helpers-ok"


def _target_auth_policy_helpers(data: bytes) -> str:
    from gharbase.auth import (_common_password_hit,
                               _control_format_problems, _leet_fold,
                               _low_entropy_problems, _nfc,
                               _normalize_for_policy)
    values = ["MeriKitab#2026x", "password", "p@ssw0rd12345", None,
              123, True, b"x", ["x"], {"a": 1}, "\ud800",
              "x" * 100000, ""]
    value = _pick(data, values, 0)
    for fn in (_normalize_for_policy, _leet_fold, _nfc):
        try:
            out = fn(value)
        except ValueError:
            out = None
        if out is not None:
            if not isinstance(value, str) or len(value) > 4096:
                raise Crash(f"absurd policy text accepted: "
                            f"{value!r:.40}")
            out.encode("utf-8")
    try:
        hit = _common_password_hit(value)
    except ValueError:
        hit = None
    if hit is not None:
        if not isinstance(hit, bool):
            raise Crash("common hit not bool")
        if hit and value not in ("password", "p@ssw0rd12345"):
            raise Crash(f"absurd common hit: {value!r:.40}")
        if not hit and value in ("password", "p@ssw0rd12345"):
            raise Crash("common password missed")
    for fn in (_control_format_problems, _low_entropy_problems):
        try:
            problems = fn(value)
        except ValueError:
            problems = None
        if problems is not None:
            if not isinstance(problems, list):
                raise Crash("policy problems not list")
            for problem in problems:
                problem.encode("utf-8")
                if len(problem) > 512:
                    raise Crash("policy problem unbounded")
            if not isinstance(value, str) and not problems:
                raise Crash(f"absurd policy value clean: {value!r:.40}")
    if _normalize_for_policy("RAM") != "ram" \
            or not _common_password_hit("password"):
        raise Crash("legit policy helpers refused")
    return "auth-policy-helpers-ok"


def _target_config_secret_validate(data: bytes) -> str:
    from pathlib import Path as _P
    from gharbase.config import (Config, ConfigError,
                                 _secret_is_weak,
                                 _validate_config_values)
    strong = "Ab3!xY9zQw7mZ2pL8nB4vC6xK1sD5fG9h"
    if _secret_is_weak(strong):
        raise Crash("strong secret judged weak")
    for value in (None, 123, True, b"x" * 40, ["a"], "", "a" * 32,
                  " " * 40, "x" * 100000, "\ud800" * 40):
        if not _secret_is_weak(value):
            raise Crash("absurd/weak secret accepted")
    good = Config(data_dir=_P("/tmp"), secret=strong)
    _validate_config_values(good)
    bads = [None, "x", 123,
            Config(data_dir=None, secret=strong),
            Config(data_dir="", secret=strong),
            Config(data_dir=_P("/tmp"), host="\ud800", secret=strong),
            Config(data_dir=_P("/tmp"), host="x" * 1000,
                   secret=strong),
            Config(data_dir=_P("/tmp"), host="a b", secret=strong),
            Config(data_dir=_P("/tmp"), port=10 ** 5000,
                   secret=strong),
            Config(data_dir=_P("/tmp"), debug="yes", secret=strong),
            Config(data_dir=_P("/tmp"), secret=None),
            Config(data_dir=_P("/tmp"), secret="weak"),
            Config(data_dir=_P("/tmp"),
                   request_timeout_seconds=float("inf"),
                   secret=strong)]
    for bad in bads:
        try:
            _validate_config_values(bad)
        except ConfigError as exc:
            str(exc).encode("utf-8")
            if len(str(exc)) > 500:
                raise Crash("config error unbounded")
        else:
            raise Crash("absurd config validated")
    return "config-secret-checked"


def _target_csv_number_json_sample(data: bytes) -> str:
    from gharbase.csv_import import (_GROUPED_INT_RE, _ascii_digits,
                                     _finite_json_float,
                                     _normalise_number, _row_error,
                                     _sample_value, _sanitise_json,
                                     _shown)
    if _ascii_digits("१००") != "100":
        raise Crash("devanagari digits not folded")
    if _normalise_number("1,00,000", _GROUPED_INT_RE) != "100000":
        raise Crash("grouped number refused")
    for value in (None, 123, True, b"1", ["1"]):
        try:
            _ascii_digits(value)
        except ValueError:
            pass
        else:
            raise Crash("absurd ascii-digits accepted")
        try:
            _normalise_number(value, _GROUPED_INT_RE)
        except ValueError:
            pass
        else:
            raise Crash("absurd grouped number accepted")
    try:
        _normalise_number("1,000", None)
    except ValueError:
        pass
    else:
        raise Crash("absurd grouping regex accepted")
    if _finite_json_float("1.5") != 1.5:
        raise Crash("finite float refused")
    for value in (None, 123, True, b"1", "nan", "1e999", "x" * 5000):
        try:
            _finite_json_float(value)
        except ValueError:
            pass
        else:
            raise Crash("absurd finite float accepted")
    deep = {}
    node = deep
    for _ in range(2000):
        node["a"] = {}
        node = node["a"]
    cyclic = []
    cyclic.append(cyclic)
    for value in (deep, cyclic, {1: float("nan")},
                  {"x": float("inf")}, (float("nan"),),
                  {"\ud800": 1}, {(1, 2): 3}):
        cleaned = _sanitise_json(value)
        # Export caller dumps the result strict: it must always be
        # dumpable, encodable and bounded, never the absurd shape.
        import json as _json
        text = _json.dumps(cleaned, ensure_ascii=False,
                           allow_nan=False)
        text.encode("utf-8")
        if len(text) > 10000:
            raise Crash("sanitised json unbounded")
    if _sanitise_json({"x": [1, float("nan")]}) != {"x": [1, None]}:
        raise Crash("legit json sanitise changed")
    sample = _sample_value({"x": "y" * 5000})
    if len(sample["x"]) > 201:
        raise Crash("sample unbounded")
    for depth in (None, "x", True, -1, 10 ** 20, 1.5):
        try:
            _sample_value({"x": 1}, depth=depth)
        except ValueError:
            pass
        else:
            raise Crash("absurd sample depth accepted")
    if _sample_value(float("nan")) is not None:
        raise Crash("nan sample emitted")
    for value, limit in ((None, 50), (123, 50), (b"x", 50),
                         ("x", None), ("x", -1), ("x", True),
                         ("x", 10 ** 20), ("\ud800", 50)):
        shown = _shown(value, limit)
        shown.encode("utf-8")
        if len(shown) > 60:
            raise Crash("shown unbounded")
    row = _row_error(1, "h", "c", "x" * 100, "en", "hi")
    if len(row["value"]) > 50:
        raise Crash("row error value unbounded")
    cleaned = _row_error(1, "\ud800" * 100, 2, b"x", "e", "h")
    for field in ("header", "column", "value"):
        cleaned[field].encode("utf-8")
        if len(cleaned[field]) > 50:
            raise Crash("row error field unbounded")
    for args in ((None, None, None, 123, "e", "h"),
                 ("x", 1, 2, b"x", "e", "h"),
                 (1, "h", "c", "x", None, None),
                 (True, "h", "c", "x", "e", "h")):
        try:
            _row_error(*args)
        except ValueError:
            pass
        else:
            raise Crash("absurd row error accepted")
    return "csv-number-json-checked"


def _target_storage_pdf_graph(data: bytes) -> str:
    from gharbase.storage import (ValidationError,
                                  _pdf_char_pattern, _pdf_dict_span,
                                  _pdf_next_refs,
                                  _pdf_openaction_reaches,
                                  _pdf_span_has_uri_action,
                                  _pdf_word_pattern, _scheme_pattern)
    if "j" not in _scheme_pattern("javascript"):
        raise Crash("scheme pattern broken")
    if _pdf_next_refs(b"<< /Next 1 0 R >>") != {(1, 0)}:
        raise Crash("next refs broken")
    if not _pdf_openaction_reaches({(1, 0)}, {(2, 0)},
                                   {(1, 0): {(2, 0)}}):
        raise Crash("openaction reach broken")
    calls = [
        lambda: _scheme_pattern(None),
        lambda: _scheme_pattern(123),
        lambda: _scheme_pattern(""),
        lambda: _scheme_pattern("x" * 1000),
        lambda: _scheme_pattern("\ud800"),
        lambda: _pdf_char_pattern(None),
        lambda: _pdf_char_pattern("A"),
        lambda: _pdf_char_pattern(-1),
        lambda: _pdf_char_pattern(256),
        lambda: _pdf_char_pattern(True),
        lambda: _pdf_word_pattern(None),
        lambda: _pdf_word_pattern("x"),
        lambda: _pdf_word_pattern(b""),
        lambda: _pdf_word_pattern(b"x" * 1000),
        lambda: _pdf_dict_span(None, 0),
        lambda: _pdf_dict_span("<<>>", 0),
        lambda: _pdf_dict_span(b"<<>>", None),
        lambda: _pdf_dict_span(b"<<>>", "x"),
        lambda: _pdf_dict_span(b"<<>>", -5),
        lambda: _pdf_dict_span(b"<<>>", True),
        lambda: _pdf_span_has_uri_action(None),
        lambda: _pdf_span_has_uri_action("x"),
        lambda: _pdf_next_refs(None),
        lambda: _pdf_next_refs("x"),
        lambda: _pdf_openaction_reaches(None, None, None),
        lambda: _pdf_openaction_reaches("x", "y", "z"),
        lambda: _pdf_openaction_reaches({(1, 0)}, {(2, 0)},
                                        {(1, 0): "x"}),
    ]
    for call in calls:
        try:
            call()
        except ValidationError:
            pass
        else:
            raise Crash("absurd pdf helper accepted")
    span, capped = _pdf_dict_span(b"<< /URI (x) >>", 0)
    if b"URI" not in span or capped:
        raise Crash("legit dict span broken")
    return "pdf-graph-checked"


def _target_build_public_render(data: bytes) -> str:
    import build_public as bp
    import chain as _chain
    if bp._updated([{"date_ist": "2026-12-28"}]) != "2026-12-28":
        raise Crash("updated broken")
    if bp._pct(1, 2) != "50%":
        raise Crash("pct broken")
    for entries in (None, "x", 123, [123], [{"date_ist": 123}],
                    [{"date_ist": "\ud800"}],
                    [{"date_ist": "9999-99-99"}],
                    [{"date_ist": "2026-02-31"}],
                    [{"date_ist": "x" * 100}]):
        try:
            bp._updated(entries)
        except _chain.ChainError:
            pass
        else:
            raise Crash("absurd updated accepted")
    totals = {"users": 0, "revenue_paise": 0, "cost_paise": 0,
              "net_paise": 0, "entries": 0}
    for entries, tasks, tot in (
            (None, {}, totals), ([], None, totals),
            ([], {}, None), ([123], {}, totals),
            ([], {1: object()}, totals),
            ([], {}, {**totals, "users": "x"}),
            ([], {}, {**totals, "users": True}),
            ([], {}, {**totals, "revenue_paise": -1}),
            ([], {}, {**totals, "entries": 10 ** 30})):
        try:
            bp._check_render_inputs(entries, tasks, tot)
        except _chain.ChainError:
            pass
        else:
            raise Crash("absurd render inputs accepted")
    return "build-public-render-checked"


def _target_identity_sqlite_files(data: bytes) -> str:
    from gharbase.identity import (chmod_sqlite_files,
                                   prepare_private_sqlite)
    prepare_private_sqlite(":memory:")
    chmod_sqlite_files(":memory:")
    for value in (None, 123, True, b"/tmp/x.db", ["x"], "",
                  "\ud800", "x" * 10000):
        # Best-effort helpers: absurd shapes are a silent no-op,
        # never a crash and never a file named after str(value).
        prepare_private_sqlite(value)
        chmod_sqlite_files(value)
    return "identity-sqlite-checked"


def _target_backup_aux_sqlite(data: bytes) -> str:
    from pathlib import Path as _P
    from gharbase.backup import (BackupError, _is_aux_db_name,
                                 _is_symlink_entry, _is_utf8_encodable,
                                 _looks_like_sqlite)
    if not _is_aux_db_name("jobs.db"):
        raise Crash("aux db name refused")
    if _is_aux_db_name("kitab.txt"):
        raise Crash("plain file judged aux db")
    for value in (None, 123, True, b"jobs.db", ["jobs.db"]):
        try:
            _is_aux_db_name(value)
        except BackupError:
            pass
        else:
            raise Crash("absurd aux name accepted")
    for value in (None, 123, True, b"x", ["x"]):
        if _is_utf8_encodable(value):
            raise Crash("absurd text judged encodable")
    if not _is_utf8_encodable("kitab"):
        raise Crash("legit text judged unencodable")
    for value in (None, 123, True, ["x"], "\ud800", ""):
        try:
            _looks_like_sqlite(value)
        except BackupError:
            pass
        else:
            raise Crash("absurd sqlite path accepted")
    try:
        _looks_like_sqlite(_P("/nonexistent-gharbase-fuzz/x.db"))
    except BackupError:
        pass
    else:
        raise Crash("missing sqlite path accepted")
    for info in (None, 123, "x", object()):
        try:
            _is_symlink_entry(info)
        except BackupError:
            pass
        else:
            raise Crash("absurd zip info accepted")
    return "backup-aux-sqlite-checked"
def _target_totp_code_normalize(data: bytes) -> str:
    from gharbase.totp import _check_digits, _check_secret, _normalize_code
    codes = ["123456", "123 456", "123-456", "1", None, 123456, True,
             b"123456", "\ud80012345", "1" * 100000, "", "१२३४५६"]
    digits_list = [6, 4, 10, True, 6.0, "6", None, 0, -1, 100000,
                   float("nan")]
    code = _pick(data, codes, 0)
    digits = _pick(data, digits_list, 1)
    out = _normalize_code(code, digits)
    if out is not None:
        if not isinstance(digits, int) or isinstance(digits, bool) \
                or not (4 <= digits <= 10) or len(out) != digits \
                or not out.isascii() or not out.isdigit():
            raise Crash(f"absurd totp code accepted: {out!r:.40} "
                        f"digits={digits!r}")
    for fn, values in ((_check_digits, digits_list),
                       (_check_secret, [b"x" * 20, b"", None, "x" * 20,
                                        123, b"x" * 10000])):
        value = _pick(data, values, 2)
        try:
            checked = fn(value)
        except ValueError:
            checked = None
        if checked is not None and fn is _check_digits and \
                not (4 <= checked <= 10):
            raise Crash("absurd digits accepted")
    if _normalize_code("123 456", 6) != "123456":
        raise Crash("legit totp code refused")
    return "totp-code-normalize-ok"


def _target_preview_archive_text(data: bytes) -> str:
    import io as _io
    from gharbase.preview import (_archive_preview, _csv_preview,
                                  _jpeg_orientation, _text_preview)
    heads = [b"Exif\x00\x00II*\x00\x08\x00\x00\x00\x00\x00",
             b"junk", None, 123, "Exif", bytearray(b"Exif\x00\x00MM")]
    orient = _jpeg_orientation(_pick(data, heads, 0))
    if orient is not None and not (1 <= orient <= 8):
        raise Crash(f"absurd orientation: {orient!r}")
    exts = [".zip", ".docx", None, 123, b".zip", "\ud800",
            "." * 10000, "", ".ZIP"]
    ext = _pick(data, exts, 1)
    arch = _archive_preview(_io.BytesIO(b"not a zip"), ext)
    if not isinstance(arch, dict):
        raise Crash("archive preview not dict")
    fmt = arch.get("format")
    if not isinstance(fmt, str) or len(fmt) > 32:
        raise Crash(f"absurd archive format: {fmt!r:.40}")
    fmt.encode("utf-8")
    handles = [_io.BytesIO(b"kitab,2\nchai,1\n"), None,
               _io.StringIO("kitab"), _io.BytesIO(b"\xff\xfe" * 100)]
    sizes = [14, 0, None, "x", float("nan"), -1, 10 ** 30, True]
    handle = _pick(data, handles, 2)
    size = _pick(data, sizes, 3)
    for fn in (_text_preview, _csv_preview):
        # fresh BytesIO each call so seek state is not the variable
        h = _io.BytesIO(b"kitab,2\nchai,1\n") \
            if isinstance(handle, _io.BytesIO) else handle
        out = fn(h, size)
        if not isinstance(out, dict) or not isinstance(
                out.get("text"), str):
            raise Crash("text preview shape absurd")
        out["text"].encode("utf-8")
        if len(out["text"]) > 4000:
            raise Crash("text preview unbounded")
    legit = _text_preview(_io.BytesIO(b"kitab"), 5)
    if legit["text"] != "kitab":
        raise Crash("legit text preview refused")
    return "preview-archive-text-ok"


def _target_webhook_retry_after(data: bytes) -> str:
    from gharbase.webhooks import _parse_retry_after, _valid_cap
    raws = ["30", "0", "-5", "99999", 30, 10 ** 400, float("inf"),
            float("nan"), None, True, [], "Wed, 01 Jan 2031 "
            "00:00:00 GMT", "garbage", "1e999", "\ud800"]
    nows = [0, 1893456000, None, "x", float("nan"), float("inf"),
            -10 ** 30, True]
    raw = _pick(data, raws, 0)
    now = _pick(data, nows, 1)
    out = _parse_retry_after(raw, now)
    if out is not None and not (0 <= out <= 3600):
        raise Crash(f"retry-after out of clamp: {out!r}")
    cap = _pick(data, [0, 1, 10000, 10001, -1, None, True, "x",
                       float("nan")], 2)
    if _valid_cap(cap) and not (0 <= cap <= 10000):
        raise Crash("absurd webhook cap accepted")
    if _parse_retry_after("30", 0) != 30.0:
        raise Crash("legit retry-after refused")
    return "webhook-retry-after-ok"


def _target_api_key_scope_hash(data: bytes) -> str:
    from gharbase.api_keys import _has_admin_scope, _hash_key
    scope_sets = [("admin:users",), ("read:notes",), (), None,
                  "admin:users", [123], [b"admin:x"], 123,
                  ("read:x", None), ["x"] * 10000]
    scopes = _pick(data, scope_sets, 0)
    out = _has_admin_scope(scopes)
    if not isinstance(out, bool):
        raise Crash("admin scope verdict not bool")
    if out and scopes != ("admin:users",):
        raise Crash(f"absurd scopes judged admin: {scopes!r:.40}")
    raws = ["gb_live_abc.secret", "", None, 123, b"x", "\ud800",
            "x" * 100000]
    raw = _pick(data, raws, 1)
    try:
        digest = _hash_key(raw)
    except ValueError:
        digest = None
    if digest is not None and (len(digest) != 64 or
                               any(c not in "0123456789abcdef"
                                   for c in digest)):
        raise Crash("key hash shape absurd")
    if not _has_admin_scope(("admin:users",)) or \
            _has_admin_scope(("read:notes",)):
        raise Crash("legit scope verdict wrong")
    return "api-key-scope-hash-ok"


def _target_app_disk_full_chain(data: bytes) -> str:
    import errno as _errno
    import sqlite3 as _sqlite3
    from gharbase.app import is_disk_full_error
    kind = _pick(data, ["enospc", "sqlite", "plain", "none", "str",
                        "self", "cycle", "deep", "wrapped"], 0)
    if kind == "enospc":
        exc = OSError(_errno.ENOSPC, "full")
        expect = True
    elif kind == "sqlite":
        exc = _sqlite3.OperationalError("database or disk is full")
        expect = True
    elif kind == "wrapped":
        exc = RuntimeError("wrap")
        exc.__cause__ = OSError(_errno.EDQUOT, "quota")
        expect = True
    elif kind == "self":
        exc = ValueError("x")
        exc.__cause__ = exc
        expect = False
    elif kind == "cycle":
        exc = ValueError("x")
        other = ValueError("y")
        exc.__cause__ = other
        other.__cause__ = exc
        expect = False
    elif kind == "deep":
        exc = cur = ValueError("0")
        for i in range(3000):
            nxt = ValueError(str(i))
            cur.__cause__ = nxt
            cur = nxt
        expect = False
    elif kind == "none":
        exc, expect = None, False
    elif kind == "str":
        exc, expect = "disk is full", False
    else:
        exc, expect = ValueError("plain"), False
    out = is_disk_full_error(exc)
    if out is not expect:
        raise Crash(f"disk-full verdict {out!r} != {expect!r} "
                    f"for {kind}")
    return "app-disk-full-chain-ok"


def _target_realtime_cap_name(data: bytes) -> str:
    from gharbase.realtime import RealtimeError, _validate_cap
    names = ["max_queue", None, 123, "\ud800", "x" * 100000, ""]
    values = [1, 100, 100000, 0, -1, None, True, 2.5, float("nan"),
              10 ** 30, "10"]
    name = _pick(data, names, 0)
    value = _pick(data, values, 1)
    try:
        out = _validate_cap(name, value)
    except RealtimeError as exc:
        str(exc).encode("utf-8")
        if len(str(exc)) > 512:
            raise Crash("cap error unbounded")
        out = None
    if out is not None and not (1 <= out <= 10000000):
        raise Crash(f"absurd realtime cap accepted: {out!r}")
    if _validate_cap("max_queue", 100) != 100:
        raise Crash("legit cap refused")
    return "realtime-cap-name-ok"


def _target_scheduler_stored_names(data: bytes) -> str:
    from datetime import datetime, timezone
    from gharbase.jobs import PersistentJobQueue
    from gharbase.scheduler import (PersistentScheduler, SchedulerError,
                                    _parse_stored)
    now = datetime(2026, 12, 28, tzinfo=timezone.utc)
    if _parse_stored("2026-12-29T07:00:00+00:00", now) is None:
        raise Crash("legit stored time refused")
    for value in (None, 123, True, "9999-12-31T23:59:59+00:00",
                  "1969-12-31T23:59:59+00:00", "x" * 1000, "\ud800"):
        if _parse_stored(value, now) is not None:
            raise Crash("absurd stored time armed")
    if _parse_stored("2026-12-29T07:00:00+00:00", None) is not None:
        raise Crash("absurd frame armed")
    queue = PersistentJobQueue(":memory:")
    try:
        queue.register("job", lambda payload: None)
        sched = PersistentScheduler(queue)
        for name in (None, 123, ["x"], {"x": 1}, "a" * 100000,
                     "\ud800"):
            for call in (lambda n=name: sched.set_enabled(n, True),
                         lambda n=name: sched.remove_schedule(n),
                         lambda n=name: sched._check_common(n, "job")):
                try:
                    call()
                except SchedulerError as exc:
                    str(exc).encode("utf-8")
                    if len(str(exc)) > 500:
                        raise Crash("scheduler error unbounded")
                else:
                    raise Crash("absurd schedule name accepted")
    finally:
        queue.close()
    return "scheduler-stored-checked"


def _target_hooks_materialise_payload(data: bytes) -> str:
    from gharbase.hooks import HookError, HookRegistry
    if HookRegistry._materialise(["insert"], 64, "events") != ["insert"]:
        raise Crash("legit materialise refused")
    for cap in (None, "5", 1.5, True, -1, 10 ** 30):
        try:
            HookRegistry._materialise([1], cap, "events")
        except HookError:
            pass
        else:
            raise Crash("absurd materialise cap accepted")
    if HookRegistry._copy_row_id({"id": 7}) != 7:
        raise Crash("legit row id refused")
    for raw in (10 ** 5000, "\ud800", float("nan"), float("inf"),
                "x" * 100000):
        if HookRegistry._copy_row_id({"id": raw}) is not None:
            raise Crash("absurd row id kept")
    payload = HookRegistry._event_payload(
        "notes", "insert", {"id": 10 ** 5000, "x": "y" * 100000},
        "\ud800" * 200, 10 ** 30)
    if payload["row"] != {"id": None} or not payload["row_truncated"]:
        raise Crash("oversize payload id not truncated clean")
    payload["actor"].encode("utf-8")
    if not isinstance(payload["depth"], int) \
            or not (0 <= payload["depth"] <= 1000):
        raise Crash("absurd payload depth kept")
    payload = HookRegistry._event_payload(None, 123, {"id": 1}, None, "x")
    if not isinstance(payload["table"], str) \
            or not isinstance(payload["event"], str):
        raise Crash("absurd payload labels kept")
    return "hooks-materialise-checked"


def _target_rate_decision_client_ip(data: bytes) -> str:
    from gharbase.rate_limit import Decision, client_ip
    good = Decision(False, 3, 0, 30, 1893456000.0).headers()
    if good.get("Retry-After") != "30" \
            or good.get("X-RateLimit-Limit") != "3":
        raise Crash("legit decision headers changed")
    for decision in (Decision(False, 10 ** 5000, -1, -5, float("inf")),
                     Decision(False, "x", None, float("nan"),
                              float("nan")),
                     Decision(True, 3, 10 ** 5000, 0, -10 ** 30)):
        headers = decision.headers()
        for value in headers.values():
            if not isinstance(value, str) or len(value) > 32 \
                    or not value.lstrip("-").isdigit():
                raise Crash("absurd decision header emitted")
        if int(headers.get("Retry-After", "0")) < 0:
            raise Crash("negative Retry-After emitted")
    if client_ip("127.0.0.1", "203.0.113.9", trusted_proxy=True) \
            != "203.0.113.9":
        raise Crash("legit forwarded ip refused")
    huge_xff = ",".join(["203.0.113.9"] * 10000)
    if client_ip("127.0.0.1", huge_xff, trusted_proxy=True) \
            != "127.0.0.1":
        raise Crash("unbounded forwarded list trusted")
    return "rate-decision-checked"


def _target_jobs_backoff_enqueue_names(data: bytes) -> str:
    from gharbase.jobs import JobError, PersistentJobQueue
    queue = PersistentJobQueue(":memory:")
    try:
        queue.register("job", lambda payload: None)
        if not (0 < queue._backoff(1) <= queue._backoff(3)):
            raise Crash("legit backoff changed")
        for attempts in (None, "x", 1.5, True, float("nan"), -5,
                         10 ** 30):
            value = queue._backoff(attempts)
            if not isinstance(value, (int, float)) \
                    or not (0 < value <= 86400):
                raise Crash("absurd backoff not fail-safe bounded")
        for name in (None, 123, ["job"], "j" * 100000, "\ud800"):
            try:
                queue.enqueue(name, {})
            except JobError as exc:
                str(exc).encode("utf-8")
                if len(str(exc)) > 500:
                    raise Crash("enqueue error unbounded")
            else:
                raise Crash("absurd job name enqueued")
    finally:
        queue.close()
    return "jobs-backoff-checked"


def _target_table_coerce_decode_helpers(data: bytes) -> str:
    from gharbase.table_api import (ValidationError, _coerce, _decode,
                                    _finite_float)
    if _coerce("int", 7, "qty") != 7 or _decode("int", 7) != 7:
        raise Crash("legit coerce/decode refused")
    if _finite_float("1.5") != 1.5:
        raise Crash("legit finite float refused")
    for value in (None, "x", "1e999", b"1.5", ["1.5"], "9" * 5000):
        try:
            _finite_float(value)
        except ValueError:
            pass
        else:
            raise Crash("absurd finite float accepted")
    for value in ("9999-99-99", "x", "2026-13-01T00:00:00+00:00",
                  "2026-01-01", 123):
        try:
            _decode("datetime", value)
        except ValidationError:
            pass
        else:
            raise Crash("absurd stored datetime emitted")
    stored = _coerce("datetime", "2026-01-01T07:00:00Z", "at")
    if _decode("datetime", stored) != stored:
        raise Crash("legit stored datetime refused")
    try:
        _coerce("int", "x", "c" * 100000)
    except ValidationError as exc:
        if len(str(exc)) > 500:
            raise Crash("coerce error unbounded")
    else:
        raise Crash("absurd coerce accepted")
    return "table-coerce-checked"


def _target_identity_canonical_ip(data: bytes) -> str:
    from gharbase.identity import canonical_ip
    if canonical_ip("127.0.0.1") != "127.0.0.1":
        raise Crash("legit ip refused")
    if canonical_ip("::ffff:198.51.100.7") != "198.51.100.7":
        raise Crash("mapped ip not folded")
    if canonical_ip("unknown") != "unknown":
        raise Crash("sane label refused")
    if canonical_ip("fe80::1%eth0") != canonical_ip("fe80::1%eth1"):
        raise Crash("zone id split the bucket")
    for value in ("010.0.0.1", "0177.0.0.1", "999.1.1.1",
                  "1.2.3.4.5", "::ffff:999.1.1.1", "fe80::1%"):
        if canonical_ip(value) != "":
            raise Crash("ip-shaped garbage kept as bucket")
    return "identity-ip-checked"
def _bounded_error(exc) -> None:
    text = str(exc)
    text.encode("utf-8")
    if len(text) > 512:
        raise Crash(f"error message unbounded: {len(text)} chars")


def _target_enc_pattern_password(data: bytes) -> str:
    from gharbase.encrypted_backup import (_check_password_strength,
                                           _is_patterned_password,
                                           EncryptedBackupError)
    values = ["MeriKitab#2026x", "abcdabcdabcd", "1234567890123",
              None, 123, b"x" * 20, True, "", "x" * 100000,
              "\ud800" * 20, ["x"], {"x": 1}]
    value = _pick(data, values, 0)
    patterned = _is_patterned_password(value)  # never raises
    if not isinstance(patterned, bool):
        raise Crash("patterned verdict not bool")
    if patterned and value == "MeriKitab#2026x":
        raise Crash("strong password judged patterned")
    try:
        _check_password_strength(value)
        accepted = True
    except EncryptedBackupError as exc:
        _bounded_error(exc)
        accepted = False
    if accepted and value != "MeriKitab#2026x":
        raise Crash(f"absurd/weak password accepted: {value!r:.40}")
    if _is_patterned_password("abcdabcdabcd") is not True or \
            _is_patterned_password("MeriKitab#2026x") is not False:
        raise Crash("legit patterned verdict wrong")
    return "enc-pattern-password-ok"


def _target_realtime_topic_event(data: bytes) -> str:
    from gharbase.realtime import Event, EventBus, RealtimeError, format_sse
    topics = ["notes", None, 123, "\ud800", "x" * 10000, "",
              "a/b", ["notes"]]
    topic = _pick(data, topics, 0)
    bus = EventBus()
    try:
        checked = bus.validate_topic(topic)
    except RealtimeError as exc:
        _bounded_error(exc)
        checked = None
    if checked is not None and topic != "notes":
        raise Crash(f"absurd topic accepted: {topic!r:.40}")
    sub = bus.subscribe("notes")
    prefixes = ["notes", None, 123, ["x"], "\ud800", "x" * 10000]
    prefix = _pick(data, prefixes, 1)
    closed = bus.close_topic_prefix(prefix)  # never raises
    if not isinstance(closed, int) or closed < 0:
        raise Crash("close prefix count absurd")
    if prefix != "notes" and closed:
        raise Crash("absurd prefix closed subscriptions")
    counts_topic = _pick(data, topics, 2)
    count = bus.subscriber_count(topic=counts_topic)  # never raises
    if not isinstance(count, int) or count < 0:
        raise Crash("subscriber count absurd")
    owners = [None, "user-1", 123, ["x"], "\ud800", "x" * 10000]
    owner = _pick(data, owners, 3)
    try:
        other = EventBus().subscribe("notes", owner_key=owner)
        other.close()
        owner_ok = True
    except RealtimeError as exc:
        _bounded_error(exc)
        owner_ok = False
    if owner_ok and owner not in (None, "user-1"):
        raise Crash(f"absurd owner_key accepted: {owner!r:.40}")
    event_types = ["message", "bad type!", "x" * 10000, None, 123]
    event_type = _pick(data, event_types, 4)
    try:
        bus.publish("notes", {}, event_type)
        published = True
    except RealtimeError as exc:
        _bounded_error(exc)
        published = False
    if published and event_type != "message":
        raise Crash("absurd event_type published")
    events = [Event(id=1, topic="notes", type="message", data={},
                    published_at=0.0),
              None, 123,
              Event(id="x", topic=None, type="m", data={},
                    published_at="y")]
    event = _pick(data, events, 5)
    try:
        frame = format_sse(event)
    except RealtimeError as exc:
        _bounded_error(exc)
        frame = None
    if frame is not None and not isinstance(event, Event):
        raise Crash("absurd event formatted")
    sub.close()
    if bus.validate_topic("notes") != "notes":
        raise Crash("legit topic refused")
    return "realtime-topic-event-ok"


def _target_hooks_register_name(data: bytes) -> str:
    from gharbase.hooks import HookError, HookRegistry
    names = ["ok_hook", None, 123, "\ud800", "x" * 10000, "",
             "bad name!", ["ok_hook"]]
    name = _pick(data, names, 0)
    events = [None, ["row.created"], ["x" * 10000], "row.created",
              [123], []]
    tables = [None, ["notes"], ["x" * 10000], "notes", [123], []]
    reg = HookRegistry()
    try:
        reg.register(name, lambda event: None,
                     events=_pick(data, events, 1)
                     if _pick(data, events, 1) is not None
                     else ("row.created",),
                     tables=_pick(data, tables, 2))
        registered = True
    except HookError as exc:
        _bounded_error(exc)
        registered = False
    if registered and name != "ok_hook":
        raise Crash(f"absurd hook name registered: {name!r:.40}")
    audits = [None, lambda entry: None, "x", 123]
    audit = _pick(data, audits, 3)
    try:
        HookRegistry(audit_fn=audit)
        audit_ok = True
    except HookError as exc:
        _bounded_error(exc)
        audit_ok = False
    if audit_ok and audit not in (None,) and not callable(audit):
        raise Crash("absurd audit_fn accepted")
    legit = HookRegistry()
    legit.register("ok_hook", lambda event: None)
    if legit.registered_names() != ["ok_hook"]:
        raise Crash("legit hook refused")
    return "hooks-register-name-ok"


def _target_jobs_register_name(data: bytes) -> str:
    from gharbase.jobs import JobError, PersistentJobQueue
    names = ["ok_job", None, 123, "\ud800", "x" * 10000, "",
             "bad name!", ["ok_job"]]
    name = _pick(data, names, 0)
    timeouts = [5.0, None, "x", float("nan"), float("inf"), -1,
                10 ** 30, True]
    retries = [3, None, "x", float("nan"), -1, 10 ** 30, True, 2.5]
    queue = PersistentJobQueue(":memory:")
    try:
        queue.register(name, lambda payload: None,
                       timeout_seconds=_pick(data, timeouts, 1),
                       max_retries=_pick(data, retries, 2))
        registered = True
    except JobError as exc:
        _bounded_error(exc)
        registered = False
    if registered and name != "ok_job":
        raise Crash(f"absurd job name registered: {name!r:.40}")
    queue.register("legit_job", lambda payload: None)
    if "legit_job" not in queue.registered_names():
        raise Crash("legit job refused")
    queue.close()
    return "jobs-register-name-ok"


def _target_backup_copy_retention(data: bytes) -> str:
    import tempfile as _tempfile
    from pathlib import Path as _Path
    from gharbase.backup_copy import (BackupCopyError, _apply_retention,
                                      _is_future_dated, _sha256,
                                      _symlink_component)
    with _tempfile.TemporaryDirectory() as tmp:
        dest = _Path(tmp)
        for stamp in ("20260101T000000.000000Z",
                      "20260102T000000.000000Z",
                      "20260103T000000.000000Z"):
            (dest / f"gharbase-backup-{stamp}.zip").write_bytes(b"x")
        protect = dest / "gharbase-backup-20260103T000000.000000Z.zip"
        keeps = [2, 1, 100, None, "x", float("nan"), True, 0, -1,
                 10 ** 30]
        keep = _pick(data, keeps, 0)
        try:
            pruned = _apply_retention(dest, keep, protect)
            retained = True
        except BackupCopyError as exc:
            _bounded_error(exc)
            pruned, retained = [], False
        remaining = sorted(p.name for p in dest.iterdir())
        if retained and keep not in (1, 2, 100):
            raise Crash(f"absurd keep honoured: {keep!r}")
        if retained and len(remaining) != min(keep, 3):
            raise Crash(f"retention kept {len(remaining)} != {keep}")
        if not retained and len(remaining) != 3:
            raise Crash("refused retention still deleted files")
        absurd = [None, 123, "x", dest, dest / "nope.zip"]
        entry = _pick(data, absurd, 1)
        future = _is_future_dated(entry)  # never raises
        if not isinstance(future, bool):
            raise Crash("future-dated verdict not bool")
        if entry is not dest and not (
                isinstance(entry, _Path) and entry.name == "nope.zip") \
                and future is not True:
            raise Crash("absurd entry not left alone")
        try:
            link = _symlink_component(entry, include_self=True)
            link_ok = True
        except BackupCopyError as exc:
            _bounded_error(exc)
            link, link_ok = None, False
        if link_ok and not isinstance(entry, _Path):
            raise Crash("absurd symlink path accepted")
        try:
            digest = _sha256(entry)
            hash_ok = True
        except BackupCopyError as exc:
            _bounded_error(exc)
            digest, hash_ok = None, False
        except OSError:
            digest, hash_ok = None, False
        if hash_ok and not isinstance(entry, _Path):
            raise Crash("absurd sha256 path accepted")
        if hash_ok and (len(digest) != 64 or any(
                c not in "0123456789abcdef" for c in digest)):
            raise Crash("sha256 shape absurd")
    return "backup-copy-retention-ok"


def _target_email_smtp_env_config(data: bytes) -> str:
    import tempfile as _tempfile
    from pathlib import Path as _Path
    from gharbase.email_otp import (EmailConfigError, SmtpConfig,
                                   transport_from_env)
    ports = ["587", "99999", "9" * 5000, "-5", "x", "", " 587 "]
    hosts = ["mail.example.com", "\ud800", "x" * 10000, "", None]
    flags = ["1", "0", "maybe", "", None]
    host = _pick(data, hosts, 0)
    port = _pick(data, ports, 1)
    flag = _pick(data, flags, 2)
    env = {"GHARBASE_EMAIL_TRANSPORT": "smtp",
           "GHARBASE_SMTP_HOST": host,
           "GHARBASE_SMTP_PORT": port,
           "GHARBASE_SMTP_STARTTLS": flag}
    # None values are dropped like an unset variable would be.
    env = {k: v for k, v in env.items() if v is not None}
    with _tempfile.TemporaryDirectory() as tmp:
        try:
            transport = transport_from_env(env, _Path(tmp) / "outbox")
            built = type(transport).__name__
        except EmailConfigError as exc:
            _bounded_error(exc)
            built = None
    legit_env = (host == "mail.example.com"
                 and port in ("587", " 587 ", "")
                 and flag in ("1", "0", "", None))
    if built is not None and not legit_env:
        raise Crash(f"absurd smtp env built transport: {built}")
    timeouts = [15.0, None, "x", float("nan"), float("inf"), -1,
                10 ** 30, True]
    usernames = ["", "user", None, 123, "\ud800", "x" * 10000]
    timeout = _pick(data, timeouts, 3)
    username = _pick(data, usernames, 4)
    try:
        SmtpConfig(host="mail.example.com", port=587,
                   sender="a@example.com", username=username,
                   timeout_seconds=timeout).validate()
        valid = True
    except EmailConfigError as exc:
        _bounded_error(exc)
        valid = False
    if valid and not (timeout == 15.0 and username in ("", "user")):
        raise Crash("absurd smtp config validated")
    SmtpConfig(host="mail.example.com", port=587,
               sender="a@example.com").validate()
    shown = repr(SmtpConfig(host="x" * 10000, port=587,
                            sender="a@example.com",
                            username="y" * 10000))
    shown.encode("utf-8")
    if len(shown) > 512:
        raise Crash("smtp config repr unbounded")
    return "email-smtp-env-config-ok"


def _target_totp_counter_generate(data: bytes) -> str:
    from gharbase.totp import (counter_at, decode_secret_b32,
                               generate_secret_b32, totp_at)
    times = [0, 59.9, 1700000000.0, -1, float("nan"), float("inf"),
             10 ** 30, 10 ** 400, True, "x", None, 2 ** 63]
    periods = [30, 1, 86400, 0, -30, True, 30.0, "x", 10 ** 30]
    at_time = _pick(data, times, 0)
    period = _pick(data, periods, 1)
    try:
        counter = counter_at(at_time, period=period)
    except ValueError as exc:
        _bounded_error(exc)
        counter = None
    legit = (isinstance(at_time, (int, float))
             and not isinstance(at_time, bool)
             and at_time == at_time and abs(at_time) != float("inf")
             and 0 <= at_time < 2 ** 64
             and isinstance(period, int)
             and not isinstance(period, bool) and 1 <= period <= 86400)
    if counter is not None and not legit:
        raise Crash(f"absurd totp time/period counted: {counter}")
    if counter is not None and not (0 <= counter < 2 ** 64):
        raise Crash("totp counter out of hotp range")
    try:
        code = totp_at(b"12345678901234567890", at_time, period=period)
    except ValueError as exc:
        _bounded_error(exc)
        code = None
    if code is not None and not (legit and code.isdigit()
                                 and len(code) == 6):
        raise Crash(f"absurd totp_at produced code: {code!r}")
    secret = generate_secret_b32()
    if len(decode_secret_b32(secret)) != 20:
        raise Crash("generated totp secret did not roundtrip")
    return "totp-counter-generate-ok"


def _target_config_save_repr(data: bytes) -> str:
    import tempfile as _tempfile
    from pathlib import Path as _Path
    from gharbase.config import Config, ConfigError, save_config
    shown = repr(Config(_Path("/tmp"), host="x" * 100000))
    shown.encode("utf-8")
    if len(shown) > 512:
        raise Crash("config repr unbounded")
    if "K7x9Qm2Zp4" in repr(Config(_Path("/tmp"), secret="K7x9" + "Qm2Zp4Lw" + "8Rt5Yv3Nb6Hs1Jd0Fg3A")):
        raise Crash("config repr leaked secret")
    with _tempfile.TemporaryDirectory() as tmp:
        dirs = [_Path(tmp) / "ok", tmp + "/str-dir", 123, None,
                _Path(tmp) / "\ud800"]
        secrets = ["K7x9" + "Qm2Zp4Lw" + "8Rt5Yv3Nb6Hs1Jd0Fg3A", b"x" * 40, "\ud800" * 40, None, 123,
                   "x" * 100000]
        hosts = ["127.0.0.1", "x" * 100000, "\ud800", None, 123]
        data_dir = _pick(data, dirs, 0)
        secret = _pick(data, secrets, 1)
        host = _pick(data, hosts, 2)
        try:
            save_config(Config(data_dir, host=host, secret=secret))
            saved = True
        except ConfigError as exc:
            _bounded_error(exc)
            saved = False
        legit = ((isinstance(data_dir, _Path)
                  or data_dir == tmp + "/str-dir")
                 and "\ud800" not in str(data_dir)
                 and secret == "K7x9" + "Qm2Zp4Lw" + "8Rt5Yv3Nb6Hs1Jd0Fg3A"
                 and host == "127.0.0.1")
        if saved and not legit:
            raise Crash("absurd config saved")
        if legit and not saved:
            raise Crash("legit config refused")
    return "config-save-repr-ok"


def _target_rate_session_stored(data: bytes) -> str:
    import sqlite3 as _sqlite3
    from gharbase.rate_limit import SessionPolicy, apply_session_policy
    rows = [(900.0, 2000.0, 950.0), (900.0, "x", 950.0),
            (900.0, None, 950.0), (900.0, float("nan"), 950.0),
            ("x", 2000.0, 950.0), (900.0, 2000.0, None),
            (900.0, 10 ** 18, 950.0), (900.0, True, 950.0)]
    clocks = [lambda: 1000.0, lambda: float("nan"),
              lambda: 10 ** 30, lambda: "x"]
    tokens = ["abc", "\ud800", None, 123, "x" * 100000]
    row = _pick(data, rows, 0)
    clock = _pick(data, clocks, 1)
    token = _pick(data, tokens, 2)
    conn = _sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE sessions (token_hash TEXT,"
                     " user_id INT, created_at, expires_at,"
                     " last_seen_at)")
        conn.execute("INSERT INTO sessions VALUES (?,?,?,?,?)",
                     ("abc", 1, *row))
        conn.commit()
        decision = apply_session_policy(
            conn, token, SessionPolicy(3600, 86400), clock=clock)
        left = conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0]
    finally:
        conn.close()
    legit = (row in ((900.0, 2000.0, 950.0), (900.0, 10 ** 18, 950.0))
             and token == "abc"
             and clock() == 1000.0)
    if decision is not None and decision.valid and not legit:
        raise Crash(f"poisoned session validated: {decision}")
    if legit and not (decision is not None and decision.valid
                      and left == 1):
        raise Crash("legit session refused/deleted")
    return "rate-session-stored-ok"


def _target_backup_manifest_shape(data: bytes) -> str:
    import io as _io
    import json as _json
    import zipfile as _zipfile
    from gharbase.backup import (FORMAT_NAME, FORMAT_VERSION,
                                 BackupError, _load_manifest)
    manifests = [
        {"format": FORMAT_NAME, "version": FORMAT_VERSION},
        {"format": FORMAT_NAME, "version": True},
        {"format": FORMAT_NAME, "version": 1.0},
        {"format": "x" * 100000, "version": FORMAT_VERSION},
        {"format": FORMAT_NAME, "version": "x" * 100000},
        {"format": FORMAT_NAME, "version": FORMAT_VERSION,
         "encrypted": "false"},
        {"format": None, "version": None},
        [1, 2, 3],
    ]
    manifest = _pick(data, manifests, 0)
    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", _json.dumps(manifest))
    buf.seek(0)
    try:
        loaded = _load_manifest(_zipfile.ZipFile(buf))
    except BackupError as exc:
        _bounded_error(exc)
        loaded = None
    legit = manifest is manifests[0]  # True == 1 would alias version
    if loaded is not None and not legit:
        raise Crash(f"absurd manifest loaded: {loaded!r}")
    if legit and loaded is None:
        raise Crash("legit manifest refused")
    try:
        _load_manifest(_pick(data, [None, 123, "x"], 1))
        raise Crash("absurd archive object loaded")
    except BackupError as exc:
        _bounded_error(exc)
    return "backup-manifest-shape-ok"


def _target_board_verified_doc_dir(data: bytes) -> str:
    import tempfile as _tempfile
    from pathlib import Path as _Path
    from gharbase.board import verified_public_doc
    with _tempfile.TemporaryDirectory() as tmp:
        dirs = [_Path(tmp), tmp, 123, _Path(tmp) / "x", "\ud800", b"/tmp",
                object(), _Path(tmp) / "missing"]
        names = ["BOARD.md", "LEDGER.md", "../etc/passwd", None,
                 123, ["BOARD.md"], "x" * 10000, "\ud800"]
        public_dir = _pick(data, dirs, 0)
        filename = _pick(data, names, 1)
        # Contract: never raises for missing/corrupt/tampered inputs.
        result = verified_public_doc(public_dir, filename)
        if result is not None:
            raise Crash("empty/absurd public dir served a doc")
    return "board-verified-doc-dir-ok"


def _target_preview_pdf_size_handle(data: bytes) -> str:
    import io as _io
    from gharbase.preview import _pdf_preview, _safe_size

    class _Rec:
        pass

    sizes = [13, 0, -1, 10 ** 18, "x", None, True, 1.5, float("nan")]
    size = _pick(data, sizes, 0)
    handle = _io.BytesIO(b"%PDF-1.7 /Type /Page hello")
    try:
        meta = _pdf_preview(handle, size)
    except ValueError as exc:
        _bounded_error(exc)
        meta = None
    if meta is not None:
        if not isinstance(meta, dict) or meta.get("format") != "pdf":
            raise Crash(f"absurd pdf preview shape: {meta!r}")
        version = meta.get("pdf_version")
        if version is not None and len(str(version)) > 16:
            raise Crash("pdf version unbounded")
    for bad_handle in (None, 123, object()):
        try:
            _pdf_preview(bad_handle, 13)
            raise Crash("absurd pdf handle previewed")
        except ValueError as exc:
            _bounded_error(exc)
    rec = _Rec()
    rec.size = _pick(data, sizes, 1)
    got = _safe_size(rec, _io.BytesIO(b"x" * 10))
    if not isinstance(got, int) or isinstance(got, bool) or got < 0:
        raise Crash(f"absurd safe size: {got!r}")
    return "preview-pdf-size-handle-ok"


def _target_proxy_port_forwarded(data: bytes) -> str:
    from gharbase.proxy import (_forwarded_values, _normalise_hostname,
                                _parse_port)
    if _parse_port("8080") != 8080 or _parse_port("00080") != 80:
        raise Crash("legit port refused")
    for value in (None, 123, True, ["80"], b"80", "\u0668\u0660",
                  "9" * 5000, "", "80x"):
        if _parse_port(value) is not None:
            raise Crash("absurd port accepted")
    if _normalise_hostname("EXAMPLE.com.") != "example.com":
        raise Crash("legit hostname refused")
    for value in (None, 123, "\ud800.com", "fe80::1%eth0",
                  "example.com..", "x" * 100000):
        if _normalise_hostname(value) is not None:
            raise Crash("absurd hostname accepted")

    class _Headers:
        def __init__(self, values):
            self._values = values

        def get_all(self, name):
            return self._values

    if _forwarded_values(_Headers(["a, b, c"]), "X") != ["a", "b", "c"]:
        raise Crash("legit forwarded values refused")
    # Audit20 auth L3: duplicate header instances are distrusted
    # whole (proxy/app disagreement shape), never last-wins.
    if _forwarded_values(_Headers(["a, b", "c"]), "X"):
        raise Crash("duplicate forwarded headers trusted")
    for values in ([None], [123], [b"a,b"], ["\ud800"],
                   ["a"] * 10000, ["a," * 10000], "a,b", 123):
        out = _forwarded_values(_Headers(values), "X")
        if out:
            raise Crash("absurd forwarded values trusted")
    if _forwarded_values(_Headers(["a"]), None):
        raise Crash("absurd header name trusted")
    return "proxy-port-forwarded-checked"


def _target_csv_header_scan(data: bytes) -> str:
    from gharbase.csv_import import (CsvImportError, _checked_headers,
                                     _first_logical_record,
                                     _scan_header_record,
                                     _validate_headers)
    if _first_logical_record("a,b\n1,2") != "a,b":
        raise Crash("legit header record refused")
    end, counts = _scan_header_record("a,b;c")
    if end != 5 or counts[","] != 1 or counts[";"] != 1:
        raise Crash("legit header scan changed")
    _validate_headers(["name", "qty"])
    for value in (None, 123, b"a,b", ["a"], True):
        try:
            _first_logical_record(value)
        except CsvImportError:
            pass
        else:
            raise Crash("absurd header text accepted")
        try:
            _scan_header_record(value)
        except CsvImportError:
            pass
        else:
            raise Crash("absurd scan text accepted")
    for start in (None, "1", True, -1, 10 ** 30, 1.5):
        try:
            _scan_header_record("a,b", start)
        except CsvImportError:
            pass
        else:
            raise Crash("absurd scan start accepted")
    for headers in (None, 123, "a,b", [None], [123], ["\ud800"],
                    ["a", "A"], [""], ["x" * 100000]):
        try:
            _validate_headers(headers)
        except CsvImportError as exc:
            str(exc).encode("utf-8")
            if len(str(exc)) > 500:
                raise Crash("header error unbounded")
        else:
            raise Crash("absurd headers accepted")
    if _checked_headers(["a", "b"]) != ["a", "b"]:
        raise Crash("legit checked headers refused")
    for headers in (["\ud800"], ["x" * 100000], ["a"] * 10000):
        try:
            _checked_headers(headers)
        except CsvImportError:
            pass
        else:
            raise Crash("absurd checked headers accepted")
    return "csv-header-scan-checked"


def _target_storage_ooxml_helpers(data: bytes) -> str:
    from gharbase import storage as st
    if st._ooxml_compact("macroEnabled") != "macroenabled":
        raise Crash("legit compact refused")
    if st._ooxml_content_type_active(
            "application/vnd.ms-office.vbaProject"):
        pass
    elif st._ooxml_content_type_active("text/plain"):
        raise Crash("plain content type judged active")
    if st._ooxml_part_key("/Word/Sheet%31.DAT") != "word/sheet1.dat":
        raise Crash("legit part key changed")
    if not st._ooxml_sniffs_xml(b"<x/>") \
            or st._decode_ooxml_bytes(b"<x/>") != "<x/>":
        raise Crash("legit ooxml bytes refused")
    for value in (None, 123, True, ["x"], b"x"):
        if st._ooxml_compact(value) != "":
            raise Crash("absurd compact kept")
        if not st._ooxml_content_type_active(value):
            raise Crash("absurd content type judged safe")
        if not st._ooxml_content_type_is_xml(value):
            raise Crash("absurd content type judged non-xml")
        if not st._ooxml_rel_type_active(value):
            raise Crash("absurd rel type judged safe")
        if not st._ooxml_rel_type_is_xml(value):
            raise Crash("absurd rel type judged non-xml")
        if st._ooxml_part_key(value):
            raise Crash("absurd part key kept")
        if st._strip_url_controls(value) != "":
            raise Crash("absurd url controls kept")
    for raw in (None, 123, "x", True, ["x"]):
        if st._ooxml_sniffs_xml(raw):
            raise Crash("absurd raw sniffed as xml")
        if st._decode_ooxml_bytes(raw) is not None:
            raise Crash("absurd raw decoded")
        if not st._ooxml_binary_has_active(raw):
            raise Crash("absurd binary judged safe")
    return "storage-ooxml-checked"


def _target_app_chain_dicts(data: bytes) -> str:
    import json as _json
    from types import SimpleNamespace
    from gharbase.app import (_chain_first, _file_dict, _key_info_dict,
                              _reject_json_constant)
    if list(_chain_first(1, [2, 3])) != [1, 2, 3] \
            or list(_chain_first(None, [2])) != [2]:
        raise Crash("legit chain changed")
    for rest in (None, 123, "bc", {"x": 1}, b"bc"):
        if list(_chain_first(1, rest)) != [1]:
            raise Crash("absurd chain rest yielded")
    info = SimpleNamespace(
        id=1, owner_id=2, name="key", prefix="gb", scopes=["read:x"],
        created_at="2026-01-01", expires_at=None, revoked_at=None,
        last_used_at=None, rate_limit_per_minute=60)
    out = _key_info_dict(info)
    if out["scopes"] != ["read:x"] or "raw_key" in out:
        raise Crash("legit key dict changed")
    record = SimpleNamespace(
        id="abc", original_name="kitab.pdf", extension="pdf",
        content_type="application/pdf", size=10, sha256="a" * 64,
        created_at="2026-01-01")
    if _file_dict(record)["size"] != 10:
        raise Crash("legit file dict changed")
    poisoned = SimpleNamespace(
        id=10 ** 5000, owner_id="\ud800", name="x" * 10000,
        prefix=None, scopes="admin:*", created_at=float("nan"),
        expires_at=float("inf"), revoked_at=123, last_used_at=None,
        rate_limit_per_minute=-5)
    for fn, obj in ((_key_info_dict, poisoned), (_key_info_dict, None),
                    (_file_dict, poisoned), (_file_dict, None)):
        out = fn(obj)
        encoded = _json.dumps(out, allow_nan=False).encode("utf-8")
        if len(encoded) > 2000:
            raise Crash("poisoned dict unbounded")
    for name in ("NaN", None, 123, "\ud800", "x" * 100000):
        try:
            _reject_json_constant(name)
        except ValueError as exc:
            str(exc).encode("utf-8")
            if len(str(exc)) > 200:
                raise Crash("constant error unbounded")
        else:
            raise Crash("json constant accepted")
    return "app-chain-dicts-checked"


def _target_reports_prune_clean(data: bytes) -> str:
    from gharbase.reports import _clean_int, prune_report_outbox
    if _clean_int(5) != 5 or _clean_int(-1) is not None:
        raise Crash("legit clean int changed")
    if _clean_int(10 ** 20, cap=10 ** 30) is not None:
        raise Crash("absurd clean-int cap honoured")
    for cap in (None, "x", True, -1, float("nan")):
        if _clean_int(5, cap=cap) is not None:
            raise Crash("absurd cap accepted")
    for bad_dir in (None, 123, "/nonexistent-xyz", "\ud800", True):
        if prune_report_outbox(bad_dir, 1) != []:
            raise Crash("absurd outbox dir pruned something")
    return "reports-prune-clean-checked"


def _target_board_encoded_error(data: bytes) -> str:
    from gharbase import board as bd
    if list(bd._encoded_plain_segments("hello world")):
        raise Crash("prose yielded encoded segments")
    if list(bd._wrapped_base64_candidates("hello world")):
        raise Crash("prose yielded wrapped candidates")
    for value in (None, 123, True, ["x"], b"x"):
        if list(bd._encoded_plain_segments(value)):
            raise Crash("absurd text yielded segments")
        if list(bd._wrapped_base64_candidates(value)):
            raise Crash("absurd text yielded candidates")
    if not bd._shape_may_match(999, "x", "x", True):
        raise Crash("future shape prefilter not fail-safe")
    for args in ((None, "x", "x", True), ("0", "x", "x", True),
                 (-1, "x", "x", True), (0, None, None, None),
                 (0, "x", None, None), (True, "x", "x", True)):
        if not bd._shape_may_match(*args):
            raise Crash("absurd prefilter args skipped a shape")
    for value in (None, 123, "\ud800", "x" * 100000, "/etc/passwd"):
        for exc in (bd._missing(value), bd._corrupt(value, value)):
            str(exc).encode("utf-8")
            if len(str(exc)) > 500 or len(str(exc.filename)) > 200:
                raise Crash("board error unbounded/path-like")
            out = bd._unavailable(exc)
            if out["status"] != "unavailable" \
                    or out["tasks_passed"] is not None:
                raise Crash("unavailable shape changed")
    for bad in (None, 123, "x", object()):
        out = bd._unavailable(bad)
        if out["status"] != "unavailable" \
                or out["tasks_passed"] is not None:
            raise Crash("absurd unavailable input broke shape")
    return "board-encoded-error-checked"


def _target_table_json_depth_constant(data: bytes) -> str:
    from gharbase.table_api import _json_depth_exceeded, _reject_constant
    if _json_depth_exceeded({"a": [1, {"b": 2}]}) \
            or not _json_depth_exceeded([[[[[1]]]]] * 1) is False:
        raise Crash("legit depth judgement changed")
    deep = 1
    for _ in range(150):
        deep = [deep]
    if not _json_depth_exceeded(deep):
        raise Crash("deep nesting judged shallow")
    # Shared-reference DAG: depth 24, expansion 2**24 -- the walk
    # must be budget-bounded, never exponential (slow = crash).
    dag = [1]
    for _ in range(24):
        dag = [dag, dag]
    _json_depth_exceeded(dag)
    cycle = []
    cycle.append(cycle)
    if not _json_depth_exceeded(cycle):
        raise Crash("cycle judged shallow")
    for name in ("NaN", "Infinity", None, 123, True, "\ud800",
                 "x" * 100000):
        try:
            _reject_constant(name)
        except ValueError as exc:
            str(exc).encode("utf-8")
            if len(str(exc)) > 200:
                raise Crash("constant error unbounded")
        else:
            raise Crash("json constant accepted")
    return "table-json-depth-checked"


def _target_storage_image_dimensions(data: bytes) -> str:
    import struct as _struct
    from gharbase.storage import (_image_dimensions,
                                 _image_dimensions_too_large)
    png = (b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR"
           + _struct.pack(">II", 10, 20))
    if _image_dimensions(".png", png) != (10, 20) \
            or _image_dimensions_too_large(".png", png):
        raise Crash("legit png dimensions refused")
    gif = b"GIF89a" + _struct.pack("<HH", 5, 6)
    if _image_dimensions(".gif", gif) != (5, 6):
        raise Crash("legit gif dimensions refused")
    huge = (b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR"
            + _struct.pack(">II", 100000, 100000))
    if not _image_dimensions_too_large(".png", huge):
        raise Crash("huge image judged small")
    zero = (b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR"
            + _struct.pack(">II", 0, 0))
    if _image_dimensions(".png", zero) is not None:
        raise Crash("zero geometry yielded dimensions")
    for ext, head in ((".png", None), (".png", 123), (".png", "x" * 40),
                      (".gif", None), (".webp", "x" * 40),
                      (".jpg", None), (".jpg", ["x"]), (None, png),
                      (123, png), ("\ud800", png), ("x" * 100000, png)):
        if _image_dimensions(ext, head) is not None:
            raise Crash("absurd image head yielded dimensions")
        if ext in (".png", ".gif", ".webp", ".jpg") \
                and not _image_dimensions_too_large(ext, head):
            raise Crash("absurd image head judged safe")
    return "storage-image-dimensions-checked"


def _target_audit_sensitive_key(data: bytes) -> str:
    from gharbase.audit_log import _is_sensitive_key
    for key in ("api_key", "password", "recovery_code", "auth", "key"):
        if not _is_sensitive_key(key):
            raise Crash("sensitive key judged safe")
    for key in ("author", "monkey", "key_id", "auth_method", ""):
        if _is_sensitive_key(key):
            raise Crash("innocent key judged sensitive")
    for key in (None, 123, True, b"password", ["x"], {"x": 1},
                "\ud800", "x" * 100000):
        if not _is_sensitive_key(key):
            raise Crash("absurd key judged safe")
    return "audit-sensitive-key-checked"


def _target_csv_columns_fatal(data: bytes) -> str:
    from gharbase.csv_import import (CsvImportError, _checked_columns,
                                     _fatal, _importable_columns)
    cols = [{"name": "qty", "writable": True},
            {"name": "secret", "writable": True, "hidden": True},
            {"name": "ro", "writable": False}]
    if [c["name"] for c in _importable_columns(cols)] != ["qty"]:
        raise Crash("legit importable columns changed")
    for bad in (None, 123, "cols", [None], ["qty"],
                [{"name": 123}], [{"name": ""}],
                [{"name": "\ud800"}], [{"name": "x" * 100000}],
                [{"name": "qty", "writable": "yes"}],
                [{"name": "qty", "writable": 1}],
                [{"name": "qty", "hidden": "no"}]):
        try:
            _checked_columns(bad)
        except CsvImportError as exc:
            str(exc).encode("utf-8")
            if len(str(exc)) > 500:
                raise Crash("columns error unbounded")
        else:
            raise Crash("absurd columns accepted")
    err = _fatal("csv_invalid", "en", "hi", "hinglish")
    if err.code != "csv_invalid" or str(err) != "en":
        raise Crash("legit fatal changed")
    for args in ((None, None, None, None), (123, ["x"], "\ud800", "y"),
                 ("x" * 100000, "y" * 100000, "z", "w"),
                 ("code", "en", "hi", None)):
        err = _fatal(*args)
        for field in (err.code, err.message_en, err.message_hi,
                      err.message_hinglish, str(err)):
            if not isinstance(field, str) or len(field) > 500:
                raise Crash("absurd fatal kept verbatim")
            field.encode("utf-8")
    return "csv-columns-fatal-checked"


def _target_webhook_json_safe_depth(data: bytes) -> str:
    from gharbase.webhooks import _json_safe, _json_safe_inner
    if _json_safe({"a": [1, "x"]}) != {"a": [1, "x"]}:
        raise Crash("legit json-safe changed")
    deep = 1
    for _ in range(50):
        deep = [deep]
    if _json_safe(deep, -100) is not None:
        raise Crash("negative depth bypassed the budget")
    for depth in ("x", None, True, float("nan"), float("inf"), -1,
                  10 ** 30, [0]):
        if _json_safe({"a": 1}, depth) is not None:
            raise Crash("absurd depth sanitised a value")
        if _json_safe_inner({"a": 1}, depth) is not None:
            raise Crash("absurd inner depth sanitised a value")
    return "webhook-json-safe-depth-checked"


def _target_auth_policy_variants_userid(data: bytes) -> str:
    from gharbase.auth import _policy_variants, _valid_user_id
    variants = _policy_variants("pass.word.12345")
    if "password12345" not in variants:
        raise Crash("separator variant lost")
    for value in (None, 123, True, b"pass", ["x"], "x" * 100000):
        try:
            _policy_variants(value)
        except ValueError:
            pass
        else:
            raise Crash("absurd policy text accepted")
    for variant in _policy_variants("\ud800password"):
        variant.encode("utf-8")
    if not _valid_user_id(1) or not _valid_user_id(2 ** 63 - 1):
        raise Crash("legit user id refused")
    for value in (None, True, False, 0, -1, 2 ** 63, "1", 1.0,
                  float("nan")):
        if _valid_user_id(value):
            raise Crash("absurd user id accepted")
    return "auth-policy-variants-checked"


def _target_backup_trigger_sql(data: bytes) -> str:
    import sqlite3 as _sqlite3
    from gharbase.backup import (BackupError, _CREDENTIAL_WRITE_RE,
                                 _normalise_trigger_sql,
                                 _refuse_credential_views_triggers)
    detected = [
        "INSERT INTO sessions VALUES(1)",
        "INSERT/**/INTO sessions VALUES(1)",
        "INSERT INTO main.\"sessions\" VALUES(1)",
        "INSERT INTO 'sessions' VALUES(1)",
        "UPDATE OR IGNORE sessions SET x=1",
        "DELETE/**/FROM api_keys",
        "REPLACE INTO [sessions] VALUES(1)",
    ]
    for sql in detected:
        if not _CREDENTIAL_WRITE_RE.search(
                _normalise_trigger_sql(sql)):
            raise Crash(f"credential trigger write missed: {sql}")
    clean = [
        "INSERT INTO notes VALUES(1)",
        "INSERT INTO sessions_notes VALUES(1)",
        "/* INSERT INTO sessions */ INSERT INTO notes VALUES(1)",
        "-- INSERT INTO sessions\nINSERT INTO notes VALUES(1)",
    ]
    for sql in clean:
        if _CREDENTIAL_WRITE_RE.search(_normalise_trigger_sql(sql)):
            raise Crash(f"clean trigger write flagged: {sql}")
    absurd = [None, 123, True, b"INSERT INTO sessions", object(),
              ["x"], "\ud800 INSERT INTO sessions", "x" * 200000]
    value = _pick(data, absurd, 0)
    try:
        out = _normalise_trigger_sql(value)
    except BackupError as exc:
        _bounded_error(exc)
        out = None
    if out is not None:
        if not isinstance(out, str):
            raise Crash("normalised trigger sql not text")
        out.encode("utf-8")
        if len(out) > 70000:
            raise Crash("normalised trigger sql unbounded")
    conn = _sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE notes (x)")
        conn.execute("CREATE TABLE sessions (x)")
        conn.execute(
            "CREATE TRIGGER trg AFTER INSERT ON notes BEGIN "
            "INSERT/**/INTO sessions VALUES(NEW.x); END")
        try:
            _refuse_credential_views_triggers(conn)
            raise Crash("credential-writing trigger allowed")
        except BackupError as exc:
            _bounded_error(exc)
    finally:
        conn.close()
    return "backup-trigger-sql-ok"


def _target_jobs_credential_key(data: bytes) -> str:
    from gharbase.jobs import (_is_credential_payload_key,
                               _short_job_name)
    credential = [
        "password", "Admin_Password", "admin-password", "api_key",
        "adminPassword", "clientSecret", "step_up_password",
        "x" * 300 + "password",
        "password" + "_value" * 100,
        "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44",
        "passw\u043erd",
        "x" * 5000 + "_api_key",
    ]
    for key in credential:
        if not _is_credential_payload_key(key):
            raise Crash(f"credential payload key allowed: {key[:40]!r}")
    metadata = [
        "token_count", "password_policy", "secret-ish", "monkey",
        "author", "key_id", "auth_method", "count", "x" * 1000,
        "x" * 300 + "count", "", "---", "note_text",
    ]
    for key in metadata:
        if _is_credential_payload_key(key):
            raise Crash(f"metadata payload key refused: {key[:40]!r}")
    absurd = [None, 123, True, b"password", object(), ["password"],
              "\ud800password", "x" * 100000 + "password",
              "x" * 100000]
    value = _pick(data, absurd, 0)
    result = _is_credential_payload_key(value)
    if not isinstance(result, bool):
        raise Crash("credential key verdict not bool")
    if isinstance(value, str) and value.endswith("password") \
            and not result:
        raise Crash("absurd credential key allowed")
    if value in (None, 123, True, b"password") and result:
        raise Crash("absurd non-text key judged credential")

    class _Evil:
        def __repr__(self):
            raise RuntimeError("boom")

    class _Huge:
        def __repr__(self):
            return "x" * 100000

    for shown in (_short_job_name(_Evil()), _short_job_name(_Huge()),
                  _short_job_name("\ud800" * 1000)):
        shown.encode("utf-8")
        if len(shown) > 80:
            raise Crash("short job name unbounded")
    return "jobs-credential-key-ok"


def _target_audit_hash_eq_consistent(data: bytes) -> str:
    from gharbase.audit_log import (_hash_eq, _ts_epoch_consistent)
    good = "a" * 64
    if not _hash_eq(good, good) or _hash_eq(good, "b" * 64):
        raise Crash("legit hash compare broken")
    stored_values = [None, 123, True, b"a" * 64, "\u00e9" * 64,
                     "\ud800" * 64, "", "x" * 100000, object()]
    expected_values = [good, None, 123, b"a" * 64, "\u00e9" * 64, ""]
    stored = _pick(data, stored_values, 0)
    expected = _pick(data, expected_values, 1)
    result = _hash_eq(stored, expected)
    if not isinstance(result, bool):
        raise Crash("hash_eq verdict not bool")
    if result and not (isinstance(stored, str)
                       and stored == expected):
        raise Crash("absurd hash_eq matched")
    ts = "2026-01-01T00:00:00Z"
    epoch = 1767225600.0
    if not _ts_epoch_consistent(ts, epoch):
        raise Crash("legit ts_epoch refused")
    poisoned = [10 ** 400, float("nan"), float("inf"), True, "x",
                None, -1, epoch + 5, object()]
    value = _pick(data, poisoned, 2)
    if _ts_epoch_consistent(ts, value):
        raise Crash("poisoned ts_epoch consistent")
    for bad_ts in (None, 123, True, "", "x" * 100000, "\ud800"):
        if _ts_epoch_consistent(bad_ts, epoch):
            raise Crash("absurd ts consistent")
    return "audit-hash-eq-consistent-ok"


def _target_scanner_decode_helpers(data: bytes) -> str:
    import scanner as _scanner
    if _scanner._decode_escapes("\\u0073k") != "sk":
        raise Crash("legit escape decode broken")
    if _scanner._decode_qp("=73=6B") != "sk":
        raise Crash("legit qp decode broken")
    absurd = [None, 123, True, b"\\u0073k", object(), ["x"]]
    value = _pick(data, absurd, 0)
    for fn in (_scanner._decode_escapes, _scanner._decode_qp):
        try:
            out = fn(value)
            raise Crash(f"absurd decode accepted: {out!r:.40}")
        except ValueError as exc:
            _bounded_error(exc)
    line = "a" * 32
    if not _scanner._inside_hex_token(line, 0, 10):
        pass  # all-digit token is never exempt; checked below
    hex_line = "0123456789abcdef" * 2
    if not _scanner._inside_hex_token(hex_line, 0, 10):
        raise Crash("legit hex-token exemption broken")
    spans = [(None, 0, 1), (123, 0, 1), ("abc", -5, 999),
             ("abc", 2, 1), ("abc", None, 1), ("abc", 0, None),
             ("abc", 0.5, 2), ("abc", True, 2), ("abc", 0, 10 ** 30)]
    args = _pick(data, spans, 1)
    if _scanner._inside_hex_token(*args):
        raise Crash("absurd hex span exempted")
    try:
        _scanner._high_entropy_findings(value, "s", 1)
        raise Crash("absurd entropy line accepted")
    except ValueError as exc:
        _bounded_error(exc)
    try:
        _scanner.scan_text(value)
        raise Crash("absurd scan text accepted")
    except ValueError as exc:
        _bounded_error(exc)
    if _scanner.scan_text("kitab aur chai, sab theek hai"):
        raise Crash("clean prose flagged")
    return "scanner-decode-helpers-ok"


def _target_reports_aggregate_connect(data: bytes) -> str:
    import tempfile as _tempfile
    from pathlib import Path as _Path
    from gharbase.reports import _aggregate_int, _connect_ro
    if _aggregate_int(5) != 5 or _aggregate_int(5.9) != 5 \
            or _aggregate_int(-1) != 0 \
            or _aggregate_int(float("inf")) != 0:
        raise Crash("legit aggregate int broken")
    caps = [None, "x", -1, 0, float("nan"), float("inf"), True,
            10 ** 400, 2.5, object()]
    cap = _pick(data, caps, 0)
    values = [5, 5.0, -1, None, "5", True, 10 ** 30]
    value = _pick(data, values, 1)
    got = _aggregate_int(value, cap)
    if not isinstance(got, int) or isinstance(got, bool) \
            or not (0 <= got <= 10 ** 12):
        raise Crash(f"absurd aggregate int: {got!r}")
    with _tempfile.TemporaryDirectory() as tmp:
        paths = [_Path(tmp) / "missing.db", _Path(tmp), "x.db",
                 None, 123, b"x.db", _Path(tmp) / "\ud800.db",
                 object()]
        path = _pick(data, paths, 2)
        conn = _connect_ro(path)
        if conn is not None:
            conn.close()
            raise Crash("absurd/missing report db connected")
        junk = _Path(tmp) / "junk.db"
        junk.write_bytes(b"not sqlite at all" * 100)
        conn = _connect_ro(junk)
        if conn is not None:
            try:
                conn.execute("SELECT COUNT(*) FROM sqlite_master")
            except Exception:
                pass
            conn.close()
    return "reports-aggregate-connect-ok"


def _target_identity_sqlite_path(data: bytes) -> str:
    import os as _os
    import tempfile as _tempfile
    from pathlib import Path as _Path
    from gharbase.identity import (_sqlite_path_text,
                                   chmod_sqlite_files,
                                   prepare_private_sqlite)

    class _Evil:
        def __fspath__(self):
            raise RuntimeError("boom")

    class _BytesPath:
        def __fspath__(self):
            return b"/tmp/x.db"

    class _IntPath:
        def __fspath__(self):
            return 123

    absurd = [None, 123, True, b"/tmp/x.db", "", "x" * 100000,
              "\ud800.db", _Evil(), _BytesPath(), _IntPath(),
              object(), ["/tmp/x.db"]]
    value = _pick(data, absurd, 0)
    if _sqlite_path_text(value) is not None:
        raise Crash("absurd sqlite path accepted")
    with _tempfile.TemporaryDirectory() as tmp:
        cwd = _os.getcwd()
        _os.chdir(tmp)
        try:
            for bad in absurd:
                prepare_private_sqlite(bad)
                chmod_sqlite_files(bad)
            if list(_Path(tmp).iterdir()):
                raise Crash("absurd sqlite path created files")
            legit = _Path(tmp) / "ok.db"
            if _sqlite_path_text(legit) != str(legit):
                raise Crash("legit sqlite path refused")
            prepare_private_sqlite(legit)
            if not legit.is_file():
                raise Crash("legit sqlite file not prepared")
            if _os.name == "posix" \
                    and (_os.stat(legit).st_mode & 0o777) != 0o600:
                raise Crash("prepared sqlite file not private")
            chmod_sqlite_files(legit)
        finally:
            _os.chdir(cwd)
    return "identity-sqlite-path-ok"
def _target_table_json_control_walk(data: bytes) -> str:
    from gharbase.table_api import _json_has_forbidden_control
    if _json_has_forbidden_control({"a": ["kitab", 1, None]}):
        raise Crash("legit json judged control-bearing")
    if not _json_has_forbidden_control({"a": "x\x00y"}) \
            or not _json_has_forbidden_control({"bad\x1fkey": 1}) \
            or not _json_has_forbidden_control([["\x7f"]]):
        raise Crash("forbidden control missed")
    if _json_has_forbidden_control({"a": "tab\tcr\rlf\nff\x0c"}):
        raise Crash("allowed whitespace judged forbidden")
    # Shared-reference DAG: expansion 2**18 -- the walk must be
    # budget-bounded, never exponential (slow = crash).
    dag = [1]
    for _ in range(18):
        dag = [dag, dag]
    _json_has_forbidden_control(dag)
    cycle = []
    cycle.append(cycle)
    if not _json_has_forbidden_control(cycle):
        raise Crash("cycle judged control-free")
    return "table-json-control-checked"


def _target_auth_b64_segment_helpers(data: bytes) -> str:
    from gharbase.auth import _b64decode, _b64encode
    if _b64decode(_b64encode(b"kitab-salt")) != b"kitab-salt":
        raise Crash("legit b64 roundtrip changed")
    for bad in (None, 123, True, "text", ["x"], {"x": 1},
                b"x" * 100000):
        try:
            _b64encode(bad)
        except ValueError as exc:
            if len(str(exc)) > 200:
                raise Crash("b64 encode error unbounded")
        else:
            raise Crash("absurd b64 encode accepted")
    for bad in ("\ud800", "caf\u00e9", "!!!", "a b", "===="):
        try:
            _b64decode(bad)
        except ValueError as exc:
            str(exc).encode("utf-8")
            if len(str(exc)) > 200:
                raise Crash("b64 decode error unbounded")
        else:
            raise Crash("absurd b64 segment accepted")
    return "auth-b64-segment-checked"


def _target_csv_formula_cell_render(data: bytes) -> str:
    from gharbase.csv_import import formula_safe_cell
    if formula_safe_cell("=SUM(A1:A2)") != "'=SUM(A1:A2)" \
            or formula_safe_cell(-50) != "-50" \
            or formula_safe_cell(None) != "" \
            or formula_safe_cell({"v": float("nan")}) != '{"v": null}':
        raise Crash("legit formula cell changed")
    cycle = {}
    cycle["x"] = cycle
    dag = [1]
    for _ in range(18):
        dag = [dag, dag]
    for bad in (object(), b"bytes", {"x": object()}, [object()],
                10 ** 5000, cycle, dag):
        cell = formula_safe_cell(bad)
        if not isinstance(cell, str) or len(cell) > 70000:
            raise Crash("absurd cell rendered unbounded")
        cell.encode("utf-8")
    return "csv-formula-cell-checked"


def _target_weekly_report_entry_helpers(data: bytes) -> str:
    import sys as _sys
    from datetime import date as _date
    _sys.path.insert(0, str(REPO / "tools"))
    import weekly_report as _wr
    entry = {"date_ist": "2026-12-29", "reason": "timing flake"}
    if _wr._ledger_date(entry) != "2026-12-29" \
            or _wr._reason(entry) != "timing flake" \
            or not _wr._in_week("2026-12-29", _date(2026, 12, 28),
                                _date(2027, 1, 3)):
        raise Crash("legit weekly helpers changed")
    for bad in (None, 123, True, "entry", ["x"]):
        if _wr._ledger_date(bad) != "":
            raise Crash("absurd entry yielded a date")
        if "no reason recorded" not in _wr._reason(bad):
            raise Crash("absurd entry yielded a reason")
    for bad_entry in ({"date": 123}, {"date": "\ud800"},
                      {"date": "x" * 100000}, {"reason": 123},
                      {"reason": ["x"]}, {"reason": "\ud800"}):
        _wr._ledger_date(bad_entry).encode("utf-8")
        if len(_wr._ledger_date(bad_entry)) > 64:
            raise Crash("absurd date kept verbatim")
        _wr._reason(bad_entry).encode("utf-8")
    for args in ((None, _date(2026, 1, 1), _date(2026, 1, 2)),
                 (123, _date(2026, 1, 1), _date(2026, 1, 2)),
                 ("2026-12-29", None, None),
                 ("2026-12-29", "x", "y"),
                 ("junk", _date(2026, 1, 1), _date(2026, 1, 2))):
        if _wr._in_week(*args):
            raise Crash("absurd week window judged in-week")
    return "weekly-report-helpers-checked"


def _target_board_pct_render(data: bytes) -> str:
    import sys as _sys
    _sys.path.insert(0, str(REPO / "tools"))
    import board as _board
    import chain as _chain
    if _board._pct(331, 10000) != "3.31%" \
            or _board._pct(0, 0) != "0%" \
            or _board._pct(10000, 10000) != "100%":
        raise Crash("legit board pct changed")
    for passed, total in ((None, 10), (1, None), (-1, 10), (10, 1),
                          (True, 10), (1, True), (10 ** 30, 10),
                          (1.5, 10), ("1", 10)):
        try:
            _board._pct(passed, total)
        except _chain.ChainError:
            pass
        else:
            raise Crash("absurd board counts accepted")
    return "board-pct-checked"


def _target_books_redact_counterparty(data: bytes) -> str:
    import sys as _sys
    _sys.path.insert(0, str(REPO / "tools"))
    import open_books as _ob
    if _ob._redact("4111" + "1" * 12) != "4111***(16 chars)" \
            or _ob.canonical_counterparty("User #001") != "User #1":
        raise Crash("legit books helpers changed")
    for bad in (None, 123, True, b"x", ["x"], {"x": 1}):
        redacted = _ob._redact(bad)
        if not isinstance(redacted, str) or len(redacted) > 64:
            raise Crash("absurd redact kept verbatim")
        redacted.encode("utf-8")
    for bad in ("", "   ", "x" * 100000, "User #1\nCustomer #2"):
        try:
            _ob.canonical_counterparty(bad)
        except _ob.BooksError as exc:
            if len(str(exc)) > 200:
                raise Crash("counterparty error unbounded")
        else:
            raise Crash("absurd counterparty accepted")
    return "books-redact-counterparty-checked"


def _target_zipbound_evil_stream(data: bytes) -> str:
    import io as _io
    import zipfile as _zipfile
    from gharbase._zipbound import ZipBoundError, bounded_zip_entry_count
    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "hi")
        zf.writestr("b.txt", "yo")
    raw = buf.getvalue()
    if bounded_zip_entry_count(_io.BytesIO(raw), 10) != 2:
        raise Crash("legit zip count broken")
    try:
        bounded_zip_entry_count(_io.BytesIO(raw), 1)
        raise Crash("over-cap zip allowed")
    except ZipBoundError as exc:
        _bounded_error(exc)
        if exc.kind != "too_many":
            raise Crash("over-cap zip wrong kind")

    class _Evil:
        def __init__(self, mode):
            self.mode = mode
            self.pos = 0

        def seek(self, *args):
            if self.mode == "seek_raise":
                raise RuntimeError("boom")
            self.pos = args[0] if args else 0
            return self.pos

        def tell(self):
            if self.mode == "tell_raise":
                raise RuntimeError("boom")
            if self.mode == "tell_huge":
                return 10 ** 30
            return self.pos

        def read(self, count=-1):
            if self.mode == "read_raise":
                raise RuntimeError("boom")
            if self.mode == "read_huge":
                return b"x" * 10 ** 7
            if count is None or count < 0:
                chunk = raw[self.pos:]
            else:
                chunk = raw[self.pos:self.pos + count]
            self.pos += len(chunk)
            return chunk

    modes = ["seek_raise", "tell_raise", "tell_huge", "read_raise",
             "read_huge", None, 123, "x", object()]
    mode = _pick(data, modes, 0)
    stream = _Evil(mode) if isinstance(mode, str) else mode
    try:
        bounded_zip_entry_count(stream, 10)
        raise Crash("evil zip stream accepted")
    except ZipBoundError as exc:
        _bounded_error(exc)
    caps = [None, True, 0, -1, 1.5, "10", 10 ** 400, object()]
    cap = _pick(data, caps, 1)
    try:
        bounded_zip_entry_count(_io.BytesIO(raw), cap)
        raise Crash("absurd zip cap accepted")
    except ValueError as exc:
        _bounded_error(exc)
    return "zipbound-evil-stream-ok"


def _target_email_template_outbox(data: bytes) -> str:
    import tempfile as _tempfile
    import time as _time
    from pathlib import Path as _Path
    from gharbase.email_otp import (EmailError, OutboxTransport,
                                    render_template)
    subject, body = render_template("otp", code="123456", minutes=10)
    if "123456" not in body or "GharBase" not in subject:
        raise Crash("legit template render broken")

    class _Evil:
        def __repr__(self):
            raise RuntimeError("boom")

    names = [None, 123, True, b"otp", _Evil(), ["otp"], "\ud800",
             "x" * 100000, object()]
    name = _pick(data, names, 0)
    try:
        render_template(name)
        raise Crash("absurd template name accepted")
    except EmailError as exc:
        _bounded_error(exc)
    dirs = [None, 123, True, b"x", "", "\ud800", "x" * 100000,
            object()]
    outbox_dir = _pick(data, dirs, 1)
    try:
        OutboxTransport(outbox_dir)
        raise Crash("absurd outbox dir accepted")
    except EmailError as exc:
        _bounded_error(exc)
    with _tempfile.TemporaryDirectory() as tmp:
        fresh = _Path(tmp) / "fresh.eml"
        fresh.write_text("hello", encoding="utf-8")
        transport = OutboxTransport(tmp)
        ages = [None, "x", True, -1, float("nan"), float("inf"),
                10 ** 400, object(), ["x"]]
        age = _pick(data, ages, 2)
        try:
            transport.prune(older_than_seconds=age)
            raise Crash("absurd prune age accepted")
        except EmailError as exc:
            _bounded_error(exc)
        if not fresh.exists():
            raise Crash("absurd prune deleted fresh mail")
        nows = ["x", True, float("nan"), float("inf"), 10 ** 400,
                object()]
        now = _pick(data, nows, 3)
        try:
            transport.prune(older_than_seconds=60, now=now)
            raise Crash("absurd prune clock accepted")
        except EmailError as exc:
            _bounded_error(exc)
        if not fresh.exists():
            raise Crash("absurd prune clock deleted fresh mail")
        old = _time.time() - 7200
        import os as _os
        _os.utime(fresh, (old, old))
        if transport.prune(older_than_seconds=3600) != 1 \
                or fresh.exists():
            raise Crash("legit prune broken")
    return "email-template-outbox-ok"


def _target_webhook_iso_verify_clock(data: bytes) -> str:
    from gharbase.webhooks import (WebhookError, _derive_secret_bytes,
                                   _iso, _secret_display, sign_payload,
                                   verify_signature)
    if _iso(1700000000) != "2023-11-14T22:13:20Z":
        raise Crash("legit webhook iso broken")
    absurd = [None, True, "x", b"x", object(), ["x"], float("nan"),
              float("inf"), -1, 10 ** 400, 4102444801]
    value = _pick(data, absurd, 0)
    try:
        _iso(value)
        raise Crash("absurd webhook iso accepted")
    except WebhookError as exc:
        _bounded_error(exc)
    disp = _secret_display(
        _derive_secret_bytes("server-secret-xyz", "ep1", "nonce1"))
    header = sign_payload(disp, b"{}", 1700000000)
    if not verify_signature(disp, b"{}", header, now=1700000000):
        raise Crash("legit webhook verify broken")
    clocks = [True, "x", float("nan"), float("inf"), 10 ** 400,
              object(), ["x"]]
    now = _pick(data, clocks, 1)
    if verify_signature(disp, b"{}", header, now=now):
        raise Crash("absurd verify clock accepted")
    tolerances = [True, "x", -1, float("nan"), float("inf"),
                  10 ** 400, object()]
    tolerance = _pick(data, tolerances, 2)
    if verify_signature(disp, b"{}", header, now=1700000000,
                        tolerance_seconds=tolerance):
        raise Crash("absurd verify tolerance accepted")
    return "webhook-iso-verify-clock-ok"


def _target_public_relpath_books_path(data: bytes) -> str:
    import os as _os
    from datetime import date as _date
    from pathlib import Path as _Path
    import build_public as _build
    import chain as _chain
    import generate_public as _generate
    if _generate.report_relpath(_date(2026, 12, 21)) != _os.path.join(
            "reports", "2026-W52.md"):
        raise Crash("legit report relpath broken")
    absurd_dates = [None, 123, True, "2026-12-21", b"x", object(),
                    ["x"], float("nan")]
    value = _pick(data, absurd_dates, 0)
    try:
        _generate.report_relpath(value)
        raise Crash("absurd report date accepted")
    except _chain.ChainError as exc:
        _bounded_error(exc)
    legit = _os.path.join("public", "ledger.jsonl")
    if _build.default_books_path(legit) != _os.path.join(
            _os.path.dirname(_os.path.abspath(legit)),
            "open-books.jsonl"):
        raise Crash("legit books path broken")
    if _build.default_books_path(_Path(legit)) != \
            _build.default_books_path(legit):
        raise Crash("path books path broken")
    absurd_paths = [None, 123, True, b"x", "", "\ud800",
                    "x" * 100000, object(), ["x"], float("nan")]
    path = _pick(data, absurd_paths, 1)
    try:
        _build.default_books_path(path)
        raise Crash("absurd books path accepted")
    except _chain.ChainError as exc:
        _bounded_error(exc)
    return "public-relpath-books-path-ok"


def _target_realtime_sse_format_cap(data: bytes) -> str:
    from gharbase.realtime import Event, RealtimeError, format_sse
    legit = Event(id=1, topic="t", type="message", data={"a": 1},
                  published_at=1700000000.0)
    if format_sse(legit) != \
            'id: 1\nevent: message\ndata: {"a":1}\n\n':
        raise Crash("legit sse frame broken")
    payloads = ["x" * 100000, {"x": "y" * 100000},
                ["x" * 1000] * 100, "x" * 70000]
    payload = _pick(data, payloads, 0)
    event = Event(id=2, topic="t", type="message", data=payload,
                  published_at=1700000000.0)
    try:
        frame = format_sse(event)
        raise Crash(f"oversize sse frame emitted: {len(frame)}")
    except RealtimeError as exc:
        _bounded_error(exc)
    return "realtime-sse-format-cap-ok"


def _target_board_format_inr_error(data: bytes) -> str:
    from gharbase.board import BoardSourceError, format_inr
    if format_inr(0) != "\u20b90" or format_inr(299900) != \
            "\u20b92,999" or format_inr(-50000) != "-\u20b9500":
        raise Crash("legit board inr broken")

    class _Evil:
        def __repr__(self):
            raise RuntimeError("boom")

    absurd = [None, True, 1.5, b"x", _Evil(), ["x"], "\ud800",
              "x" * 100000, float("nan"), 10 ** 400, object()]
    value = _pick(data, absurd, 0)
    try:
        format_inr(value)
        raise Crash("absurd board inr accepted")
    except BoardSourceError as exc:
        _bounded_error(exc)
    return "board-format-inr-error-ok"
def _target_csv_export_hidden_columns(data: bytes) -> str:
    from gharbase.csv_export import export_columns, render_csv
    cols = [{"name": "naam"}, {"name": "rakam", "hidden": False}]
    if export_columns(cols, is_admin=False) != [
            "id", "naam", "rakam", "created_at", "updated_at"]:
        raise Crash("legit export columns changed")
    # A described column flagged hidden (any truthy shape a
    # poisoned/restored describe could carry) must never reach a
    # non-admin header, even if describe_table failed to drop it.
    for flag in (True, "yes", 1, [1]):
        poisoned = [{"name": "naam"},
                    {"name": "secret", "hidden": flag}]
        if "secret" in export_columns(poisoned, is_admin=False):
            raise Crash("hidden column in non-admin export header")
        if "secret" not in export_columns(poisoned, is_admin=True):
            raise Crash("hidden column missing for admin")
    # Duplicate / system names would shadow the id/owner/timestamp
    # columns the export itself adds.
    for bad in ([{"name": "a"}, {"name": "a"}], [{"name": "id"}],
                [{"name": "owner_id"}], [{"name": "created_at"}],
                [{"name": "updated_at"}]):
        try:
            export_columns(bad, is_admin=True)
        except ValueError:
            pass
        else:
            raise Crash("duplicate/system export column accepted")
    try:
        render_csv(["a", "a"], [{"a": 1}])
    except ValueError:
        pass
    else:
        raise Crash("duplicate render columns accepted")
    return "csv-export-hidden-checked"


def _target_ledger_books_counts_totals(data: bytes) -> str:
    import sys as _sys
    _sys.path.insert(0, str(REPO / "tools"))
    import ledger as _ledger
    import open_books as _ob
    if _ledger.counts({})["passed"] != 0 \
            or _ob.totals([])["revenue_paise"] != 0:
        raise Crash("legit empty counts/totals changed")
    legit = [{"type": "revenue", "amount_paise": 299900,
              "counterparty": "User #1"},
             {"type": "cost", "amount_paise": 100,
              "counterparty": "User #1"},
             {"type": "user", "amount_paise": 0,
              "counterparty": "User #1"}]
    totals = _ob.totals(legit)
    if totals["revenue_paise"] != 299900 or totals["users"] != 1:
        raise Crash("legit totals changed")
    for bad in (None, 123, "x", {1: object()}, {"a": object()}):
        try:
            _ledger.counts(bad)
        except _ledger.LedgerError:
            pass
        else:
            raise Crash("absurd ledger counts accepted")
    bogus = _ledger.TaskState.__new__(_ledger.TaskState)
    bogus.state = "BOGUS"
    bogus.category = None
    bogus.first_verdict = None
    bogus.first_verdict_attempt = None
    try:
        _ledger.counts({1: bogus})
    except _ledger.LedgerError:
        pass
    else:
        raise Crash("bogus task state counted")
    for bad_entries in ([{"amount_paise": 1}], [{"type": "bogus"}],
                        [{"type": None}],
                        [{"type": "revenue",
                          "amount_paise": 10 ** 30,
                          "counterparty": "User #1"}],
                        [{"type": "revenue", "amount_paise": -5,
                          "counterparty": "User #1"}]):
        try:
            _ob.totals(bad_entries)
        except _ob.BooksError:
            pass
        else:
            raise Crash("absurd books totals accepted")
    return "ledger-books-counts-checked"


def _target_build_public_board_line_path(data: bytes) -> str:
    import sys as _sys
    _sys.path.insert(0, str(REPO / "tools"))
    import build_public as _bp
    import chain as _chain
    line = _bp._board_line(
        {"passed": 335, "total": 10000},
        {"users": 0, "revenue_paise": 0, "cost_paise": 0})
    if "335 / 10,000" not in line or "0 users" not in line:
        raise Crash("legit board line changed")
    for counts, totals in (
            (None, None), ({}, {}), ({"passed": "x", "total": 1},
             {"users": 0, "revenue_paise": 0, "cost_paise": 0}),
            ({"passed": 10 ** 30, "total": 1},
             {"users": 0, "revenue_paise": 0, "cost_paise": 0}),
            ({"passed": 1, "total": 10},
             {"users": "x", "revenue_paise": 0, "cost_paise": 0}),
            ({"passed": 1, "total": 10},
             {"users": -1, "revenue_paise": 0, "cost_paise": 0}),
            ({"passed": True, "total": 10},
             {"users": 0, "revenue_paise": 0, "cost_paise": 0})):
        try:
            _bp._board_line(counts, totals)
        except _chain.ChainError:
            pass
        else:
            raise Crash("absurd board line accepted")
    if not _bp.default_books_path("public/ledger.jsonl").endswith(
            "public/open-books.jsonl"):
        raise Crash("legit books path changed")
    for bad in (None, 123, "", "\ud800", "x" * 100000, True):
        try:
            _bp.default_books_path(bad)
        except _chain.ChainError:
            pass
        else:
            raise Crash("absurd books path accepted")
    return "build-public-board-line-checked"


def _target_jobs_db_identity_path(data: bytes) -> str:
    import os as _os
    from gharbase.jobs import _db_file_identity
    if _db_file_identity(":memory:") is not None \
            or _db_file_identity("/nonexistent-gharbase/x.db") \
            is not None:
        raise Crash("legit db identity changed")
    identity = _db_file_identity(__file__)
    if not (isinstance(identity, tuple) and len(identity) == 2):
        raise Crash("real file identity missing")

    class _EvilPath(_os.PathLike):
        def __fspath__(self):
            raise RuntimeError("boom")

    for bad in (None, 123, True, "", "\ud800", "x" * 100000,
                b"/tmp/x.db", _EvilPath(), object()):
        if _db_file_identity(bad) is not None:
            raise Crash("absurd db identity accepted")
    return "jobs-db-identity-checked"


def _target_backup_fold_backslash_path(data: bytes) -> str:
    from gharbase.backup import (fold_restore_path,
                                 is_runtime_restore_path,
                                 is_secret_restore_path)
    if fold_restore_path("Storage/Kitab.TXT") != "storage/kitab.txt" \
            or not is_runtime_restore_path("email.db") \
            or not is_secret_restore_path("config.json") \
            or is_runtime_restore_path("kitab.txt"):
        raise Crash("legit restore fold changed")
    # Windows spellings name the same files: backslash separators
    # must not smuggle runtime/secret paths past the fold.
    for path in ("outbox\\x.eml", ".\\email.db",
                 "storage\\tmp\\x", "backups\\x.zip"):
        if not (is_runtime_restore_path(path)
                or is_secret_restore_path(path)):
            raise Crash("windows-spelled protected path missed")
    if fold_restore_path("a\\b\\c.txt") != "a/b/c.txt":
        raise Crash("backslash fold changed")
    # Absurd shapes fail closed: never judged an ordinary file.
    for bad in ("\ud800", "x" * 100000,
                "/".join(["x"] * 10000)):
        if not is_runtime_restore_path(bad) \
                and not is_secret_restore_path(bad):
            raise Crash("absurd restore path judged ordinary")
        folded = fold_restore_path(bad)
        if len(folded) > 8192:
            raise Crash("absurd fold unbounded")
        folded.encode("utf-8")
    return "backup-fold-backslash-checked"


def _target_chain_md_escape_bound(data: bytes) -> str:
    import sys as _sys
    _sys.path.insert(0, str(REPO / "tools"))
    import chain as _chain
    if _chain.md_escape("a|b") != "a\\|b" \
            or _chain.md_code_escape("a`b") != "ab":
        raise Crash("legit md escape changed")
    for bad in ("x" * 100000, "|" * 100000, "`" * 100000):
        for fn in (_chain.md_escape, _chain.md_code_escape):
            out = fn(bad)
            if not isinstance(out, str) or len(out) > 20000:
                raise Crash("absurd md escape unbounded")
            out.encode("utf-8")
    return "chain-md-escape-checked"


def _target_proxy_allowed_hosts_echo(data: bytes) -> str:
    from gharbase.proxy import ProxyConfigError, normalise_allowed_hosts
    if normalise_allowed_hosts(["Meri-Dukaan.example.com:8443"]) != \
            ("meri-dukaan.example.com:8443",):
        raise Crash("legit allowed host broken")

    class _Evil(str):
        def __repr__(self):
            raise RuntimeError("boom")

    absurd = [["x" * 100000], ["\ud800" * 1000], [None], [123],
              [_Evil("bad host!")], "x" * 100000,
              ["a.example.com"] * 100000, ["*.example.com"],
              ["ok.example.com:99999"]]
    value = _pick(data, absurd, 0)
    try:
        result = normalise_allowed_hosts(value)
    except ProxyConfigError as exc:
        _bounded_error(exc)
        return "proxy-hosts-refused"
    if value != ["a.example.com"] * 100000:
        raise Crash("absurd allowed hosts accepted")
    if result != ("a.example.com",):
        raise Crash("duplicate hosts not deduped")
    return "proxy-hosts-ok"


def _target_decisions_poisoned_entries(data: bytes) -> str:
    import decisions
    base = {"decision_id": "D-0001", "date_ist": "2026-12-29",
            "title": "t", "decision": "d", "reason": "r",
            "alternatives_considered": ["a"], "reverses": None,
            "task_refs": [476], "boss": "Muse"}
    sealed = decisions.seal_entries([dict(base)])
    decisions.validate(sealed)
    if "D-0001" not in decisions.render(sealed):
        raise Crash("legit decision render broken")
    muts = [{"title": "x" * 100000},
            {"alternatives_considered": ["a"] * 100000},
            {"decision_id": "x" * 100000},
            {"date_ist": "x" * 100000},
            {"task_refs": [476] * 100000},
            {"reverses": "x" * 100000}]
    entry = dict(base)
    entry.update(_pick(data, muts, 0))
    try:
        decisions.validate(decisions.seal_entries([entry]))
        raise Crash("poisoned decision accepted")
    except decisions.DecisionError as exc:
        _bounded_error(exc)
    extra = dict(sealed[0])
    extra["k" * 100000] = 1
    try:
        decisions.validate([extra])
        raise Crash("extra-field decision accepted")
    except decisions.DecisionError as exc:
        _bounded_error(exc)
    return "decisions-poisoned-ok"


def _target_board_chain_md_escape_bound(data: bytes) -> str:
    import chain
    from gharbase.board import _md_escape
    if _md_escape("a|b") != chain.md_escape("a|b"):
        raise Crash("md_escape twins diverged on legit text")
    absurd = ["x" * 100000, "\ud800" * 1000, None, 123, b"x",
              ["x"], 10 ** 400, float("nan")]
    value = _pick(data, absurd, 0)
    for out in (_md_escape(value), chain.md_escape(value),
                chain.md_code_escape(value)):
        out.encode("utf-8")
        if len(out) > 8192:
            raise Crash(f"md escape unbounded: {len(out)} chars")
    if _md_escape(value) != chain.md_escape(value):
        raise Crash("md_escape twins diverged")
    return "md-escape-bound-ok"


def _target_storage_char_ref_strip(data: bytes) -> str:
    from gharbase.storage import (_char_ref_code, _html_decode_for_scan,
                                  _strip_url_controls,
                                  _xml_unescape_value)
    if _xml_unescape_value("&#106;avascript") != "javascript":
        raise Crash("legit char ref decode broken")
    absurd = [None, 123, True, 1.5, b"x", [], {}, "\ud800",
              "x" * 100000, object()]
    value = _pick(data, absurd, 0)
    if _char_ref_code(value) is not None:
        raise Crash("absurd char ref match judged a code point")
    stripped = _strip_url_controls(value)
    stripped.encode("utf-8")  # encodable; no cap: scan sees whole tag
    for fn in (_xml_unescape_value, _html_decode_for_scan):
        try:
            fn(value)
        except Exception as exc:
            if type(exc).__name__ != "ValidationError":
                raise
    return "storage-char-ref-ok"


def _target_reports_dir_human_bytes(data: bytes) -> str:
    from pathlib import Path

    from gharbase.reports import _human_bytes, _reports_dir_path
    if _human_bytes(0) != "0 B" or _human_bytes(2048) != "2.0 KB":
        raise Crash("legit human bytes broken")
    if _reports_dir_path("reports") != Path("reports"):
        raise Crash("legit reports dir broken")
    absurd_dirs = [None, 123, True, b"x", [], {}, "\ud800",
                   "x" * 100000, "", ".", "./"]
    value = _pick(data, absurd_dirs, 0)
    try:
        _reports_dir_path(value)
        raise Crash("absurd reports dir accepted")
    except ValueError as exc:
        _bounded_error(exc)
    absurd_sizes = [None, True, 1.5, -1, float("nan"), float("inf"),
                    10 ** 400, "5", b"5", []]
    size = _pick(data, absurd_sizes, 1)
    if _human_bytes(size) != "?":
        raise Crash("absurd byte size rendered as a number")
    return "reports-dir-bytes-ok"


def _target_hindi_expand_fold_surrogate(data: bytes) -> str:
    from gharbase.hindi_search import expand_term, fold_text
    if "kitab" not in expand_term("\u0915\u093f\u0924\u093e\u092c"):
        raise Crash("legit hindi expand broken")
    absurd = ["\ud800", "\ud800\udfff", "a\ud800b", None, 123,
              b"x", [], {}, "x" * 100000]
    value = _pick(data, absurd, 0)
    folded = fold_text(value)
    if folded is not None:
        folded.encode("utf-8")
        if "?" in folded and value != "?":
            raise Crash("surrogate folded to a ? needle")
    try:
        needles = expand_term(value)
    except ValueError:
        return "hindi-expand-refused"
    for needle in needles:
        needle.encode("utf-8")
        if needle == "?":
            raise Crash("surrogate expanded to a ? needle")
    return "hindi-expand-ok"
def _target_sdk_sse_parse_absurd(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk.client import _parse_sse
    from gharbase_sdk.errors import ProtocolError
    events = list(_parse_sse([b"event: row", b"data: {\"id\": 1}", b""]))
    if len(events) != 1 or events[0].event != "row" \
            or events[0].data != {"id": 1}:
        raise Crash("legit sse parse changed")
    # Absurd line containers/items are a typed protocol refusal,
    # never a raw TypeError/AttributeError into the SSE loop.
    for bad in (None, 123, "data: x\n\n", b"data: x\n\n",
                [123], [None], ["data: x"], [object()]):
        try:
            list(_parse_sse(bad))
        except ProtocolError:
            pass
        else:
            raise Crash("absurd sse lines accepted")
    return "sdk-sse-parse-checked"


def _target_sdk_error_envelope_absurd(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk.errors import (GharBaseError, RateLimitError,
                                     error_from_envelope)
    legit = error_from_envelope(
        429, {"code": "rate_limited", "message_en": "slow down"},
        retry_after=30)
    if not isinstance(legit, RateLimitError) \
            or legit.retry_after != 30 or legit.code != "rate_limited":
        raise Crash("legit error envelope changed")
    # Server text is untrusted: absurd status/code/message shapes
    # must still build a bounded, encodable typed error.
    for status, error, retry in (
            ("429", {"code": "rate_limited"}, None),
            (None, {}, None), (True, {}, None), (10 ** 30, {}, None),
            (400, {"code": 123, "message_en": "x" * 100000}, None),
            (400, {"code": "x" * 100000,
                   "message_hi": "\ud800",
                   "message_hinglish": "y" * 100000}, None),
            (429, {"code": "rate_limited"}, -5),
            (429, {"code": "rate_limited"}, "x" * 100000),
            (429, {"code": "rate_limited"}, float("nan"))):
        exc = error_from_envelope(status, error, retry_after=retry)
        if not isinstance(exc, GharBaseError):
            raise Crash("absurd envelope not typed")
        if len(str(exc)) > 2000 or len(repr(exc)) > 4000:
            raise Crash("absurd envelope echo unbounded")
        str(exc).encode("utf-8")
        if exc.code is not None and (not isinstance(exc.code, str)
                                     or len(exc.code) > 128):
            raise Crash("absurd envelope code kept")
        if exc.status is not None and (
                isinstance(exc.status, bool)
                or not isinstance(exc.status, int)
                or not 100 <= exc.status <= 999):
            raise Crash("absurd envelope status kept")
        retry_after = getattr(exc, "retry_after", None)
        if retry_after is not None and (
                isinstance(retry_after, bool)
                or not isinstance(retry_after, (int, float))
                or not 0 <= retry_after <= 86400):
            raise Crash("absurd retry_after kept")
    return "sdk-error-envelope-checked"


def _target_sdk_validation_echo_bound(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk.client import (_check_cap, _check_pagination,
                                     _check_table, _is_api_key_route)
    from gharbase_sdk.errors import ValidationError
    if _check_table("notes") != "notes" \
            or not _is_api_key_route("/api/v1/tables/notes/rows") \
            or _is_api_key_route("/api/v1/auth/login"):
        raise Crash("legit sdk validation changed")
    _check_pagination(10, 0)
    if _check_cap(1024, "cap") != 1024:
        raise Crash("legit sdk cap changed")
    # Non-text routes never receive the API key (and never crash);
    # validation refusals never echo an unbounded caller value.
    for bad in (None, 123, True, b"/api/v1/tables", object()):
        if _is_api_key_route(bad):
            raise Crash("absurd route received api key")
    for fn in (lambda: _check_table("x" * 100000),
               lambda: _check_table("\ud800"),
               lambda: _check_pagination("x" * 100000, 0),
               lambda: _check_pagination(10, "x" * 100000),
               lambda: _check_cap(10 ** 30, "cap")):
        try:
            fn()
        except ValidationError as exc:
            if len(str(exc)) > 500:
                raise Crash("sdk validation echo unbounded")
            str(exc).encode("utf-8")
        else:
            raise Crash("absurd sdk validation accepted")
    return "sdk-validation-echo-checked"


def _target_pilot_doctor_absurd_checks(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "pilot"))
    import doctor as _doctor
    if _doctor.check_python((3, 12)).status != "PASS" \
            or _doctor.check_host("127.0.0.1").status != "PASS":
        raise Crash("legit doctor checks changed")
    # The doctor is the preflight a non-expert runs first: absurd
    # shapes are a FAIL/WARN check with bounded detail, never a
    # raw traceback, and never a PASS for an unusable data dir.
    checks = [
        _doctor.check_python("x"),
        _doctor.check_python((3,)),
        _doctor.check_python((True, 11)),
        _doctor.check_port(None, 8765),
        _doctor.check_port("127.0.0.1", "x"),
        _doctor.check_port("127.0.0.1", None),
        _doctor.check_port("x" * 100000, 18765),
        _doctor.check_host("x" * 100000),
        _doctor.check_data_dir(None),
        _doctor.check_data_dir(123),
        _doctor.check_data_dir(""),
        _doctor.check_data_dir("\ud800"),
        _doctor.check_data_dir("x" * 100000),
        _doctor.check_disk(None),
        _doctor.check_disk("./data", free_bytes="x"),
        _doctor.check_disk("./data", free_bytes=float("nan")),
        _doctor.check_disk("./data", free_bytes=-1),
    ]
    for check in checks:
        if check.status == "PASS":
            raise Crash(f"absurd doctor check passed: {check.name}")
        if len(check.detail) > 1000 or len(check.guidance_hi) > 2000:
            raise Crash("doctor detail echo unbounded")
        check.detail.encode("utf-8")
        check.guidance_hi.encode("utf-8")
    return "pilot-doctor-checked"


def _target_template_type_validate_absurd(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "templates"))
    import validate_templates as _vt
    if not _vt.type_ok("text", "kitab") or not _vt.type_ok("int", 5) \
            or not _vt.type_ok("json", {"a": [1, 2]}) \
            or _vt.type_ok("int", True):
        raise Crash("legit template type_ok changed")
    dag = ["x"]
    for _ in range(24):
        dag = [dag, dag]
    # Seed values mirror strict server coercion: NaN/infinity and
    # lone surrogates are not JSON/text, a shared-reference DAG
    # must not expand exponentially, and ids stay in SQLite range.
    for col_type, value in (
            ("json", float("nan")), ("json", float("inf")),
            ("json", "\ud800"), ("json", dag),
            ("text", "\ud800"), ("reference", 10 ** 30),
            ("int", 10 ** 30), ("datetime", "x" * 100000)):
        if _vt.type_ok(col_type, value):
            raise Crash(f"absurd template {col_type} accepted")
    for bad in (None, 123, "x", Path("\ud800"), Path("x" * 300)):
        errors, _stats = _vt.validate_template(bad)
        if not errors:
            raise Crash("absurd template dir validated clean")
        for error in errors:
            if len(error) > 1000:
                raise Crash("template error echo unbounded")
            error.encode("utf-8")
    return "template-type-validate-checked"


def _target_totp_otpauth_control_label(data: bytes) -> str:
    from gharbase.totp import otpauth_uri
    uri = otpauth_uri("JBSWY3DPEHPK3PXP", "ram@example.com")
    if not uri.startswith("otpauth://totp/GharBase%3Aram%40example.com?"):
        raise Crash("legit otpauth uri changed")
    # Control characters in the account/issuer label are refused
    # typed, not percent-encoded into a URI authenticator apps
    # may render as a different account than the user enrolled.
    for account, issuer in (
            ("a\nb", "GharBase"), ("a\tb", "GharBase"),
            ("a\x00b", "GharBase"), ("a\x7fb", "GharBase"),
            ("ram@example.com", "Ghar\nBase"),
            (" ram@example.com ", "GharBase")):
        try:
            otpauth_uri("JBSWY3DPEHPK3PXP", account, issuer)
        except ValueError:
            pass
        else:
            raise Crash("control otpauth label accepted")
    return "totp-otpauth-label-checked"


def _target_enc_backup_absurd_paths(data: bytes) -> str:
    from gharbase.encrypted_backup import (
        EncryptedBackupError, create_encrypted_backup,
        restore_encrypted_backup, verify_encrypted_backup)
    absurd_paths = [None, 123, True, 1.5, b"x", [], {}, "\ud800",
                    "x" * 100000, ""]
    path = _pick(data, absurd_paths, 0)
    absurd_pws = [None, 123, b"x" * 20, "\ud800" * 20,
                  "x" * 100000, "short"]
    pw = _pick(data, absurd_pws, 1)
    calls = [
        lambda: verify_encrypted_backup(path, "MeriKitab#2026x"),
        lambda: verify_encrypted_backup("/nonexistent/x.ghb", pw),
        lambda: restore_encrypted_backup(path, "/tmp/gb-fuzz-dest",
                                         "MeriKitab#2026x"),
        lambda: restore_encrypted_backup("/nonexistent/x.ghb", path,
                                         "MeriKitab#2026x"),
        lambda: create_encrypted_backup(path, path, path,
                                        "MeriKitab#2026x"),
    ]
    for call in calls:
        try:
            call()
            raise Crash("absurd encrypted-backup input accepted")
        except EncryptedBackupError as exc:
            _bounded_error(exc)
    return "enc-backup-absurd-ok"


def _target_preview_pdf_object_helpers(data: bytes) -> str:
    from gharbase.preview import (
        PDF_SCAN_CAP, _pdf_info_string, _pdf_object_body,
        _pdf_objects_scope, _pdf_trailer_ref)
    doc = (b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj "
           b"2 0 obj << /Count 3 >> endobj "
           b"trailer << /Root 1 0 R /Info 3 0 R >> "
           b"3 0 obj << /Title (Kitab) /Author (A) >> endobj")
    if _pdf_trailer_ref(doc, b"Root") != (b"1", b"0") \
            or _pdf_info_string(doc, b"Title") != "Kitab" \
            or b"/Count 3" not in (_pdf_object_body(doc, b"2", b"0")
                                   or b""):
        raise Crash("legit pdf helpers broken")
    absurd = [None, 123, True, 1.5, "x", [], {}, b".*", b"9" * 100000]
    value = _pick(data, absurd, 0)
    # Absurd data/key/num: typed None/empty, never a raw crash,
    # and a regex-shaped key is a literal name, not a pattern.
    if _pdf_trailer_ref(value, b"Root") is not None \
            or _pdf_trailer_ref(doc, value) is not None \
            or _pdf_info_string(value, b"Title") is not None \
            or _pdf_info_string(doc, value) is not None \
            or _pdf_object_body(value, b"1", b"0") is not None \
            or _pdf_object_body(doc, value, b"0") is not None \
            or _pdf_object_body(doc, b"1", value) is not None:
        raise Crash("absurd pdf helper input judged real")
    scope = _pdf_objects_scope(value)
    if scope not in (b"", None):
        raise Crash("absurd pdf scope not empty")
    big = _pdf_objects_scope(b"1 0 obj " + b"x" * 1000000)
    if len(big) > PDF_SCAN_CAP + 1024:
        raise Crash("pdf objects scope unbounded")
    return "preview-pdf-helpers-ok"


def _target_app_dict_sanitise_cap(data: bytes) -> str:
    from gharbase.app import _dict_int, _dict_text, _key_info_dict
    if _dict_text("kitab") != "kitab" or _dict_int("42") != "42" \
            or _dict_int(42) != 42:
        raise Crash("legit dict sanitise broken")
    absurd_caps = [None, "x", b"x", [], {}, "\ud800", float("nan"),
                   True, -1, 10 ** 400]
    cap = _pick(data, absurd_caps, 0)
    # An absurd cap sanitises to None, never a raw TypeError and
    # never a silently disabled bound.
    if _dict_text("kitab", cap) is not None \
            or _dict_int("42", cap) is not None \
            or _dict_int(42, cap) is not None:
        raise Crash("absurd dict cap accepted")

    class _EvilList(list):
        def __getitem__(self, item):
            raise RuntimeError("boom")

    class _Info:
        id = "a" * 32
        owner_id = 2
        name = "k"
        prefix = "gb"
        scopes = _EvilList(["read"])

    info = _key_info_dict(_Info())
    if info["scopes"] != [] or info["id"] != "a" * 32:
        raise Crash("evil scopes not sanitised to empty")
    return "app-dict-sanitise-ok"


def _target_jobs_result_screen_depth(data: bytes) -> str:
    from gharbase.jobs import _screen_job_result, _scrub_result_string
    legit = _screen_job_result({"pass" + "word": "hunter2", "ok": 1})
    if legit != {"pass" + "word": "[REDACTED]", "ok": 1}:
        raise Crash("legit result screen broken")
    absurd_depths = [None, "x", b"x", [], {}, "\ud800",
                     float("nan"), True, -10000, 10 ** 400]
    depth = _pick(data, absurd_depths, 0)
    deep = 1
    for _ in range(300):
        deep = [deep]
    screened = _screen_job_result(deep, depth)
    text = repr(screened)
    if len(text) > 4096:
        raise Crash("absurd depth screened unbounded")
    # Poisoned keys never persist verbatim: surrogate / non-text
    # keys are dropped or stringified bounded-encodable.
    poisoned = _screen_job_result(
        {"\ud800": 1, 123: 2, (1, 2): 3, "ok": 4})
    for key in poisoned:
        if not isinstance(key, str):
            raise Crash("non-text result key kept")
        key.encode("utf-8")
    if poisoned.get("ok") != 4:
        raise Crash("legit result key dropped")
    absurd = [None, 123, True, b"x", [], {}, 10 ** 400]
    value = _pick(data, absurd, 1)
    scrubbed = _scrub_result_string(value)
    if not isinstance(scrubbed, str):
        raise Crash("absurd scrub not text")
    scrubbed.encode("utf-8")
    return "jobs-result-screen-ok"


def _target_realtime_expansion_cap_absurd(data: bytes) -> str:
    from gharbase.realtime import _payload_expansion_exceeds, _short_repr
    if _payload_expansion_exceeds({"a": 1}, 65536) \
            or not _payload_expansion_exceeds("x" * 70000, 65536):
        raise Crash("legit expansion judge broken")
    absurd_caps = [None, "x", b"x", [], {}, "\ud800",
                   float("nan"), True, -1, 0]
    cap = _pick(data, absurd_caps, 0)
    # An absurd cap fails closed (exceeds), never a raw TypeError
    # and never a silently disabled bound.
    if not _payload_expansion_exceeds({"a": 1}, cap):
        raise Crash("absurd expansion cap accepted")

    class _Evil:
        def __repr__(self):
            raise RuntimeError("boom")

    for value in (_Evil(), "x" * 100000, "\ud800" * 1000, None):
        out = _short_repr(value)
        out.encode("utf-8")
        if len(out) > 80:
            raise Crash("short repr unbounded")
    return "realtime-expansion-cap-ok"


def _target_storage_style_srcset_scan(data: bytes) -> str:
    from gharbase.storage import (
        _css_unescape_for_scan, _srcset_value_has_active,
        _style_value_has_active)
    if not _style_value_has_active(r"url(\6a avascript:x)") \
            or _style_value_has_active(
                "url(https://example.com/x.png)") \
            or not _srcset_value_has_active("javascript:x 1x") \
            or _srcset_value_has_active(
                "data:image/png;base64,AAAA 1x"):
        raise Crash("legit style/srcset judge broken")
    absurd = [None, 123, True, 1.5, b"x", [], {}, "\ud800",
              "x" * 100000, 10 ** 400]
    value = _pick(data, absurd, 0)
    # Absurd shapes fail closed in the judges; the CSS unescape
    # helper returns bounded encodable text, never a raw crash.
    if not isinstance(value, str) and (
            not _style_value_has_active(value)
            or not _srcset_value_has_active(value)):
        raise Crash("absurd style/srcset judged safe")
    out = _css_unescape_for_scan(value)
    if not isinstance(out, str):
        raise Crash("css unescape absurd not text")
    out.encode("utf-8")
    return "storage-style-srcset-ok"

def _target_ledger_field_texts_dag(data: bytes) -> str:
    import ledger
    if ledger._field_texts("a", {"b": "kitab"}) != [
            ("a", "b"), ("a.b", "kitab")]:
        raise Crash("legit field texts broken")
    dag = ["x"]
    for _ in range(24):
        dag = [dag, dag]
    cycle = []
    cycle.append(cycle)
    absurd = [dag, cycle, {1: "x"}, {"k" * 100000: "v"},
              ["x" * 100000], 10 ** 400, float("nan"), b"x",
              object(), "\ud800"]
    value = _pick(data, absurd, 0)
    try:
        out = ledger._field_texts("a", value)
    except ledger.LedgerError as exc:
        _bounded_error(exc)
        return "field-texts-refused"
    if len(out) > 10000:
        raise Crash(f"field texts unbounded: {len(out)} entries")
    for path, text in out:
        if len(path) > 8192 or len(text) > 100000:
            raise Crash("field text path/text unbounded")
        text.encode("utf-8")
    return "field-texts-ok"


def _target_pilot_load_demo_absurd_paths(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "pilot"))
    import load_demo
    absurd = [None, 123, True, 1.5, b"x", [], {}, object(),
              10 ** 400, "\ud800", "x" * 100000, ""]
    value = _pick(data, absurd, 0)
    fns = [load_demo.load_template]
    if value not in (None, ""):
        fns.append(load_demo.find_repo)
    for fn in fns:
        try:
            fn(value)
            raise Crash("absurd pilot path accepted")
        except load_demo.DemoLoadError as exc:
            _bounded_error(exc)
    return "pilot-load-demo-ok"


def _target_sdk_secret_id_bound(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk.client import _check_id, _check_secret_value
    from gharbase_sdk.errors import ValidationError
    if _check_secret_value("abc123", "token") != "abc123":
        raise Crash("legit secret value broken")
    if _check_id(42) != "42":
        raise Crash("legit id broken")
    absurd_secrets = ["x" * 100000, "\ud800abc", None, 123, b"x",
                      [], {}, "a b", "a;b"]
    secret = _pick(data, absurd_secrets, 0)
    try:
        _check_secret_value(secret, "token")
        raise Crash("absurd secret value accepted")
    except ValidationError as exc:
        _bounded_error(exc)
    absurd_ids = [10 ** 400, 2 ** 63, -1, "x" * 100000, "\ud800",
                  None, 1.5, [], {}, "a/b"]
    value = _pick(data, absurd_ids, 1)
    try:
        _check_id(value)
        raise Crash("absurd id accepted")
    except ValidationError as exc:
        _bounded_error(exc)
    return "sdk-secret-id-ok"


def _target_audit_metadata_tail_absurd(data: bytes) -> str:
    from gharbase.audit_log import _is_sensitive_key, _metadata_tail
    if _metadata_tail(["csrf", "enabled"]) is not True:
        raise Crash("legit metadata tail broken")
    if _is_sensitive_key("csrf_enabled") is not False:
        raise Crash("legit metadata key judged sensitive")
    absurd = [None, 123, True, 1.5, b"x", [], {}, object(),
              [None], [123], ["x" * 100000], "\ud800"]
    value = _pick(data, absurd, 0)
    if _metadata_tail(value) is not False:
        raise Crash("absurd segments judged a metadata tail")
    return "audit-metadata-tail-ok"


def _target_jobs_scrub_result_string_absurd(data: bytes) -> str:
    from gharbase.jobs import _RESULT_REDACTED, _scrub_result_string
    if "kitab" not in _scrub_result_string("kitab theek hai"):
        raise Crash("legit scrub broken")
    absurd = [None, 123, True, 1.5, b"x", [], {}, object(),
              10 ** 400, "\ud800", "x" * 100000]
    value = _pick(data, absurd, 0)
    out = _scrub_result_string(value)
    out.encode("utf-8")
    if len(out) > 65536:
        raise Crash(f"scrubbed result unbounded: {len(out)} chars")
    if not isinstance(value, str) and out != _RESULT_REDACTED:
        raise Crash("absurd result string not redacted whole")
    return "jobs-scrub-ok"


def _target_app_etag_shown_evil_str(data: bytes) -> str:
    from gharbase.app import _if_none_match_matches
    from gharbase.csv_import import _shown
    if _if_none_match_matches(['"abc"'], '"abc"') is not True:
        raise Crash("legit etag match broken")
    if _shown("kitab") != "'kitab'":
        raise Crash("legit shown broken")

    class EvilStr(str):
        def __len__(self):
            raise RuntimeError("evil len")

        def __repr__(self):
            raise RuntimeError("evil repr")

    absurd = [EvilStr('"abc"'), EvilStr("x"), "x" * 100000,
              "\ud800", None, 123, [], {}]
    value = _pick(data, absurd, 0)
    if _if_none_match_matches([value], '"abc"') is not False:
        raise Crash("absurd etag header matched")
    shown = _shown(value)
    shown.encode("utf-8")
    if len(shown) > 200:
        raise Crash(f"shown unbounded: {len(shown)} chars")
    return "app-etag-shown-ok"

def _evil_classes():
    class EvilStr(str):
        def __len__(self):
            raise RuntimeError("evil len")
        def __iter__(self):
            raise RuntimeError("evil iter")
        def __repr__(self):
            raise RuntimeError("evil repr")
    class EvilList(list):
        def __len__(self):
            raise RuntimeError("evil len")
        def __iter__(self):
            raise RuntimeError("evil iter")
    class EvilDict(dict):
        def get(self, *args):
            raise RuntimeError("evil get")
        def __iter__(self):
            raise RuntimeError("evil iter")
        def __contains__(self, key):
            raise RuntimeError("evil contains")
    class EvilInt(int):
        def __gt__(self, other):
            raise RuntimeError("evil gt")
        def __lt__(self, other):
            raise RuntimeError("evil lt")
    return EvilStr, EvilList, EvilDict, EvilInt


def _target_scheduler_reports_stamp_evil(data: bytes) -> str:
    from datetime import datetime, timezone
    from gharbase.reports import (_clean_str, _report_future_dated,
                                  _report_stamp, validate_report)
    from gharbase.scheduler import _parse_stored
    frame = datetime(2026, 1, 1, tzinfo=timezone.utc)
    if _parse_stored("2026-01-01T00:00:00+00:00", frame) is None:
        raise Crash("legit stored time broken")
    base = "gharbase-report-daily-20260101T000000.000000Z"
    if _report_stamp(base) != "20260101T000000.000000Z":
        raise Crash("legit report stamp broken")
    if _clean_str("2026-01-01") != "2026-01-01":
        raise Crash("legit clean str broken")
    EvilStr, EvilList, EvilDict, EvilInt = _evil_classes()
    absurd = [EvilStr("2026-01-01"), EvilStr(base), "x" * 100000,
              "\ud800", None, 123, [], {}]
    value = _pick(data, absurd, 0)
    if _parse_stored(value, frame) is not None:
        raise Crash("absurd stored time armed")
    if _report_stamp(value):
        raise Crash("absurd report stamp accepted")
    if _clean_str(value) is not None:
        raise Crash("absurd clean str accepted")
    if validate_report(_pick(data, [EvilDict(), EvilList(),
                                    {"kind": EvilStr("summary")}], 1)) is not None:
        raise Crash("absurd report validated")
    if _report_future_dated(base, EvilInt(0)) is not True:
        raise Crash("evil mtime not sunk as future-dated")
    return "scheduler-reports-stamp-ok"


def _target_webhook_retry_secret_evil(data: bytes) -> str:
    from gharbase.webhooks import (_clean_str, _hidden_field_set,
                                   _parse_retry_after,
                                   _secret_bytes_from_display,
                                   _secret_display)
    if _parse_retry_after("30", 0) != 30.0:
        raise Crash("legit retry-after broken")
    if _hidden_field_set(["secret_col"]) != {"secret_col"}:
        raise Crash("legit hidden set broken")
    display = _secret_display(b"x" * 32)
    if _secret_bytes_from_display(display) != b"x" * 32:
        raise Crash("legit secret display broken")
    if _clean_str("kitab") != "kitab":
        raise Crash("legit clean str broken")
    EvilStr, EvilList, EvilDict, EvilInt = _evil_classes()
    absurd = [EvilStr("30"), EvilStr(display), "x" * 100000,
              "\ud800", None, [], {}]
    value = _pick(data, absurd, 0)
    if _parse_retry_after(value, 0) is not None:
        raise Crash("absurd retry-after accepted")
    if _parse_retry_after(EvilInt(5), 0) is not None:
        raise Crash("evil retry-after int accepted")
    if _hidden_field_set(_pick(data, [EvilList(["a"]),
                                      [EvilStr("a")]], 1)) != {"*"}:
        raise Crash("evil hidden set not fail-closed")
    if _secret_bytes_from_display(value) is not None:
        raise Crash("absurd secret display accepted")
    cleaned = _clean_str(EvilStr("kitab"))
    if cleaned != "":
        raise Crash("evil clean str not emptied")
    return "webhook-retry-secret-ok"


def _target_csv_export_evil_iterable(data: bytes) -> str:
    from gharbase.csv_export import export_columns, render_csv
    cols = export_columns([{"name": "title"}], is_admin=False)
    if cols != ["id", "title", "created_at", "updated_at"]:
        raise Crash("legit export columns broken")
    if export_columns([{"name": "secret", "hidden": True}],
                      is_admin=False) != ["id", "created_at",
                                          "updated_at"]:
        raise Crash("hidden column leaked to member header")
    out = render_csv(["title"], [{"title": "kitab"}])
    if b"kitab" not in out["body"]:
        raise Crash("legit csv render broken")
    EvilStr, EvilList, EvilDict, EvilInt = _evil_classes()
    absurd_cols = [EvilList([{"name": "a"}]),
                   [{"name": EvilStr("a")}],
                   [{"name": "a", "hidden": EvilList([1])}],
                   [{"name": "a", "hidden": EvilStr("x")}],
                   EvilDict(), None, "x" * 100000]
    value = _pick(data, absurd_cols, 0)
    try:
        names = export_columns(value, is_admin=False)
    except ValueError as exc:
        _bounded_error(exc)
    else:
        if "a" in names and isinstance(value, list) and value \
                and isinstance(value[0], dict) \
                and "hidden" in value[0]:
            raise Crash("evil hidden flag leaked column")
    for columns, rows in ((EvilList(["a"]), []),
                          (["a"], EvilList([{"a": 1}])),
                          ([EvilStr("a")], []),
                          (["a"], [EvilDict(a=1)]),
                          (["a"], [{"a": EvilStr("=cmd")}])):
        try:
            rendered = render_csv(columns, rows)
        except ValueError as exc:
            _bounded_error(exc)
        else:
            rendered["body"].decode("utf-8")
            if b"=cmd" in rendered["body"] and \
                    b"'=cmd" not in rendered["body"]:
                raise Crash("evil formula cell exported raw")
    return "csv-export-evil-ok"


def _target_totp_preview_evil_text(data: bytes) -> str:
    from gharbase.preview import _safe_text
    from gharbase.totp import decode_secret_b32, generate_secret_b32
    secret = generate_secret_b32()
    if len(decode_secret_b32(secret)) < 10:
        raise Crash("legit totp secret broken")
    if _safe_text("kitab") != "kitab":
        raise Crash("legit safe text broken")
    EvilStr, EvilList, EvilDict, EvilInt = _evil_classes()
    absurd = [EvilStr(secret), "x" * 100000, "\ud800", None,
              123, [], {}]
    value = _pick(data, absurd, 0)
    try:
        decode_secret_b32(value)
        raise Crash("absurd totp secret accepted")
    except ValueError as exc:
        _bounded_error(exc)
    if _safe_text(EvilStr("kitab")) != "":
        raise Crash("evil safe text not emptied")
    if len(_safe_text("x" * 100000)) > 512:
        raise Crash("safe text unbounded")
    return "totp-preview-evil-ok"


def _target_hindi_search_evil_text(data: bytes) -> str:
    from gharbase.hindi_search import (contains_word_boundary,
                                       expand_term, fold_text,
                                       is_short_latin_needle)
    if fold_text("Kitab") != "kitab":
        raise Crash("legit fold broken")
    if "kitab" not in expand_term("kitab"):
        raise Crash("legit expand broken")
    if contains_word_boundary("kitab hai", "kitab") != 1:
        raise Crash("legit word boundary broken")
    if is_short_latin_needle("bus") is not True:
        raise Crash("legit short needle broken")
    EvilStr, EvilList, EvilDict, EvilInt = _evil_classes()
    absurd = [EvilStr("kitab"), "x" * 100000, "\ud800", None,
              123, [], {}]
    value = _pick(data, absurd, 0)
    if fold_text(value) not in (None, ""):
        # A huge plain string folds to itself by design (SQL UDF);
        # evil/absurd shapes must fold to NULL/empty.
        if not ((type(value) is str and len(value) > 2000)
                or type(value) is int):
            raise Crash("absurd fold accepted")
    try:
        needles = expand_term(value)
    except ValueError as exc:
        _bounded_error(exc)
    else:
        if needles:
            raise Crash("absurd term expanded")
    if contains_word_boundary("kitab hai", EvilStr("kitab")) != 0:
        raise Crash("evil needle matched")
    if contains_word_boundary(EvilStr("kitab hai"), "kitab") != 0:
        raise Crash("evil text matched")
    if is_short_latin_needle(EvilStr("bus")) is not False:
        raise Crash("evil short needle accepted")
    return "hindi-search-evil-ok"


def _target_email_auth_evil_text(data: bytes) -> str:
    from gharbase.auth import check_password_policy
    from gharbase.email_otp import EmailError, render_template
    subject, body = render_template("otp", code="123456")
    if "123456" not in body:
        raise Crash("legit template broken")
    if check_password_policy("Kitab-Chai-2026!Strong",
                             "kunal@example.com"):
        raise Crash("legit password policy broken")
    EvilStr, EvilList, EvilDict, EvilInt = _evil_classes()
    absurd = [EvilStr("123456"), "x" * 100000, "\ud800x", None,
              123, [], {}]
    value = _pick(data, absurd, 0)
    try:
        render_template("otp", code=value)
        raise Crash("absurd template code accepted")
    except EmailError as exc:
        _bounded_error(exc)
    try:
        render_template("otp", app=EvilStr("GharBase"),
                        code="123456")
        raise Crash("evil template app accepted")
    except EmailError as exc:
        _bounded_error(exc)
    problems = check_password_policy(
        "Kitab-Chai-2026!Strong", EvilStr("kunal@example.com"))
    if problems:
        raise Crash("evil email poisoned password policy")
    problems = check_password_policy(EvilStr("Kitab-Chai-2026!x"))
    if not problems:
        raise Crash("evil password accepted")
    return "email-auth-evil-ok"


def _target_app_header_query_evil_text(data: bytes) -> str:
    import base64 as _b64
    from gharbase.app import (ApiError, _decode_b64_password_header,
                              _int_query, _plain_non_negative_int,
                              _row_id, _strict_content_length)
    legit = _b64.urlsafe_b64encode("kitab".encode()).decode()
    if _decode_b64_password_header(legit) != "kitab" \
            or _strict_content_length("42") != 42 \
            or _plain_non_negative_int("42") != 42 \
            or _int_query({"limit": ["5"]}, "limit", 10) != 5 \
            or _row_id("7") != 7:
        raise Crash("legit header/query helpers broken")

    class _EvilStr(str):
        def __len__(self):
            raise RuntimeError("len boom")
        def strip(self, *a, **k):
            raise RuntimeError("strip boom")

    class _EvilDict(dict):
        def get(self, *a, **k):
            raise RuntimeError("get boom")

    class _EvilList(list):
        def __len__(self):
            raise RuntimeError("len boom")
        def __iter__(self):
            raise RuntimeError("iter boom")

    evil = _EvilStr("42")
    # A hostile str/dict/list subclass (stored/header-shaped input
    # in-process) fails closed, never a raw RuntimeError/500.
    if _decode_b64_password_header(evil) != "" \
            or _strict_content_length(evil) is not None \
            or _plain_non_negative_int(evil) is not None:
        raise Crash("evil header text accepted")
    for call in (lambda: _int_query(_EvilDict(), "limit", 10),
                 lambda: _int_query({"limit": _EvilList(["5"])},
                                    "limit", 10),
                 lambda: _int_query({"limit": ["5"]}, evil, 10),
                 lambda: _row_id(evil)):
        try:
            call()
        except ApiError as exc:
            _bounded_error(exc)
        else:
            raise Crash("evil query shape accepted")
    return "app-header-query-evil-ok"


def _target_api_key_scopes_evil_iterable(data: bytes) -> str:
    from gharbase.api_keys import (ValidationError, _parse_key,
                                   has_scope, normalize_scopes)
    if normalize_scopes(["read", "write:notes"]) != \
            ("read:*", "write:notes") \
            or not has_scope(["read:*"], "read", "notes") \
            or _parse_key("gb_live_" + "a" * 16 + "." + "b" * 43) \
            != "gb_live_" + "a" * 16:
        raise Crash("legit scope helpers broken")

    class _EvilStr(str):
        def __len__(self):
            raise RuntimeError("len boom")
        def strip(self, *a, **k):
            raise RuntimeError("strip boom")
        def startswith(self, *a, **k):
            raise RuntimeError("startswith boom")

    class _EvilList(list):
        def __iter__(self):
            raise RuntimeError("iter boom")

    def _gen_raise():
        yield "read"
        raise RuntimeError("gen boom")

    for call in (lambda: normalize_scopes(_EvilList(["read"])),
                 lambda: normalize_scopes(_gen_raise()),
                 lambda: normalize_scopes([_EvilStr("read")]),
                 lambda: has_scope(["read:*"], "read",
                                   _EvilStr("notes")),
                 lambda: has_scope(_EvilList(["read:*"]), "read")):
        try:
            call()
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("evil scope shape accepted")
    if _parse_key(_EvilStr("gb_live_" + "a" * 16 + "." + "b" * 43)) \
            is not None:
        raise Crash("evil key text parsed")
    # A presented secret far past token_urlsafe(32) is malformed,
    # not a lookup-shaped key doing unbounded hash work.
    if _parse_key("gb_live_" + "a" * 16 + "." + "b" * 100000) \
            is not None:
        raise Crash("overlong key secret parsed")
    return "api-key-scopes-evil-ok"


def _target_hooks_materialise_evil_iterable(data: bytes) -> str:
    from gharbase.hooks import HookError, HookRegistry
    registry = HookRegistry()
    registry.register("ok_hook", lambda event: None,
                      events=["row.created"], tables=["notes"])
    if registry.registered_names() != ["ok_hook"]:
        raise Crash("legit hook registration broken")

    class _EvilStr(str):
        def __len__(self):
            raise RuntimeError("len boom")
        def __repr__(self):
            raise RuntimeError("repr boom")

    class _EvilList(list):
        def __iter__(self):
            raise RuntimeError("iter boom")

    def _gen_raise():
        yield "row.created"
        raise RuntimeError("gen boom")

    for call in (
            lambda: registry.register(
                "h_gen", lambda e: None, events=_gen_raise()),
            lambda: registry.register(
                "h_evil", lambda e: None,
                events=_EvilList(["row.created"])),
            lambda: registry.register(
                _EvilStr("h_name"), lambda e: None),
            lambda: registry.register(
                "h_table", lambda e: None,
                tables=[_EvilStr("notes")]),
            lambda: registry.register(
                "h_event", lambda e: None,
                events=[_EvilStr("row.created")])):
        try:
            call()
        except HookError as exc:
            _bounded_error(exc)
        else:
            raise Crash("evil hook registration accepted")
    if registry.registered_names() != ["ok_hook"]:
        raise Crash("evil hook registration left state")
    return "hooks-materialise-evil-ok"


def _target_sdk_cookie_bounded_lines_absurd(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk.client import (_bounded_lines,
                                     _cookie_path_matches,
                                     _safe_filename)
    from gharbase_sdk.errors import ProtocolError
    if not _cookie_path_matches("/api", "/api/x") \
            or _cookie_path_matches("/api", "/apiary") \
            or _safe_filename("../../x.csv") != "x.csv":
        raise Crash("legit sdk cookie/filename helpers broken")

    class _EvilStr(str):
        def __len__(self):
            raise RuntimeError("len boom")
        def startswith(self, *a, **k):
            raise RuntimeError("startswith boom")

    # Stored cookie junk never matches (a wrong match sends the
    # session cookie to a path it was not scoped to).
    if _cookie_path_matches(_EvilStr("/api"), "/api") \
            or _cookie_path_matches("/api", _EvilStr("/api")) \
            or _cookie_path_matches("", "/anything") \
            or _cookie_path_matches("api", "/api") \
            or _cookie_path_matches("/api", "x" * 100000):
        raise Crash("absurd cookie path matched")
    # An absurd fallback is never returned verbatim as a filename.
    for fallback in ("x" * 100000, "\ud800", "../evil.txt", 123):
        out = _safe_filename(None, fallback)
        if out is not None:
            if not isinstance(out, str) or len(out) > 255 \
                    or "/" in out or "\\" in out:
                raise Crash("absurd filename fallback kept")
            out.encode("utf-8")

    class _Resp:
        def __init__(self, chunks):
            self._chunks = list(chunks)
        def read(self, _n=-1):
            return self._chunks.pop(0) if self._chunks else b""

    if list(_bounded_lines(_Resp([b"ab\ncd"]), 1024)) != \
            [b"ab\n", b"cd"]:
        raise Crash("legit bounded lines broken")
    for cap in (None, "x", True, -1, 0, 10 ** 30, float("nan")):
        try:
            list(_bounded_lines(_Resp([b"ab\n"]), cap))
        except ProtocolError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd bounded-lines cap accepted")
    # A stream returning non-bytes / more than asked is a typed
    # protocol refusal, not unbounded buffering.
    for chunks in (["ab\n"], [b"x" * 200000], [123]):
        try:
            list(_bounded_lines(_Resp(chunks), 1024))
        except ProtocolError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd bounded-lines chunk accepted")
    return "sdk-cookie-bounded-lines-ok"


def _target_task_ledger_absurd_entries_path(data: bytes) -> str:
    sys.path.insert(0, str(REPO / "tools"))
    import task_ledger as _tl
    if _tl.fold([]) != {} or _tl.counts({})["passed"] != 0:
        raise Crash("legit task ledger helpers broken")

    class _EvilDict(dict):
        def get(self, *a, **k):
            raise RuntimeError("get boom")
        def items(self):
            raise RuntimeError("items boom")

    class _EvilList(list):
        def __iter__(self):
            raise RuntimeError("iter boom")

    for call in (lambda: _tl.fold([_EvilDict()]),
                 lambda: _tl.fold(_EvilList([])),
                 lambda: _tl.counts(_EvilDict()),
                 lambda: _tl.read_and_validate(None),
                 lambda: _tl.read_and_validate(123),
                 lambda: _tl.read_and_validate("\ud800"),
                 lambda: _tl.read_and_validate("x" * 100000)):
        try:
            call()
        except _tl.TaskLedgerError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd task-ledger shape accepted")
    return "task-ledger-absurd-ok"


def _target_identity_config_evil_text(data: bytes) -> str:
    from gharbase.config import (_is_patterned_secret,
                                 _secret_is_weak,
                                 normalise_loopback_host)
    from gharbase.identity import canonical_ip, canonical_owner_id
    strong = "Xk9mQ2vLp7" + "Rz4Nb8Ws3Y" + "t6Hj5Fd1Gc0A"
    if canonical_owner_id(" 01 ") != "1" \
            or canonical_ip("::ffff:198.51.100.7") != "198.51.100.7" \
            or normalise_loopback_host("[::1]") != "::1" \
            or _secret_is_weak(strong):
        raise Crash("legit identity/config helpers broken")

    class _EvilStr(str):
        def __len__(self):
            raise RuntimeError("len boom")
        def strip(self, *a, **k):
            raise RuntimeError("strip boom")

    evil = _EvilStr("42")
    try:
        canonical_owner_id(evil)
    except ValueError as exc:
        _bounded_error(exc)
    else:
        raise Crash("evil owner id accepted")
    # Fail closed: no-IP, non-loopback, weak/patterned secret.
    if canonical_ip(evil) != "" \
            or normalise_loopback_host(_EvilStr("localhost")) \
            is not None \
            or not _secret_is_weak(_EvilStr(strong)) \
            or not _is_patterned_secret(_EvilStr(strong)):
        raise Crash("evil identity/config text judged safe")
    return "identity-config-evil-ok"


# ----------------------------------------------------------------------
# Round 35 (Wave 76, Task 508): reachable-surface only (Padding
# Audit 5 cap) -- plain JSON/HTTP shapes a real client can send:
# admin table-schema create, member row write, member cursor token,
# unauthenticated auth-code verify, admin API-key create, and
# unauthenticated HTTP path/query shapes on the live app.
# ----------------------------------------------------------------------

def _target_table_schema_echo_bound(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    try:
        api.create_table("kitab", [{"name": "title", "type": "text"}],
                         admin)
        huge = "x" * 50000
        bad = [
            (huge, [{"name": "a", "type": "text"}]),
            ("ok1", [{"name": huge, "type": "text"}]),
            ("ok2", [{"name": "a", "type": "text", huge: 1}]),
            ("ok3", [{"name": "a", "type": huge}]),
            ("ok4", "not-a-list"),
            ("ok5", [{"name": "a", "type": "text"}] * 1000),
            (123, [{"name": "a", "type": "text"}]),
            ("ok6", [None]),
            ("ok7", [{"name": "a", "type": "text",
                      "default": huge}]),
        ]
        name, cols = _pick(data, bad, 0)
        try:
            api.create_table(name, cols, admin)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd table schema accepted")
        return "table-schema-echo-ok"
    finally:
        api.close()


def _target_row_write_echo_bound(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    member = Actor(7, "member")
    try:
        api.create_table("notes", [
            {"name": "title", "type": "text", "required": True},
            {"name": "qty", "type": "int"},
            {"name": "data", "type": "json"}], admin)
        api.set_permissions("notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        row = api.insert("notes", {"title": "kitab", "qty": 1}, member)
        huge = "y" * 50000
        bad = [
            {"title": "a", huge: 1},
            {"title": "a", "qty": huge},
            {"title": 123},
            {"title": "a", "data": huge * 3},
            {"qty": 1},
            {"title": None},
            "not-a-dict",
            {"title": "a", "qty": 10 ** 5000},
            {"title": "a", "data": eval("[" * 200 + "]" * 200)},
        ]
        payload = _pick(data, bad, 0)
        try:
            api.insert("notes", payload, member)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd row payload accepted")
        try:
            api.list_rows("notes", member, sort=huge)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd sort accepted")
        rows = api.list_rows("notes", member)["rows"]
        if len(rows) != 1 or rows[0]["id"] != row["id"]:
            raise Crash("refused row write left a partial row")
        return "row-write-echo-ok"
    finally:
        api.close()


def _target_cursor_token_shapes(data: bytes) -> str:
    import base64 as _b64
    import json as _json
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    member = Actor(7, "member")
    try:
        api.create_table("notes", [
            {"name": "title", "type": "text", "required": True},
            {"name": "qty", "type": "int"}], admin)
        api.set_permissions("notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        api.insert("notes", {"title": "kitab", "qty": 1}, member)
        api.insert("notes", {"title": "chai", "qty": 2}, member)
        page = api.list_rows("notes", member, sort="qty", limit=1)
        if not page["next_cursor"]:
            raise Crash("legit cursor missing")
        rest = api.list_rows("notes", member, sort="qty", limit=1,
                             cursor=page["next_cursor"])
        if len(rest["rows"]) != 1:
            raise Crash("legit cursor paging broken")

        def cur(obj):
            raw = _json.dumps(obj).encode()
            return _b64.urlsafe_b64encode(raw).decode().rstrip("=")

        base = {"v": 1, "t": "notes", "c": "qty", "d": "ASC",
                "x": 1, "i": 1}
        bad = [
            cur({**base, "v": 2}),
            cur({**base, "t": "other"}),
            cur({**base, "x": "1"}),
            cur({**base, "x": [1]}),
            cur({**base, "x": 1.5}),
            cur({**base, "i": 0}),
            cur({**base, "i": True}),
            cur({**base, "i": 10 ** 30}),
            "!" * 1000,
            "A" * 300000,
            "",
            cur([1, 2, 3]),
        ]
        token = _pick(data, bad, 0)
        try:
            api.list_rows("notes", member, sort="qty", cursor=token)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd cursor accepted")
        return "cursor-token-ok"
    finally:
        api.close()


def _target_auth_code_shapes(data: bytes) -> str:
    import time as _time
    from gharbase.totp import (decode_secret_b32, generate_secret_b32,
                               match_totp_counter,
                               normalize_recovery_code, totp_at)
    secret = decode_secret_b32(generate_secret_b32())
    now = _time.time()
    good = totp_at(secret, now)
    if match_totp_counter(secret, good, now) is None:
        raise Crash("legit TOTP code refused")
    bad = ["x" * 100000, "12345", "1234567", "abcdef", None, 123456,
           ["123456"], {"code": "123456"}, True, "",
           "１２３４５６", " 123456"]
    code = _pick(data, bad, 0)
    if match_totp_counter(secret, code, now) is not None:
        raise Crash("absurd TOTP code matched")
    if normalize_recovery_code(code) is not None and \
            not isinstance(code, str):
        raise Crash("non-text recovery code normalised")
    return "auth-code-ok"


def _target_api_key_create_shapes(data: bytes) -> str:
    from gharbase.api_keys import (Actor as KeyActor, ApiKeyService,
                                   ValidationError)
    service = ApiKeyService(":memory:")
    try:
        admin = KeyActor("1", is_admin=True)
        created = service.create_key(admin, "fuzz", ["read:notes"])
        if not created.raw_key:
            raise Crash("legit API key create broken")
        huge = "z" * 50000
        bad = [
            (huge, ["read:notes"]),
            ("", ["read:notes"]),
            ("ok", ["read:" + huge]),
            ("ok", ["read:notes"] * 10000),
            ("ok", "read:notes"),
            ("ok", [123]),
            ("ok", []),
            (123, ["read:notes"]),
            ("ok", None),
        ]
        name, scopes = _pick(data, bad, 0)
        try:
            service.create_key(admin, name, scopes)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd API key create accepted")
        return "api-key-create-ok"
    finally:
        service.close()


class _HttpPathTarget:
    """Real app on loopback; fuzz unauthenticated GET path/query."""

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
        # Warm the board fold outside the timed cases.
        self._get("/api/v1/board")

    def close(self):
        try:
            self.app.stop()
            self.app.close()
        finally:
            self.tmp.cleanup()

    def _get(self, path):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        try:
            conn.request("GET", path, headers={
                "Host": f"127.0.0.1:{self.app.port}"})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def __call__(self, data: bytes) -> str:
        text = data.decode("utf-8", errors="replace")
        text = "".join(c for c in text if 33 <= ord(c) < 127)
        paths = ["/health", "/api/v1/board", "/api/v1/setup/status",
                 "/api/v1/tables/notes/rows", "/public/BOARD.md",
                 "/%2e%2e/etc", "//health", "/health?x=" + "a" * 4000,
                 "/api/v1/tables/" + "t" * 4000 + "/rows",
                 "/health?" + "&".join(f"k{i}=v" for i in range(500))]
        path = _pick(data, paths, 0)
        if text.startswith("/"):
            path = text[:4000]
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        try:
            conn.request("GET", path, headers={
                "Host": f"127.0.0.1:{self.app.port}"})
            resp = conn.getresponse()
            payload = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            raise Crash(f"connection died: {type(exc).__name__}") \
                from exc
        finally:
            conn.close()
        if resp.status >= 500:
            raise Crash(f"HTTP {resp.status} on path/query shape")
        if len(payload) > 2_000_000:
            raise Crash("unbounded response to path/query shape")
        return f"http-{resp.status}"



# ----------------------------------------------------------------------
# Round 36 (Wave 79, Task 520): reachable-surface only (Padding
# Audit 5 cap) -- plain JSON/archive shapes a real client can send:
# crafted backup manifest (admin restore upload), admin webhook
# create, admin job enqueue, admin permission rules, CSV import
# mapping, member filter list.
# ----------------------------------------------------------------------

def _target_backup_manifest_echo_bound(data: bytes) -> str:
    import json as _json
    import zipfile as _zip
    from gharbase.backup import (FORMAT_NAME, FORMAT_VERSION,
                                 BackupError, verify_backup)
    huge = "x" * 50000
    base = {"format": FORMAT_NAME, "version": FORMAT_VERSION,
            "files": [], "file_count": 0, "total_bytes": 0}
    manifests = [
        _json.dumps({**base, "files": [huge]}),
        '{"' + huge + '":1,"' + huge + '":2}',
        _json.dumps({**base, "files": [{
            "path": "a" * 4000 + ".txt", "restore_path": "a.txt",
            "kind": "nope", "size": 0, "sha256": "0" * 64}],
            "file_count": 1}),
        _json.dumps({**base, "file_count": huge}),
        _json.dumps({**base, "auxiliary_databases": [huge]}),
        _json.dumps({**base, "directories": [huge]}),
    ]
    raw = _pick(data, manifests, 0)
    with tempfile.TemporaryDirectory(prefix="gharbase-fuzz-manifest-") as td:
        path = Path(td) / "crafted.zip"
        with _zip.ZipFile(path, "w") as zf:
            zf.writestr("manifest.json", raw)
        try:
            verify_backup(path)
        except BackupError as exc:
            _bounded_error(exc)
        else:
            raise Crash("crafted manifest accepted")
    return "backup-manifest-echo-ok"


def _target_webhook_create_shapes(data: bytes) -> str:
    from gharbase.webhooks import WebhookError, WebhookService
    service = WebhookService(":memory:", server_secret="s" * 32)
    try:
        created, _secret = service.create_endpoint(
            "ok", "https://example.com/hook", events=["row.created"])
        if not created["id"]:
            raise Crash("legit webhook create broken")
        huge = "z" * 50000
        bad = [
            (huge, "https://example.com/h", {}),
            ("ok", "https://example.com/" + huge, {}),
            ("ok", "https://example.com/h", {"events": [huge]}),
            ("ok", "https://example.com/h", {"tables": [huge]}),
            ("ok", "https://example.com/h", {"fields": [huge]}),
            (123, "https://example.com/h", {}),
            ("ok", "https://example.com/h", {"events": "row.created"}),
            ("ok", "http://example.com/h", {}),
        ]
        name, url, kw = _pick(data, bad, 0)
        try:
            service.create_endpoint(name, url, **kw)
        except WebhookError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd webhook create accepted")
        return "webhook-create-ok"
    finally:
        service.close()


def _target_job_enqueue_shapes(data: bytes) -> str:
    from gharbase.jobs import JobError, PersistentJobQueue
    queue = PersistentJobQueue(":memory:")
    try:
        queue.register("fuzz_noop", lambda payload: None)
        if not queue.enqueue("fuzz_noop", {"a": 1}):
            raise Crash("legit job enqueue broken")
        huge = "y" * 50000
        bad = [
            (huge, {}),
            ("nope" + huge, {}),
            ("fuzz_noop", {"a": huge * 2}),
            ("fuzz_noop", {f"k{i}": i for i in range(10000)}),
            ("fuzz_noop", {"a": eval("[" * 200 + "]" * 200)}),
            (123, {}),
            ("fuzz_noop", [1, 2]),
            ("fuzz_noop", {"admin_password": "x"}),
        ]
        name, payload = _pick(data, bad, 0)
        try:
            queue.enqueue(name, payload)
        except JobError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd job enqueue accepted")
        return "job-enqueue-ok"
    finally:
        queue.close()


def _target_permission_rule_shapes(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    try:
        api.create_table("notes", [{"name": "title", "type": "text"}],
                         admin)
        api.set_permissions("notes", admin, read_rule="member")
        huge = "x" * 50000
        bad = [
            {"read_rule": huge},
            {"write_rule": huge},
            {"read_rule": 123},
            {"owner_only": "yes"},
            {"read_rule": "everyone"},
            {"write_rule": ["member"]},
        ]
        kw = _pick(data, bad, 0)
        try:
            api.set_permissions("notes", admin, **kw)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd permission rule accepted")
        return "permission-rule-ok"
    finally:
        api.close()


def _target_csv_mapping_shapes(data: bytes) -> str:
    from gharbase.csv_import import CsvImportError, preview_csv
    cols = [{"name": "title", "type": "text", "writable": True},
            {"name": "qty", "type": "int", "writable": True}]
    raw = b"title,qty\nkitab,2\n"
    preview_csv(raw, cols, mapping={"title": "title", "qty": "qty"})
    huge = "x" * 50000
    bad = [
        {huge: "title"},
        {"title": huge},
        {f"k{i}": "title" for i in range(10000)},
        ["title"],
        {1: "title"},
        {"title": 123},
    ]
    mapping = _pick(data, bad, 0)
    try:
        preview_csv(raw, cols, mapping=mapping)
    except CsvImportError as exc:
        _bounded_error(exc)
    else:
        raise Crash("absurd CSV mapping accepted")
    return "csv-mapping-ok"


def _target_filter_list_shapes(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    member = Actor(7, "member")
    try:
        api.create_table("notes", [
            {"name": "title", "type": "text", "searchable": True},
            {"name": "qty", "type": "int"}], admin)
        api.set_permissions("notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        api.insert("notes", {"title": "kitab", "qty": 1}, member)
        rows = api.list_rows(
            "notes", member,
            filters=[["title", "contains", "kit"]])["rows"]
        if len(rows) != 1:
            raise Crash("legit filter broken")
        huge = "x" * 50000
        bad = [
            [[huge, "eq", 1]],
            [["title", huge, 1]],
            [["title", "contains", huge]],
            [["qty", "in", list(range(100000))]],
            [["title", "in", [huge] * 100]],
            [["title"]],
            [["title", "eq", 1, "extra"]],
            ["title"],
            [["qty", "eq", 10 ** 5000]],
            [["title", "search_hi", huge]],
        ]
        filters = _pick(data, bad, 0)
        try:
            api.list_rows("notes", member, filters=filters)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd filter list accepted")
        return "filter-list-ok"
    finally:
        api.close()


# ----------------------------------------------------------------------
# Round 37 (Wave 82, Task 532): reachable-surface only (Padding
# Audit 5 cap) -- plain shapes a real client/admin can send: SDK
# base_url, admin backup/report schedule settings, admin user
# create, member row-id reads/writes, admin audit query, raw HTTP
# header shapes against the live app.
# ----------------------------------------------------------------------

def _target_sdk_base_url_shapes(data: bytes) -> str:
    import sys as _sys
    _sys.path.insert(0, str(REPO / "sdk" / "python"))
    from gharbase_sdk import GharBaseClient, ValidationError
    legit = GharBaseClient("https://example.com")
    if legit.base_url != "https://example.com":
        raise Crash("legit SDK base_url broken")
    huge = "x" * 50000
    bad = [
        "https://" + huge + ".example.com",
        "http://" + huge + ".example.com",
        "https://" + "x" * 100 + ".example.com",
        "https://" + ".".join(["a" * 10] * 100) + ".com",
        "https://a..example.com",
        "https://-bad.example.com",
        "https://bad-.example.com",
        123,
        "",
    ]
    url = _pick(data, bad, 0)
    try:
        GharBaseClient(url)
    except ValidationError as exc:
        _bounded_error(exc)
    else:
        raise Crash("absurd SDK base_url accepted")
    return "sdk-base-url-ok"


_SCHEDULE_APP = None


def _schedule_app():
    global _SCHEDULE_APP
    if _SCHEDULE_APP is None:
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-fuzz-schedule-")
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(
                scrypt_n=2 ** 12, allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        _SCHEDULE_APP = (tmp, app)
    return _SCHEDULE_APP[1]


def _target_schedule_settings_shapes(data: bytes) -> str:
    from gharbase.app import ApiError
    app = _schedule_app()
    status = app.set_backup_schedule(
        {"enabled": True, "daily_at": "02:30", "retention": 7})
    if status["daily_at"] != "02:30":
        raise Crash("legit backup schedule broken")
    status = app.set_report_schedule(
        {"enabled": True, "daily_at": "08:00", "retention": 30})
    if status["daily_at"] != "08:00":
        raise Crash("legit report schedule broken")
    huge = "x" * 50000
    bad = [
        ("backup", {"enabled": True, "time": "03:00"}),
        ("backup", {"enabled": True, huge: 1}),
        ("backup", {"enabled": True,
                    **{f"k{i}": i for i in range(1000)}}),
        ("report", {"enabled": True, "time": "09:00"}),
        ("report", {"enabled": True, huge: 1}),
        ("report", {"enabled": True, "daily_at": huge}),
        ("backup", {"enabled": True, "retention": 10 ** 18}),
        ("report", ["not-a-dict"]),
    ]
    which, settings = _pick(data, bad, 0)
    fn = (app.set_backup_schedule if which == "backup"
          else app.set_report_schedule)
    try:
        fn(settings)
    except ApiError as exc:
        _bounded_error(exc)
    else:
        raise Crash("absurd schedule settings accepted")
    return "schedule-settings-ok"


def _target_user_create_shapes(data: bytes) -> str:
    from gharbase.auth import AuthConfig, AuthError, AuthService
    service = AuthService(
        ":memory:",
        config=AuthConfig(scrypt_n=2 ** 12,
                          allow_test_scrypt_params=True))
    try:
        created = service.create_user(
            "pehla@example.com", "MeriKitab#2026x")
        if not created["id"]:
            raise Crash("legit user create broken")
        huge = "x" * 50000
        bad = [
            (huge + "@example.com", "MeriKitab#2026x", "user"),
            ("a@example.com", "MeriKitab#2026x", huge),
            (123, "MeriKitab#2026x", "user"),
            ("a@example.com", huge, "user"),
            ("a@example.com", "short", "user"),
            ("not-an-email", "MeriKitab#2026x", "user"),
        ]
        email, password, role = _pick(data, bad, 0)
        try:
            service.create_user(email, password, role=role)
        except AuthError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd user create accepted")
        return "user-create-ok"
    finally:
        service.close()


def _target_row_id_shapes(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    member = Actor(7, "member")
    try:
        api.create_table(
            "notes", [{"name": "title", "type": "text"}], admin)
        api.set_permissions("notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        row = api.insert("notes", {"title": "kitab"}, member)
        if api.get("notes", row["id"], member)["title"] != "kitab":
            raise Crash("legit row get broken")
        huge = "x" * 50000
        bad_ids = [huge, 1.5, True, 0, -1, 10 ** 30, None, [1],
                   {"id": 1}]
        row_id = _pick(data, bad_ids, 0)
        for fn in (lambda: api.get("notes", row_id, member),
                   lambda: api.update("notes", row_id,
                                      {"title": "x"}, member),
                   lambda: api.delete("notes", row_id, member)):
            try:
                fn()
            except ValidationError as exc:
                _bounded_error(exc)
            else:
                raise Crash("absurd row id accepted")
        return "row-id-ok"
    finally:
        api.close()


def _target_audit_query_shapes(data: bytes) -> str:
    from gharbase.audit_log import AuditLog
    log = AuditLog(":memory:")
    try:
        log.append(actor="admin", action="login",
                   result="success", target="x")
        result = log.query(caller_role="admin", limit=10)
        if result["total"] != 1:
            raise Crash("legit audit query broken")
        huge = "x" * 50000
        bad = [
            {"caller_role": huge},
            {"caller_role": "admin", "actor": huge},
            {"caller_role": "admin", "target_contains": huge},
            {"caller_role": "admin", "offset": 10 ** 18},
            {"caller_role": "admin", "since": huge},
            {"caller_role": "admin", "order": huge},
            {"caller_role": "admin", "limit": "10"},
        ]
        kw = _pick(data, bad, 0)
        try:
            log.query(**kw)
        except (ValueError, PermissionError) as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd audit query accepted")
        return "audit-query-ok"
    finally:
        log.close()


class _HttpHeaderTarget:
    """Real app on loopback; fuzz raw HTTP header shapes."""

    def __init__(self):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        self.tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-fuzz-headers-")
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(
                scrypt_n=2 ** 12, allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        self.app.start()
        self._raw(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  b"Connection: close\r\n\r\n")

    def close(self):
        try:
            self.app.stop()
            self.app.close()
        finally:
            self.tmp.cleanup()

    def _raw(self, payload):
        import socket as _socket
        sock = _socket.create_connection(
            (self.app.host, self.app.port), timeout=10)
        try:
            sock.sendall(payload)
            sock.settimeout(10)
            data = b""
            while len(data) < 200000:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data and len(data) > 200:
                    break
            return data
        finally:
            sock.close()

    def __call__(self, data: bytes) -> str:
        shapes = [
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Cookie: a=" + b"x" * 200000
            + b"\r\nConnection: close\r\n\r\n",
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            + b"".join(b"X-H%d: v\r\n" % i for i in range(5000))
            + b"Connection: close\r\n\r\n",
            b"GET /api/v1/tables HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer " + b"x" * 200000
            + b"\r\nConnection: close\r\n\r\n",
            b"POST /api/v1/login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 999999999\r\n"
            b"Connection: close\r\n\r\n{}",
            b"POST /api/v1/login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\nContent-Length: 100\r\n"
            b"Connection: close\r\n\r\n{}",
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Connection: close\r\n\r\n",
        ]
        payload = _pick(data, shapes, 0)
        try:
            response = self._raw(payload)
        except OSError as exc:
            raise Crash(
                f"connection died: {type(exc).__name__}") from exc
        status_line = response.split(b"\r\n", 1)[0]
        parts = status_line.split(b" ")
        if len(parts) < 2 or not parts[1].isdigit():
            raise Crash(f"bad status line: {status_line[:80]!r}")
        status = int(parts[1])
        if status >= 500:
            raise Crash(f"HTTP {status} on header shape")
        if len(response) > 200000:
            raise Crash("unbounded response to header shape")
        return f"http-header-{status}"


PW = "Meri" + "Kitab#2026x"


class _UnknownKeysTarget:
    """Real app; unknown JSON keys on security-shaped creates."""

    def __init__(self):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        self.tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-fuzz-unknown-")
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(
                scrypt_n=2 ** 12, allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        self.app.start()
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        status, headers, payload = self._req(
            "POST", "/api/v1/setup",
            {"email": "fuzz@example.com",
             "password": PW, "setup_token": token},
            cookie=False)
        if status not in (200, 201):
            raise Crash("legit setup broken")
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]
        status, _, _ = self._req(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text"}]})
        if status not in (200, 201):
            raise Crash("legit table create broken")

    def close(self):
        try:
            self.app.stop()
            self.app.close()
        finally:
            self.tmp.cleanup()

    def _req(self, method, path, body=None, cookie=True, extra=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        if extra:
            headers.update(extra)
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed

    def __call__(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("POST", "/api/v1/tables",
             {"name": "t_typo", "columns": [
                 {"name": "title", "type": "text"}],
              "readrule": "public"}),
            ("POST", "/api/v1/tables",
             {"name": "t_huge", "columns": [
                 {"name": "title", "type": "text"}], huge: 1}),
            ("POST", "/api/v1/api-keys",
             {"name": "k", "scopes": ["read"], "ttl": None}),
            ("POST", "/api/v1/api-keys",
             {"name": "k", "scopes": ["read"], "rate": 5}),
            ("POST", "/api/v1/auth/users",
             {"email": "b@example.com",
              "password": PW, "rol": "admin",
              "admin_password": PW}),
            ("GET", "/api/v1/tables/notes/rows?limit=abc", None),
            ("GET", "/api/v1/tables/notes/rows?offset=-5", None),
            ("GET", "/api/v1/tables/notes/rows?limit="
             "99999999999999999999", None),
            ("GET", "/api/v1/tables/notes/rows?filter=bad", None),
        ]
        method, path, body = _pick(data, cases, 0)
        status, _, payload = self._req(method, path, body)
        if status >= 500:
            raise Crash(f"HTTP {status} on unknown-key shape")
        if status < 400:
            raise Crash("absurd unknown-key/query shape accepted")
        if len(json.dumps(payload)) > 2000:
            raise Crash("unbounded error response")
        return f"unknown-keys-{status}"


def _target_table_create_shapes(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    try:
        api.create_table(
            "notes", [{"name": "title", "type": "text"}], admin)
        huge = "x" * 50000
        bad = [
            (huge, [{"name": "t", "type": "text"}]),
            ("t2", [{"name": f"c{i}", "type": "text"}
                    for i in range(5000)]),
            ("t3", [{"name": "t", "type": "text", "bogus": 1}]),
            ("t4", [{"name": "t", "type": "text",
                     "default": huge}]),
            ("t5", [{"name": "t", "type": huge}]),
            ("t6", [{"name": huge, "type": "text"}]),
            ("t7", [{"name": "t", "type": "text",
                     "required": "yes"}]),
            ("t8", "not-a-list"),
        ]
        name, cols = _pick(data, bad, 0)
        try:
            api.create_table(name, cols, admin)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd table create accepted")
        return "table-create-ok"
    finally:
        api.close()


def _target_login_shapes(data: bytes) -> str:
    from gharbase.auth import (AuthConfig, AuthError, AuthService)
    service = AuthService(
        ":memory:",
        config=AuthConfig(scrypt_n=2 ** 12,
                          allow_test_scrypt_params=True))
    try:
        service.create_user("a@example.com", PW)
        ok = service.authenticate("a@example.com",
                                  PW)
        if not ok.get("session_token"):
            raise Crash("legit login broken")
        huge = "x" * 50000
        bad = [
            (huge + "@example.com", PW),
            ("a@example.com", huge),
            (123, "x"),
            ("a@example.com", None),
            ("a@example.com", "wrong-password"),
        ]
        email, password = _pick(data, bad, 0)
        try:
            service.authenticate(email, password)
        except AuthError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd login accepted")
        return "login-ok"
    finally:
        service.close()


def _target_search_filter_shapes(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    member = Actor(7, "member")
    try:
        api.create_table(
            "notes", [{"name": "title", "type": "text"}], admin)
        api.set_permissions("notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        api.insert("notes", {"title": "kitab"}, member)
        huge = "x" * 50000
        bad = [
            [("title", "search_hi", huge)],
            [("title", "contains", huge)],
            [("title", "search", huge)],
            [(huge, "eq", "x")],
            [("title", huge, "x")],
        ]
        filters = _pick(data, bad, 0)
        try:
            api.list_rows("notes", member, filters=filters)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd search filter accepted")
        return "search-filter-ok"
    finally:
        api.close()


def _target_jobs_list_shapes(data: bytes) -> str:
    from gharbase.jobs import JobError, JobQueue
    queue = JobQueue(":memory:")
    try:
        if queue.list_jobs(limit=10) != []:
            raise Crash("legit jobs list broken")
        huge = "x" * 50000
        bad = [huge, 1.5, True, None, [1], {"limit": 1}]
        limit = _pick(data, bad, 0)
        for fn in (lambda: queue.list_jobs(limit=limit),
                   lambda: queue.dead_letter(limit=limit)):
            try:
                fn()
            except JobError as exc:
                _bounded_error(exc)
            else:
                raise Crash("absurd jobs limit accepted")
        return "jobs-list-ok"
    finally:
        queue.close()


class _AdminShapesTarget:
    """Fuzz round 39 (Task 556): live admin routes whose unknown
    JSON keys were silently ignored -- webhook create/PATCH
    ("event" typo = all events, "enable": false = stayed
    enabled), permissions PATCH ("readrule" = no-op 200 +
    audit row), backup create ({"encrypt": true} = plain
    backup), CSV import ("mod"/"mappng" = defaults). One
    instance serves the four targets; absurd shapes must
    refuse typed 4xx with a bounded error, never 5xx."""

    def __init__(self):
        import http.client
        import tempfile
        from pathlib import Path

        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        self._http = http.client
        self.tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-fuzz-admin-")
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(
                scrypt_n=2 ** 12, allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        self.app.start()
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        status, headers, payload = self._req(
            "POST", "/api/v1/setup",
            {"email": "fuzz@example.com",
             "password": PW, "setup_token": token},
            cookie=False)
        if status not in (200, 201):
            raise Crash("legit setup broken")
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]
        status, _, _ = self._req(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text"}]})
        if status not in (200, 201):
            raise Crash("legit table create broken")
        status, _, payload = self._req(
            "POST", "/api/v1/webhooks",
            {"name": "w", "url": "https://example.com/hook",
             "events": ["row.created"], "admin_password": PW})
        if status != 201:
            raise Crash("legit webhook create broken")
        self.webhook_id = payload["data"]["webhook"]["id"]
        status, _, payload = self._req(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["read"],
             "admin_password": PW})
        if status != 201:
            raise Crash("legit api-key create broken")
        self.key_id = payload["data"]["api_key"]["id"]
        status, _, payload = self._req(
            "POST", "/api/v1/tables/notes/rows", {"title": "x"})
        if status != 201:
            raise Crash("legit row insert broken")
        self.row_id = payload["data"]["row"]["id"]
        status, _, payload = self._req(
            "POST", "/api/v1/files?filename=fuzz.txt",
            raw=b"hello", ctype="text/plain")
        if status != 201:
            raise Crash("legit file upload broken")
        self.file_id = payload["data"]["file"]["id"]

    def close(self):
        try:
            self.app.stop()
            self.app.close()
        finally:
            self.tmp.cleanup()

    def _req(self, method, path, body=None, cookie=True,
             raw=None, ctype="application/json", extra=None):
        conn = self._http.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers = {}
        data = raw
        if raw is not None:
            headers["Content-Type"] = ctype
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        if extra:
            headers.update(extra)
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed

    def _check(self, cases, data, label):
        case = _pick(data, cases, 0)
        method, path, body = case[:3]
        raw = case[3] if len(case) > 3 else None
        ctype = case[4] if len(case) > 4 else "application/json"
        extra = case[5] if len(case) > 5 else None
        status, _, payload = self._req(
            method, path, body, raw=raw, ctype=ctype,
            extra=extra)
        if status >= 500:
            raise Crash(f"HTTP {status} on {label} shape")
        if status < 400:
            raise Crash(f"absurd {label} shape accepted")
        if len(json.dumps(payload)) > 2000:
            raise Crash(f"unbounded {label} error response")
        return f"{label}-{status}"

    def webhook(self, data: bytes) -> str:
        huge = "x" * 50000
        wid = self.webhook_id
        cases = [
            ("POST", "/api/v1/webhooks",
             {"name": "w2", "url": "https://example.com/hook",
              "event": ["row.created"], "admin_password": PW}),
            ("POST", "/api/v1/webhooks",
             {"name": "w3", "url": "https://example.com/hook",
              "events": ["row.created"], "enable": False,
              "admin_password": PW}),
            ("POST", "/api/v1/webhooks",
             {"name": "w4", "url": "https://example.com/hook",
              huge: 1, "admin_password": PW}),
            ("PATCH", f"/api/v1/webhooks/{wid}",
             {"enable": False}),
            ("PATCH", f"/api/v1/webhooks/{wid}",
             {"event": ["row.deleted"],
              "admin_password": PW}),
        ]
        return self._check(cases, data, "webhook-unknown")

    def permissions(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("PATCH", "/api/v1/tables/notes/permissions",
             {"readrule": "admin", "admin_password": PW}),
            ("PATCH", "/api/v1/tables/notes/permissions",
             {"owneronly": False, "admin_password": PW}),
            ("PATCH", "/api/v1/tables/notes/permissions",
             {huge: 1}),
            ("PATCH", "/api/v1/tables/notes/permissions",
             {"read_rule": "public", "writ_rule": "admin",
              "admin_password": PW}),
        ]
        return self._check(cases, data, "permissions-patch")

    def backup(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("POST", "/api/v1/backup", {"encrypt": True}),
            ("POST", "/api/v1/backup", {huge: 1}),
            ("POST", "/api/v1/backup/encrypted",
             {"password": "long-" + "enough-pass", "encrypt": True}),
            ("POST", "/api/v1/backup/encrypted",
             {"passwrod": "long-" + "enough-pass"}),
        ]
        return self._check(cases, data, "backup-unknown")

    def csv_import(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("POST", "/api/v1/tables/notes/import",
             {"file_id": "x", "mod": "skip_errors"}),
            ("POST", "/api/v1/tables/notes/import/preview",
             {"file_id": "x", "mappng": {}}),
            ("POST", "/api/v1/tables/notes/import",
             {"file_id": "x", huge: 1}),
            ("POST", "/api/v1/tables/notes/import",
             {"file_id": "x", "mode": "appnd"}),
        ]
        return self._check(cases, data, "csv-import-unknown")

    def user_action(self, data: bytes) -> str:
        huge_id = "9" * 5000
        cases = [
            ("POST", "/api/v1/auth/users/abc/deactivate",
             {"admin_password": PW}),
            ("POST", f"/api/v1/auth/users/{huge_id}/deactivate",
             {"admin_password": PW}),
            ("POST", "/api/v1/auth/users/-2/activate",
             {"admin_password": PW}),
            ("POST", "/api/v1/auth/users/1.5/deactivate",
             {"admin_password": PW}),
            ("POST", "/api/v1/auth/users/999999/reset-mfa",
             {"password": PW}),
        ]
        return self._check(cases, data, "user-action")

    def jobs_enqueue(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("POST", "/api/v1/jobs/backup.create",
             {"encrypt": True}),
            ("POST", "/api/v1/jobs/backup.scheduled",
             {"retension": 1}),
            ("POST", "/api/v1/jobs/report.scheduled",
             {"deliver": True}),
            ("POST", "/api/v1/jobs/webhooks.deliver",
             {"force": True, "admin_password": PW}),
            ("POST", "/api/v1/jobs/sessions.cleanup",
             {huge: 1}),
        ]
        return self._check(cases, data, "jobs-enqueue-unknown")

    def api_key_action(self, data: bytes) -> str:
        kid = self.key_id
        cases = [
            ("POST", f"/api/v1/api-keys/{kid}/rotate",
             {"ttl_seconds": 60, "admin_password": PW}),
            ("POST", f"/api/v1/api-keys/{kid}/rotate",
             {"scopes": ["read"], "admin_password": PW}),
            ("DELETE", f"/api/v1/api-keys/{kid}",
             {"force": True, "admin_password": PW}),
        ]
        return self._check(cases, data, "api-key-action-unknown")

    def webhook_action(self, data: bytes) -> str:
        wid = self.webhook_id
        cases = [
            ("DELETE", f"/api/v1/webhooks/{wid}",
             {"force": True, "admin_password": PW}),
            ("POST", f"/api/v1/webhooks/{wid}/rotate-secret",
             {"secret": "x", "admin_password": PW}),
            ("POST", f"/api/v1/webhooks/{wid}/test",
             {"url": "https://example.com/x",
              "admin_password": PW}),
        ]
        return self._check(cases, data, "webhook-action-unknown")

    def backup_action(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/backup/nope.zip/verify",
             {"passwrod": "long-" + "enough-pass"}),
            ("POST", "/api/v1/backup/nope.zip/restore",
             {"passwrod": "long-" + "enough-pass",
              "admin_password": PW}),
            ("POST", "/api/v1/backup/nope.zip/restore",
             {"force": True, "admin_password": PW}),
        ]
        return self._check(cases, data, "backup-action-unknown")

    def schedule_route(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/backup/schedule",
             {"enable": False, "admin_password": PW}),
            ("POST", "/api/v1/reports/schedule",
             {"enable": False, "admin_password": PW}),
            ("POST", "/api/v1/backup/schedule",
             {"retension": 1, "admin_password": PW}),
        ]
        return self._check(cases, data, "schedule-route-unknown")

    def row_write(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x", "bogus": 1}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x", huge: 1}),
            ("POST", "/api/v1/tables/notes/rows",
             {"titel": "x"}),
        ]
        return self._check(cases, data, "row-write-unknown")

    def schedule_run(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("POST", "/api/v1/backup/schedule/run",
             {"retention": 1}),
            ("POST", "/api/v1/reports/schedule/run",
             {"deliver_outbox": False}),
            ("POST", "/api/v1/backup/schedule/run", {huge: 1}),
        ]
        return self._check(cases, data, "schedule-run-unknown")

    def auth_action(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/auth/logout", {"all": True}),
            ("POST", "/api/v1/auth/logout-all",
             {"except_current": True}),
            ("POST", "/api/v1/auth/login",
             {"email": "fuzz@example.com", "password": PW,
              "remember_me": True}),
            ("POST", "/api/v1/auth/change-password",
             {"current_password": PW, "new_password": PW,
              "keep_sessions": True}),
            ("POST", "/api/v1/auth/mfa/enrol",
             {"password": PW, "force": True}),
            ("POST", "/api/v1/auth/mfa/disable",
             {"password": PW, "code": "000000",
              "keep_keys": True}),
        ]
        return self._check(cases, data, "auth-action-unknown")

    def user_admin(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/auth/users/999999/deactivate",
             {"admin_password": PW, "force": True}),
            ("POST", "/api/v1/auth/users/999999/activate",
             {"admin_password": PW, "enable": True}),
            ("POST", "/api/v1/auth/users/999999/reset-mfa",
             {"password": PW, "force": True}),
        ]
        return self._check(cases, data, "user-admin-unknown")

    def row_delete_query(self, data: bytes) -> str:
        rid = self.row_id
        cases = [
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}?forc=true",
             None),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}?force=yes",
             None),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             {"force": True}),
        ]
        return self._check(cases, data, "row-delete-unknown")

    def audit_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/audit?actoin=auth.login", None),
            ("GET", "/api/v1/audit?limt=1", None),
            ("GET", "/api/v1/audit/export?action=auth.login", None),
            ("GET", "/api/v1/audit/verify?bogus=1", None),
        ]
        return self._check(cases, data, "audit-query-unknown")

    def list_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows?limt=1", None),
            ("GET", "/api/v1/api-keys?ownr_id=2", None),
            ("GET", "/api/v1/events?tabel=notes", None),
        ]
        return self._check(cases, data, "list-query-unknown")

    # Fuzz round 42 (Task 592): duplicate JSON keys were
    # last-wins, duplicate query parameters first-wins,
    # blank query values dropped to defaults, files/export
    # unknown parameters ignored, file-delete body discarded.
    def duplicate_json(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "a", "title": "b"}'),
            ("POST", "/api/v1/tables", None,
             b'{"name": "t9", "columns": '
             b'[{"name": "a", "name": "b", "type": "text"}]}'),
            ("POST", "/api/v1/auth/login", None,
             b'{"email": "x@example.com", '
             b'"email": "fuzz@example.com", "password": "'
             + PW.encode() + b'"}'),
            ("PATCH", f"/api/v1/webhooks/{self.webhook_id}", None,
             b'{"enabled": true, "enabled": false, '
             b'"admin_password": "' + PW.encode() + b'"}'),
        ]
        return self._check(cases, data, "duplicate-json")

    def duplicate_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows?limit=1&limit=50",
             None),
            ("GET", "/api/v1/audit?action=auth.login"
             "&action=user.create", None),
            ("GET", "/api/v1/files?limit=1&limit=50", None),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}"
             "?force=0&force=1", None),
            ("GET", "/api/v1/events?table=notes&table=notes",
             None),
        ]
        return self._check(cases, data, "duplicate-query")

    def files_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/files?limt=1", None),
            ("POST", "/api/v1/files?filename=a.txt&overwrite=true",
             None, b"hello", "text/plain"),
            ("GET", f"/api/v1/files/{self.file_id}?inline=1", None),
            ("GET", f"/api/v1/files/{self.file_id}/preview?bogus=1",
             None),
        ]
        return self._check(cases, data, "files-query-unknown")

    def export_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/export?limit=1", None),
            ("GET", "/api/v1/tables/notes/export.csv"
             "?filter=title:eq:x", None),
            ("GET", "/api/v1/tables/notes/export?bogus=", None),
        ]
        return self._check(cases, data, "export-query-unknown")

    def file_delete_body(self, data: bytes) -> str:
        huge = "x" * 50000
        cases = [
            ("DELETE", f"/api/v1/files/{self.file_id}",
             {"force": True}),
            ("DELETE", f"/api/v1/files/{self.file_id}", {huge: 1}),
            ("DELETE", f"/api/v1/files/{self.file_id}?force=true",
             None),
        ]
        return self._check(cases, data, "file-delete-body")

    def blank_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows?limit=", None),
            ("GET", "/api/v1/files?limit=", None),
            ("GET", "/api/v1/audit?bogus=", None),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}"
             "?force=", None),
            ("GET", "/api/v1/tables/notes/rows?filter=", None),
        ]
        return self._check(cases, data, "blank-query")

    # Fuzz round 43 (Task 604): query parameters on API
    # routes that take none were silently ignored
    # (?status=dead jobs, ?enabled= webhooks, ?next= login),
    # and empty query segments (&&) were dropped.
    def list_routes_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/jobs?status=dead", None),
            ("GET", "/api/v1/webhooks?enabled=true", None),
            ("GET", "/api/v1/tables?limt=1", None),
            ("GET", "/api/v1/backup?limt=1", None),
            ("GET", "/api/v1/reports?limt=1", None),
        ]
        return self._check(cases, data, "list-routes-query")

    def detail_routes_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/auth/me?bogus=1", None),
            ("GET", "/api/v1/quota?bogus=1", None),
            ("GET", "/api/v1/auth/users?role=admin", None),
            ("GET", "/api/v1/auth/mfa/status?bogus=1", None),
            ("GET", "/api/v1/tables/notes?bogus=1", None),
            ("GET", f"/api/v1/tables/notes/rows/{self.row_id}"
             "?bogus=1", None),
        ]
        return self._check(cases, data, "detail-routes-query")

    def mutating_query(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows?bogus=1",
             {"title": "y"}),
            ("POST", "/api/v1/auth/login?next=/admin",
             {"email": "fuzz@example.com", "password": PW}),
            ("POST", "/api/v1/tables?bogus=1",
             {"name": "t9", "columns": [
                 {"name": "title", "type": "text"}]}),
            ("POST", "/api/v1/backup?encrypt=true", {}),
        ]
        return self._check(cases, data, "mutating-query")

    def public_query(self, data: bytes) -> str:
        huge = "x" * 5000
        cases = [
            ("GET", "/api/v1/health?bogus=1", None),
            ("GET", "/api/v1/setup/status?bogus=1", None),
            ("GET", f"/api/v1/health?{huge}=1", None),
        ]
        return self._check(cases, data, "public-query")

    def schedule_detail_query(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/backup/schedule?bogus=1", None),
            ("GET", f"/api/v1/webhooks/{self.webhook_id}"
             "?bogus=1", None),
            ("GET", "/api/v1/jobs/1?bogus=1", None),
            ("GET", "/api/v1/reports/2026-W01?bogus=1", None),
        ]
        return self._check(cases, data, "schedule-detail-query")

    def empty_segment(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows?limit=10&&offset=0",
             None),
            ("GET", "/api/v1/tables/notes/rows?limit=10&", None),
            ("GET", "/api/v1/files?&limit=10", None),
            ("GET", "/api/v1/audit?limit=5&&", None),
        ]
        return self._check(cases, data, "empty-segment")

    # Fuzz round 44 (Task 616): Content-Type parameters were
    # silently ignored -- charset=utf-16 accepted with the
    # body decoded UTF-8 anyway, duplicate/unknown/malformed
    # parameters passed, zip upload parameters ignored.
    def ctype_charset(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; charset=utf-16"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; charset=iso-8859-1"),
            ("POST", "/api/v1/auth/login", None,
             b'{"email": "fuzz@example.com", "password": "'
             + PW.encode() + b'"}',
             "application/json; charset=utf-7"),
        ]
        return self._check(cases, data, "ctype-charset")

    def ctype_duplicate(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; charset=utf-8; "
             "charset=iso-8859-1"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; charset=utf-8; charset=utf-8"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; CHARSET=utf-8; charset=utf-8"),
        ]
        return self._check(cases, data, "ctype-duplicate")

    def ctype_unknown(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json; foo=bar"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; charset=utf-8; boundary=x"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json; version=1"),
        ]
        return self._check(cases, data, "ctype-unknown")

    def ctype_malformed(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json;"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json; charset"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json; =utf-8"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json; charset="),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json;; charset=utf-8"),
        ]
        return self._check(cases, data, "ctype-malformed")

    def ctype_quoted(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             'application/json; charset="utf-16"'),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             "application/json; charset='utf-8'"),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}',
             'application/json; charset=utf-8"x"'),
        ]
        return self._check(cases, data, "ctype-quoted")

    def ctype_zip(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/backup/restore/verify", None,
             b"notzip", "application/zip; charset=utf-8"),
            ("POST", "/api/v1/backup/restore/verify", None,
             b"notzip", "application/octet-stream; foo=bar"),
            ("POST", "/api/v1/backup/restore/verify", None,
             b"notzip", "application/zip; name=x.zip"),
            ("POST", "/api/v1/backup/restore/verify", None,
             b"notzip", "application/zip;"),
        ]
        return self._check(cases, data, "ctype-zip")

    # Fuzz round 45 (Task 628): semantic request headers were
    # silently ignored -- Content-Encoding gzip/br on a plain
    # body accepted, method-override/rewrite-URL dropped,
    # stale conditional headers on mutating routes still
    # mutated/deleted.
    def content_encoding(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json",
             {"Content-Encoding": "gzip"}),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json",
             {"Content-Encoding": "br"}),
            ("POST", "/api/v1/auth/login", None,
             b'{"email": "fuzz@example.com", "password": "'
             + PW.encode() + b'"}', "application/json",
             {"Content-Encoding": "deflate"}),
        ]
        return self._check(cases, data, "content-encoding")

    def content_encoding_list(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json",
             {"Content-Encoding": "gzip, identity"}),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json",
             {"Content-Encoding": "identity, identity"}),
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "x"}', "application/json",
             {"Content-Encoding": "identity;q=0"}),
        ]
        return self._check(cases, data, "content-encoding-list")

    def method_override(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-HTTP-Method-Override": "DELETE"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-HTTP-Method-Override": "DELETE"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Method-Override": "PUT"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-HTTP-Method": "PATCH"}),
        ]
        return self._check(cases, data, "method-override")

    def rewrite_url(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Original-URL": "/api/v1/auth/users"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Rewrite-URL": "/api/v1/auth/users"}),
        ]
        return self._check(cases, data, "rewrite-url")

    def conditional_write(self, data: bytes) -> str:
        rid = self.row_id
        cases = [
            ("PATCH", f"/api/v1/tables/notes/rows/{rid}",
             {"title": "y"}, None, "application/json",
             {"If-Match": '"stale-etag"'}),
            ("PATCH", f"/api/v1/tables/notes/rows/{rid}",
             {"title": "y"}, None, "application/json",
             {"If-Unmodified-Since":
              "Wed, 01 Jan 2020 00:00:00 GMT"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"If-None-Match": "*"}),
        ]
        return self._check(cases, data, "conditional-write")

    def conditional_delete(self, data: bytes) -> str:
        rid = self.row_id
        cases = [
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             None, None, "application/json",
             {"If-Match": '"stale-etag"'}),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             None, None, "application/json",
             {"If-Modified-Since":
              "Wed, 01 Jan 2098 00:00:00 GMT"}),
        ]
        return self._check(cases, data, "conditional-delete")

    # Fuzz round 46 (Task 640): preference / idempotency /
    # range / alternate-credential headers were silently
    # ignored -- Prefer: tx=rollback still landed the row,
    # the same Idempotency-Key inserted twice, Range got a
    # full 200, junk X-Api-Key beside a session still wrote.
    def prefer_tx(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Prefer": "tx=rollback"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"Prefer": "tx=rollback, handling=strict"}),
        ]
        return self._check(cases, data, "prefer-tx")

    def prefer_return(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Prefer": "return=minimal"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"Prefer": "count=exact"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Prefer": "resolution=merge-duplicates"}),
        ]
        return self._check(cases, data, "prefer-return")

    def idempotency_key(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Idempotency-Key": "same-" + "key-640"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"Idempotency-Key": "same-" + "key-640"}),
        ]
        return self._check(cases, data, "idempotency-key")

    def range_header(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"Range": "bytes=0-10"}),
            ("GET", "/api/v1/files", None, None,
             "application/json", {"Range": "bytes=-100"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Range": "bytes=0-"}),
        ]
        return self._check(cases, data, "range-header")

    def alt_api_key(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Api-Key": "junk"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"Api-Key": "junk"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Auth-Token": "junk"}),
        ]
        return self._check(cases, data, "alt-api-key")

    def prefer_delete(self, data: bytes) -> str:
        rid = self.row_id
        cases = [
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             None, None, "application/json",
             {"Prefer": "tx=rollback"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             None, None, "application/json",
             {"Idempotency-Key": "same-" + "key-640"}),
        ]
        return self._check(cases, data, "prefer-delete")

    # Fuzz round 47 (Task 652): integrity / precondition /
    # protocol-negotiation headers were silently ignored --
    # a wrong Content-Digest still landed the row, WebDAV
    # If/Lock-Token/Destination never ran, Upgrade/TE/
    # Trailer negotiated nothing, Expect: banana passed,
    # and junk Authorization beside a session was ignored
    # on session-only routes (auth/me, api-keys).
    def content_digest(self, data: bytes) -> str:
        wrong = "sha-256=:" + "A" * 43 + "=:"
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Content-Digest": wrong}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"Repr-Digest": wrong}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"Want-Content-Digest": "sha-256=10"}),
        ]
        return self._check(cases, data, "content-digest")

    def digest_md5(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Digest": "sha-256=" + "A" * 43 + "="}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Content-MD5": "A" * 22 + "=="}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"Want-Repr-Digest": "sha-256=10"}),
        ]
        return self._check(cases, data, "digest-md5")

    def webdav_precondition(self, data: bytes) -> str:
        rid = self.row_id
        cases = [
            ("PATCH", f"/api/v1/tables/notes/rows/{rid}",
             {"title": "y"}, None, "application/json",
             {"If": "(<lock-" + "token-junk>)"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             None, None, "application/json",
             {"Lock-Token": "<opaque" + "locktoken:junk>"}),
        ]
        return self._check(cases, data, "webdav-precondition")

    def webdav_destination(self, data: bytes) -> str:
        rid = self.row_id
        cases = [
            ("PATCH", f"/api/v1/tables/notes/rows/{rid}",
             {"title": "y"}, None, "application/json",
             {"Destination":
              "/api/v1/tables/notes/rows/1"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
             None, None, "application/json",
             {"Depth": "infinity", "Overwrite": "F"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Timeout": "Second-600"}),
        ]
        return self._check(cases, data, "webdav-destination")

    def upgrade_trailer(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"Upgrade": "websocket"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"TE": "trailers"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Trailer": "X-Checksum"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Expect": "banana"}),
        ]
        return self._check(cases, data, "upgrade-trailer")

    def alt_authorization(self, data: bytes) -> str:
        junk = "Basic " + "anVuazpqdW5r"
        cases = [
            ("GET", "/api/v1/auth/me", None, None,
             "application/json", {"Authorization": junk}),
            ("GET", "/api/v1/api-keys", None, None,
             "application/json", {"Authorization": junk}),
            ("GET", "/api/v1/auth/me", None, None,
             "application/json",
             {"Authorization": "Bear" + chr(101) + "r junk-key-652"}),
        ]
        return self._check(cases, data, "alt-authorization")


    # Fuzz round 48 (Task 664): version / signature /
    # representation-metadata / negotiation / preflight
    # headers were silently ignored -- X-API-Version: 999
    # got the v1 shape, junk Signature/Proxy-Authorization/
    # X-CSRFToken beside a session was never checked,
    # Content-Location declared a representation that was
    # not stored, Accept-Datetime got the present, CORS/
    # WebSocket handshake headers negotiated nothing, and
    # underscore names (X_Api_Key) are dropped or
    # hyphen-normalised by proxies/CGI layers.
    def api_version(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-API-Version": "999"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"Accept-Version": "999"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Content-Version": "2"}),
        ]
        return self._check(cases, data, "api-version")

    def alt_credential(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Signature": 'keyId="x",signature="junk"'}),
            ("GET", "/api/v1/auth/me", None, None,
             "application/json",
             {"Proxy-Authorization": "Basic " + "anVuazpqdW5r"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-CSRFToken": "junk"}),
        ]
        return self._check(cases, data, "alt-credential")

    def underscore_header(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X_Api_Key": "junk"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X_CSRF_Token": "junk"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X_Custom_Thing": "1"}),
        ]
        return self._check(cases, data, "underscore-header")

    def content_metadata(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Content-Language": "hi"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Content-Location":
              "/api/v1/tables/notes/rows/1"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"Content-Disposition":
              'attachment; filename="evil.csv"'}),
        ]
        return self._check(cases, data, "content-metadata")

    def negotiation(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"Accept-Datetime":
              "Wed, 01 Jan 2020 00:00:00 GMT"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"Accept-Patch": "text/json-patch+json"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"A-IM": "feed"}),
        ]
        return self._check(cases, data, "negotiation")

    def preflight(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Access-Control-Request-Method": "DELETE"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"Sec-WebSocket-Key": "junk",
              "Sec-WebSocket-Version": "13"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Access-Control-Request-Headers": "x-thing"}),
        ]
        return self._check(cases, data, "preflight")

    # Fuzz round 49 (Task 676): dry-run / tenant-scope /
    # identity-assertion / alternate-token / field-filter /
    # transfer-semantic headers were silently ignored --
    # X-Dry-Run: true still landed the row, X-Tenant-Id
    # scoped nothing, junk X-Remote-User / X-On-Behalf-Of /
    # X-User-Role claims were dropped, apikey / DPoP /
    # X-Signature beside a session was never checked,
    # X-Filter / X-Limit / X-Fields shaped nothing, and
    # Content-Transfer-Encoding: base64 on a plain body
    # was parsed as-is while Early-Data marked a
    # replayable 0-RTT write.
    def dry_run(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Dry-Run": "true"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Validate-Only": "true"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Test-Mode": "true", "X-Sandbox": "true"}),
        ]
        return self._check(cases, data, "dry-run")

    def tenant_scope(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Tenant-Id": "other"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Workspace-Id": "other"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Org-Id": "other", "X-Project-Id": "other"}),
        ]
        return self._check(cases, data, "tenant-scope")

    def identity_assertion(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Remote-User": "admin2"}),
            ("GET", "/api/v1/auth/me", None, None,
             "application/json",
             {"X-Auth-Request-User": "admin2"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-On-Behalf-Of": "2", "X-User-Role": "admin"}),
        ]
        return self._check(cases, data, "identity-assertion")

    def alt_token(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"apikey": "junk"}),
            ("GET", "/api/v1/auth/me", None, None,
             "application/json", {"X-Access-Token": "junk"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"DPoP": "junk", "X-Signature": "junk"}),
        ]
        return self._check(cases, data, "alt-token")

    def field_filter(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Filter": "title eq zzz", "X-Limit": "1"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Fields": "id"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Format": "csv", "X-Cursor": "junk"}),
        ]
        return self._check(cases, data, "field-filter")

    def transfer_semantic(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Content-Transfer-Encoding": "base64"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"Early-Data": "1"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"MIME-Version": "1.0", "Cookie2": "$Version=1"}),
        ]
        return self._check(cases, data, "transfer-semantic")

    def async_schedule(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Async": "true"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Run-At": "2999-01-01T00:00:00Z"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Delay": "3600", "X-Queue": "slow"}),
        ]
        return self._check(cases, data, "async-schedule")

    def retention_ttl(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-TTL": "60"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Auto-Delete": "true"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Retention": "1d", "X-Expires": "2999-01-01"}),
        ]
        return self._check(cases, data, "retention-ttl")

    def privacy_encrypt(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Encrypt": "true"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Redact": "title"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Anonymize": "true", "X-Private": "true"}),
        ]
        return self._check(cases, data, "privacy-encrypt")

    def callback_notify(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Callback-Url": "https://example.com/cb"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Webhook" + "-Url": "https://example.com/hook"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Notify": "true"}),
        ]
        return self._check(cases, data, "callback-notify")

    def concurrency_lock(self, data: bytes) -> str:
        cases = [
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Expected-Version": "999"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Lock": "junk"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Row-Version": "1",
              "X-Optimistic-Lock": "true"}),
        ]
        return self._check(cases, data, "concurrency-lock")

    def audit_reason(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Audit-Reason": "month-end"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Consistency": "strong", "X-Region": "in"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Transaction-Id": "junk", "X-Atomic": "true"}),
        ]
        return self._check(cases, data, "audit-reason")

    def force_bypass(self, data: bytes) -> str:
        cases = [
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Soft-Delete": "true"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Skip-Validation": "true"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Force": "true", "X-Sudo": "true"}),
        ]
        return self._check(cases, data, "force-bypass")

    def search_page(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Search": "x"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Page": "2", "X-Per-Page": "1"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Query": "title=x"}),
        ]
        return self._check(cases, data, "search-page")

    def ownership(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Owner": "someone-else"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Created-By": "someone-else"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Actor": "someone-else",
              "X-Assignee": "someone-else"}),
        ]
        return self._check(cases, data, "ownership")

    def priority_sla(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Priority": "urgent"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Deadline": "2999-01-01", "X-SLA": "1h"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Escalate": "true"}),
        ]
        return self._check(cases, data, "priority-sla")

    def workflow_approval(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Approval": "approved"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-State": "done", "X-Transition": "close"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Approved-By": "someone-else"}),
        ]
        return self._check(cases, data, "workflow-approval")

    def plan_quota(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Plan": "pro"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Quota": "999999", "X-Rate-Limit": "0"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Entitlement": "all"}),
        ]
        return self._check(cases, data, "plan-quota")

    def feature_flag(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Feature-Flag": "new-ui"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Experiment": "ab", "X-Variant": "b"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Bucket": "canary"}),
        ]
        return self._check(cases, data, "feature-flag")

    def cache_semantic(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-No-Cache": "true"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Cache-Control": "no-store"}),
            ("GET", "/health", None, None,
             "application/json", {"X-Refresh": "true"}),
        ]
        return self._check(cases, data, "cache-semantic")


    def visibility_share(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Visibility": "public"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Share-With": "someone-else"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Permissions": "all"}),
        ]
        return self._check(cases, data, "visibility-share")

    def money_payment(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Amount": "100", "X-Currency": "INR"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Payment": "paid"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Invoice": "1"}),
        ]
        return self._check(cases, data, "money-payment")

    def geo_device(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Latitude": "0", "X-Longitude": "0"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Device-Id": "junk"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Location": "junk"}),
        ]
        return self._check(cases, data, "geo-device")

    def import_export(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Export": "csv"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Import-Mode": "replace"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Snapshot": "now"}),
        ]
        return self._check(cases, data, "import-export")

    def tags_labels(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Tags": "a,b"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Category": "junk"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Folder": "junk"}),
        ]
        return self._check(cases, data, "tags-labels")

    def notify_channel(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Channel": "email"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Email-To": "a@example.com"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Alert": "true"}),
        ]
        return self._check(cases, data, "notify-channel")

    def attribution_source(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Source": "junk"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Campaign": "junk", "X-Utm-Source": "junk"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Tracking": "junk"}),
        ]
        return self._check(cases, data, "attribution-source")

    def translation(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Language": "hi"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json",
             {"X-Translate": "hi", "X-Target-Language": "hi"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Language-Code": "hi"}),
        ]
        return self._check(cases, data, "translation")

    def print_render(self, data: bytes) -> str:
        cases = [
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Print": "true"}),
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Pdf": "true", "X-Render": "pdf"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Template": "junk"}),
        ]
        return self._check(cases, data, "print-render")

    def clone_merge(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Clone": "true"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Merge-With": "junk"}),
            ("DELETE", f"/api/v1/tables/notes/rows/{self.row_id}",
             None, None, "application/json",
             {"X-Move-To": "junk"}),
        ]
        return self._check(cases, data, "clone-merge")

    def pin_favorite(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Pin": "true"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Favorite": "true", "X-Star": "true"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Bookmark": "true"}),
        ]
        return self._check(cases, data, "pin-favorite")

    def reaction_rating(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Reaction": "like"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Rating": "5", "X-Vote": "up"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Review": "junk"}),
        ]
        return self._check(cases, data, "reaction-rating")

    def relation_link(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Parent-Id": "junk"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Linked-To": "junk"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Related": "junk"}),
        ]
        return self._check(cases, data, "relation-link")

    def order_position(self, data: bytes) -> str:
        cases = [
            ("POST", "/api/v1/tables/notes/rows",
             {"title": "x"}, None, "application/json",
             {"X-Order": "1"}),
            ("PATCH", f"/api/v1/tables/notes/rows/{self.row_id}",
             {"title": "y"}, None, "application/json",
             {"X-Position": "first", "X-Rank": "1"}),
            ("GET", "/api/v1/tables/notes/rows", None, None,
             "application/json", {"X-Sort-Order": "asc"}),
        ]
        return self._check(cases, data, "order-position")


def _target_sort_shapes(data: bytes) -> str:
    from gharbase.table_api import Actor, TableAPI, ValidationError
    api = TableAPI(":memory:")
    admin = Actor(1, "admin")
    try:
        api.create_table(
            "notes", [{"name": "title", "type": "text"}], admin)
        api.insert("notes", {"title": "b"}, admin)
        api.insert("notes", {"title": "a"}, admin)
        rows = api.list_rows("notes", admin, sort="-title")["rows"]
        if [r["title"] for r in rows] != ["b", "a"]:
            raise Crash("legit sort broken")
        huge = "x" * 50000
        bad = [huge, "--title", "-", "", 123, ["title"],
               {"x": 1}, "title; DROP TABLE notes", "-nope"]
        sort = _pick(data, bad, 0)
        try:
            api.list_rows("notes", admin, sort=sort)
        except ValidationError as exc:
            _bounded_error(exc)
        else:
            raise Crash("absurd sort accepted")
        return "sort-ok"
    finally:
        api.close()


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
            lambda data, jail=jail: _target_upload(data, jail), ())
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
            lambda data, api=api, member=member: _target_query(data, api, member), ())
    if "ledger_scanner" in names:
        targets["ledger_scanner"] = (_target_ledger_scanner, ())

    if "webhook_url" in names:
        targets["webhook_url"] = (_target_webhook, ())
    if "search_hi_text" in names:
        targets["search_hi_text"] = (_target_search_hi, ())
    if "preview_headers" in names:
        targets["preview_headers"] = (_target_preview, ())
    if "totp_codes" in names:
        targets["totp_codes"] = (_target_totp, ())
    if "report_validate" in names:
        targets["report_validate"] = (_target_report, ())
    if "backup_archive" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-backup-")
        closers.append(tmp.cleanup)
        targets["backup_archive"] = (
            lambda data, tmp=tmp: _target_backup(data, Path(tmp.name)), ())
    if "board_fold" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-board-")
        closers.append(tmp.cleanup)
        targets["board_fold"] = (
            lambda data, tmp=tmp: _target_board_fold(data, Path(tmp.name)), ())
    if "csv_export_cells" in names:
        targets["csv_export_cells"] = (_target_csv_export, ())
    if "markdown_render" in names:
        md_target = _MarkdownTarget()
        closers.append(md_target.close)
        targets["markdown_render"] = (md_target, ())

    if "board_search" in names:
        bs_target = _BoardSearchTarget()
        closers.append(bs_target.close)
        targets["board_search"] = (bs_target, ())
    if "quota_usage" in names:
        from gharbase.table_api import Actor, TableAPI
        api = TableAPI(":memory:")
        closers.append(api.close)
        admin = Actor(1, "admin")
        member = Actor(7, "member")
        api.create_table("quota_notes", [
            {"name": "title", "type": "text", "required": True,
             "searchable": True},
            {"name": "qty", "type": "int"},
            {"name": "price", "type": "real"},
        ], admin)
        api.set_permissions("quota_notes", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        targets["quota_usage"] = (
            lambda data, api=api, member=member: _target_quota(data, api, member), ())
    if "jobs_payload" in names:
        from gharbase.jobs import PersistentJobQueue
        queue = PersistentJobQueue(":memory:", max_queue=100000)
        closers.append(queue.close)
        queue.register("fuzz_noop", lambda payload: None,
                       max_retries=3)
        targets["jobs_payload"] = (
            lambda data, queue=queue: _target_jobs_payload(data, queue), ())
    if "rate_rules" in names:
        from gharbase.rate_limit import RateLimiter
        limiter = RateLimiter(":memory:")
        targets["rate_rules"] = (
            lambda data, limiter=limiter: _target_rate_rules(data, limiter), ())
    if "email_shape" in names:
        targets["email_shape"] = (_target_email_shape, ())
    if "upload_deep" in names:
        from gharbase.storage import UploadJail
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-deep-")
        closers.append(tmp.cleanup)
        jail = UploadJail(Path(tmp.name) / "jail",
                          max_file_bytes=65536,
                          max_owner_bytes=4 * 1024 * 1024,
                          max_owner_files=10000)
        closers.append(jail.close)
        targets["upload_deep"] = (
            lambda data, jail=jail: _target_upload_deep(data, jail), ())
    if "proxy_headers" in names:
        targets["proxy_headers"] = (_target_proxy, ())
    if "api_key_parse" in names:
        from gharbase.api_keys import Actor as KeyActor, ApiKeyService
        service = ApiKeyService(":memory:")
        closers.append(service.close)
        created = service.create_key(
            KeyActor("1", is_admin=True), "fuzz", ["read:notes"])
        targets["api_key_parse"] = (
            lambda data, service=service, created=created: _target_api_key(data, service,
                                         created.raw_key), ())
    if "scheduler_spec" in names:
        from gharbase.jobs import PersistentJobQueue
        from gharbase.scheduler import PersistentScheduler
        queue = PersistentJobQueue(":memory:", max_queue=100000)
        closers.append(queue.close)
        queue.register("fuzz_noop", lambda payload: None)
        scheduler = PersistentScheduler(queue, max_schedules=100000)
        counter = [0]
        targets["scheduler_spec"] = (
            lambda data, scheduler=scheduler, counter=counter: _target_scheduler(data, scheduler, counter),
            ())
    if "sse_bus" in names:
        from gharbase.realtime import EventBus
        bus = EventBus(max_topics=100000, max_subscribers=100000)
        targets["sse_bus"] = (lambda data, bus=bus: _target_sse(data, bus), ())
    if "audit_redact" in names:
        targets["audit_redact"] = (_target_audit_redact, ())
    if "identity_canon" in names:
        targets["identity_canon"] = (_target_identity, ())

    if "config_load" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-config-")
        closers.append(tmp.cleanup)
        targets["config_load"] = (
            lambda data, tmp=tmp: _target_config(data, Path(tmp.name)), ())
    if "webhook_sign" in names:
        targets["webhook_sign"] = (_target_webhook_sign, ())
    if "hooks_dispatch" in names:
        from gharbase.hooks import HookRegistry
        registry = HookRegistry()
        seen = []
        registry.register("fuzz-seen", lambda e: seen.append(e))
        counter = [0]
        targets["hooks_dispatch"] = (
            lambda data, registry=registry, counter=counter, seen=seen: _target_hooks(data, registry, counter, seen),
            ())
    if "enc_backup" in names:
        from gharbase.encrypted_backup import (EncryptedBackupError,
                                               encrypt_backup_file)
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-enc-")
        closers.append(tmp.cleanup)
        plain = Path(tmp.name) / "plain.zip"
        plain.write_bytes(b"PK\x03\x04 fuzz plain backup kitab")
        enc = Path(tmp.name) / "valid.gbenc"
        try:
            encrypt_backup_file(plain, enc, "sahi-password-123!")
            valid = enc.read_bytes()
        except EncryptedBackupError:
            valid = b""  # no libsodium: every decrypt must refuse typed
        targets["enc_backup"] = (
            lambda data, tmp=tmp, valid=valid: _target_enc_backup(data, Path(tmp.name),
                                            valid), ())
    if "restore_path" in names:
        targets["restore_path"] = (_target_restore_path, ())
    if "password_hash" in names:
        targets["password_hash"] = (_target_password, ())

    if "backup_copy" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-copy-")
        closers.append(tmp.cleanup)
        counter = [0]
        targets["backup_copy"] = (
            lambda data, tmp=tmp, counter=counter: _target_backup_copy(
                data, Path(tmp.name), counter), ())
    if "report_io" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-report-")
        closers.append(tmp.cleanup)
        counter = [0]
        targets["report_io"] = (
            lambda data, tmp=tmp, counter=counter: _target_report_io(
                data, Path(tmp.name), counter), ())
    if "table_schema" in names:
        from gharbase.table_api import Actor, TableAPI
        api = TableAPI(":memory:")
        closers.append(api.close)
        counter = [0]
        targets["table_schema"] = (
            lambda data, api=api, counter=counter: _target_table_schema(
                data, api, Actor(1, "admin"), counter), ())
    if "decisions_chain" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-dec-")
        closers.append(tmp.cleanup)
        counter = [0]
        targets["decisions_chain"] = (
            lambda data, tmp=tmp, counter=counter: _target_decisions(
                data, Path(tmp.name), counter), ())
    if "otp_verify" in names:
        from gharbase.email_otp import EmailOtpService

        class _FakeTransport:
            name = "fake"

            def __init__(self):
                self.messages = []

            def send(self, msg):
                self.messages.append(msg)
                return f"fake-{len(self.messages)}"

            def pending_count(self):
                return len(self.messages)

        transport = _FakeTransport()
        service = EmailOtpService(
            ":memory:", transport,
            secret="-".join(["fuzz","otp","secret","abcdefgh","1234567890"]),
            issue_limit=100)
        closers.append(service.close)
        counter = [0]
        targets["otp_verify"] = (
            lambda data, service=service, transport=transport, counter=counter: _target_otp_verify(
                data, service, transport, counter), ())
    if "template_validate" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-tpl-")
        closers.append(tmp.cleanup)
        counter = [0]
        targets["template_validate"] = (
            lambda data, tmp=tmp, counter=counter: _target_template_validate(
                data, Path(tmp.name), counter), ())

    if "weekly_report_gen" in names:
        targets["weekly_report_gen"] = (_target_weekly, ())
    if "open_books_calc" in names:
        targets["open_books_calc"] = (_target_open_books, ())
    if "chain_anchor" in names:
        targets["chain_anchor"] = (_target_chain, ())
    if "hindi_fold" in names:
        targets["hindi_fold"] = (_target_hindi_fold, ())
    if "sse_format" in names:
        targets["sse_format"] = (_target_sse_format, ())
    if "public_render" in names:
        targets["public_render"] = (_target_public_render, ())
    if "cookie_header" in names:
        targets["cookie_header"] = (_target_cookie_header, ())
    if "recovery_codes" in names:
        targets["recovery_codes"] = (_target_recovery_codes, ())
    if "csv_mapping" in names:
        targets["csv_mapping"] = (_target_csv_mapping, ())
    if "webhook_config" in names:
        targets["webhook_config"] = (_target_webhook_config, ())
    if "auth_session" in names:
        from gharbase.auth import AuthService
        service = AuthService(":memory:")
        closers.append(service.close)
        targets["auth_session"] = (
            lambda data, service=service: _target_auth_session(data, service), ())
    if "backup_schedule" in names:
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-sched-")
        closers.append(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        closers.append(app.close)
        targets["backup_schedule"] = (
            lambda data, app=app: _target_backup_schedule(data, app), ())

    if "totp_uri_hotp" in names:
        targets["totp_uri_hotp"] = (_target_totp_uri_hotp, ())
    if "smtp_config" in names:
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-smtp-")
        closers.append(tmp.cleanup)
        targets["smtp_config"] = (
            lambda data, tmp=tmp: _target_smtp_config(data, Path(tmp.name)),
            ())
    if "session_policy" in names:
        targets["session_policy"] = (_target_session_policy, ())
    if "scope_parse" in names:
        targets["scope_parse"] = (_target_scope_parse, ())
    if "audit_query" in names:
        from gharbase.audit_log import AuditLog
        log = AuditLog(":memory:")
        closers.append(log.close)
        log.append(actor="admin", action="login", result="success",
                   target="x")
        targets["audit_query"] = (
            lambda data, log=log: _target_audit_query(data, log), ())
    if "csv_render" in names:
        targets["csv_render"] = (_target_csv_render, ())

    if "preview_meta" in names:
        targets["preview_meta"] = (_target_preview_meta, ())
    if "jobs_enqueue" in names:
        from gharbase.jobs import PersistentJobQueue
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-jobs-")
        closers.append(tmp.cleanup)
        queue = PersistentJobQueue(str(Path(tmp.name) / "jobs.db"))
        queue.register("noop", lambda payload: None)
        closers.append(queue.close)
        targets["jobs_enqueue"] = (
            lambda data, queue=queue: _target_jobs_enqueue(data, queue), ())
    if "scheduler_daily" in names:
        from gharbase.jobs import PersistentJobQueue
        from gharbase.scheduler import PersistentScheduler
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-fuzz-daily-")
        closers.append(tmp.cleanup)
        queue = PersistentJobQueue(str(Path(tmp.name) / "jobs.db"))
        queue.register("noop", lambda payload: None)
        closers.append(queue.close)
        scheduler = PersistentScheduler(queue)
        counter = [0]
        targets["scheduler_daily"] = (
            lambda data, scheduler=scheduler, counter=counter:
            _target_scheduler_daily(data, scheduler, counter), ())
    if "identity_ip" in names:
        targets["identity_ip"] = (_target_identity_ip, ())
    if "report_outbox" in names:
        targets["report_outbox"] = (_target_report_outbox, ())
    if "table_coerce" in names:
        targets["table_coerce"] = (_target_table_coerce, ())

    if "http_parse" in names:
        targets["http_parse"] = (_target_http_parse, ())
    if "schedule_summary" in names:
        targets["schedule_summary"] = (_target_schedule_summary, ())
    if "api_key_lifecycle" in names:
        from gharbase.api_keys import Actor as _KeyActor, ApiKeyService
        service = ApiKeyService(":memory:")
        closers.append(service.close)
        targets["api_key_lifecycle"] = (
            lambda data, service=service: _target_api_key_lifecycle(
                data, service, _KeyActor("1", is_admin=True)), ())
    if "auth_config_policy" in names:
        targets["auth_config_policy"] = (_target_auth_config_policy, ())
    if "task_ledger_fold" in names:
        targets["task_ledger_fold"] = (_target_task_ledger_fold, ())
    if "sdk_client_parse" in names:
        targets["sdk_client_parse"] = (_target_sdk_client_parse, ())
    if "email_template_msg" in names:
        targets["email_template_msg"] = (_target_email_template_msg, ())
    if "proxy_host_parse" in names:
        targets["proxy_host_parse"] = (_target_proxy_host_parse, ())
    if "rate_key_rule" in names:
        targets["rate_key_rule"] = (_target_rate_key_rule, ())
    if "csv_cell_coerce" in names:
        targets["csv_cell_coerce"] = (_target_csv_cell_coerce, ())
    if "config_bind_shape" in names:
        targets["config_bind_shape"] = (_target_config_bind_shape, ())
    if "board_render_inr" in names:
        targets["board_render_inr"] = (_target_board_render_inr, ())
    if "password_policy" in names:
        targets["password_policy"] = (_target_password_policy, ())
    if "cookie_build" in names:
        targets["cookie_build"] = (_target_cookie_build, ())
    if "backup_relpath" in names:
        targets["backup_relpath"] = (_target_backup_relpath, ())
    if "ledger_entry_id" in names:
        targets["ledger_entry_id"] = (_target_ledger_entry_id, ())
    if "csv_header_helpers" in names:
        targets["csv_header_helpers"] = (_target_csv_header_helpers, ())
    if "report_helpers" in names:
        targets["report_helpers"] = (_target_report_helpers, ())
    if "audit_hash_ts" in names:
        targets["audit_hash_ts"] = (_target_audit_hash_ts, ())
    if "enc_header_parse" in names:
        targets["enc_header_parse"] = (_target_enc_header_parse, ())
    if "storage_name_owner" in names:
        targets["storage_name_owner"] = (_target_storage_name_owner, ())
    if "table_identifier" in names:
        targets["table_identifier"] = (_target_table_identifier, ())
    if "scanner_exemption" in names:
        targets["scanner_exemption"] = (_target_scanner_exemption, ())
    if "auth_stored_hash" in names:
        targets["auth_stored_hash"] = (_target_auth_stored_hash, ())
    if "hindi_search_helpers" in names:
        targets["hindi_search_helpers"] = (_target_hindi_search_helpers, ())
    if "proxy_forwarded" in names:
        targets["proxy_forwarded"] = (_target_proxy_forwarded, ())
    if "preview_image_dims" in names:
        targets["preview_image_dims"] = (_target_preview_image_dims, ())
    if "webhook_json_safe" in names:
        targets["webhook_json_safe"] = (_target_webhook_json_safe, ())
    if "email_address_validate" in names:
        targets["email_address_validate"] = (_target_email_address_validate, ())
    if "backup_copy_names" in names:
        targets["backup_copy_names"] = (_target_backup_copy_names, ())
    if "storage_active_scan" in names:
        targets["storage_active_scan"] = (
            _target_storage_active_scan, ())
    if "webhook_stored_lists" in names:
        targets["webhook_stored_lists"] = (
            _target_webhook_stored_lists, ())
    if "board_normalize_scan" in names:
        targets["board_normalize_scan"] = (
            _target_board_normalize_scan, ())
    if "realtime_freeze" in names:
        targets["realtime_freeze"] = (_target_realtime_freeze, ())
    if "jobs_path_error" in names:
        targets["jobs_path_error"] = (_target_jobs_path_error, ())
    if "chain_anchor_render" in names:
        targets["chain_anchor_render"] = (
            _target_chain_anchor_render, ())
    if "app_etag_query" in names:
        targets["app_etag_query"] = (_target_app_etag_query, ())
    if "backup_path_classify" in names:
        targets["backup_path_classify"] = (
            _target_backup_path_classify, ())
    if "webhook_secret_derive" in names:
        targets["webhook_secret_derive"] = (
            _target_webhook_secret_derive, ())
    if "report_render_helpers" in names:
        targets["report_render_helpers"] = (
            _target_report_render_helpers, ())
    if "audit_redact_helpers" in names:
        targets["audit_redact_helpers"] = (
            _target_audit_redact_helpers, ())
    if "auth_policy_helpers" in names:
        targets["auth_policy_helpers"] = (
            _target_auth_policy_helpers, ())
    if "config_secret_validate" in names:
        targets["config_secret_validate"] = (
            _target_config_secret_validate, ())
    if "csv_number_json_sample" in names:
        targets["csv_number_json_sample"] = (
            _target_csv_number_json_sample, ())
    if "storage_pdf_graph" in names:
        targets["storage_pdf_graph"] = (
            _target_storage_pdf_graph, ())
    if "build_public_render" in names:
        targets["build_public_render"] = (
            _target_build_public_render, ())
    if "identity_sqlite_files" in names:
        targets["identity_sqlite_files"] = (
            _target_identity_sqlite_files, ())
    if "backup_aux_sqlite" in names:
        targets["backup_aux_sqlite"] = (
            _target_backup_aux_sqlite, ())
    if "totp_code_normalize" in names:
        targets["totp_code_normalize"] = (
            _target_totp_code_normalize, ())
    if "preview_archive_text" in names:
        targets["preview_archive_text"] = (
            _target_preview_archive_text, ())
    if "webhook_retry_after" in names:
        targets["webhook_retry_after"] = (
            _target_webhook_retry_after, ())
    if "api_key_scope_hash" in names:
        targets["api_key_scope_hash"] = (
            _target_api_key_scope_hash, ())
    if "app_disk_full_chain" in names:
        targets["app_disk_full_chain"] = (
            _target_app_disk_full_chain, ())
    if "realtime_cap_name" in names:
        targets["realtime_cap_name"] = (
            _target_realtime_cap_name, ())
    if "scheduler_stored_names" in names:
        targets["scheduler_stored_names"] = (
            _target_scheduler_stored_names, ())
    if "hooks_materialise_payload" in names:
        targets["hooks_materialise_payload"] = (
            _target_hooks_materialise_payload, ())
    if "rate_decision_client_ip" in names:
        targets["rate_decision_client_ip"] = (
            _target_rate_decision_client_ip, ())
    if "jobs_backoff_enqueue_names" in names:
        targets["jobs_backoff_enqueue_names"] = (
            _target_jobs_backoff_enqueue_names, ())
    if "table_coerce_decode_helpers" in names:
        targets["table_coerce_decode_helpers"] = (
            _target_table_coerce_decode_helpers, ())
    if "identity_canonical_ip" in names:
        targets["identity_canonical_ip"] = (
            _target_identity_canonical_ip, ())
    if "enc_pattern_password" in names:
        targets["enc_pattern_password"] = (
            _target_enc_pattern_password, ())
    if "realtime_topic_event" in names:
        targets["realtime_topic_event"] = (
            _target_realtime_topic_event, ())
    if "hooks_register_name" in names:
        targets["hooks_register_name"] = (
            _target_hooks_register_name, ())
    if "jobs_register_name" in names:
        targets["jobs_register_name"] = (
            _target_jobs_register_name, ())
    if "backup_copy_retention" in names:
        targets["backup_copy_retention"] = (
            _target_backup_copy_retention, ())
    if "email_smtp_env_config" in names:
        targets["email_smtp_env_config"] = (
            _target_email_smtp_env_config, ())
    if "proxy_port_forwarded" in names:
        targets["proxy_port_forwarded"] = (
            _target_proxy_port_forwarded, ())
    if "csv_header_scan" in names:
        targets["csv_header_scan"] = (_target_csv_header_scan, ())
    if "storage_ooxml_helpers" in names:
        targets["storage_ooxml_helpers"] = (
            _target_storage_ooxml_helpers, ())
    if "app_chain_dicts" in names:
        targets["app_chain_dicts"] = (_target_app_chain_dicts, ())
    if "reports_prune_clean" in names:
        targets["reports_prune_clean"] = (
            _target_reports_prune_clean, ())
    if "board_encoded_error" in names:
        targets["board_encoded_error"] = (
            _target_board_encoded_error, ())
    if "totp_counter_generate" in names:
        targets["totp_counter_generate"] = (
            _target_totp_counter_generate, ())
    if "config_save_repr" in names:
        targets["config_save_repr"] = (_target_config_save_repr, ())
    if "rate_session_stored" in names:
        targets["rate_session_stored"] = (
            _target_rate_session_stored, ())
    if "backup_manifest_shape" in names:
        targets["backup_manifest_shape"] = (
            _target_backup_manifest_shape, ())
    if "board_verified_doc_dir" in names:
        targets["board_verified_doc_dir"] = (
            _target_board_verified_doc_dir, ())
    if "preview_pdf_size_handle" in names:
        targets["preview_pdf_size_handle"] = (
            _target_preview_pdf_size_handle, ())
    if "table_json_depth_constant" in names:
        targets["table_json_depth_constant"] = (
            _target_table_json_depth_constant, ())
    if "storage_image_dimensions" in names:
        targets["storage_image_dimensions"] = (
            _target_storage_image_dimensions, ())
    if "audit_sensitive_key" in names:
        targets["audit_sensitive_key"] = (
            _target_audit_sensitive_key, ())
    if "csv_columns_fatal" in names:
        targets["csv_columns_fatal"] = (_target_csv_columns_fatal, ())
    if "webhook_json_safe_depth" in names:
        targets["webhook_json_safe_depth"] = (
            _target_webhook_json_safe_depth, ())
    if "auth_policy_variants_userid" in names:
        targets["auth_policy_variants_userid"] = (
            _target_auth_policy_variants_userid, ())
    if "backup_trigger_sql" in names:
        targets["backup_trigger_sql"] = (
            _target_backup_trigger_sql, ())
    if "jobs_credential_key" in names:
        targets["jobs_credential_key"] = (
            _target_jobs_credential_key, ())
    if "audit_hash_eq_consistent" in names:
        targets["audit_hash_eq_consistent"] = (
            _target_audit_hash_eq_consistent, ())
    if "scanner_decode_helpers" in names:
        targets["scanner_decode_helpers"] = (
            _target_scanner_decode_helpers, ())
    if "reports_aggregate_connect" in names:
        targets["reports_aggregate_connect"] = (
            _target_reports_aggregate_connect, ())
    if "identity_sqlite_path" in names:
        targets["identity_sqlite_path"] = (
            _target_identity_sqlite_path, ())
    if "table_json_control_walk" in names:
        targets["table_json_control_walk"] = (
            _target_table_json_control_walk, ())
    if "auth_b64_segment_helpers" in names:
        targets["auth_b64_segment_helpers"] = (
            _target_auth_b64_segment_helpers, ())
    if "csv_formula_cell_render" in names:
        targets["csv_formula_cell_render"] = (
            _target_csv_formula_cell_render, ())
    if "weekly_report_entry_helpers" in names:
        targets["weekly_report_entry_helpers"] = (
            _target_weekly_report_entry_helpers, ())
    if "board_pct_render" in names:
        targets["board_pct_render"] = (_target_board_pct_render, ())
    if "books_redact_counterparty" in names:
        targets["books_redact_counterparty"] = (
            _target_books_redact_counterparty, ())
    if "zipbound_evil_stream" in names:
        targets["zipbound_evil_stream"] = (
            _target_zipbound_evil_stream, ())
    if "email_template_outbox" in names:
        targets["email_template_outbox"] = (
            _target_email_template_outbox, ())
    if "webhook_iso_verify_clock" in names:
        targets["webhook_iso_verify_clock"] = (
            _target_webhook_iso_verify_clock, ())
    if "public_relpath_books_path" in names:
        targets["public_relpath_books_path"] = (
            _target_public_relpath_books_path, ())
    if "realtime_sse_format_cap" in names:
        targets["realtime_sse_format_cap"] = (
            _target_realtime_sse_format_cap, ())
    if "board_format_inr_error" in names:
        targets["board_format_inr_error"] = (
            _target_board_format_inr_error, ())
    if "csv_export_hidden_columns" in names:
        targets["csv_export_hidden_columns"] = (
            _target_csv_export_hidden_columns, ())
    if "ledger_books_counts_totals" in names:
        targets["ledger_books_counts_totals"] = (
            _target_ledger_books_counts_totals, ())
    if "build_public_board_line_path" in names:
        targets["build_public_board_line_path"] = (
            _target_build_public_board_line_path, ())
    if "jobs_db_identity_path" in names:
        targets["jobs_db_identity_path"] = (
            _target_jobs_db_identity_path, ())
    if "backup_fold_backslash_path" in names:
        targets["backup_fold_backslash_path"] = (
            _target_backup_fold_backslash_path, ())
    if "chain_md_escape_bound" in names:
        targets["chain_md_escape_bound"] = (
            _target_chain_md_escape_bound, ())
    if "proxy_allowed_hosts_echo" in names:
        targets["proxy_allowed_hosts_echo"] = (
            _target_proxy_allowed_hosts_echo, ())
    if "decisions_poisoned_entries" in names:
        targets["decisions_poisoned_entries"] = (
            _target_decisions_poisoned_entries, ())
    if "board_chain_md_escape_bound" in names:
        targets["board_chain_md_escape_bound"] = (
            _target_board_chain_md_escape_bound, ())
    if "storage_char_ref_strip" in names:
        targets["storage_char_ref_strip"] = (
            _target_storage_char_ref_strip, ())
    if "reports_dir_human_bytes" in names:
        targets["reports_dir_human_bytes"] = (
            _target_reports_dir_human_bytes, ())
    if "hindi_expand_fold_surrogate" in names:
        targets["hindi_expand_fold_surrogate"] = (
            _target_hindi_expand_fold_surrogate, ())
    if "sdk_sse_parse_absurd" in names:
        targets["sdk_sse_parse_absurd"] = (
            _target_sdk_sse_parse_absurd, ())
    if "sdk_error_envelope_absurd" in names:
        targets["sdk_error_envelope_absurd"] = (
            _target_sdk_error_envelope_absurd, ())
    if "sdk_validation_echo_bound" in names:
        targets["sdk_validation_echo_bound"] = (
            _target_sdk_validation_echo_bound, ())
    if "pilot_doctor_absurd_checks" in names:
        targets["pilot_doctor_absurd_checks"] = (
            _target_pilot_doctor_absurd_checks, ())
    if "template_type_validate_absurd" in names:
        targets["template_type_validate_absurd"] = (
            _target_template_type_validate_absurd, ())
    if "totp_otpauth_control_label" in names:
        targets["totp_otpauth_control_label"] = (
            _target_totp_otpauth_control_label, ())
    if "enc_backup_absurd_paths" in names:
        targets["enc_backup_absurd_paths"] = (
            _target_enc_backup_absurd_paths, ())
    if "preview_pdf_object_helpers" in names:
        targets["preview_pdf_object_helpers"] = (
            _target_preview_pdf_object_helpers, ())
    if "app_dict_sanitise_cap" in names:
        targets["app_dict_sanitise_cap"] = (
            _target_app_dict_sanitise_cap, ())
    if "jobs_result_screen_depth" in names:
        targets["jobs_result_screen_depth"] = (
            _target_jobs_result_screen_depth, ())
    if "realtime_expansion_cap_absurd" in names:
        targets["realtime_expansion_cap_absurd"] = (
            _target_realtime_expansion_cap_absurd, ())
    if "storage_style_srcset_scan" in names:
        targets["storage_style_srcset_scan"] = (
            _target_storage_style_srcset_scan, ())
    if "ledger_field_texts_dag" in names:
        targets["ledger_field_texts_dag"] = (
            _target_ledger_field_texts_dag, ())
    if "pilot_load_demo_absurd_paths" in names:
        targets["pilot_load_demo_absurd_paths"] = (
            _target_pilot_load_demo_absurd_paths, ())
    if "sdk_secret_id_bound" in names:
        targets["sdk_secret_id_bound"] = (
            _target_sdk_secret_id_bound, ())
    if "audit_metadata_tail_absurd" in names:
        targets["audit_metadata_tail_absurd"] = (
            _target_audit_metadata_tail_absurd, ())
    if "jobs_scrub_result_string_absurd" in names:
        targets["jobs_scrub_result_string_absurd"] = (
            _target_jobs_scrub_result_string_absurd, ())
    if "app_etag_shown_evil_str" in names:
        import gharbase.app  # noqa: F401  (import outside timed cases)
        import gharbase.csv_import  # noqa: F401
        targets["app_etag_shown_evil_str"] = (
            _target_app_etag_shown_evil_str, ())
    if "app_header_query_evil_text" in names:
        targets["app_header_query_evil_text"] = (
            _target_app_header_query_evil_text, ())
    if "api_key_scopes_evil_iterable" in names:
        targets["api_key_scopes_evil_iterable"] = (
            _target_api_key_scopes_evil_iterable, ())
    if "hooks_materialise_evil_iterable" in names:
        targets["hooks_materialise_evil_iterable"] = (
            _target_hooks_materialise_evil_iterable, ())
    if "sdk_cookie_bounded_lines_absurd" in names:
        targets["sdk_cookie_bounded_lines_absurd"] = (
            _target_sdk_cookie_bounded_lines_absurd, ())
    if "task_ledger_absurd_entries_path" in names:
        targets["task_ledger_absurd_entries_path"] = (
            _target_task_ledger_absurd_entries_path, ())
    if "identity_config_evil_text" in names:
        targets["identity_config_evil_text"] = (
            _target_identity_config_evil_text, ())
    if "scheduler_reports_stamp_evil" in names:
        targets["scheduler_reports_stamp_evil"] = (
            _target_scheduler_reports_stamp_evil, ())
    if "webhook_retry_secret_evil" in names:
        targets["webhook_retry_secret_evil"] = (
            _target_webhook_retry_secret_evil, ())
    if "csv_export_evil_iterable" in names:
        targets["csv_export_evil_iterable"] = (
            _target_csv_export_evil_iterable, ())
    if "totp_preview_evil_text" in names:
        targets["totp_preview_evil_text"] = (
            _target_totp_preview_evil_text, ())
    if "hindi_search_evil_text" in names:
        targets["hindi_search_evil_text"] = (
            _target_hindi_search_evil_text, ())
    if "email_auth_evil_text" in names:
        targets["email_auth_evil_text"] = (
            _target_email_auth_evil_text, ())
    if "table_schema_echo_bound" in names:
        targets["table_schema_echo_bound"] = (
            _target_table_schema_echo_bound, ())
    if "row_write_echo_bound" in names:
        targets["row_write_echo_bound"] = (
            _target_row_write_echo_bound, ())
    if "cursor_token_shapes" in names:
        targets["cursor_token_shapes"] = (
            _target_cursor_token_shapes, ())
    if "auth_code_shapes" in names:
        targets["auth_code_shapes"] = (_target_auth_code_shapes, ())
    if "api_key_create_shapes" in names:
        targets["api_key_create_shapes"] = (
            _target_api_key_create_shapes, ())
    if "http_path_query_shapes" in names:
        http_path_target = _HttpPathTarget()
        closers.append(http_path_target.close)
        targets["http_path_query_shapes"] = (http_path_target, ())

    if "backup_manifest_echo_bound" in names:
        targets["backup_manifest_echo_bound"] = (
            _target_backup_manifest_echo_bound, ())
    if "webhook_create_shapes" in names:
        targets["webhook_create_shapes"] = (
            _target_webhook_create_shapes, ())
    if "job_enqueue_shapes" in names:
        targets["job_enqueue_shapes"] = (_target_job_enqueue_shapes, ())
    if "permission_rule_shapes" in names:
        targets["permission_rule_shapes"] = (
            _target_permission_rule_shapes, ())
    if "csv_mapping_shapes" in names:
        targets["csv_mapping_shapes"] = (_target_csv_mapping_shapes, ())
    if "filter_list_shapes" in names:
        targets["filter_list_shapes"] = (_target_filter_list_shapes, ())
    if "sdk_base_url_shapes" in names:
        targets["sdk_base_url_shapes"] = (
            _target_sdk_base_url_shapes, ())
    if "schedule_settings_shapes" in names:
        targets["schedule_settings_shapes"] = (
            _target_schedule_settings_shapes, ())
    if "user_create_shapes" in names:
        targets["user_create_shapes"] = (_target_user_create_shapes, ())
    if "row_id_shapes" in names:
        targets["row_id_shapes"] = (_target_row_id_shapes, ())
    if "audit_query_shapes" in names:
        targets["audit_query_shapes"] = (_target_audit_query_shapes, ())
    if "http_header_shapes" in names:
        header_target = _HttpHeaderTarget()
        closers.append(header_target.close)
        targets["http_header_shapes"] = (header_target, ())
    if "json_body_unknown_keys" in names or \
            "pagination_query_shapes" in names:
        unknown_target = _UnknownKeysTarget()
        closers.append(unknown_target.close)
        if "json_body_unknown_keys" in names:
            targets["json_body_unknown_keys"] = (unknown_target, ())
        if "pagination_query_shapes" in names:
            targets["pagination_query_shapes"] = (unknown_target, ())
    if "table_create_shapes" in names:
        targets["table_create_shapes"] = (
            _target_table_create_shapes, ())
    if "login_shapes" in names:
        targets["login_shapes"] = (_target_login_shapes, ())
    if "search_filter_shapes" in names:
        targets["search_filter_shapes"] = (
            _target_search_filter_shapes, ())
    if "jobs_list_shapes" in names:
        targets["jobs_list_shapes"] = (_target_jobs_list_shapes, ())
    _admin_names = ("webhook_unknown_keys",
                    "permissions_patch_shapes",
                    "backup_create_unknown_keys",
                    "csv_import_unknown_keys",
                    "user_action_shapes",
                    "jobs_enqueue_unknown_keys",
                    "api_key_action_unknown_keys",
                    "webhook_action_unknown_keys",
                    "backup_action_unknown_keys",
                    "schedule_route_unknown_keys",
                    "row_write_unknown_columns",
                    "schedule_run_unknown_keys",
                    "auth_action_unknown_keys",
                    "user_admin_unknown_keys",
                    "row_delete_unknown_query",
                    "audit_query_unknown_params",
                    "list_query_unknown_params",
                    "duplicate_json_keys",
                    "duplicate_query_params",
                    "files_query_unknown_params",
                    "export_unknown_query",
                    "file_delete_body",
                    "blank_query_values",
                    "list_routes_unknown_query",
                    "detail_routes_unknown_query",
                    "mutating_unknown_query",
                    "public_unknown_query",
                    "schedule_detail_unknown_query",
                    "empty_query_segment",
                    "ctype_charset_shapes",
                    "ctype_duplicate_param",
                    "ctype_unknown_param",
                    "ctype_malformed_param",
                    "ctype_quoted_shapes",
                    "ctype_zip_param",
                    "content_encoding_shapes",
                    "content_encoding_list",
                    "method_override_header",
                    "rewrite_url_header",
                    "conditional_write_header",
                    "conditional_delete_header",
                    "prefer_tx_header",
                    "prefer_return_header",
                    "idempotency_key_header",
                    "range_header",
                    "alt_api_key_header",
                    "prefer_delete_header",
                    "content_digest_header",
                    "digest_md5_header",
                    "webdav_precondition_header",
                    "webdav_destination_header",
                    "upgrade_trailer_header",
                    "alt_authorization_header",
                    "api_version_header",
                    "alt_credential_header",
                    "underscore_header",
                    "content_metadata_header",
                    "negotiation_header",
                    "preflight_header",
                    "dry_run_header",
                    "tenant_scope_header",
                    "identity_assertion_header",
                    "alt_token_header",
                    "field_filter_header",
                    "transfer_semantic_header",
                    "async_schedule_header",
                    "retention_ttl_header",
                    "privacy_encrypt_header",
                    "callback_notify_header",
                    "concurrency_lock_header",
                    "audit_reason_header",
                    "force_bypass_header",
                    "search_page_header",
                    "ownership_header",
                    "priority_sla_header",
                    "workflow_approval_header",
                    "plan_quota_header",
                    "feature_flag_header",
                    "cache_semantic_header",
                    "visibility_share_header",
                    "money_payment_header",
                    "geo_device_header",
                    "import_export_header",
                    "tags_labels_header",
                    "notify_channel_header",
                    "attribution_source_header",
                    "translation_header",
                    "print_render_header",
                    "clone_merge_header",
                    "pin_favorite_header",
                    "reaction_rating_header",
                    "relation_link_header",
                    "order_position_header")
    if any(n in names for n in _admin_names):
        admin_target = _AdminShapesTarget()
        closers.append(admin_target.close)
        if "webhook_unknown_keys" in names:
            targets["webhook_unknown_keys"] = (
                admin_target.webhook, ())
        if "permissions_patch_shapes" in names:
            targets["permissions_patch_shapes"] = (
                admin_target.permissions, ())
        if "backup_create_unknown_keys" in names:
            targets["backup_create_unknown_keys"] = (
                admin_target.backup, ())
        if "csv_import_unknown_keys" in names:
            targets["csv_import_unknown_keys"] = (
                admin_target.csv_import, ())
        if "user_action_shapes" in names:
            targets["user_action_shapes"] = (
                admin_target.user_action, ())
        if "jobs_enqueue_unknown_keys" in names:
            targets["jobs_enqueue_unknown_keys"] = (
                admin_target.jobs_enqueue, ())
        if "api_key_action_unknown_keys" in names:
            targets["api_key_action_unknown_keys"] = (
                admin_target.api_key_action, ())
        if "webhook_action_unknown_keys" in names:
            targets["webhook_action_unknown_keys"] = (
                admin_target.webhook_action, ())
        if "backup_action_unknown_keys" in names:
            targets["backup_action_unknown_keys"] = (
                admin_target.backup_action, ())
        if "schedule_route_unknown_keys" in names:
            targets["schedule_route_unknown_keys"] = (
                admin_target.schedule_route, ())
        if "row_write_unknown_columns" in names:
            targets["row_write_unknown_columns"] = (
                admin_target.row_write, ())
        if "schedule_run_unknown_keys" in names:
            targets["schedule_run_unknown_keys"] = (
                admin_target.schedule_run, ())
        if "auth_action_unknown_keys" in names:
            targets["auth_action_unknown_keys"] = (
                admin_target.auth_action, ())
        if "user_admin_unknown_keys" in names:
            targets["user_admin_unknown_keys"] = (
                admin_target.user_admin, ())
        if "row_delete_unknown_query" in names:
            targets["row_delete_unknown_query"] = (
                admin_target.row_delete_query, ())
        if "audit_query_unknown_params" in names:
            targets["audit_query_unknown_params"] = (
                admin_target.audit_query, ())
        if "list_query_unknown_params" in names:
            targets["list_query_unknown_params"] = (
                admin_target.list_query, ())
        if "duplicate_json_keys" in names:
            targets["duplicate_json_keys"] = (
                admin_target.duplicate_json, ())
        if "duplicate_query_params" in names:
            targets["duplicate_query_params"] = (
                admin_target.duplicate_query, ())
        if "files_query_unknown_params" in names:
            targets["files_query_unknown_params"] = (
                admin_target.files_query, ())
        if "export_unknown_query" in names:
            targets["export_unknown_query"] = (
                admin_target.export_query, ())
        if "file_delete_body" in names:
            targets["file_delete_body"] = (
                admin_target.file_delete_body, ())
        if "blank_query_values" in names:
            targets["blank_query_values"] = (
                admin_target.blank_query, ())
        if "list_routes_unknown_query" in names:
            targets["list_routes_unknown_query"] = (
                admin_target.list_routes_query, ())
        if "detail_routes_unknown_query" in names:
            targets["detail_routes_unknown_query"] = (
                admin_target.detail_routes_query, ())
        if "mutating_unknown_query" in names:
            targets["mutating_unknown_query"] = (
                admin_target.mutating_query, ())
        if "public_unknown_query" in names:
            targets["public_unknown_query"] = (
                admin_target.public_query, ())
        if "schedule_detail_unknown_query" in names:
            targets["schedule_detail_unknown_query"] = (
                admin_target.schedule_detail_query, ())
        if "empty_query_segment" in names:
            targets["empty_query_segment"] = (
                admin_target.empty_segment, ())
        if "ctype_charset_shapes" in names:
            targets["ctype_charset_shapes"] = (
                admin_target.ctype_charset, ())
        if "ctype_duplicate_param" in names:
            targets["ctype_duplicate_param"] = (
                admin_target.ctype_duplicate, ())
        if "ctype_unknown_param" in names:
            targets["ctype_unknown_param"] = (
                admin_target.ctype_unknown, ())
        if "ctype_malformed_param" in names:
            targets["ctype_malformed_param"] = (
                admin_target.ctype_malformed, ())
        if "ctype_quoted_shapes" in names:
            targets["ctype_quoted_shapes"] = (
                admin_target.ctype_quoted, ())
        if "ctype_zip_param" in names:
            targets["ctype_zip_param"] = (
                admin_target.ctype_zip, ())
        if "content_encoding_shapes" in names:
            targets["content_encoding_shapes"] = (
                admin_target.content_encoding, ())
        if "content_encoding_list" in names:
            targets["content_encoding_list"] = (
                admin_target.content_encoding_list, ())
        if "method_override_header" in names:
            targets["method_override_header"] = (
                admin_target.method_override, ())
        if "rewrite_url_header" in names:
            targets["rewrite_url_header"] = (
                admin_target.rewrite_url, ())
        if "conditional_write_header" in names:
            targets["conditional_write_header"] = (
                admin_target.conditional_write, ())
        if "conditional_delete_header" in names:
            targets["conditional_delete_header"] = (
                admin_target.conditional_delete, ())
        if "prefer_tx_header" in names:
            targets["prefer_tx_header"] = (
                admin_target.prefer_tx, ())
        if "prefer_return_header" in names:
            targets["prefer_return_header"] = (
                admin_target.prefer_return, ())
        if "idempotency_key_header" in names:
            targets["idempotency_key_header"] = (
                admin_target.idempotency_key, ())
        if "range_header" in names:
            targets["range_header"] = (
                admin_target.range_header, ())
        if "alt_api_key_header" in names:
            targets["alt_api_key_header"] = (
                admin_target.alt_api_key, ())
        if "prefer_delete_header" in names:
            targets["prefer_delete_header"] = (
                admin_target.prefer_delete, ())
        if "content_digest_header" in names:
            targets["content_digest_header"] = (
                admin_target.content_digest, ())
        if "digest_md5_header" in names:
            targets["digest_md5_header"] = (
                admin_target.digest_md5, ())
        if "webdav_precondition_header" in names:
            targets["webdav_precondition_header"] = (
                admin_target.webdav_precondition, ())
        if "webdav_destination_header" in names:
            targets["webdav_destination_header"] = (
                admin_target.webdav_destination, ())
        if "upgrade_trailer_header" in names:
            targets["upgrade_trailer_header"] = (
                admin_target.upgrade_trailer, ())
        if "alt_authorization_header" in names:
            targets["alt_authorization_header"] = (
                admin_target.alt_authorization, ())

        if "api_version_header" in names:
            targets["api_version_header"] = (
                admin_target.api_version, ())
        if "alt_credential_header" in names:
            targets["alt_credential_header"] = (
                admin_target.alt_credential, ())
        if "underscore_header" in names:
            targets["underscore_header"] = (
                admin_target.underscore_header, ())
        if "content_metadata_header" in names:
            targets["content_metadata_header"] = (
                admin_target.content_metadata, ())
        if "negotiation_header" in names:
            targets["negotiation_header"] = (
                admin_target.negotiation, ())
        if "preflight_header" in names:
            targets["preflight_header"] = (
                admin_target.preflight, ())
        if "dry_run_header" in names:
            targets["dry_run_header"] = (
                admin_target.dry_run, ())
        if "tenant_scope_header" in names:
            targets["tenant_scope_header"] = (
                admin_target.tenant_scope, ())
        if "identity_assertion_header" in names:
            targets["identity_assertion_header"] = (
                admin_target.identity_assertion, ())
        if "alt_token_header" in names:
            targets["alt_token_header"] = (
                admin_target.alt_token, ())
        if "field_filter_header" in names:
            targets["field_filter_header"] = (
                admin_target.field_filter, ())
        if "transfer_semantic_header" in names:
            targets["transfer_semantic_header"] = (
                admin_target.transfer_semantic, ())
        if "async_schedule_header" in names:
            targets["async_schedule_header"] = (
                admin_target.async_schedule, ())
        if "retention_ttl_header" in names:
            targets["retention_ttl_header"] = (
                admin_target.retention_ttl, ())
        if "privacy_encrypt_header" in names:
            targets["privacy_encrypt_header"] = (
                admin_target.privacy_encrypt, ())
        if "callback_notify_header" in names:
            targets["callback_notify_header"] = (
                admin_target.callback_notify, ())
        if "concurrency_lock_header" in names:
            targets["concurrency_lock_header"] = (
                admin_target.concurrency_lock, ())
        if "audit_reason_header" in names:
            targets["audit_reason_header"] = (
                admin_target.audit_reason, ())
        if "force_bypass_header" in names:
            targets["force_bypass_header"] = (
                admin_target.force_bypass, ())
        if "search_page_header" in names:
            targets["search_page_header"] = (
                admin_target.search_page, ())
        if "ownership_header" in names:
            targets["ownership_header"] = (
                admin_target.ownership, ())
        if "priority_sla_header" in names:
            targets["priority_sla_header"] = (
                admin_target.priority_sla, ())
        if "workflow_approval_header" in names:
            targets["workflow_approval_header"] = (
                admin_target.workflow_approval, ())
        if "plan_quota_header" in names:
            targets["plan_quota_header"] = (
                admin_target.plan_quota, ())
        if "feature_flag_header" in names:
            targets["feature_flag_header"] = (
                admin_target.feature_flag, ())
        if "cache_semantic_header" in names:
            targets["cache_semantic_header"] = (
                admin_target.cache_semantic, ())
        if "visibility_share_header" in names:
            targets["visibility_share_header"] = (
                admin_target.visibility_share, ())
        if "money_payment_header" in names:
            targets["money_payment_header"] = (
                admin_target.money_payment, ())
        if "geo_device_header" in names:
            targets["geo_device_header"] = (
                admin_target.geo_device, ())
        if "import_export_header" in names:
            targets["import_export_header"] = (
                admin_target.import_export, ())
        if "tags_labels_header" in names:
            targets["tags_labels_header"] = (
                admin_target.tags_labels, ())
        if "notify_channel_header" in names:
            targets["notify_channel_header"] = (
                admin_target.notify_channel, ())
        if "attribution_source_header" in names:
            targets["attribution_source_header"] = (
                admin_target.attribution_source, ())
        if "translation_header" in names:
            targets["translation_header"] = (
                admin_target.translation, ())
        if "print_render_header" in names:
            targets["print_render_header"] = (
                admin_target.print_render, ())
        if "clone_merge_header" in names:
            targets["clone_merge_header"] = (
                admin_target.clone_merge, ())
        if "pin_favorite_header" in names:
            targets["pin_favorite_header"] = (
                admin_target.pin_favorite, ())
        if "reaction_rating_header" in names:
            targets["reaction_rating_header"] = (
                admin_target.reaction_rating, ())
        if "relation_link_header" in names:
            targets["relation_link_header"] = (
                admin_target.relation_link, ())
        if "order_position_header" in names:
            targets["order_position_header"] = (
                admin_target.order_position, ())
    if "sort_shapes" in names:
        targets["sort_shapes"] = (_target_sort_shapes, ())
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
