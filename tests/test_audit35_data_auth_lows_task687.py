#!/usr/bin/env python3
"""Task 687 (data+auth slice): Audit35 Lows.

Auth L1: the fuzz48/49 header refusal sat inside the
/api/v1 dispatch, so /health and the static shell
answered 200 ignoring Signature / Proxy-Authorization /
X-API-Version / underscore headers (admin /health with
full detail). The refusal now runs above the
static/health/public dispatch: 400 on every route,
plain unknown paths stay 404, normal browser headers
keep working.
Data L1: PDF Flate streams decompressing to 50 MiB
stored in ~51 KB. Streams are bounded-decompressed
(streaming, capped output): 16 MiB per stream / 64 MiB
total / 16,384 judged streams, filter chains included.
Data L2: zip-inner execution-by-position next set
(shell/editor/git/CI/build/credential basenames and
paths, package/font/notebook/source/model extensions)
stored and extracted. Refused by basename/path/
extension like the Audit11-34 sets.
Data L3: a PDF page-box coordinate digit run past the
scan window (>=262,144 digits) evaded geometry. An
unjudged box name with a direct array that does not
close/judge within bound now fails closed.
Data L4: CSV cells with a delimiter-embedded formula
(;=2+2, x;=2+2, x<tab>=2+2) exported unquoted. Each
embedded formula segment is quote-marked after its
delimiter; legit ;/tab text stays byte-identical.
Data L5: XLSX form-control macro assignment
(ctrlProps/drawing macro=, VML FmlaMacro) stored.
Refused in any XML part; macro-free ctrlProps/drawing
parts and cell text spelling macro= stay allowed.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit35_data_auth_lows_task687 -v
"""
from __future__ import annotations

import base64
import http.client
import io
import json
import os
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.csv_export import render_csv  # noqa: E402
from gharbase.csv_import import (  # noqa: E402
    cell_is_formula, formula_safe_cell, parse_csv_bytes)
from gharbase.storage import UploadJail, ValidationError  # noqa: E402

PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)
CT = ('<?xml version="1.0"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/'
      'package/2006/content-types">'
      '<Default Extension="xml" '
      'ContentType="application/xml"/></Types>')
MB = 1024 * 1024


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


def xlsx(extra=()):
    return zip_of(
        [("[Content_Types].xml", CT),
         ("xl/workbook.xml",
          '<?xml version="1.0"?><workbook><sheets/></workbook>'),
         ("xl/worksheets/sheet1.xml",
          '<?xml version="1.0"?>'
          '<worksheet><sheetData/></worksheet>')]
        + list(extra))


def pdf(body):
    return b"%PDF-1.7\n" + body + b"\n%%EOF\n"


def flate_stream(payload, dict_extra=b"", length=True,
                 filter_decl=b"/Filter/FlateDecode"):
    comp = zlib.compress(payload, 9)
    decl = (b"/Length " + str(len(comp)).encode()
            if length else b"")
    return (b"1 0 obj<<" + dict_extra + decl + filter_decl
            + b">>stream\n" + comp + b"\nendstream endobj")


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.td.cleanup)
        self.jail = UploadJail(
            os.path.join(self.td.name, "j"),
            max_owner_bytes=10 ** 9, max_owner_files=100000)

    def stored(self, name, data):
        return self.jail.store("o", name, io.BytesIO(data))

    def refused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("o", name, io.BytesIO(data))


class AuthHeaderRefusalEverywhere(unittest.TestCase):
    def req(self, method, path, raw=None, headers=None,
            cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        hdrs = dict(headers or {})
        if raw is not None:
            hdrs.setdefault("Content-Type", "application/json")
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        raw_out = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw_out.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed, raw_out

    def test_refused_headers_400_on_non_api_routes(self):
        tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-task687-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        body = json.dumps(
            {"email": "a@example.com", "password": PW,
             "setup_token": token}).encode()
        s, h, p, _ = self.req("POST", "/api/v1/setup", body,
                              cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        refused = (
            ("Signature", "junk"),
            ("Signature-Input", "junk"),
            ("Proxy-Authorization", "Basic junk"),
            ("X-API-Version", "999"),
            ("X-CSRFToken", "junk"),
            ("Content-Language", "hi"),
            ("Sec-WebSocket-Key", "junk"),
            ("X_Custom", "1"),
            ("X-Dry-Run", "true"),
            ("X-Tenant-Id", "other"),
            ("X-Remote-User", "admin2"),
            ("apikey", "junk"),
            ("DPoP", "junk"),
            ("X-Signature", "junk"),
            ("Early-Data", "1"),
        )
        # Admin session: /health would serve full detail,
        # the shell would serve 200 -- both now 400.
        for path in ("/health", "/api/v1/health", "/",
                     "/index.html", "/public/BOARD.md",
                     "/api/v1/board", "/no-such-route"):
            for name, value in refused:
                s, _, p, _ = self.req(
                    "GET", path, headers={name: value})
                self.assertEqual(s, 400, (path, name, p))
                self.assertEqual(
                    p["error"]["code"], "bad_request",
                    (path, name, p))
        # Anonymous health/shell likewise.
        for name, value in refused[:4]:
            s, _, p, _ = self.req(
                "GET", "/health", headers={name: value},
                cookie=False)
            self.assertEqual(s, 400, (name, p))
            s, _, p, _ = self.req(
                "GET", "/", headers={name: value},
                cookie=False)
            self.assertEqual(s, 400, (name, p))

        # Plain unknown path stays 404; OPTIONS and a
        # wrong method on a known path keep their 405
        # (refused, never 200-ignoring).
        s, _, p, _ = self.req("GET", "/no-such-route")
        self.assertEqual(s, 404, p)
        s, _, p, _ = self.req(
            "OPTIONS", "/health",
            headers={"Access-Control-Request-Method": "GET"})
        self.assertEqual(s, 405, p)
        s, _, p, _ = self.req(
            "POST", "/health", b"{}",
            headers={"Signature": "junk"})
        self.assertEqual(s, 405, p)

        # Normal browser headers keep working everywhere:
        # shell, health (admin detail), public doc
        # revalidation, API, SSE resume header shape.
        browser = {
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "hi-IN,hi;q=0.9",
            "User-Agent": "Mozilla/5.0 (test)",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
        }
        s, _, _, raw = self.req("GET", "/", headers=browser)
        self.assertEqual(s, 200)
        self.assertIn(b"<html", raw.lower())
        s, _, p, _ = self.req("GET", "/health",
                              headers=browser)
        self.assertEqual(s, 200, p)
        self.assertIn("version", p["data"])  # admin detail
        # If-None-Match revalidation is not in the
        # refused set (the public-doc ETag flow itself
        # is pinned elsewhere; BOARD.md generation is
        # the known cold-fold slow path).
        s, _, p, _ = self.req(
            "GET", "/health",
            headers={**browser, "If-None-Match": '"x"'})
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req(
            "GET", "/api/v1/auth/me", headers=browser)
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req(
            "GET", "/api/v1/tables",
            headers={**browser, "Last-Event-ID": "42"})
        self.assertEqual(s, 200, p)


class PdfFlateAmplification(StoreCase):
    def test_probe_shapes_refuse(self):
        for kind in (b"", b"/Type/XObject/Subtype/Image"
                     b"/Width 10/Height 10",
                     b"/Type/Metadata/Subtype/XML",
                     b"/Type/FontDescriptor/FontFile2 2 0 R"):
            self.refused("a.pdf", pdf(flate_stream(
                b"\x00" * (50 * MB), dict_extra=kind)))
        # 20 x 5 MiB = 100 MiB total in ~104 KB.
        one = zlib.compress(b"\x00" * (5 * MB), 9)
        body = b"".join(
            b"%d 0 obj<</Length %d/Filter/FlateDecode>>"
            b"stream\n" % (i, len(one)) + one
            + b"\nendstream endobj\n" for i in range(20))
        self.refused("a.pdf", pdf(body))

    def test_boundaries_and_legit_store(self):
        cap = S.MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES
        self.stored("a.pdf", pdf(flate_stream(b"\x00" * cap)))
        self.refused(
            "a.pdf", pdf(flate_stream(b"\x00" * (cap + 1))))
        # Legit content stream + plain stream + DCT-ish
        # non-Flate stream store.
        self.stored("a.pdf", pdf(flate_stream(
            b"BT /F1 12 Tf (Namaste) Tj ET" * 1000)))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Length 5>>stream\nhello\n"
            b"endstream endobj"))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Length 4/Filter/DCTDecode>>stream\n"
            b"\xff\xd8\xff\xd9\nendstream endobj"))
        # Total boundary: 4 x 16 MiB = 64 MiB stores,
        # one more byte-stream past it refuses. Judged
        # directly to keep the store path fast.
        judge = S._PdfFlateJudge()
        chunk = pdf(flate_stream(b"\x00" * cap))
        for _ in range(4):
            self.assertFalse(judge.feed(chunk))
        self.assertFalse(judge.finish())
        judge = S._PdfFlateJudge()
        for _ in range(4):
            self.assertFalse(judge.feed(chunk))
        self.assertTrue(judge.feed(
            pdf(flate_stream(b"\x00"))))

    def test_spelling_and_chain_variants(self):
        bomb = b"\x00" * (20 * MB)
        # Filter array, escaped name, abbreviation.
        self.refused("a.pdf", pdf(flate_stream(
            bomb, filter_decl=b"/Filter[/FlateDecode]")))
        self.refused("a.pdf", pdf(flate_stream(
            bomb, filter_decl=b"/Filter/Flate#44ecode")))
        self.refused("a.pdf", pdf(flate_stream(
            bomb, filter_decl=b"/Filter/Fl")))
        # No direct length / indirect length.
        self.refused("a.pdf", pdf(flate_stream(
            bomb, length=False)))
        comp = zlib.compress(bomb, 9)
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Length 2 0 R/Filter/FlateDecode>>"
            b"stream\n" + comp + b"\nendstream endobj\n"
            b"2 0 obj " + str(len(comp)).encode()
            + b" endobj"))
        # ASCII85 then Flate; Flate then RunLength
        # (final expansion judged).
        a85 = base64.a85encode(comp, adobe=True)
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Length " + str(len(a85)).encode()
            + b"/Filter[/ASCII85Decode/FlateDecode]>>"
            b"stream\n" + a85 + b"\nendstream endobj"))
        rle = (bytes([129, 0]) * ((20 * MB) // 128 + 1))
        comp2 = zlib.compress(rle, 9)
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Length " + str(len(comp2)).encode()
            + b"/Filter[/FlateDecode/RunLengthDecode]>>"
            b"stream\n" + comp2 + b"\nendstream endobj"))
        # Small chain twins store.
        small = zlib.compress(b"hello chain", 9)
        a85 = base64.a85encode(small, adobe=True)
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Length " + str(len(a85)).encode()
            + b"/Filter[/ASCII85Decode/FlateDecode]>>"
            b"stream\n" + a85 + b"\nendstream endobj"))

    def test_resync_and_padding_shapes(self):
        bomb = flate_stream(b"\x00" * (20 * MB))
        # A length-delimited plain stream carrying a fake
        # endstream + stream keyword cannot resync the
        # judge past the bomb after it.
        fake = b"endstream >>stream\njunk"
        plain = (b"1 0 obj<</Length "
                 + str(len(fake)).encode() + b">>stream\n"
                 + fake + b"\nendstream endobj\n")
        self.refused("a.pdf", pdf(plain + bomb))
        self.stored("a.pdf", pdf(
            plain + flate_stream(b"small")))
        # Dict padded past the lookback between the
        # filter declaration and the stream keyword.
        comp = zlib.compress(b"\x00" * (20 * MB), 9)
        padded = (b"1 0 obj<</Filter/FlateDecode/Length "
                  + str(len(comp)).encode() + b"/Pad ("
                  + b"x" * 70000 + b")>>stream\n" + comp
                  + b"\nendstream endobj")
        self.refused("a.pdf", pdf(padded))
        # Chunk-split feeding judges identically.
        data = pdf(bomb)
        judge = S._PdfFlateJudge()
        verdict = False
        for start in range(0, len(data), 997):
            verdict = judge.feed(data[start:start + 997]) \
                or verdict
        self.assertTrue(verdict or judge.finish())
        # Zip-inner PDF twin refuses; legit inner stores.
        self.refused("a.zip", zip_of([("a.pdf", pdf(bomb))]))
        self.stored("a.zip", zip_of(
            [("a.pdf", pdf(flate_stream(b"small")))]))


class ZipInnerNextSet(StoreCase):
    REFUSED = [
        ".bashrc", ".zshrc", ".profile", ".bash_profile",
        ".vimrc", ".tmux.conf", "sub/.bashrc",
        ".gitconfig", ".gitmodules", ".gitattributes",
        ".husky/pre-commit", "sub/.husky/commit-msg",
        ".github/workflows/ci.yml",
        "repo/.github/workflows/release.yaml",
        ".gitlab-ci.yml", "azure-pipelines.yml",
        ".circleci/config.yml", ".vscode/tasks.json",
        ".devcontainer/devcontainer.json",
        ".devcontainer.json", ".pre-commit-config.yaml",
        "justfile", "Taskfile.yml", "Earthfile",
        "PKGBUILD", "flake.nix", "shell.nix",
        "snapcraft.yaml", "authorized_keys",
        "known_hosts", ".ssh/authorized_keys",
        ".docker/config.json", "sub/.docker/config.json",
        "notebook.ipynb", "font.woff", "font.woff2",
        "font.eot", "doc.fods", "doc.fodp", "doc.fodg",
        "book.fb2", "comic.cba", "comic.cb7", "ext.xpi",
        "update.mar", "app.apkm", "app.tipa", "app.wgt",
        "model.ckpt", "model.tflite", "model.mlmodel",
        "model.pb", "data.br", "data.lz4", "data.Z",
        "data.lzma", "mail.mbox", "mail.dbx", "x.alias",
        "x.tool", "x.automator", "x.pyi", "x.pyx",
        "x.jl", "x.r", "x.R", "x.ex", "x.erl", "x.clj",
        "x.hs", "x.cpp", "x.c", "x.m", "x.pm", "x.vb",
        "x.fs", "x.scala", "img.xcf", "img.kra",
        "disk.sparseimage", "disk.hdd",
        "sub/dir/.BASHRC", "x.IPYNB", "x.txt.ipynb",
        ".bashrc.bak",
    ]
    STORED = [
        "notes.txt", "photo.jpg", "data.csv",
        "config.json", "tasks.json", "settings.json",
        # Audit37 data-L2: .vscode/settings.json now
        # refused (editor config by position).
        ".github/workflows/README.md",
        # Audit38 Task 723: .circleci/ whole dir refused.
        "docker/config.json",
        "myjustfile.txt", "bashrc.txt", "profile.txt",
        "readme.md",
    ]

    def test_refused_set(self):
        for name in self.REFUSED:
            with self.subTest(name=name):
                self.refused(
                    "a.zip", zip_of([(name, b"payload")]))
                self.assertTrue(
                    S._is_dangerous_inner_name(name.lower())
                    or any(
                        "." + seg
                        in S._DANGEROUS_INNER_EXTENSIONS
                        for seg in name.lower()
                        .rsplit("/", 1)[-1].split(".")[1:]),
                    name)

    def test_legit_zip_stores_and_extracts(self):
        entries = [(name, b"hello " + name.encode())
                   for name in self.STORED
                   if not name.endswith(".jpg")]
        record = self.stored("a.zip", zip_of(entries))
        _dest, extracted = self.jail.extract_zip(
            "o", record.id)
        names = set(extracted)
        self.assertEqual(names, {name for name, _ in entries})


class PdfBoxDigitRun(StoreCase):
    def test_digit_run_lengths_refuse(self):
        for digits in (1000, 200000, 262144, 300000):
            with self.subTest(digits=digits):
                self.refused("a.pdf", pdf(
                    b"1 0 obj<</Type/Page/MediaBox[0 0 "
                    + b"9" * digits + b" 792]>>endobj"))
        for box in (b"CropBox", b"TrimBox", b"BleedBox",
                    b"ArtBox"):
            self.refused("a.pdf", pdf(
                b"1 0 obj<</Type/Page/" + box + b"[0 0 612 "
                + b"9" * 300000 + b"]>>endobj"))
        # Escaped box name, comment separator, offset
        # past a chunk boundary.
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Type/Page/Media#42ox[0 0 "
            + b"9" * 300000 + b" 792]>>endobj"))
        self.refused("a.pdf", pdf(
            b"%" + b"a" * 300000
            + b"\n1 0 obj<</Type/Page/MediaBox[0 0 "
            + b"9" * 300000 + b" 792]>>endobj"))
        # Truncated array at EOF (no closing bracket).
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Type/Page/MediaBox[0 0 "
            + b"9" * 5000))
        # Closed but unjudged shape: indirect ref inside.
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Type/Page/MediaBox[0 0 5 0 R 792]>>"
            b"endobj"))

    def test_legit_boxes_and_mentions_store(self):
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Type/Page/MediaBox[0 0 612 792]"
            b"/CropBox[0 0 612.5 792]>>endobj"))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Type/Page/MediaBox [ -10 -10 "
            b"19990 4990 ]>>endobj"))
        # A text mention with no direct array, and an
        # indirect whole-box reference (documented
        # limit), stay allowed.
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Type/Page>>endobj\n"
            b"% /MediaBox is the page box\n" + b"x" * 5000))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Type/Page/MediaBox 2 0 R>>endobj\n"
            b"2 0 obj[0 0 612 792]endobj"))

    def test_dense_boxes_stay_fast(self):
        body = b"".join(
            b"%d 0 obj<</Type/Page/MediaBox[0 0 612 792]>>"
            b"endobj\n" % i for i in range(20000))
        start = time.time()
        self.stored("a.pdf", pdf(body))
        self.assertLess(time.time() - start, 10.0)
        body = b"".join(
            b"%d 0 obj<</Type/Page/MediaBox[0 0 612 792]"
            b"/UserUnit 1>>endobj\n" % i
            for i in range(20000))
        start = time.time()
        self.stored("a.pdf", pdf(body))
        self.assertLess(time.time() - start, 10.0)


class CsvEmbeddedFormula(StoreCase):
    def test_export_segment_quoting(self):
        cases = {
            ";=2+2": ";'=2+2",
            "x;=2+2": "x;'=2+2",
            "x\t=2+2": "x\t'=2+2",
            "x|=2+2": "x|'=2+2",
            "a; =2+2": "a;' =2+2",
            "a;@cmd": "a;'@cmd",
            "a;+2+2": "a;'+2+2",
            "a;-cmd": "a;'-cmd",
            'a;"=2+2': "a;'\"=2+2",
            "a;;=2": "a;;'=2",
            "a;\t=2": "a;\t'=2",
            "=x;=y": "'=x;'=y",
            "a;=1;b;=2": "a;'=1;b;'=2",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(formula_safe_cell(raw),
                                 expected)
        body = render_csv(
            ["a", "b"],
            [{"a": ";=2+2", "b": "x\t=2+2"},
             {"a": "x;=2+2", "b": "ok"}])["body"]
        self.assertIn(b";'=2+2,x\t'=2+2", body)
        self.assertIn(b"x;'=2+2,ok", body)

    def test_legit_delimiter_text_unchanged(self):
        for raw in ("a;chai", "a\tchai", "chai; garam",
                    "a;-5", "a;+5", "a; -5.5", "a;'=2+2",
                    "a,=b", "a|b", "मोहल्ला; चाय",
                    "x;y;z", "a;\tb"):
            with self.subTest(raw=raw):
                self.assertEqual(formula_safe_cell(raw), raw)
        self.assertFalse(cell_is_formula("x;=2+2"))

    def test_upload_import_export_alignment(self):
        # Unquoted upload twins refuse (existing judge).
        self.refused("a.csv", b"a;=2+2\n")
        self.refused("a.csv", b"x\t=2+2\n")
        self.refused("a.csv", b";=2+2\n")
        # Quoted upload stores; the imported value then
        # exports segment-quoted, so no separator choice
        # makes it a live formula.
        self.stored("a.csv", b'"x;=2+2",y\n')
        parsed = parse_csv_bytes(b'naam\n"x;=2+2"\n')
        value = parsed["rows"][0][1][0]
        self.assertEqual(value, "x;=2+2")
        body = render_csv(["naam"],
                          [{"naam": value}])["body"]
        self.assertIn(b"x;'=2+2", body)


class XlsxMacroAssignment(StoreCase):
    def test_macro_assignment_refuses(self):
        shapes = [
            ("xl/ctrlProps/ctrlProp1.xml",
             '<formControlPr macro="[0]!EvilMacro"/>'),
            ("xl/ctrlProps/ctrlProp1.xml",
             "<formControlPr macro=\"'[evil.xlsm]Sheet1'"
             "!EvilMacro\"/>"),
            ("xl/drawings/drawing1.xml",
             '<xdr:sp macro="EvilMacro"/>'),
            ("xl/drawings/vmlDrawing1.vml",
             "<xml><v:shape><x:ClientData>"
             "<x:FmlaMacro>[0]!EvilMacro</x:FmlaMacro>"
             "</x:ClientData></v:shape></xml>"),
            # Case / namespace / spacing spellings, and a
            # renamed part (judged in any XML part).
            ("xl/ctrlProps/ctrlProp1.xml",
             '<formControlPr MACRO = "EvilMacro"/>'),
            ("xl/custom/thing.xml",
             "<sp xmlns:x='urn:x' x:macro='EvilMacro'/>"),
            ("xl/drawings/vmlDrawing1.vml",
             "<x:fmlamacro>EvilMacro</x:fmlamacro>"),
            # Duplicate attribute: benign first, macro
            # second (every occurrence judged).
            ("xl/drawings/drawing1.xml",
             '<sp macro="" macro="EvilMacro"/>'),
        ]
        for name, text in shapes:
            with self.subTest(name=name, text=text):
                self.refused("a.xlsx", xlsx([(name, text)]))

    def test_macro_free_parts_store(self):
        self.stored("a.xlsx", xlsx([
            ("xl/ctrlProps/ctrlProp1.xml",
             '<formControlPr objectType="Button"/>'),
            ("xl/drawings/drawing1.xml",
             "<xdr:wsDr><xdr:sp/></xdr:wsDr>"),
            ("xl/drawings/vmlDrawing1.vml",
             "<xml><v:shape><x:ClientData>"
             "<x:FmlaLink>$A$1</x:FmlaLink>"
             "</x:ClientData></v:shape></xml>"),
        ]))
        # Empty assignment names no macro; cell text
        # spelling macro= is ordinary text.
        self.stored("a.xlsx", xlsx([
            ("xl/ctrlProps/ctrlProp1.xml",
             '<formControlPr macro=""/>'),
            ("xl/sharedStrings.xml",
             '<sst><si><t>macro="x" likha hai</t></si>'
             "</sst>"),
        ]))


if __name__ == "__main__":
    unittest.main()
