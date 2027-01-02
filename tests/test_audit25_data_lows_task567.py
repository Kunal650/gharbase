"""Task 567 (data slice): Audit25 data Lows L1-L5 regression pins.

L1 RCDATA/raw-text/comment/bogus-comment close inside a
   quoted value hid a handler (<title><a title='</title>
   <img onerror=...>'> and kin): context openers refuse
   like iframe/style, bogus <!/<? openers refuse, and a
   --> inside a quoted value judges what follows it as
   markup. Benign comments and the </p> quoted control
   stay stored.
L2 Zip-inner secret/launchable next names stored
   (id_ed25519, .aws/credentials, .kube/config,
   .git/hooks/pre-commit, x.flatpakref/.appxbundle/.aab
   and the backup secret-basename set): refused; legit
   neighbours (notes.txt, credentials.txt, .aws/config,
   other/config) stay stored.
L3 Dangerous protocol-handler schemes unjudged in link
   targets (ms-word:/search-ms:/shell:/mshta:/file: in
   markdown, HTML href, docx hyperlink rel/field, Excel
   HYPERLINK formula and PDF /URI): refused everywhere
   the javascript: scheme rule runs; https/mailto/tel/
   relative stay stored. Named set, not an allowlist.
L4 search_hi conjunct-transliteration (ज्ञानी=ग्यानी,
   क्षत्रिय=छत्रिय query variants), ł and ligature folds
   (Łódź, ﬁle) and fullwidth Latin meet the other
   spelling; exact contains unchanged.
L5 Restore file/dir collision (data/a + data/a/b.txt)
   verified OK then restore crashed raw FileExistsError:
   verify refuses typed in either order, restore
   filesystem failures are BackupError with no staging
   path leaked.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit25_data_lows_task567 -v
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.backup import (
    BackupError, TamperedBackupError, restore_backup,
    verify_backup)
from gharbase.hindi_search import expand_term, fold_text
from gharbase.storage import UploadJail, ValidationError
from gharbase.table_api import Actor, Column, TableAPI

ADMIN = Actor("1", "admin")
MEMBER = Actor("2", "member")


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(os.path.join(self.td.name, "jail"))

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))


class TestL1ContextCloseHidesHandler(JailCase):
    def test_rcdata_rawtext_shapes_refused(self):
        for text in (
                "<title><a title='</title>"
                "<img src=x onerror=alert(1)>'>",
                "<textarea><a title='</textarea>"
                "<img src=x onerror=alert(1)>'>",
                "<noscript><p title='</noscript>"
                "<img src=x onerror=alert(1)>'>",
                "<xmp><a title='</xmp>"
                "<img src=x onerror=alert(1)>'>",
                "<noembed><a title='</noembed>"
                "<img src=x onerror=alert(1)>'>",
                "<noframes><a title='</noframes>"
                "<img src=x onerror=alert(1)>'>",
                # The openers themselves refuse, like
                # iframe/style already did.
                "<title>hello</title>",
                "<textarea>hello</textarea>",
                "<xmp>hello</xmp>"):
            with self.subTest(text=text[:40]):
                self.assertTrue(S._text_has_active(text.lower()))
                self.assertRefused("notes.txt", text.encode())

    def test_comment_and_bogus_shapes_refused(self):
        for text in (
                "<!-- <a title='-->"
                "<img src=x onerror=alert(1)>'>",
                '<!-- <a title="-->'
                '<img src=x onerror=alert(1)">',
                "<!-- <a title='-->"
                "<a href='javascript:alert(1)'>x</a>'>",
                "<!-- <a title='-->"
                "<img src=x &#111;nerror=alert(1)>'>",
                "<![CDATA[<a title=']]>"
                "<img src=x onerror=alert(1)>'>",
                "<?foo <a title='?>"
                "<img src=x onerror=alert(1)>'>",
                "<!foo <a title='>"
                "<img src=x onerror=alert(1)>'>"):
            with self.subTest(text=text[:40]):
                self.assertTrue(S._text_has_active(text.lower()))
                self.assertRefused("notes.txt", text.encode())
        # Zip-inner twin.
        self.assertRefused("a.zip", zip_of([(
            "a.txt",
            b"<title><a title='</title>"
            b"<img src=x onerror=alert(1)>'>")]))
        self.assertRefused("a.zip", zip_of([(
            "a.txt",
            b"<!-- <a title='-->"
            b"<img src=x onerror=alert(1)>'>")]))

    def test_benign_context_shapes_stored(self):
        for text in (
                # Quote really does protect in an ordinary
                # tag (the finding's stored control).
                "<p><a title='</p>"
                "<img src=x onerror=alert(1)>'>",
                "<!-- editor note --> more text here\n",
                "<!--x-->" * 200,
                "<p title='--> hello'>x</p>",
                "<p title='--><b>hi</b>'>x</p>",
                "<details open><summary>hi</summary>"
                "</details>",
                "<p title=\"<title> quoted\">x</p>"):
            with self.subTest(text=text[:40]):
                self.assertFalse(S._text_has_active(text.lower()))
                self.assertStored("notes.txt", text.encode())


class TestL2InnerSecretNames(JailCase):
    def test_finding_names_refused(self):
        for name in (
                "id_ed25519", "id_ecdsa", "id_dsa",
                ".aws/credentials", ".netrc", ".npmrc",
                ".pypirc", "kubeconfig", ".kube/config",
                "secrets.yaml", ".envrc", "x.tfstate",
                ".git/hooks/pre-commit",
                "sub/.git/hooks/post-merge",
                "x.flatpakref", "x.appxbundle", "x.aab",
                # Renamed/editor spellings judge by core.
                "id_ed25519.txt", "id_ed25519_old",
                "id_ecdsa-2", ".netrc.bak", "kubeconfig.txt",
                "sub/id_ed25519", "x.tfstate.backup",
                ".git-credentials",
                ".ssh/config", "auth.json", "token.txt"):
            with self.subTest(name=name):
                self.assertRefused(
                    "a.zip", zip_of([(name, b"fake")]))
        # Case spelling refuses too.
        self.assertRefused(
            "a.zip", zip_of([("ID_ED25519", b"fake")]))

    def test_legit_neighbours_stored(self):
        for name in (
                "notes.txt",  # Audit30/33 L1: .aws/config, credentials.txt now secret
                "other/config", "other/hosts.yml", "my_id_ed25519.txt",
                "docs/readme.md", "data.csv", "config.json"):
            with self.subTest(name=name):
                data = b"a,b\n1,2\n" if name.endswith(".csv") \
                    else b"hello\n"
                self.assertStored(
                    "a.zip", zip_of([(name, data)]))


CT = ('<?xml version="1.0"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/package/'
      '2006/content-types">'
      '<Default Extension="rels" ContentType="application/vnd.'
      'openxmlformats-package.relationships+xml"/>'
      '<Default Extension="xml" ContentType="application/xml"/>'
      '<Override PartName="/word/document.xml" ContentType='
      '"application/vnd.openxmlformats-officedocument.'
      'wordprocessingml.document.main+xml"/></Types>')
RELS = ('<?xml version="1.0"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.'
        'org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.'
        'openxmlformats.org/officeDocument/2006/relationships/'
        'officeDocument" Target="word/document.xml"/>'
        '</Relationships>')
HYPERLINK_REL = (
    '<Relationships xmlns="http://schemas.openxmlformats.org/'
    'package/2006/relationships">'
    '<Relationship Id="rId9" Type="http://schemas.'
    'openxmlformats.org/officeDocument/2006/relationships/'
    'hyperlink" Target="{target}" TargetMode="External"/>'
    '</Relationships>')


def make_docx(document=None, extra=None):
    entries = {
        "[Content_Types].xml": CT,
        "_rels/.rels": RELS,
        "word/document.xml": document or (
            '<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
            "<w:t>namaste</w:t></w:r></w:p></w:body>"
            "</w:document>"),
    }
    entries.update(extra or {})
    return zip_of(list(entries.items()))


def field_docx(instruction):
    return make_docx(
        '<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
        f"<w:instrText> {instruction} </w:instrText>"
        "</w:r></w:p></w:body></w:document>")


def make_xlsx(formula):
    return zip_of([
        ("[Content_Types].xml", "<Types/>"),
        ("_rels/.rels", "<Relationships/>"),
        ("xl/workbook.xml", "<workbook><sheets/></workbook>"),
        ("xl/worksheets/sheet1.xml",
         "<worksheet><sheetData><row><c><f>" + formula
         + "</f></c></row></sheetData></worksheet>"),
    ])


def pdf_with_uri(value: bytes) -> bytes:
    return (b"%PDF-1.4\n1 0 obj<</Type/Annot/Subtype/Link"
            b"/A<</S/URI/URI" + value + b">>>>endobj\n%%EOF")


HANDLER_TARGETS = (
    "ms-word:ofe|u|https://example.invalid/x.docx",
    "ms-excel:ofe|u|https://example.invalid/x.xlsx",
    "ms-powerpoint:ofe|u|https://example.invalid/x.pptx",
    "search-ms:query=x",
    "shell:Downloads",
    "mshta:https://example.invalid/x.hta",
    "file:///etc/passwd",
    "file://server/share/x",
)


class TestL3HandlerSchemes(JailCase):
    def test_scheme_judge(self):
        for target in HANDLER_TARGETS + (
                "FILE:///etc/passwd", " ms-word:x",
                "ms-\tword:x", "ſhell:Downloads",
                # Audit38 data-L3: app-handler schemes
                # refuse now (stronger than the old
                # steam-allowed pin below).
                "steam://run/1"):
            with self.subTest(target=target):
                self.assertTrue(S._active_url_scheme(target))
        for target in ("https://example.invalid",
                       "http://example.invalid",
                       "mailto:a@example.invalid",
                       "tel:12345", "/relative/path",
                       "#frag", "data:image/png;base64,AAAA"):
            with self.subTest(target=target):
                self.assertFalse(S._active_url_scheme(target))

    def test_text_surfaces_refused(self):
        for target in HANDLER_TARGETS:
            for text in (f"[x]({target})",
                         f'<a href="{target}">x</a>'):
                with self.subTest(text=text):
                    self.assertTrue(
                        S._text_has_active(text.lower()))
                    self.assertRefused(
                        "notes.md", text.encode())
        for text in (
                "[ref]: file:///etc/passwd",
                "<file:///etc/passwd>",
                "[x](&#109;s-word:x)",
                "[x](ms&#45;word:x)",
                '<a href="&#102;ile:///etc/passwd">x</a>',
                '<img srcset="a.png 1x, file:///x 2x">',
                '<div style="background:url(file:///x)">'
                "x</div>"):
            with self.subTest(text=text):
                self.assertTrue(S._text_has_active(text.lower()))
                self.assertRefused("notes.txt", text.encode())
        self.assertRefused("a.zip", zip_of([(
            "a.txt", b"[x](ms-word:ofe|u|https://e.invalid)")]))
    def test_docx_xlsx_pdf_surfaces_refused(self):
        for target in HANDLER_TARGETS:
            with self.subTest(target=target):
                self.assertRefused("x.docx", make_docx(extra={
                    "word/_rels/document.xml.rels":
                    HYPERLINK_REL.format(target=target)}))
                self.assertRefused(
                    "x.docx",
                    field_docx(f'HYPERLINK "{target}"'))
        self.assertRefused("x.xlsx", make_xlsx(
            'HYPERLINK("ms-word:ofe|u|https://e.invalid","x")'))
        self.assertRefused("x.xlsx", make_xlsx(
            'HYPERLINK("file:///etc/passwd","x")'))
        for uri in (b"ms-word:ofe|u|https://e.invalid/x.docx",
                    b"shell:Downloads", b"search-ms:query=x"):
            with self.subTest(uri=uri):
                self.assertTrue(S._pdf_window_has_active(
                    pdf_with_uri(b"(" + uri + b")")))
                self.assertRefused(
                    "a.pdf", pdf_with_uri(b"(" + uri + b")"))
        hexuri = b"ms-word:x".hex().encode()
        self.assertRefused(
            "a.pdf", pdf_with_uri(b"<" + hexuri + b">"))

    def test_legit_targets_stored(self):
        for text in ("[x](https://example.invalid)",
                     "[x](mailto:a@example.invalid)",
                     "[x](tel:12345)",
                     '<a href="https://example.invalid">x</a>',
                     "prose: ms-word: and file: mentioned\n"):
            with self.subTest(text=text):
                self.assertFalse(S._text_has_active(text.lower()))
                self.assertStored("notes.md", text.encode())
        self.assertStored("ok.docx", make_docx(extra={
            "word/_rels/document.xml.rels":
            HYPERLINK_REL.format(
                target="https://example.invalid")}))
        self.assertStored("ok.xlsx", make_xlsx(
            'HYPERLINK("https://example.invalid","x")'))
        self.assertStored("a.pdf", pdf_with_uri(
            b"(https://example.invalid)"))


class TestL4SearchHiFolds(unittest.TestCase):
    def test_conjunct_variants_expand(self):
        self.assertIn("ग्यानी", expand_term("ज्ञानी"))
        self.assertIn("ज्ञानी", expand_term("ग्यानी"))
        self.assertIn("छत्रिय", expand_term("क्षत्रिय"))
        self.assertIn("क्षत्रिय", expand_term("छत्रिय"))
        # Stored fold unchanged (query-side only).
        self.assertEqual(fold_text("ज्ञानी"), "ज्ञानी")
        self.assertEqual(fold_text("क्षत्रिय"), "क्षत्रिय")

    def test_latin_folds(self):
        self.assertEqual(fold_text("Łódź"), "lodz")
        self.assertEqual(fold_text("ﬁle"), "file")
        self.assertEqual(fold_text("ＡＢＣ"), "abc")
        self.assertIn("file", expand_term("ﬁle"))

    def test_live_table_query(self):
        api = TableAPI(":memory:")
        try:
            api.create_table(
                "t", [Column("c", "text", searchable=True)], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            for value in ("ज्ञानी", "क्षत्रिय", "Łódź",
                          "ﬁle", "ＡＢＣ", "किताब"):
                api.insert("t", {"c": value}, MEMBER)

            def rows(term, op="search_hi"):
                return [r["c"] for r in api.list_rows(
                    "t", MEMBER, filters=[("c", op, term)],
                    limit=100)["rows"]]

            self.assertEqual(rows("ग्यानी"), ["ज्ञानी"])
            self.assertEqual(rows("ज्ञानी"), ["ज्ञानी"])
            self.assertEqual(rows("छत्रिय"), ["क्षत्रिय"])
            self.assertEqual(rows("lodz"), ["Łódź"])
            self.assertEqual(rows("file"), ["ﬁle"])
            self.assertEqual(rows("abc"), ["ＡＢＣ"])
            # Exact contains keeps its distinction.
            self.assertEqual(rows("ग्यानी", "contains"), [])
            self.assertEqual(rows("lodz", "contains"), [])
        finally:
            api.close()


def make_archive(path, manifest, files):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        for name, data in files.items():
            zf.writestr(name, data)


def manifest_for(files, **over):
    entries = []
    for arc, data in files.items():
        entries.append({
            "path": arc, "restore_path": arc.removeprefix("data/"),
            "kind": "file", "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()})
    manifest = {"format": "gharbase-backup", "version": 1,
                "files": entries, "file_count": len(entries),
                "total_bytes": sum(e["size"] for e in entries),
                "directories": [], "database": None}
    manifest.update(over)
    return manifest


class TestL5RestorePrefixCollision(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.root = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_verify_refuses_both_orders(self):
        for files in (
                {"data/a": b"x", "data/a/b.txt": b"y"},
                {"data/a/b.txt": b"y", "data/a": b"x"},
                # Folded twin: A file + a/b.txt.
                {"data/A": b"x", "data/a/b.txt": b"y"}):
            with self.subTest(files=list(files)):
                archive = self.root / "b.zip"
                make_archive(archive, manifest_for(files), files)
                with self.assertRaises(TamperedBackupError):
                    verify_backup(archive)
                with self.assertRaises(BackupError):
                    restore_backup(archive, self.root / "dest")
                self.assertFalse((self.root / "dest").exists())

    def test_normal_nested_files_restore(self):
        files = {"data/a/b.txt": b"y", "data/a/c.txt": b"z",
                 "data/d.txt": b"w"}
        archive = self.root / "b.zip"
        make_archive(archive, manifest_for(
            files, directories=["a"]), files)
        report = restore_backup(archive, self.root / "dest")
        self.assertEqual(report["files_restored"], 3)
        self.assertEqual(
            (self.root / "dest" / "a" / "b.txt").read_bytes(),
            b"y")

    def test_restore_fs_error_typed_no_staging_leak(self):
        files = {"data/a/b.txt": b"y"}
        archive = self.root / "b.zip"
        make_archive(archive, manifest_for(files), files)
        real_mkdir = Path.mkdir

        def boom(self, *args, **kwargs):
            if ".restore-" in str(self):
                raise OSError(17, "File exists")
            return real_mkdir(self, *args, **kwargs)

        with mock.patch.object(Path, "mkdir", boom):
            with self.assertRaises(BackupError) as caught:
                restore_backup(archive, self.root / "dest")
        self.assertNotIn(".restore-", str(caught.exception))
        self.assertFalse((self.root / "dest").exists())


if __name__ == "__main__":
    unittest.main()
