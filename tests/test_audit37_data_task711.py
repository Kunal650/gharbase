#!/usr/bin/env python3
"""Task 711 (data slice): Audit37 Data L1+L2+L3.

L1: PDF decompression amplification next filters/chains
-- the judge armed only with Flate present, so LZW
alone, [LZW RunLength], double/triple RunLength, an
indirect /Filter object, [/Crypt/RunLengthDecode],
/RL and /LZW abbreviations and escaped spellings
stored unjudged (Audit36 data-L2 single RunLength
included). Every amplifying chain is now bounded-
decoded (LZW stage with EarlyChange, indirect filter
resolution, hypothesis judging when unresolved).
L2: zip-inner next set (419/424 stored; shell/editor/
mail/CI/build/cred/launch/script/data-leak groups,
OOXML templates .dotx/.xltx unscanned) plus Audit36
data-L1 names. Refused by basename/path/extension;
notes.txt control still stores and extracts.
L3: CSV embedded pipe-formula segment ``x;|2+2``
exported unmarked. The segment scan now treats a
lead pipe after ;/tab as segment content; legit
pipes stay byte-identical.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit37_data_task711 -v
"""
from __future__ import annotations

import base64
import io
import os
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.csv_export import render_csv  # noqa: E402
from gharbase.csv_import import formula_safe_cell  # noqa: E402
from gharbase.storage import UploadJail, ValidationError  # noqa: E402

MB = 1024 * 1024
CT = ('<?xml version="1.0"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/'
      'package/2006/content-types">'
      '<Default Extension="xml" '
      'ContentType="application/xml"/></Types>')


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


def pdf(body):
    return b"%PDF-1.7\n" + body + b"\n%%EOF\n"


def stream(data, decl, length=True, extra=b""):
    decl_len = (b"/Length " + str(len(data)).encode()
                if length else b"")
    return (b"1 0 obj<<" + extra + decl_len + decl
            + b">>stream\n" + data
            + b"\nendstream endobj\n")


def rl_zeros(count):
    """RunLength stream decoding to ``count`` zeros
    (count a multiple of 128), EOD-terminated."""
    return bytes([129, 0]) * (count // 128) + bytes([128])


def lzw_encode(data, early=1):
    """PDF LZW encoder (poppler-validated shape):
    clear-table first, EOD last, width increases when
    the assigned code reaches 2**width - early."""
    table = {}
    next_code = 258
    width = 9
    bits = []

    def emit(code, w):
        for i in range(w - 1, -1, -1):
            bits.append((code >> i) & 1)

    emit(256, width)
    prefix = None
    for ch in data:
        if prefix is None:
            prefix = ch
            continue
        joined = table.get((prefix, ch))
        if joined is not None:
            prefix = joined
            continue
        emit(prefix, width)
        if next_code < 4096:
            table[(prefix, ch)] = next_code
            next_code += 1
            if next_code - 1 >= (1 << width) - early \
                    and width < 12:
                width += 1
        else:
            emit(256, width)
            table = {}
            next_code = 258
            width = 9
        prefix = ch
    if prefix is not None:
        emit(prefix, width)
    emit(257, width)
    while len(bits) % 8:
        bits.append(0)
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def lzw_zeros(count, early=1):
    """LZW stream decoding to ``count`` zeros, built
    by simulating encoder emissions (O(sqrt(count))
    codes) instead of feeding every zero byte."""
    bits = []

    def emit(code, w):
        for i in range(w - 1, -1, -1):
            bits.append((code >> i) & 1)

    width = 9
    next_code = 258
    emit(256, width)
    remaining = count
    prefix_len = 1
    remaining -= 1
    while remaining:
        max_len = max(1, next_code - 257)
        grow = min(remaining, max_len - prefix_len)
        prefix_len += grow
        remaining -= grow
        if not remaining:
            break
        # Next byte joins past the longest table entry:
        # emit the prefix, add the joined string.
        emit(0 if prefix_len == 1 else 256 + prefix_len,
             width)
        remaining -= 1
        if next_code < 4096:
            assigned = next_code
            next_code += 1
            if assigned >= (1 << width) - early \
                    and width < 12:
                width += 1
        else:
            emit(256, width)
            next_code = 258
            width = 9
        prefix_len = 1
    emit(0 if prefix_len == 1 else 256 + prefix_len,
         width)
    emit(257, width)
    while len(bits) % 8:
        bits.append(0)
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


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


class PdfNextFilterChains(StoreCase):
    @classmethod
    def setUpClass(cls):
        cls.zeros20 = b"\x00" * (20 * MB)
        cls.rl20 = rl_zeros(20 * MB)
        cls.lzw20 = lzw_zeros(20 * MB)
        cls.lzw20_early0 = lzw_zeros(20 * MB, early=0)

    def test_probe_bomb_shapes_refuse(self):
        # Single RunLength (Audit36 L2), double and
        # triple RunLength (each layer multiplies the
        # all-129 stream by 64).
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter/RunLengthDecode")))
        self.refused("a.pdf", pdf(stream(
            bytes([129, 129]) * 2600,
            b"/Filter[/RunLengthDecode"
            b"/RunLengthDecode]")))
        self.refused("a.pdf", pdf(stream(
            bytes([129, 129]) * 110,
            b"/Filter[/RunLengthDecode"
            b"/RunLengthDecode/RunLengthDecode]")))
        # LZW alone / abbreviated / chained.
        self.refused("a.pdf", pdf(stream(
            self.lzw20, b"/Filter/LZWDecode")))
        self.refused("a.pdf", pdf(stream(
            self.lzw20, b"/Filter/LZW")))
        self.refused("a.pdf", pdf(stream(
            lzw_encode(self.rl20),
            b"/Filter[/LZWDecode/RunLengthDecode]")))
        self.refused("a.pdf", pdf(stream(
            lzw_encode(self.lzw20),
            b"/Filter[/LZWDecode/LZWDecode]")))
        self.refused("a.pdf", pdf(stream(
            zlib.compress(self.lzw20, 9),
            b"/Filter[/FlateDecode/LZWDecode]")))
        # Abbreviations and escaped spellings.
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter/RL")))
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter/RunLength#44ecode")))
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filt#65r/RL")))
        self.refused("a.pdf", pdf(stream(
            self.lzw20, b"/Filter/LZ#57Decode")))
        # Crypt identity in front of RunLength.
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter[/Crypt"
            b"/RunLengthDecode]")))
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter[/Crypt/RL]")))

    def test_indirect_filter_resolution(self):
        # Filter object after the stream (array/name),
        # before the stream, and as an array element.
        self.refused("a.pdf", pdf(
            stream(self.rl20, b"/Filter 5 0 R")
            + b"5 0 obj[/RunLengthDecode]endobj\n"))
        self.refused("a.pdf", pdf(
            stream(self.rl20, b"/Filter 5 0 R")
            + b"5 0 obj/RL endobj\n"))
        self.refused("a.pdf", pdf(
            b"5 0 obj[/LZWDecode]endobj\n"
            + stream(self.lzw20, b"/Filter 5 0 R")))
        self.refused("a.pdf", pdf(
            stream(self.rl20, b"/Filter[5 0 R]")
            + b"5 0 obj/RunLengthDecode endobj\n"))
        # Unresolved (dangling) filter reference: the
        # RunLength hypothesis expands past cap.
        self.refused("a.pdf", pdf(
            stream(self.rl20, b"/Filter 9 0 R")))
        self.refused("a.pdf", pdf(
            stream(self.lzw20, b"/Filter 9 0 R")))
        # Resolved indirect image filter stores, even
        # with a large presented stream.
        jpegish = bytes(range(256)) * 800
        self.stored("a.pdf", pdf(
            stream(jpegish, b"/Filter 5 0 R")
            + b"5 0 obj/DCTDecode endobj\n"))
        self.stored("a.pdf", pdf(
            b"5 0 obj[/DCTDecode]endobj\n"
            + stream(jpegish, b"/Filter 5 0 R")))
        # Resolved indirect RunLength small stores.
        self.stored("a.pdf", pdf(
            stream(rl_zeros(1280), b"/Filter 5 0 R")
            + b"5 0 obj[/RunLengthDecode]endobj\n"))

    def test_early_change_and_parms(self):
        # EarlyChange 0 bomb, direct parms dict, parms
        # array, and indirect parms object after.
        self.refused("a.pdf", pdf(stream(
            self.lzw20_early0,
            b"/Filter/LZWDecode"
            b"/DecodeParms<</EarlyChange 0>>")))
        self.refused("a.pdf", pdf(stream(
            self.lzw20_early0,
            b"/Filter[/LZWDecode]"
            b"/DecodeParms[<</EarlyChange 0>>]")))
        self.refused("a.pdf", pdf(
            stream(self.lzw20_early0,
                   b"/Filter/LZWDecode"
                   b"/DecodeParms 6 0 R")
            + b"6 0 obj<</EarlyChange 0>>endobj\n"))
        # Legit small LZW both readings store.
        small = b"BT /F1 12 Tf (Namaste) Tj ET " * 200
        self.stored("a.pdf", pdf(stream(
            lzw_encode(small), b"/Filter/LZWDecode")))
        self.stored("a.pdf", pdf(stream(
            lzw_encode(small, early=0),
            b"/Filter/LZWDecode"
            b"/DecodeParms<</EarlyChange 0>>")))

    def test_length_variants_and_padding(self):
        # No direct length: terminator/endstream
        # bounded judging for RL, LZW, Crypt+RL.
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter/RunLengthDecode",
            length=False)))
        self.refused("a.pdf", pdf(stream(
            self.lzw20, b"/Filter/LZWDecode",
            length=False)))
        self.refused("a.pdf", pdf(stream(
            self.rl20, b"/Filter[/Crypt/RL]",
            length=False)))
        # Indirect length, object before and after.
        self.refused("a.pdf", pdf(
            b"2 0 obj " + str(len(self.rl20)).encode()
            + b" endobj\n"
            + b"1 0 obj<</Length 2 0 R"
            b"/Filter/RunLengthDecode>>stream\n"
            + self.rl20 + b"\nendstream endobj\n"))
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Length 2 0 R"
            b"/Filter/RunLengthDecode>>stream\n"
            + self.rl20 + b"\nendstream endobj\n"
            b"2 0 obj " + str(len(self.rl20)).encode()
            + b" endobj\n"))
        # Dict padded past the lookback between the
        # filter declaration and the stream keyword.
        padded = (b"1 0 obj<</Filter/RunLengthDecode"
                  b"/Length "
                  + str(len(self.rl20)).encode()
                  + b"/Pad (" + b"x" * 70000
                  + b")>>stream\n" + self.rl20
                  + b"\nendstream endobj")
        self.refused("a.pdf", pdf(padded))
        lzw_rl = lzw_encode(self.rl20)
        padded_lzw = (b"1 0 obj<</Filter[/LZWDecode"
                      b"/RunLengthDecode]/Length "
                      + str(len(lzw_rl)).encode()
                      + b"/Pad (" + b"x" * 70000
                      + b")>>stream\n" + lzw_rl
                      + b"\nendstream endobj")
        self.refused("a.pdf", pdf(padded_lzw))
        # A later bomb after a no-length small RL
        # stream still judges (resync).
        small_rl = stream(rl_zeros(1280),
                          b"/Filter/RunLengthDecode",
                          length=False)
        self.refused("a.pdf", pdf(
            small_rl + stream(self.lzw20,
                              b"/Filter/LZWDecode")))
        self.stored("a.pdf", pdf(
            small_rl + stream(rl_zeros(1280),
                              b"/Filter/RL")))

    def test_boundaries_aggregate_and_legit(self):
        cap = S.MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES
        # RunLength final exactly at cap stores, past
        # it refuses; same for LZW.
        self.stored("a.pdf", pdf(stream(
            rl_zeros(cap), b"/Filter/RunLengthDecode")))
        self.refused("a.pdf", pdf(stream(
            rl_zeros(cap + 128),
            b"/Filter/RunLengthDecode")))
        self.stored("a.pdf", pdf(stream(
            lzw_zeros(cap), b"/Filter/LZWDecode")))
        self.refused("a.pdf", pdf(stream(
            lzw_zeros(cap + MB), b"/Filter/LZWDecode")))
        # Aggregate: 4 x 16 MiB RunLength stores, a
        # fifth stream past 64 MiB refuses.
        one = stream(rl_zeros(cap),
                     b"/Filter/RunLengthDecode")
        self.stored("a.pdf", pdf(one * 4))
        self.refused("a.pdf", pdf(one * 5))
        # Chain length past the bound refuses.
        self.refused("a.pdf", pdf(stream(
            rl_zeros(1280),
            b"/Filter[" + b"/RL" * 17 + b"]")))
        # Legit chains store: ASCII85+Flate,
        # Flate+RunLength small, Crypt alone, image
        # filters, plain stream.
        comp = zlib.compress(b"hello chain" * 100, 9)
        a85 = base64.a85encode(comp, adobe=True)
        self.stored("a.pdf", pdf(stream(
            a85, b"/Filter[/ASCII85Decode"
            b"/FlateDecode]")))
        self.stored("a.pdf", pdf(stream(
            zlib.compress(rl_zeros(1280), 9),
            b"/Filter[/FlateDecode"
            b"/RunLengthDecode]")))
        self.stored("a.pdf", pdf(stream(
            b"small", b"/Filter/Crypt")))
        self.stored("a.pdf", pdf(stream(
            b"\xff\xd8\xff\xd9", b"/Filter/DCTDecode")))
        self.stored("a.pdf", pdf(stream(
            b"\x00" * 100, b"/Filter/CCITTFaxDecode",
            extra=b"/Width 10/Height 10")))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Length 5>>stream\nhello\n"
            b"endstream endobj"))
        # Chunk-split feeding judges identically.
        data = pdf(stream(
            bytes([129, 129]) * 110,
            b"/Filter[/RL/RL/RL]"))
        judge = S._PdfFlateJudge()
        verdict = False
        for start in range(0, len(data), 37):
            verdict = judge.feed(
                data[start:start + 37]) or verdict
        self.assertTrue(verdict or judge.finish())
        # Zip-inner PDF twin refuses; legit stores.
        self.refused("a.zip", zip_of([("a.pdf", pdf(
            stream(self.lzw20, b"/Filter/LZWDecode")))]))
        self.stored("a.zip", zip_of([("a.pdf", pdf(
            stream(rl_zeros(1280), b"/Filter/RL")))]))


ZIP_GROUPS = {'build-next': ['GNUmakefile',
                'BSDmakefile',
                'Kbuild',
                'SConstruct',
                'SConscript',
                'wscript',
                'Tupfile',
                'BUILD',
                'BUILD.bazel',
                'WORKSPACE',
                'WORKSPACE.bazel',
                'MODULE.bazel',
                '.bazelrc',
                'build.ninja',
                'x.ninja',
                'meson.build',
                'CMakePresets.json',
                'CMakeUserPresets.json',
                'pyproject.toml',
                'setup.cfg',
                'Pipfile',
                'environment.yml',
                '.condarc',
                'deno.json',
                'deno.jsonc',
                'bunfig.toml',
                '.yarnrc.yml',
                '.yarnrc',
                'pnpm-workspace.yaml',
                'go.mod',
                'go.work',
                '.go-version',
                'rust-toolchain.toml',
                'rust-toolchain',
                '.cargo/config.toml',
                '.cargo/config',
                '.sdkmanrc',
                '.java-version',
                '.mise.toml',
                'mise.toml',
                '.config/mise/config.toml',
                'devbox.json',
                '.goreleaser.yml',
                'Berksfile',
                'Guardfile',
                'Capfile',
                'Thorfile',
                'Dangerfile',
                'Appfile',
                'Matchfile',
                'Cartfile',
                'x.gemspec',
                'x.rake',
                'x.ru',
                'x.podspec',
                'build.sbt',
                'plugins.sbt',
                'x.sbt',
                'x.sc',
                'x.csproj',
                'x.fsproj',
                'Directory.Build.props',
                'Directory.Build.targets',
                'x.props',
                'x.targets',
                'x.sln',
                'x.pbproj',
                'x.pbxproj',
                'x.pro',
                'local.properties',
                'key.properties',
                'keystore.properties',
                'gradle.properties',
                '.lefthook.yml',
                'lefthook.yml',
                '.githooks/pre-commit',
                '.git-hooks/pre-commit',
                'hooks/pre-commit',
                'ansible.cfg',
                '.ansible.cfg',
                'netlify.toml',
                'vercel.json',
                'fly.toml',
                'render.yaml',
                'serverless.yml'],
 'ci-next': ['.forgejo/workflows/ci.yml',
             '.gitea/workflows/ci.yml',
             '.github/actions/x/action.yml',
             'action.yml',
             'action.yaml',
             '.buildkite/pipeline.yml',
             '.buildkite/hooks/pre-command',
             '.cirrus.yml',
             'codefresh.yml',
             'wercker.yml',
             'shippable.yml',
             '.build.yml',
             '.teamcity/settings.kts',
             'x.kts',
             '.appveyor.yml',
             'docker-compose.yml',
             'compose.yml',
             'compose.yaml',
             'docker-compose.override.yml',
             'Containerfile'],
 'cred-next': ['.cargo/credentials.toml',
               'credentials.toml',
               'secrets.toml',
               'secrets.ini',
               'secrets.cfg',
               'secrets.conf',
               'secrets.properties',
               '.streamlit/secrets.toml',
               '.snowflake/connections.toml',
               '.dbt/profiles.yml',
               '.config/dbt/profiles.yml',
               '.boto',
               '.s3cfg',
               '.mc/config.json',
               '.config/rclone/rclone.conf',
               'rclone.conf',
               '.terraformrc',
               '.terraform.d/credentials.tfrc.json',
               'credentials.tfrc.json',
               '.config/docker/config.json',
               '.talos/config',
               'talosconfig',
               '.azure/azureProfile.json',
               '.aws/sso/cache/token.json',
               '.aws/cli/cache/creds.json',
               '.config/configstore/firebase-tools.json',
               '.config/glab-cli/config.yml',
               '.config/tea/config.yml',
               '.config/git/config',
               '.config/git/credentials',
               '.pgpass',
               '.my.cnf',
               '.mylogin.cnf',
               '.bash_history',
               '.zsh_history',
               '.python_history',
               '.node_repl_history',
               '.mysql_history',
               '.psql_history',
               '.viminfo',
               '.config/Signal/config.json',
               '.config/TelegramDesktop/tdata/key_datas',
               'tdata/key_datas',
               'x.ldb',
               '.config/google-chrome/Local State',
               'Local State',
               'Cookies',
               'Web Data',
               'x.jsonlz4',
               '.ethereum/keystore/UTC--2024-01-01T00-00-00.000Z--abc',
               '.solana/id.json',
               '.config/solana/id.json',
               'wallet.json',
               '.electrum/wallets/default_wallet',
               'x.keys',
               '.config/sops/age/keys.txt',
               '.password-store/x.gpg',
               'x.gpg',
               'x.asc',
               'x.pgp',
               '.local/share/keyrings/login.keyring',
               'x.keyring',
               'x.kwl',
               'Library/Keychains/login.keychain-db',
               'x.keychain-db',
               'x.keychain',
               '.config/Bitwarden/data.json'],
 'data-leak-ext-next': ['x.har',
                        'x.pcap',
                        'x.pcapng',
                        'x.cap',
                        'x.etl',
                        'x.evtx',
                        'x.dmp',
                        'x.mdmp',
                        'x.hprof',
                        'x.jfr',
                        'x.heapsnapshot',
                        'x.cpuprofile',
                        'x.pdb',
                        'x.bson',
                        'x.dbf',
                        'x.arrow',
                        'x.feather',
                        'x.orc',
                        'x.mat',
                        'x.rds',
                        'x.rdata',
                        'x.sav',
                        'x.dta',
                        'x.sas7bdat',
                        'x.safetensors',
                        'x.engine',
                        'x.mlpackage',
                        'x.dotx',
                        'x.xltx',
                        'x.potx',
                        'x.ppsx',
                        'x.sldx',
                        'x.thmx',
                        'x.azw',
                        'x.kfx',
                        'x.lit',
                        'x.cbt',
                        'x.arj',
                        'x.lzh',
                        'x.ace',
                        'x.pak',
                        'x.wad',
                        'x.pk3',
                        'x.kmz',
                        'x.torrent',
                        'x.metalink',
                        'x.emlx',
                        'x.tnef',
                        'winmail.dat',
                        'x.ldif',
                        'x.abbu',
                        'x.contact',
                        'x.cer',
                        'x.p7b',
                        'x.p7s',
                        'x.crl',
                        'x.csr',
                        'x.spc',
                        'x.sst',
                        'x.sig',
                        'x.minisig',
                        'x.age',
                        'x.psd',
                        'x.ai',
                        'x.indd',
                        'x.sketch',
                        'x.xd',
                        'x.fig',
                        'x.max',
                        'x.c4d',
                        'x.skp',
                        'x.gcode',
                        'x.nc',
                        'x.drawio',
                        'x.xmind',
                        'x.mpkg',
                        'x.xip',
                        'x.sparsebundle',
                        'x.cdr',
                        'x.nrg',
                        'x.mdf'],
 'editor-next': ['.emacs',
                 '.spacemacs',
                 '.gvimrc',
                 '.ideavimrc',
                 '.nanorc',
                 '.exrc',
                 '.config/nvim/init.vim',
                 'plugin/x.vim',
                 'x.vim',
                 '.config/emacs/init.el',
                 '.emacs.d/init.el',
                 'x.el',
                 'x.scm',
                 'x.rkt',
                 'x.lisp',
                 '.config/helix/languages.toml',
                 '.zed/tasks.json',
                 '.zed/settings.json',
                 '.config/zed/settings.json',
                 '.vscode/settings.json',
                 '.vscode/launch.json',
                 '.vscode/extensions.json',
                 'x.code-workspace',
                 '.fleet/run.json',
                 '.idea/runConfigurations/x.xml'],
 'launch-next': ['Library/LaunchDaemons/x.plist',
                 'x.plist',
                 'x.mobileconfig',
                 'x.provisionprofile',
                 'x.mobileprovision',
                 'x.shortcut',
                 'x.alfredworkflow',
                 'x.kmmacros',
                 'x.inetloc',
                 'x.appinstaller',
                 'x.msu',
                 'x.mst',
                 'x.ppkg',
                 'x.esd',
                 'x.air',
                 'x.ear',
                 'x.ica',
                 'x.rdp',
                 'x.vnc',
                 'x.remmina',
                 'x.directory',
                 'x.kdelnk',
                 'x.target',
                 'x.slice',
                 'x.scope',
                 'x.nspawn',
                 'x.link',
                 'x.netdev',
                 'x.network',
                 'x.rules',
                 'x.policy',
                 'x.pkla',
                 'crontab',
                 '.crontab',
                 'cron.d/x',
                 'anacrontab',
                 'x.cron'],
 'mail-forward-exec': ['.forward',
                       '.procmailrc',
                       '.fetchmailrc',
                       '.muttrc',
                       '.mailrc',
                       '.offlineimaprc',
                       '.mbsyncrc',
                       '.msmtprc',
                       '.curlrc',
                       '.wgetrc',
                       '.config/aerc/accounts.conf',
                       '.config/msmtp/config',
                       '.rhosts',
                       '.shosts',
                       'hosts.equiv',
                       '.xprofile',
                       '.xinitrc',
                       '.xsession',
                       '.Xresources',
                       '.pam_environment',
                       '.config/environment.d/x.conf'],
 'script-ext-next': ['x.awk',
                     'x.sed',
                     'x.jq',
                     'x.exp',
                     'x.luac',
                     'x.moon',
                     'x.cljs',
                     'x.cljc',
                     'x.hrl',
                     'x.lhs',
                     'x.cabal',
                     'x.mm',
                     'x.h',
                     'x.hpp',
                     'x.cc',
                     'x.cxx',
                     'x.cu',
                     'x.bas',
                     'x.frm',
                     'x.cls',
                     'x.ascx',
                     'x.asa',
                     'x.asax',
                     'x.master',
                     'x.jspf',
                     'x.tag',
                     'x.gsp',
                     'x.cfc',
                     'x.rhtml',
                     'x.haml',
                     'x.slim',
                     'x.ejs',
                     'x.njk',
                     'x.jinja2',
                     'x.j2',
                     'x.liquid',
                     'x.twig',
                     'x.tpl',
                     'x.inc',
                     'x.module',
                     'x.theme',
                     'x.wsgi',
                     'x.pxd',
                     'x.rpy',
                     'x.rpyc',
                     'x.wat',
                     'x.sol',
                     'x.vy',
                     'x.dhall',
                     'x.jsonnet',
                     'x.libsonnet',
                     'x.cue',
                     'x.star',
                     'x.gd',
                     'x.tscn',
                     'x.tres',
                     'project.godot',
                     'x.uproject',
                     'x.uplugin',
                     'x.unity',
                     'x.prefab',
                     'x.sb3',
                     'x.aia',
                     'x.beam',
                     'x.ez',
                     'x.ml',
                     'x.re'],
 'shell-startup-next': ['.cshrc',
                        '.tcshrc',
                        '.kshrc',
                        '.xonshrc',
                        '.ashrc',
                        '.mkshrc',
                        '.login',
                        '.logout',
                        '.bash_logout',
                        '.zlogin',
                        '.zlogout',
                        '.config/nushell/config.nu',
                        '.config/nushell/env.nu',
                        'x.nu',
                        '.config/elvish/rc.elv',
                        'x.elv',
                        '.config/xonsh/rc.xsh',
                        'x.xsh',
                        '.Rprofile',
                        '.Renviron',
                        '.julia/config/startup.jl']}

AUDIT36_NAMES = [
    ".bash_aliases", ".travis.yml", "Fastfile",
    ".aws/config", "Library/LaunchAgents/x.plist",
    "x.duckdb", "x.crt",
]


def _inner_refused_by_set(name):
    basename = name.rsplit("/", 1)[-1]
    return S._is_dangerous_inner_name(name.lower()) or any(
        "." + segment in S._DANGEROUS_INNER_EXTENSIONS
        for segment in basename.lower().split(".")[1:])


class ZipInnerNextSet(StoreCase):
    def test_full_candidate_set_refused_by_set(self):
        candidates = [name for group in ZIP_GROUPS.values()
                      for name in group]
        self.assertEqual(len(candidates), 424)
        stored = [name for name in candidates
                  if not _inner_refused_by_set(name)]
        self.assertEqual(stored, [])
        for name in AUDIT36_NAMES:
            self.assertTrue(_inner_refused_by_set(name),
                            name)

    def test_representative_store_refusals(self):
        representatives = [
            ".cshrc", ".config/nushell/config.nu",
            ".Rprofile", ".emacs", ".vscode/settings.json",
            ".zed/tasks.json", "x.code-workspace",
            ".forward", ".curlrc", ".xinitrc",
            ".forgejo/workflows/ci.yml", "action.yml",
            "docker-compose.yml", "Containerfile",
            "GNUmakefile", "pyproject.toml", "go.mod",
            ".cargo/config.toml", "hooks/pre-commit",
            "secrets.toml", ".dbt/profiles.yml",
            ".aws/sso/cache/token.json", ".pgpass",
            ".bash_history", "wallet.json", "x.gpg",
            "Library/LaunchDaemons/x.plist", "x.plist",
            "x.rdp", "x.target", "crontab", "cron.d/x",
            "x.awk", "x.h", "x.jinja2", "x.sol",
            "project.godot", "x.har", "x.pcap",
            "x.safetensors", "x.dotx", "x.xltx",
            "x.torrent", "x.cer", "x.psd", "x.gcode",
        ] + AUDIT36_NAMES
        for name in representatives:
            with self.subTest(name=name):
                self.refused(
                    "a.zip", zip_of([(name, b"payload")]))

    def test_ooxml_template_inner_macro_dde_refuse(self):
        docx_macro = zip_of([
            ("[Content_Types].xml", CT),
            ("word/document.xml", "<document/>"),
            ("word/vbaProject.bin", b"macro")])
        self.refused("a.zip", zip_of(
            [("x.dotx", docx_macro)]))
        xlsx_dde = zip_of([
            ("[Content_Types].xml", CT),
            ("xl/workbook.xml", "<workbook/>"),
            ("xl/worksheets/sheet1.xml",
             "<worksheet><sheetData><row><c><f>"
             "DDE(\"cmd\";\"/C calc\")</f></c></row>"
             "</sheetData></worksheet>")])
        self.refused("a.zip", zip_of(
            [("x.xltx", xlsx_dde)]))
        # Clean inner docx/xlsx still store.
        clean_docx = zip_of([
            ("[Content_Types].xml", CT),
            ("word/document.xml", "<document/>")])
        self.stored("a.zip", zip_of(
            [("x.docx", clean_docx)]))

    def test_legit_zip_stores_and_extracts(self):
        entries = [("notes.txt", b"namaste duniya"),
                   ("data.csv", b"a,b\n1,2\n"),
                   ("config.json", b"{}"),
                   ("settings.json", b"{}"),
                   ("tasks.json", b"{}"),
                   ("other/config", b"hello"),
                   ("readme.md", b"# Namaste\n")]
        record = self.stored("a.zip", zip_of(entries))
        _dest, extracted = self.jail.extract_zip(
            "o", record.id)
        self.assertEqual(set(extracted),
                         {name for name, _ in entries})


class CsvPipeFormulaSegment(unittest.TestCase):
    def test_pipe_segment_marked(self):
        cases = {
            "x;|2+2": "x;'|2+2",
            "x\t|2+2": "x\t'|2+2",
            'x;"|2+2': "x;'\"|2+2",
            "x; |2+2": "x;' |2+2",
            "x;|2+2;y": "x;'|2+2;y",
            "x;|cmd|' /C calc'!A0":
                "x;'|cmd|' /C calc'!A0",
            # Pre-existing segment marking unchanged.
            "x;=2+2": "x;'=2+2",
            "x;@SUM(1)": "x;'@SUM(1)",
            "x|=2+2": "x|'=2+2",
            "|2+2": "'|2+2",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(formula_safe_cell(raw),
                                 expected)

    def test_legit_pipes_unchanged(self):
        for raw in ("a|b", "x|2+2", "a||b", "x;y",
                    "pipe | separated | text",
                    "x;-5", "a;b|c"):
            with self.subTest(raw=raw):
                self.assertEqual(formula_safe_cell(raw),
                                 raw)

    def test_render_csv_marks_pipe_segment(self):
        result = render_csv(["c"], [{"c": "x;|2+2"}])
        self.assertIn(b"x;'|2+2", result["body"])


if __name__ == "__main__":
    unittest.main()
