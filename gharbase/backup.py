"""GharBase backup / export / restore (Task 16 of 10,000).

Python standard library only. A backup is a plain ZIP archive containing:

    manifest.json          format, version, created-at, per-file size + SHA-256
    data/<relative path>   every regular file from the data directory
    data/<db relative>     SQLite snapshot (if the DB lives in the data dir)
    database/<db name>     SQLite snapshot (if the DB lives elsewhere)

The SQLite snapshot is taken with the sqlite3 online backup API
(``Connection.backup``), never by copying a live database file, so a
backup taken while the server is running is consistent. Audit14
platform M2: auxiliary SQLite payloads (jobs.db, audit.db,
storage/metadata.sqlite3, any *.db/*.sqlite3 with a SQLite header
or live sidecar) get the same snapshot treatment -- a plain copy
dropped WAL-only rows silently -- and are recorded in the
manifest's ``auxiliary_databases`` with row counts that verify and
restore integrity-check. A non-SQLite file with a .db name still
rides as a plain file.

HONEST LABELLING: backups are NOT encrypted. Python's standard library
has no AEAD cipher (no AES-GCM, no ChaCha20-Poly1305) and no Ed25519,
and this project never hand-rolls cryptography (Wave 1 Task 5). Legacy
ZIP passwords (ZipCrypto) are not used either -- that would be fake
security. Whoever gets the backup file gets the whole data:
"Ye file jiske paas gayi, uske paas pura data gaya."
Encrypted backups wait for a declared, vetted crypto dependency.

The manifest SHA-256 hashes detect corruption and casual tampering.
They do NOT prove authenticity: someone who can rewrite the archive
can also rewrite the manifest. Signing needs the same vetted
dependency decision.

Restore safety:
- every archive entry and manifest path is checked for zip-slip
  (absolute paths, ``..`` components, backslashes, drive letters,
  NUL bytes, symlink entries) before anything is written;
- every file's size and SHA-256 must match the manifest, and the
  archive must contain exactly the files the manifest lists;
- the destination must be fresh (missing or empty) -- restore never
  overwrites an existing install;
- extraction happens in a staging directory and is only moved into
  place after the restored database opens, passes
  ``PRAGMA integrity_check``, and its per-table row counts match the
  manifest.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import unicodedata
import zipfile
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import __version__
from ._zipbound import ZipBoundError, bounded_zip_entry_count
from .scheduler import SYSTEM_INTERVAL_SCHEDULES

__all__ = [
    "BackupError",
    "TamperedBackupError",
    "UnsafePathError",
    "create_backup",
    "verify_backup",
    "restore_backup",
    "is_runtime_restore_path",
    "is_secret_restore_path",
    "fold_restore_path",
    "MANIFEST_NAME",
    "FORMAT_VERSION",
    "MODULE_VERSION",
    "DEFAULT_RUNTIME_EXCLUDES",
    "DEFAULT_SECRET_EXCLUDES",
    "SHARED_BACKUP_EXCLUDES",
]

MANIFEST_NAME = "manifest.json"
FORMAT_NAME = "gharbase-backup"
FORMAT_VERSION = 1
# Task 68 (rehearsal G4): single source of truth -- the manifest's
# module_version is the app version, never a second hand-kept label
# (it sat at 0.1.0 while the app said 0.2.0).
MODULE_VERSION = __version__

_CHUNK = 1024 * 1024
# Zip-bomb guardrails (generous for a dukaan/school laptop, finite on purpose).
DEFAULT_MAX_ENTRIES = 100_000
DEFAULT_MAX_TOTAL_BYTES = 10 * 1024**3
# Audit34 platform L1: next secret files. One shared shape
# table drives both the create-side excludes (generated
# mirror below, appended to DEFAULT_SECRET_EXCLUDES) and
# is_secret_restore_path, so the two cannot drift apart
# (the Cookies.binarycookies parity gap was exactly that
# drift). Shapes: next app data.json parents (any root:
# .config/, Library/Application Support/, AppData/
# Roaming/, .local/share/), health/legal/finance doc
# stems (-report.pdf + .json/.csv/.xlsx/.docx), bare
# secret stems in next extensions, archive/disk-image
# bases x extensions, Firefox session/identity files,
# Safari History / Messages chat.db, adbkey.pub.
# Deliberate remainders ship: notes.txt and generic data
# exports (users/customers/payroll/... .csv/.xlsx,
# Audit31-33 decision -- ordinary intended backup
# content; the same bases as archives/disk images are
# secret). token.json / other/account.json stay legal
# (Audit25/28 neighbours; .txt/.json bare forms are the
# enumerated Audit33 set, not this shape).
_AUDIT34_APP_DATA_PARENTS = frozenset({
    "hue", "shelly", "sonoff", "tuya", "ring", "nest",
    "arlo", "wyze", "eufy", "reolink", "mikrotik", "fortinet",
    "cisco", "juniper", "slack", "discord", "telegram", "whatsapp",
    "signal", "element", "plex", "jellyfin", "emby", "kodi",
    "sonos", "bose", "whirlpool", "maytag", "kitchenaid", "thermador",
    "smeg", "viking", "subzero", "liebherr", "beko", "candy",
    "hoover", "hotpoint", "indesit", "zanussi", "vestel", "telefunken",
    "blaupunkt", "loewe", "technisat", "humax", "dreambox", "formuler",
    "octagon", "postgres", "mysql", "mongodb", "redis", "elasticsearch",
    "opensearch", "solr", "algolia", "meilisearch", "typesense", "snowflake",
    "bigquery", "redshift", "databricks", "kafka", "rabbitmq", "kubernetes",
    "docker", "podman", "rancher", "portainer", "helm", "datadog",
    "newrelic", "dynatrace", "sentry", "rollbar", "bugsnag", "mixpanel",
    "amplitude", "segment", "wordpress", "drupal", "joomla", "magento",
    "shopify", "squarespace", "wix", "webflow", "notion", "coda",
    "clickup", "monday", "asana", "trello", "airtable", "obsidian",
    "logseq", "joplin", "standardnotes", "simplenote", "evernote", "onenote",
    "dropbox", "googledrive", "onedrive", "iclouddrive", "box", "sync",
    "mega", "pcloud", "internxt", "filen", "protondrive",
})
_AUDIT34_DOC_STEMS = frozenset({
    "mri", "ct-scan", "xray", "biopsy", "mammogram", "pregnancy",
    "fertility", "menstrual", "std", "syphilis", "addiction", "rehab",
    "suicide-risk", "iq", "bmi", "blood-pressure", "tsh", "ferritin",
    "psa", "dna", "brca", "hla", "fingerprint", "face",
    "pm-kisan", "ayushman", "abha", "jan-dhan", "atal-pension", "sukanya",
    "kisan-credit", "tan", "cin", "din", "iec", "drug-license",
    "bar-council", "visa", "oci", "portfolio", "holdings", "capital-gains",
    "tds", "eway-bill", "search-history", "watch-history", "call-history", "chat-history",
    "deleted-messages", "diary", "journal", "therapy", "payslip", "form16",
    "employee", "leave", "roll-number", "marksheet", "transcript", "victim",
    "prisoner", "parole", "will", "poa", "gift-deed", "lease",
    "alimony", "custody", "caste", "domicile", "transfer", "permit",
    "iccid", "imsi", "mac-address", "ip-address", "license-key", "gift-card",
    "recovery-code",
})
_AUDIT34_BARE_SECRET_STEMS = frozenset({
    "seed", "mnemonic", "recovery", "totp", "otp", "pin",
    "passwords", "api-keys", "private", "key", "keys", "credential",
    "credentials", "auth", "session", "cookie", "cookies", "history",
    "bookmarks", "wallet", "secret", "secrets", "token", "tokens",
    "access-token", "refresh-token", "backup-codes", "seed-phrase", "private-key", "ssh-key",
    "gpg-key", "signing-key", "encryption-key", "master-key", "recovery-code", "license-key",
    "product-key", "gift-card", "vault", "keystore", "truststore", "certificate",
    "cert", "identity", "identities", "account", "accounts", "login",
    "logins",
})
_AUDIT34_BARE_SECRET_EXTS = frozenset({
    "yaml", "yml", "toml", "ini", "cfg", "conf",
    "env", "bak", "old", "orig", "save", "swp",
    "tmp", "log", "md", "docx", "xlsx", "csv",
    "xml", "plist", "db", "sqlite",
})
_AUDIT34_ARCHIVE_BASES = frozenset({
    "backup", "data", "files", "documents", "photos", "videos",
    "music", "archive", "export", "dump", "db", "database",
    "users", "customers", "payroll", "salary", "patients", "students",
    "employees",
})
_AUDIT34_ARCHIVE_EXTS = (
    "snapshot", "tar.bz2", "tar.zst", "sql.bz2", "tar.gz", "tar.xz",
    "sql.gz", "sql.xz", "backup", "mirror", "qcow2", "clone",
    "tbz2", "tzst", "vhdx", "vmdk", "dump", "rar",
    "tar", "tgz", "txz", "zip", "bz2", "zst",
    "lz4", "cab", "iso", "img", "dmg", "vhd",
    "ova", "ovf", "bak", "7z", "gz", "xz",
    "br",
)
_AUDIT34_SECRET_BASENAMES = frozenset({
    "recovery.jsonlz4", "session-state.json", "addonstartup.json.lz4", "sitesecurityservicestate.txt", "favicons.sqlite", "credentialstate.sqlite",
    "identity.sqlite", "chat.db", "adbkey.pub", "cookies.binarycookies",
})


def _audit34_core_secret(core: str) -> bool:
    """Audit34 L1 basename shapes (see table above)."""
    if core in _AUDIT34_SECRET_BASENAMES:
        return True
    if core in _AUDIT34_BARE_SECRET_STEMS:
        return True
    stem, dot, ext = core.rpartition(".")
    if dot and stem in _AUDIT34_BARE_SECRET_STEMS \
            and ext in _AUDIT34_BARE_SECRET_EXTS:
        return True
    if core.endswith("-report.pdf") \
            and core[:-len("-report.pdf")] \
            in _AUDIT34_DOC_STEMS:
        return True
    if dot and stem in _AUDIT34_DOC_STEMS and ext in (
            "json", "csv", "xlsx", "docx"):
        return True
    for arch_ext in _AUDIT34_ARCHIVE_EXTS:
        suffix = "." + arch_ext
        if core.endswith(suffix) and core[:-len(suffix)] \
                in _AUDIT34_ARCHIVE_BASES:
            return True
    return False


def _audit34_secret_excludes() -> tuple:
    """fnmatch mirror of the Audit34 shapes above."""
    patterns = []
    for app in sorted(_AUDIT34_APP_DATA_PARENTS):
        patterns += [f"{app}/data.json",
                     f"*/{app}/data.json"]
    for stem in sorted(_AUDIT34_DOC_STEMS):
        for name in (f"{stem}-report.pdf",
                     f"{stem}.json", f"{stem}.csv",
                     f"{stem}.xlsx", f"{stem}.docx"):
            patterns += [name, f"*/{name}"]
    for stem in sorted(_AUDIT34_BARE_SECRET_STEMS):
        patterns += [stem, f"*/{stem}"]
        for ext in sorted(_AUDIT34_BARE_SECRET_EXTS):
            patterns += [f"{stem}.{ext}",
                         f"*/{stem}.{ext}"]
    for base in sorted(_AUDIT34_ARCHIVE_BASES):
        for ext in _AUDIT34_ARCHIVE_EXTS:
            patterns += [f"{base}.{ext}",
                         f"*/{base}.{ext}"]
    for name in sorted(_AUDIT34_SECRET_BASENAMES):
        patterns += [name, f"*/{name}"]
    patterns += ["safari/history.db",
                 "*/safari/history.db",
                 "messages/chat.db",
                 "*/messages/chat.db"]
    return tuple(patterns)


_AUDIT34_SECRET_EXCLUDES = _audit34_secret_excludes()

# Audit35 platform L1: next secret files. One shared
# shape table drives the create-side excludes
# (generated mirror below, appended to
# DEFAULT_SECRET_EXCLUDES) and is_secret_restore_path,
# so the two cannot drift (the Cookies2.binarycookies
# parity gap was exactly that drift). Shapes: next app
# data.json parents (any root), health/legal/finance
# doc stems (-report.pdf + .json/.csv/.xlsx/.docx),
# bare passkey/WebAuthn/FIDO/passphrase/vault/safe/
# locker/ATM/UPI/card/SIM/PUK/PIN/OTP/TOTP/MFA/auth/
# secret/access/entry/door/gate/alarm code stems in
# next extensions, archive/mail bases x extensions,
# Chromium/Firefox/Safari/Mail/Calendar/Notes/Photos/
# Health/Wallet next files, cloud/dev dotfile next
# forms (numbered twins included). Deliberate
# remainders ship: notes.txt and generic data exports
# (users/customers/... .csv/.xlsx, vendors.csv /
# suppliers.csv plurals, other/data.json,
# other/account.json, token.json, id_rsa.pub,
# client.crt, bare composer.json, .vscode/settings
# .json). .gitconfig flips to secret (credential
# helper / fsmonitor / insteadOf can carry a token;
# supersedes the Audit26/27 legit pin).
_AUDIT35_APP_DATA_PARENTS = frozenset({
    "adamaudio", "adata", "aeotec", "airfiber", "airmax",
    "antelope", "anthem", "apollo", "aqara", "arcam",
    "archer", "asus", "atc", "audient", "behringer",
    "blueiris", "bosch", "bowers", "buffalo", "cambium",
    "cambridge", "caseta", "clash", "cnmaestro", "cnwave",
    "corsair", "covr", "crucial", "cync", "dali",
    "deco", "distressor", "dlink", "drobo", "edgerouter",
    "edgeswitch", "elac", "emotiva", "engenius", "epmp",
    "esphome", "etherhaul", "fairchild", "feit", "fibaro",
    "focal", "focusrite", "fortianalyzer", "fortimanager", "frigate",
    "geeni", "genelec", "gskill", "hanwhatechwin", "harbeth",
    "hassio", "hikvision", "hitachi", "homeassistant", "homey",
    "hubitat", "hysteria", "inovelli", "integra", "jvc",
    "kef", "kenwood", "kingston", "klipsch", "krk",
    "lacie", "leviton", "lexar", "linksys", "loon",
    "lutron", "lyra", "mackie", "mihomo", "mikrotik",
    "monitoraudio", "motu", "multy", "nad", "naiveproxy",
    "nanostation", "nebula", "netgear", "neve", "nighthawk",
    "omada", "orbi", "outline", "panasonic", "panorama",
    "paradigm", "parasound", "pmc", "pny", "polk",
    "presonus", "prismaaccess", "pritunl", "proac", "pultec",
    "qacoustics", "qnap", "quantumult", "radwin", "readynas",
    "rme", "rog", "rotel", "routeros", "samsung",
    "sandisk", "seagate", "shadowrocket", "shadowsocks", "shinobi",
    "siklu", "singbox", "smartthings", "sony", "spendor",
    "ssl", "stash", "surge", "svs", "synology",
    "tannoy", "tasmota", "teamgroup", "terramaster", "toshiba",
    "tplink", "trojan", "tuic", "ubiquiti", "unifi",
    "universalaudio", "v2ray", "velop", "vera", "vigi",
    "westerndigital", "wharfedale", "wilkins", "wireguard", "xray",
    "zenwifi", "zoneminder", "zooz", "zyxel",
})
_AUDIT35_DOC_STEMS = frozenset({
    "accused", "admission-fee", "advisor", "affidavit", "airway-bill",
    "allergen-panel", "allergy-history", "alzheimer", "amfi", "ancestry",
    "angiogram", "appeal", "apprentice", "arbitration", "arn",
    "arthroscopy", "assignee", "attendant", "attestation", "authenticator",
    "ballistic", "bank-guarantee", "beneficiary", "bill-of-entry", "bill-of-lading",
    "blood-bank", "bnp", "bone-density", "brain-mapping", "brokerage",
    "bronchoscopy", "browser-history", "brucella", "call-transcript", "card-expiry",
    "card-limit", "caregiver", "cash-limit", "caution-deposit", "cd4",
    "cd8", "cgst", "challan", "chat-transcript", "cheque",
    "cif", "circle-rate", "claim-amount", "clinic-registration", "clipboard-history",
    "coldcard", "colonoscopy", "commission", "complainant", "confession",
    "constituency", "consultant", "convict", "copyright", "counsellor",
    "credit-card", "crp", "csr", "customs-duty", "cystogram",
    "cystoscopy", "d-dimer", "dealer", "debit-card", "demand-draft",
    "dementia", "dengue", "dental-history", "depression-score", "dexa",
    "diet-history", "discharge-summary", "distributor", "doppler", "download-history",
    "duty-drawback", "dying-declaration", "e-shram", "earnest-money", "electoral-roll",
    "encashment", "epf", "esi", "esr", "euin",
    "exome", "export-incentive", "eye-history", "factory-license", "fastag",
    "fcra", "fellowship", "fetal-weight", "fido", "fitness-certificate",
    "fixed-asset", "fleet-card", "forensic", "frailty", "franchise-fee",
    "franchisor", "fssai", "fuel-card", "gait-speed", "gastroscopy",
    "genome", "goodwill", "gratuity", "grip-strength", "gst-notice",
    "guarantor", "handwriting", "haplogroup", "hardware-token", "hbsag",
    "hbv", "hcv", "hiv-viral-load", "homocysteine", "honorarium",
    "hospital-registration", "hostel-fee", "household", "hra", "hysteroscopy",
    "iban", "ifsc", "igst", "insomnia-score", "insurance-claim",
    "intangible", "intern", "inventory", "job-card", "karyotype",
    "lab-history", "lactate", "laparoscopy", "ledger-device", "letter-of-credit",
    "licensee", "licensor", "liquor-license", "location-history", "lpg",
    "lta", "malaria", "mandate", "mania-score", "meal-voucher",
    "medication-history", "meeting-transcript", "mentor", "mess-fee", "metabolomics",
    "mgnrega", "micr", "microbiome", "migraine", "model-weights",
    "mood-history", "muscle-mass", "myelogram", "nach", "narco",
    "nominee", "notice-pay", "nps", "ocd-score", "ovarian-reserve",
    "overdraft", "passkey", "patent", "pay-order", "payable",
    "pension", "pet-scan", "physiotherapist", "pmay", "polling-station",
    "polygraph", "postmortem", "pran", "prepaid-card", "prescription",
    "prompt-history", "property-tax", "proteomics", "psychiatrist", "psychologist",
    "psychosis-score", "ration-card", "receivable", "referral", "remittance",
    "retailer", "ria", "routing", "royalty", "sale-consideration",
    "scholarship", "sebi", "security-deposit", "security-key", "seizure",
    "severance", "sgst", "shipping-bill", "sleep-history", "smart-card",
    "sort-code", "source-code", "sperm-morphology", "stamp-duty", "stipend",
    "stock-statement", "subcontractor", "sum-assured", "supplier", "surety",
    "surgery-history", "swift", "symptom-history", "tax-notice", "tb-culture",
    "telomere", "trade-license", "trade-secret", "trademark", "trainee",
    "training-data", "transport-fee", "tremor", "trezor", "tribunal",
    "troponin", "tuition-fee", "uan", "udyam", "ujjwala",
    "urogram", "vaccination-history", "vakalatnama", "vdrl", "vendor",
    "venogram", "virtual-card", "viscera", "vo2-max", "voice-transcript",
    "voter-serial", "ward", "webauthn", "wholesaler", "widal",
    "witness", "workout-history", "yubikey",
})
_AUDIT35_BARE_SECRET_STEMS = frozenset({
    "access-code", "alarm-code", "atm-pin", "attestation", "auth-code",
    "authenticator", "backup-phrase", "card-pin", "coldcard", "combination-code",
    "door-code", "entry-code", "fido", "gate-code", "hardware-token",
    "ledger", "locker-code", "locker-password", "master-password", "mfa-code",
    "mnemonic-phrase", "otp-code", "padlock-code", "passkey", "passphrase",
    "pin-code", "puk-code", "recovery-phrase", "safe-code", "safe-password",
    "secret-code", "security-key", "seed-phrase", "sim-pin", "smart-card",
    "totp-code", "trezor", "upi-pin", "vault-code", "vault-password",
    "webauthn", "yubikey",
})
_AUDIT35_BARE_SECRET_EXTS = frozenset({
    "properties", "envrc", "txt", "text", "data",
    "bin", "dat", "key", "pem", "crt",
    "cer", "der", "p12", "pfx", "jks",
    "keystore", "truststore", "kdbx", "agilekeychain", "opvault",
    "1pux", "bitwarden", "keepass", "vault", "safe",
    "locker",
})
_AUDIT35_ARCHIVE_EXTS = (
    "tar.lz4", "tar.br", "tar.lz", "tar.lzo", "tar.z",
    "tar.7z", "zipx", "rar5", "ace", "arj",
    "lha", "lzh", "sit", "sitx", "sea",
    "hqx", "binhex", "uue", "xxencode", "mime",
    "eml", "msg", "pst", "ost", "mbox",
    "maildir",
)
_AUDIT35_SECRET_BASENAMES = frozenset({
    ".gitconfig", "cookies2.binarycookies",
    "azureprofile.json", "calendar.sqlitedb",
    "healthdb.sqlite", "cloudtabs.db",
    "topsites.plist", "lastsession.plist",
    "usernotificationpermissions.plist",
})
# Path-shaped stores: ancestor dir is part of the
# shape, so the same basename elsewhere stays
# ordinary (other/times.json, other/user.js,
# other/bookmarks.plist, other/wallet.db ship).
_AUDIT35_PATH_STORES = (
    (frozenset({"firefox", ".mozilla", "thunderbird",
                ".thunderbird"}),
     frozenset({"sessioncheckpoints.json", "times.json",
                "compatibility.ini", "user.js",
                "search.json.mozlz4", "handlers.json",
                "content-prefs.sqlite",
                "permissions.sqlite", "prefs.js",
                "extensions.json", "addons.json"})),
    (frozenset({"safari"}),
     frozenset({"bookmarks.plist", "topsites.plist",
                "cloudtabs.db", "downloads.plist",
                "lastsession.plist",
                "usernotificationpermissions.plist",
                "history.db"})),
    (frozenset({"mail"}),
     frozenset({"envelope_index"})),
    (frozenset({"calendars", "calendar"}),
     frozenset({"calendar.sqlitedb"})),
    (frozenset({"reminders"}),
     frozenset({"reminders.db"})),
    (frozenset({"notes"}),
     frozenset({"notes.sqlite"})),
    (frozenset({"photos"}),
     frozenset({"photos.sqlite"})),
    (frozenset({"health"}),
     frozenset({"healthdb.sqlite"})),
    (frozenset({"wallet"}),
     frozenset({"wallet.db"})),
    (frozenset({".azure", "azure"}),
     frozenset({"azureprofile.json",
                "msal_token_cache.json"})),
    (frozenset({"containers"}),
     frozenset({"policy.json"})),
    (frozenset({"helm", ".helm"}),
     frozenset({"config.json"})),
    (frozenset({".terraform.d", "terraform.d"}),
     frozenset({"lock.json"})),
    (frozenset({"keyrings"}),
     frozenset({"user.keystore"})),
    (frozenset({"git", ".git"}),
     frozenset({"config"})),
    (frozenset({".gem", "gem"}),
     frozenset({"gemrc"})),
    (frozenset({".ivy2", "ivy2"}),
     frozenset({"ivysettings.xml"})),
    (frozenset({".sbt", "sbt"}),
     frozenset({"repositories"})),
    (frozenset({"composer", ".composer"}),
     frozenset({"composer.json"})),
    (frozenset({".pub-cache", "pub-cache"}),
     frozenset({"index.json"})),
    (frozenset({".android", "android"}),
     frozenset({"adb_usb.ini"})),
    (frozenset({"keychains"}),
     frozenset({"metadata.keychain-db"})),
    (frozenset({"cookies"}),
     frozenset({"cookies2.binarycookies",
                "cookies.binarycookies"})),
)
_AUDIT35_NUMBERED_DOTFILE_RE = re.compile(
    r"\.(?:netrc|curlrc|wgetrc|npmrc|yarnrc|pnpmrc|"
    r"pypirc|condarc|vault-token|consul-token|"
    r"nomad-token|boundary-token)[0-9]+\Z")
_AUDIT35_NUMBERED_BASENAME_RE = re.compile(
    r"(?:\.bunfig\.toml|gradle\.properties|"
    r"nuget[0-9]*\.config|kdewallet[0-9]*\.kwl)"
    r"[0-9]*\Z")


def _audit35_core_secret(core: str) -> bool:
    """Audit35 L1 basename shapes (see table above)."""
    if core in _AUDIT35_SECRET_BASENAMES:
        return True
    if core.endswith((".binarycookies",
                      ".keychain-db")):
        return True
    if _AUDIT35_NUMBERED_DOTFILE_RE.match(core) \
            or _AUDIT35_NUMBERED_BASENAME_RE.match(core):
        return True
    if core in _AUDIT35_BARE_SECRET_STEMS:
        return True
    stem, dot, ext = core.rpartition(".")
    if dot and stem in _AUDIT35_BARE_SECRET_STEMS \
            and ext in _AUDIT35_BARE_SECRET_EXTS:
        return True
    if core.endswith("-report.pdf") \
            and core[:-len("-report.pdf")] \
            in _AUDIT35_DOC_STEMS:
        return True
    if dot and stem in _AUDIT35_DOC_STEMS and ext in (
            "json", "csv", "xlsx", "docx"):
        return True
    for arch_ext in _AUDIT35_ARCHIVE_EXTS:
        suffix = "." + arch_ext
        if core.endswith(suffix) and core[:-len(suffix)] \
                in _AUDIT34_ARCHIVE_BASES:
            return True
    return False


def _audit35_path_secret(part_cores, cores) -> bool:
    """Audit35 L1 path-shaped stores (see table)."""
    ancestors = {c for pc in part_cores[:-1] for c in pc}
    if "data.json" in cores and ancestors & \
            _AUDIT35_APP_DATA_PARENTS:
        return True
    for anc_set, names in _AUDIT35_PATH_STORES:
        if ancestors & anc_set and \
                any(c in names for c in cores):
            return True
    # Numbered config/credentials twins under their
    # tool dirs (.aws/credentials2, .kube/config2,
    # .docker/config2.json, .config/op/config2,
    # .pulumi/credentials2.json,
    # .gradle/gradle.properties2).
    if ancestors & {".aws", "aws", ".pulumi", "pulumi"} \
            and any(re.fullmatch(
                r"credentials[0-9]+(\.json)?", c)
                for c in cores):
        return True
    if ancestors & {".kube", "kube", ".docker",
                     "docker", "op", ".op"} \
            and any(re.fullmatch(
                r"config[0-9]+(\.json)?", c)
                for c in cores):
        return True
    if ancestors & {".gradle", "gradle"} and any(
            re.fullmatch(r"gradle\.properties[0-9]+", c)
            for c in cores):
        return True
    # Android emulator config (.android/avd/*.avd/).
    if "config.ini" in cores and any(
            a.endswith(".avd") for a in ancestors):
        return True
    return False


def _audit35_secret_excludes() -> tuple:
    """fnmatch mirror of the Audit35 shapes above."""
    patterns = []
    for app in sorted(_AUDIT35_APP_DATA_PARENTS
                      - _AUDIT34_APP_DATA_PARENTS):
        patterns += [f"{app}/data.json",
                     f"*/{app}/data.json"]
    for stem in sorted(_AUDIT35_DOC_STEMS):
        for name in (f"{stem}-report.pdf",
                     f"{stem}.json", f"{stem}.csv",
                     f"{stem}.xlsx", f"{stem}.docx"):
            patterns += [name, f"*/{name}"]
    for stem in sorted(_AUDIT35_BARE_SECRET_STEMS):
        patterns += [stem, f"*/{stem}"]
        for ext in sorted(_AUDIT35_BARE_SECRET_EXTS):
            patterns += [f"{stem}.{ext}",
                         f"*/{stem}.{ext}"]
    for base in sorted(_AUDIT34_ARCHIVE_BASES):
        for ext in _AUDIT35_ARCHIVE_EXTS:
            patterns += [f"{base}.{ext}",
                         f"*/{base}.{ext}"]
    for name in sorted(_AUDIT35_SECRET_BASENAMES):
        patterns += [name, f"*/{name}"]
    for anc_set, names in _AUDIT35_PATH_STORES:
        for anc in sorted(anc_set):
            for name in sorted(names):
                patterns += [f"{anc}/*/{name}",
                             f"*/{anc}/*/{name}",
                             f"{anc}/{name}",
                             f"*/{anc}/{name}"]
    patterns += ["*.binarycookies", "*/*.binarycookies",
                 "*.keychain-db", "*/*.keychain-db",
                 ".netrc[0-9]*", "*/.netrc[0-9]*",
                 ".curlrc[0-9]*", "*/.curlrc[0-9]*",
                 ".wgetrc[0-9]*", "*/.wgetrc[0-9]*",
                 ".npmrc[0-9]*", "*/.npmrc[0-9]*",
                 ".yarnrc[0-9]*", "*/.yarnrc[0-9]*",
                 ".pnpmrc[0-9]*", "*/.pnpmrc[0-9]*",
                 ".pypirc[0-9]*", "*/.pypirc[0-9]*",
                 ".condarc[0-9]*", "*/.condarc[0-9]*",
                 ".vault-token[0-9]*",
                 "*/.vault-token[0-9]*",
                 ".consul-token[0-9]*",
                 "*/.consul-token[0-9]*",
                 ".nomad-token[0-9]*",
                 "*/.nomad-token[0-9]*",
                 ".bunfig.toml[0-9]*",
                 "*/.bunfig.toml[0-9]*",
                 "gradle.properties[0-9]*",
                 "*/gradle.properties[0-9]*",
                 "nuget[0-9]*.config",
                 "*/nuget[0-9]*.config",
                 "kdewallet[0-9]*.kwl",
                 "*/kdewallet[0-9]*.kwl"]
    return tuple(patterns)


_AUDIT35_SECRET_EXCLUDES = _audit35_secret_excludes()

# Audit36 platform L1: next secret files. One shared
# shape table drives the create-side excludes
# (generated mirror below, appended to
# DEFAULT_SECRET_EXCLUDES) and is_secret_restore_path,
# so the two cannot drift (the Library/Wallet/
# wallet2.db parity gap was exactly that drift).
# Shapes: next app data.json parents (any root),
# health/legal/finance doc stems (-report.pdf +
# .json/.csv/.xlsx/.docx), bare credential stems in
# next extensions, archive/book/installer/disk-image
# bases x extensions, Chromium/Firefox/Safari/
# Messages/Mail/Health/Wallet/Keychain next files
# (numbered twins), cloud/dev dotfile next forms.
# Deliberate remainders ship: notes.txt and generic
# data exports (users/customers/vendors/suppliers
# .csv/.xlsx/.json, other/data.json,
# other/account.json, other/wallet2.db,
# other/profile.json, token.json, id_rsa.pub,
# client.crt, bare composer.json,
# .vscode/settings.json).
_AUDIT36_APP_DATA_PARENTS = frozenset({
    "adt", "alarmdotcom", "arista", "arlo", "aruba", "asrock", "asustor", "avigilon", "axis",
    "barracuda", "blink", "bose", "carrier", "control4", "crestron", "dahua", "daikin", "dell",
    "denon", "ecobee", "eufy", "evga", "ewelink", "fujitsu", "genetec", "gigabyte", "govee",
    "gree", "haier", "hisense", "honeywell", "hpe", "juniper", "lennox", "lenovo", "lg",
    "lifx", "loxone", "marantz", "meraki", "midea", "mikrotik", "milestone", "mitsubishi",
    "mobotix", "msi", "mycloud", "nanoleaf", "nest", "nightowl", "onkyo", "openwrt",
    "opnsense", "pelco", "pfsense", "pioneer", "powercolor", "reolink", "resideo", "ring",
    "roku", "ruckus", "sapphire", "savant", "sengled", "shelly", "simplisafe", "smartlife",
    "sonoff", "sonos", "sophos", "supermicro", "tcl", "trane", "tuya", "vivint", "vivotek",
    "vizio", "watchguard", "wisenet", "wiz", "wyze", "xfx", "yamaha", "yeelight", "zmodo",
    "zotac",
})
_AUDIT36_DOC_STEMS = frozenset({
    "abha", "adangal", "adhd", "afp", "albumin", "aldosterone", "alimony", "amh", "amylase",
    "ana-titer", "anomaly-scan", "anti-ccp", "apache", "apgar", "app-usage", "appointment",
    "attachment", "ayushman", "background-verification", "backup-code", "bail", "barthel",
    "beta-hcg", "birth-certificate", "bishop", "blastocyst", "bond", "braf", "brca", "ca125",
    "ca199", "call-history", "cap-table", "caste", "cea", "cghs", "chadsvasc",
    "character-certificate", "chargesheet", "chat-history", "child-pugh", "chitta", "cibil",
    "complement", "cone-beam", "consumer-complaint", "contempt", "cortisol", "credit-report",
    "credit-score", "curb65", "custody", "dating-scan", "death-certificate", "debenture",
    "decree", "defamation", "disability", "divorce", "domicile", "dowry", "drt",
    "due-diligence", "echs", "eeg", "egfr", "eid", "embryo", "emg", "emi", "encumbrance",
    "enteroscopy", "epworth", "esi-card", "esop", "estradiol", "ews", "experience-letter",
    "fall-risk", "fasal-bima", "ferritin", "fibrinogen", "fir", "fluoroscopy", "folate",
    "follicle", "foreclosure", "form12bb", "form16", "framingham", "gad", "ggt", "gift-deed",
    "glasgow", "gleason", "harmony", "hematocrit", "her2", "host-key", "iccid", "imei",
    "immunoglobulin", "imsi", "income-certificate", "injunction", "insolvency", "iq", "ivf",
    "jamabandi", "jan-aadhaar", "keystroke", "keytab", "khasra", "khata", "khatauni", "ki67",
    "kisan-credit", "kras", "labour-dispute", "ldh", "lease-deed", "legal-heir", "lining",
    "lipase", "loan-account", "maintenance", "manometry", "marriage-certificate",
    "master-password", "meid", "meld", "message-history", "mmse", "mnemonic", "moca",
    "mutation", "news2", "nihss", "notice-period", "npa", "nt-scan", "offer-letter", "pahani",
    "pain-score", "partition-deed", "patta", "payslip", "pet-ct", "pf-passbook", "phq",
    "platelet", "pmjay", "pmkisan", "police-verification", "probate", "progesterone",
    "prolactin", "psa", "pth", "ptsd", "quad-screen", "recovery-code", "relieving", "remand",
    "renin", "rent-agreement", "rera", "reticulocyte", "rtc", "saat-bara", "salary-slip",
    "sale-deed", "samagra", "sarfaesi", "scratch-code", "screen-time", "search-history",
    "seed-phrase", "shareholder", "sim-serial", "sofa", "soil-health", "spect-scan", "stay",
    "succession", "summons", "survey-number", "term-sheet", "testosterone", "tnm", "totp-seed",
    "transferrin", "triple-marker", "unlock-code", "valuation", "vesting", "vitamin-b12",
    "vitamin-d", "wallet-seed", "warrant", "watch-history", "wells",
})
_AUDIT36_BARE_SECRET_STEMS = frozenset({
    "aaguid", "abha", "activation-code", "assertion", "attestation", "backup-code",
    "call-history", "chat-history", "cibil", "confirmation-code", "cose-key",
    "credential-public-key", "credit-report", "decryption-key", "eid", "encryption-key", "esn",
    "euicc", "fingerprint", "fir", "form16", "gleason", "host-key", "hotp-counter", "iccid",
    "imei", "imsi", "keyfile", "keystore-password", "keytab", "khasra", "master-password",
    "meid", "mnemonic-phrase", "one-time-code", "payslip", "pin1", "pin2",
    "platform-authenticator", "recovery-code", "recovery-phrase", "scratch-code",
    "search-history", "seed-phrase", "signing-key", "sim-serial", "ssh-certificate",
    "totp-seed", "truststore-password", "unlock-code", "user-handle", "vault-password",
    "verification-code", "wallet-seed",
})
_AUDIT36_BARE_SECRET_EXTS = frozenset({
    "accdb", "age", "arrow", "asc", "avro", "backup", "bak", "bson", "cache", "ckpt", "db3",
    "dbf", "dta", "feather", "frm", "gguf", "gpg", "h5", "hdf5", "ibd", "joblib", "journal",
    "log", "mat", "md5", "mdb", "minisign", "myi", "npy", "npz", "old", "onnx", "orig",
    "parquet", "pgp", "pickle", "pkl", "pt", "pth", "rdata", "rds", "safetensors", "sas7bdat",
    "sav", "save", "sha256", "shm", "sig", "sign", "sqlite", "sqlite3", "sum", "swp", "temp",
    "tmp", "wal",
})
_AUDIT36_ARCHIVE_EXTS = (
    "tar.zst", "tar.xz", "tzst", "txz", "tbz2", "cbz", "cbr", "cb7", "epub", "mobi", "azw3",
    "fb2", "lit", "chm", "hlp", "msi", "pkg", "deb", "rpm", "apk", "ipa", "dmg", "img", "vmdk",
    "vdi", "vhd", "vhdx", "qcow2", "ova", "ovf", "wim", "esd", "cab",
)
_AUDIT36_SECRET_BASENAMES = frozenset({
    "pkcs11.txt", "addressbook.sqlitedb",
    "jupyter_config.json", "gradle2.properties",
    "cookies3.binarycookies",
})
# Path-shaped stores: ancestor dir is part of the
# shape, so the same basename elsewhere stays
# ordinary (other/wallet2.db, other/profile.json,
# other/sms.db ship).
_AUDIT36_PATH_STORES = (
    (frozenset({"firefox", ".mozilla", "thunderbird",
                ".thunderbird"}),
     frozenset({"pkcs11.txt", "permissions2.sqlite",
                "content-prefs2.sqlite",
                "webappsstore2.sqlite",
                "storage2.sqlite",
                "protections2.sqlite",
                "credentialstate2.sqlite",
                "identity2.sqlite", "logins2.json",
                "key5.db", "cert9.db",
                "formhistory.sqlite",
                "logins.json", "key4.db"})),
    (frozenset({"safari"}),
     frozenset({"history2.db", "downloads2.plist",
                "lastsession2.plist",
                "topsites2.plist",
                "bookmarks2.plist",
                "cloudtabs2.db"})),
    (frozenset({"messages"}),
     frozenset({"chat2.db", "sms.db",
                "call_history.db"})),
    (frozenset({"addressbook"}),
     frozenset({"addressbook.sqlitedb"})),
    (frozenset({"calendars", "calendar"}),
     frozenset({"calendar2.sqlitedb"})),
    (frozenset({"photos"}),
     frozenset({"photos2.sqlite"})),
    (frozenset({"health"}),
     frozenset({"healthdb2.sqlite"})),
    (frozenset({"wallet"}),
     frozenset({"wallet2.db"})),
    (frozenset({"chromium", "google-chrome",
                "brave-browser", "microsoft-edge",
                "opera", "vivaldi", "arc"}),
     frozenset({"web_data", "top_sites", "shortcuts",
                "favicons", "media_history",
                "network_action_predictor",
                "quotamanager", "local_state",
                "secure_preferences",
                "extension_state", "sync_data",
                "autofill_states",
                "feature_engagement_tracker",
                "site_engagement"})),
    (frozenset({".gem", "gem"}),
     frozenset({"credentials2"})),
    (frozenset({".cargo", "cargo"}),
     frozenset({"credentials2.toml"})),
    (frozenset({".m2", "m2"}),
     frozenset({"settings2.xml"})),
    (frozenset({".gradle", "gradle"}),
     frozenset({"gradle2.properties"})),
    (frozenset({".jupyter", "jupyter",
                ".ipython", "ipython"}),
     frozenset({"jupyter_config.json",
                "profile.json"})),
    (frozenset({".android", "android"}),
     frozenset({"adbkey2"})),
    (frozenset({".fastlane", "fastlane"}),
     frozenset({"appfile2", "appfile"})),
    (frozenset({"keepassxc", ".keepassxc"}),
     frozenset({"keepassxc.ini"})),
    (frozenset({"bitwarden", ".bitwarden"}),
     frozenset({"data.json"})),
    (frozenset({"1password", ".1password"}),
     frozenset({"settings.json", "data.json"})),
    (frozenset({"keyrings"}),
     frozenset({"login.keyring"})),
    (frozenset({"cookies"}),
     frozenset({"cookies3.binarycookies"})),
    (frozenset({"keychains"}),
     frozenset({"login2.keychain-db",
                "metadata2.keychain"})),
    (frozenset({"notes"}),
     frozenset({"notesv7.storedata"})),
)
_AUDIT36_NUMBERED_BASENAME_RE = re.compile(
    r"(?:logins[0-9]+\.json|credentials[0-9]+"
    r"(?:\.toml)?|adbkey[0-9]+|appfile[0-9]*"
    r"|notesv[0-9]+\.storedata"
    r"|gradle[0-9]+\.properties"
    r"|cookies[0-9]+\.binarycookies"
    r"|\.renviron[0-9]+)\Z")


def _audit36_core_secret(core: str) -> bool:
    """Audit36 L1 basename shapes (see table above)."""
    if core in _AUDIT36_SECRET_BASENAMES:
        return True
    if core.endswith(".binarycookies"):
        return True
    if _AUDIT36_NUMBERED_BASENAME_RE.match(core):
        return True
    if core in _AUDIT36_BARE_SECRET_STEMS:
        return True
    stem, dot, ext = core.rpartition(".")
    if dot and stem in _AUDIT36_BARE_SECRET_STEMS \
            and ext in _AUDIT36_BARE_SECRET_EXTS:
        return True
    if core.endswith("-report.pdf") \
            and core[:-len("-report.pdf")] \
            in _AUDIT36_DOC_STEMS:
        return True
    if dot and stem in _AUDIT36_DOC_STEMS and ext in (
            "json", "csv", "xlsx", "docx"):
        return True
    for arch_ext in _AUDIT36_ARCHIVE_EXTS:
        suffix = "." + arch_ext
        if core.endswith(suffix) and core[:-len(suffix)] \
                in _AUDIT34_ARCHIVE_BASES:
            return True
    return False


def _audit36_path_secret(part_cores, cores) -> bool:
    """Audit36 L1 path-shaped stores (see table)."""
    ancestors = {c for pc in part_cores[:-1] for c in pc}
    if "data.json" in cores and ancestors & \
            _AUDIT36_APP_DATA_PARENTS:
        return True
    for anc_set, names in _AUDIT36_PATH_STORES:
        if ancestors & anc_set and \
                any(c in names for c in cores):
            return True
    return False


def _audit36_secret_excludes() -> tuple:
    """fnmatch mirror of the Audit36 shapes above."""
    patterns = []
    for app in sorted(_AUDIT36_APP_DATA_PARENTS):
        patterns += [f"{app}/data.json",
                     f"*/{app}/data.json"]
    for stem in sorted(_AUDIT36_DOC_STEMS):
        for name in (f"{stem}-report.pdf",
                     f"{stem}.json", f"{stem}.csv",
                     f"{stem}.xlsx", f"{stem}.docx"):
            patterns += [name, f"*/{name}"]
    for stem in sorted(_AUDIT36_BARE_SECRET_STEMS):
        patterns += [stem, f"*/{stem}"]
        for ext in sorted(_AUDIT36_BARE_SECRET_EXTS):
            patterns += [f"{stem}.{ext}",
                         f"*/{stem}.{ext}"]
    for base in sorted(_AUDIT34_ARCHIVE_BASES):
        for ext in _AUDIT36_ARCHIVE_EXTS:
            patterns += [f"{base}.{ext}",
                         f"*/{base}.{ext}"]
    for name in sorted(_AUDIT36_SECRET_BASENAMES):
        patterns += [name, f"*/{name}"]
    for anc_set, names in _AUDIT36_PATH_STORES:
        for anc in sorted(anc_set):
            for name in sorted(names):
                patterns += [f"{anc}/*/{name}",
                             f"*/{anc}/*/{name}",
                             f"{anc}/{name}",
                             f"*/{anc}/{name}"]
    patterns += ["*.binarycookies", "*/*.binarycookies",
                 "logins[0-9]*.json",
                 "*/logins[0-9]*.json",
                 "credentials[0-9]*",
                 "*/credentials[0-9]*",
                 "credentials[0-9]*.toml",
                 "*/credentials[0-9]*.toml",
                 "adbkey[0-9]*", "*/adbkey[0-9]*",
                 "appfile[0-9]*", "*/appfile[0-9]*",
                 "notesv[0-9]*.storedata",
                 "*/notesv[0-9]*.storedata",
                 "gradle[0-9]*.properties",
                 "*/gradle[0-9]*.properties",
                 ".renviron[0-9]*",
                 "*/.renviron[0-9]*"]
    prior = set(_AUDIT34_SECRET_EXCLUDES) | \
        set(_AUDIT35_SECRET_EXCLUDES)
    return tuple(p for p in dict.fromkeys(patterns)
                 if p not in prior)


_AUDIT36_SECRET_EXCLUDES = _audit36_secret_excludes()

# Audit37 platform L1: next secret files. One shared
# shape table drives the create-side excludes
# (generated mirror below, appended to
# DEFAULT_SECRET_EXCLUDES) and is_secret_restore_path,
# so the two cannot drift (the *.lock / wallet3.db /
# credentials2.tfrc.json parity gaps were exactly
# that drift). Shapes: next app data.json parents
# (any root), health/legal/finance doc stems
# (-report.pdf + .json/.csv/.xlsx/.docx), bare
# credential stems in next extensions (incl. .lock,
# which is secret-classified now so restore parity
# agrees with the runtime exclude), numbered archive
# bases/extensions, Chromium/Firefox/Safari/Messages/
# Mail/Health/Wallet/Keychain next files and
# cloud/dev dotfile next forms (numbered twins
# normalised by stripping trailing digits from the
# basename stem, so wallet3.db / cert10.db /
# credentials3 classify like their numbered
# predecessors). Deliberate remainders ship:
# notes.txt and generic data exports
# (users/customers/vendors/suppliers .csv/.xlsx/.json,
# other/data.json, other/account.json,
# other/wallet2.db, other/profile.json, token.json,
# id_rsa.pub, client.crt, bare composer.json,
# .vscode/settings.json).
_AUDIT37_APP_DATA_PARENTS = frozenset({
    "switchbot", "meross", "tapo", "kasa", "hikvision",
    "hanwha", "sharp", "sanyo", "jvc", "kenwood",
    "clarion", "alpine", "gskill", "teamgroup", "pny",
    "lexar", "adata", "corsair", "kingston", "crucial",
    "wd", "seagate", "sandisk", "micron", "skhynix",
    "kioxia", "phison", "marvell", "broadcom",
    "qualcomm", "mediatek", "realtek", "atheros",
    "ralink", "intel", "amd", "nvidia", "arm",
    "sifive", "ambarella", "novatek", "hisilicon",
    "rockchip", "allwinner", "amlogic", "unisoc",
    "spreadtrum", "exynos", "kirin", "tensor",
    "snapdragon", "dimensity", "helio",
})
_AUDIT37_DOC_STEMS = frozenset({
    "elastography", "fibroscan", "spirometry",
    "polysomnography", "audiometry", "urodynamics",
    "liquid-biopsy", "germline-panel", "somatic-panel",
    "hla-typing", "charlson", "frailty", "cystatin",
    "homocysteine", "lipoprotein", "sperm-count",
    "semen", "ration-card", "driving-licence",
    "vehicle-rc", "challan", "fastag", "eway-bill",
    "itr-ack", "form26as", "ais", "tis", "labour-card",
    "widow-pension", "jan-dhan", "mudra-loan",
    "girdawari", "khewat", "dag", "porcha", "parcha",
    "dakhil-kharij", "circle-rate", "stamp-duty",
    "experian", "equifax", "crif", "transunion",
    "nach-mandate", "ecs-mandate", "ckyc", "video-kyc",
    "fatca", "pep", "aml", "affidavit",
    "power-of-attorney", "arbitration", "mediation",
    "lok-adalat", "parole", "furlough",
    "joining-letter", "appraisal", "pip",
    "warning-letter", "marksheet", "transcript",
    "bonafide", "location-history", "login-history",
    "session-history", "security-key", "hardware-token",
    "yubikey", "duress-code", "decoy-password",
    "mac-address", "android-id", "advertising-id",
    "device-serial",
})
_AUDIT37_BARE_SECRET_STEMS = frozenset({
    "security-key", "hardware-token", "smart-card",
    "yubikey", "duress-code", "panic-code", "wipe-code",
    "decoy-password", "hidden-volume", "mac-address",
    "bluetooth-address", "android-id", "advertising-id",
    "idfa", "idfv", "gaid", "device-serial",
    "build-fingerprint", "bootloader", "elastography",
    "fibroscan", "spirometry", "charlson", "frailty",
    "cystatin", "ration-card", "driving-licence",
    "vehicle-rc", "fastag", "eway-bill", "form26as",
    "jan-dhan", "girdawari", "khewat", "experian",
    "equifax", "nach-mandate", "ckyc", "video-kyc",
    "affidavit", "arbitration", "parole", "marksheet",
    "transcript", "location-history", "login-history",
    "session-history",
})
_AUDIT37_BARE_SECRET_EXTS = frozenset({
    "p12", "pfx", "jks", "keystore", "truststore",
    "kdbx", "agilekeychain", "opvault", "vault",
    "safe", "luks", "snap", "snapshot", "checkpoint",
    "state", "tfstate", "tfvars", "envrc", "secrets",
    "credentials", "netrc", "npmrc", "dockercfg",
    "kubeconfig", "talosconfig", "boto", "s3cfg",
    "dump", "sql", "lock", "pid", "sock", "fifo",
    "sqlite-wal", "db-wal", "db-shm",
})
_AUDIT37_ARCHIVE_EXTS = (
    "tar.lzma", "tar.zip", "tar.xz2", "tar.zst2",
    "tbz", "tbr", "tlz", "txz2", "tzst2", "zip2",
    "7z2", "rar2", "gz2", "xz2", "zst2", "lz42",
    "br2",
)
# Path-shaped stores: ancestor dir is part of the
# shape, so the same basename elsewhere stays
# ordinary (other/wallet2.db, other/data.json ship).
# Basenames are digit-normalised (trailing digits of
# the stem stripped) on both sides.
_AUDIT37_PATH_STORES = (
    (frozenset({"chromium", "google-chrome",
                "brave-browser", "microsoft-edge",
                "opera", "vivaldi", "arc"}),
     frozenset({"web_data", "top_sites", "shortcuts",
                "favicons", "media_history",
                "network_action_predictor",
                "quotamanager", "local_state",
                "secure_preferences",
                "extension_state", "sync_data",
                "autofill_states",
                "feature_engagement_tracker",
                "site_engagement"})),
    (frozenset({"firefox", ".mozilla", "thunderbird",
                ".thunderbird"}),
     frozenset({"cert.db", "pkcs.txt",
                "formhistory.sqlite",
                "permissions.sqlite",
                "content-prefs.sqlite",
                "webappsstore.sqlite",
                "storage.sqlite",
                "protections.sqlite",
                "logins.json", "key.db",
                "credentialstate.sqlite",
                "identity.sqlite"})),
    (frozenset({"safari"}),
     frozenset({"history.db", "downloads.plist",
                "lastsession.plist", "topsites.plist",
                "bookmarks.plist", "cloudtabs.db"})),
    (frozenset({"messages"}),
     frozenset({"chat.db", "sms.db",
                "call_history.db"})),
    (frozenset({"addressbook"}),
     frozenset({"addressbook.sqlitedb"})),
    (frozenset({"calendars", "calendar"}),
     frozenset({"calendar.sqlitedb"})),
    (frozenset({"notes"}),
     frozenset({"notesv.storedata", "notes.sqlite"})),
    (frozenset({"photos"}),
     frozenset({"photos.sqlite"})),
    (frozenset({"health"}),
     frozenset({"healthdb.sqlite"})),
    (frozenset({"wallet"}),
     frozenset({"wallet.db"})),
    (frozenset({"keychains"}),
     frozenset({"login.keychain-db",
                "metadata.keychain",
                "metadata.keychain-db"})),
    (frozenset({"cookies"}),
     frozenset({"cookies.binarycookies"})),
    (frozenset({"mail"}),
     frozenset({"envelope_index"})),
    (frozenset({".azure", "azure"}),
     frozenset({"accesstokens.json",
                "azureprofile.json",
                "msal_token_cache.json"})),
    (frozenset({"gcloud"}),
     frozenset({"access_tokens.db",
                "credentials.db"})),
    (frozenset({".kube", "kube"}),
     frozenset({"discovery.json", "config"})),
    (frozenset({".docker", "docker"}),
     frozenset({"config.json", "config"})),
    (frozenset({".terraform.d", "terraform.d"}),
     frozenset({"credentials.tfrc.json",
                "lock.json"})),
    (frozenset({"glab-cli"}),
     frozenset({"config.yml", "config.yaml"})),
    (frozenset({".gem", "gem"}),
     frozenset({"credentials", "gemrc"})),
    (frozenset({".cargo", "cargo"}),
     frozenset({"credentials.toml", "config.toml"})),
    (frozenset({".m2", "m2"}),
     frozenset({"settings.xml",
                "settings-security.xml"})),
    (frozenset({".gradle", "gradle"}),
     frozenset({"gradle.properties"})),
    (frozenset({".ivy2", "ivy2"}),
     frozenset({"credentials", "ivysettings.xml"})),
    (frozenset({".sbt", "sbt"}),
     frozenset({"credentials", "repositories"})),
    (frozenset({"pip", ".pip"}),
     frozenset({"pip.conf", "pip.ini"})),
    (frozenset({".jupyter", "jupyter"}),
     frozenset({"jupyter_config.json"})),
    (frozenset({".ipython", "ipython"}),
     frozenset({"profile.json"})),
    (frozenset({".android", "android"}),
     frozenset({"adbkey", "debug.keystore",
                "adb_usb.ini"})),
    (frozenset({".fastlane", "fastlane"}),
     frozenset({"appfile"})),
    (frozenset({"keepassxc", ".keepassxc"}),
     frozenset({"keepassxc.ini"})),
    (frozenset({"bitwarden", ".bitwarden"}),
     frozenset({"data.json"})),
    (frozenset({"1password", ".1password"}),
     frozenset({"settings.json", "data.json"})),
    (frozenset({"keyrings"}),
     frozenset({"login.keyring", "user.keystore"})),
    (frozenset({".aws", "aws"}),
     frozenset({"credentials", "credentials.json",
                "config"})),
    (frozenset({"sso"}),
     frozenset({"token.json"})),
)
_AUDIT37_NUMBERED_BASENAME_RE = re.compile(
    r"(?:credentials[0-9]+\.tfrc\.json"
    r"|\.pypirc[0-9]+|\.condarc[0-9]+"
    r"|\.renviron[0-9]+|pkcs[0-9]+\.txt"
    r"|cert[0-9]+\.db|logins[0-9]+\.json"
    r"|adbkey[0-9]+|appfile[0-9]*"
    r"|notesv[0-9]+\.storedata"
    r"|gradle[0-9]+\.properties"
    r"|cookies[0-9]+\.binarycookies"
    r"|wallet[0-9]+\.db\.lock)\Z")
_AUDIT37_ARCHIVE_EXTS_ALL = frozenset(
    _AUDIT34_ARCHIVE_EXTS) | frozenset(
    _AUDIT35_ARCHIVE_EXTS) | frozenset(
    _AUDIT36_ARCHIVE_EXTS) | frozenset(
    _AUDIT37_ARCHIVE_EXTS)


def _audit37_digit_norm(core: str) -> str:
    stem, dot, rest = core.partition(".")
    return stem.rstrip("0123456789") + (
        dot + rest if dot else "")


def _audit37_core_secret(core: str) -> bool:
    """Audit37 L1 basename shapes (see table above)."""
    if core.endswith(".lock"):
        # Parity: *.lock is runtime-excluded from
        # every backup; classify secret too so the
        # restore check agrees it never ships/restores.
        return True
    if _AUDIT37_NUMBERED_BASENAME_RE.match(core):
        return True
    if core in _AUDIT37_BARE_SECRET_STEMS:
        return True
    stem, dot, ext = core.rpartition(".")
    if dot and stem in _AUDIT37_BARE_SECRET_STEMS \
            and ext in _AUDIT37_BARE_SECRET_EXTS:
        return True
    if core.endswith("-report.pdf") \
            and core[:-len("-report.pdf")] \
            in _AUDIT37_DOC_STEMS:
        return True
    if dot and stem in _AUDIT37_DOC_STEMS and ext in (
            "json", "csv", "xlsx", "docx"):
        return True
    # Numbered archive bases/extensions
    # (backup2.tar.lz4, data2.zip2, photos2.tgz):
    # base with trailing digits stripped, extension
    # exact or with one trailing digit stripped
    # (zip2 -> zip, lz42 -> lz4, tar.xz2 -> tar.xz).
    base, dot, rest = core.partition(".")
    if dot and base.rstrip("0123456789") \
            in _AUDIT34_ARCHIVE_BASES and (
                rest in _AUDIT37_ARCHIVE_EXTS_ALL
                or (rest[-1:].isdigit()
                    and rest[:-1]
                    in _AUDIT37_ARCHIVE_EXTS_ALL)):
        return True
    return False


def _audit37_path_secret(part_cores, cores) -> bool:
    """Audit37 L1 path-shaped stores (see table)."""
    ancestors = {c for pc in part_cores[:-1] for c in pc}
    if "data.json" in cores and ancestors & \
            _AUDIT37_APP_DATA_PARENTS:
        return True
    normed = {_audit37_digit_norm(c) for c in cores}
    for anc_set, names in _AUDIT37_PATH_STORES:
        if ancestors & anc_set and normed & names:
            return True
    return False


def _audit37_secret_excludes() -> tuple:
    """fnmatch mirror of the Audit37 shapes above."""
    patterns = []
    for app in sorted(_AUDIT37_APP_DATA_PARENTS):
        patterns += [f"{app}/data.json",
                     f"*/{app}/data.json"]
    for stem in sorted(_AUDIT37_DOC_STEMS):
        for name in (f"{stem}-report.pdf",
                     f"{stem}.json", f"{stem}.csv",
                     f"{stem}.xlsx", f"{stem}.docx"):
            patterns += [name, f"*/{name}"]
    for stem in sorted(_AUDIT37_BARE_SECRET_STEMS):
        patterns += [stem, f"*/{stem}"]
        for ext in sorted(_AUDIT37_BARE_SECRET_EXTS):
            patterns += [f"{stem}.{ext}",
                         f"*/{stem}.{ext}"]
    for base in sorted(_AUDIT34_ARCHIVE_BASES):
        for ext in sorted(_AUDIT37_ARCHIVE_EXTS_ALL):
            patterns += [f"{base}[0-9]*.{ext}",
                         f"*/{base}[0-9]*.{ext}"]
    for anc_set, names in _AUDIT37_PATH_STORES:
        for anc in sorted(anc_set):
            for name in sorted(names):
                stem, dot, rest = name.partition(".")
                numbered = stem + "[0-9]*" + (
                    dot + rest if dot else "")
                for pat_name in (name, numbered):
                    patterns += [
                        f"{anc}/*/{pat_name}",
                        f"*/{anc}/*/{pat_name}",
                        f"{anc}/{pat_name}",
                        f"*/{anc}/{pat_name}"]
    patterns += ["*.lock", "*/*.lock",
                 "credentials[0-9]*.tfrc.json",
                 "*/credentials[0-9]*.tfrc.json",
                 ".pypirc[0-9]*", "*/.pypirc[0-9]*",
                 ".condarc[0-9]*", "*/.condarc[0-9]*",
                 "pkcs[0-9]*.txt", "*/pkcs[0-9]*.txt",
                 "cert[0-9]*.db", "*/cert[0-9]*.db"]
    prior = set(_AUDIT34_SECRET_EXCLUDES) | \
        set(_AUDIT35_SECRET_EXCLUDES) | \
        set(_AUDIT36_SECRET_EXCLUDES)
    return tuple(p for p in dict.fromkeys(patterns)
                 if p not in prior)


_AUDIT37_SECRET_EXCLUDES = _audit37_secret_excludes()

# Audit38 platform L1: next-next secret files. One
# shared shape table drives the create-side excludes
# (generated mirror below, appended to
# DEFAULT_SECRET_EXCLUDES) and is_secret_restore_path,
# so the two cannot drift (the .json/.copy/.Json
# restore-parity disagreements were exactly that
# drift: fold-colliding spellings held from backup
# while the restore check called them ordinary).
# Shapes: next app data.json parents (any root),
# health/legal/finance doc stems (-report.pdf +
# .json/.csv/.xlsx/.docx, plus copy-of / dated /
# "(1)" / dotfile / .json.txt / .txt.json spellings),
# bare credential stems in next extensions (editor
# .bak/.old/.orig/.save/.swp/.tmp/.copy and key
# .key/.pem/.crt/.cer/.der/.p8/.pkcs12/.asc/.gpg/
# .pgp/.sig/.minisig/.age/.rage/.agekey/.sshkey
# class), .bz/.bz3 archive twins, browser/OS/cloud
# next files and numbered secret-tree twins
# (.ssh2, .gnupg2 and numbered password-store trees). Deliberate
# remainders ship: notes.txt and generic data
# exports (users/customers/payroll .csv/.xlsx/.json,
# other/data.json, other/account.json,
# other/wallet2.db, other/profile.json, token.json,
# id_rsa.pub, client.crt, bare composer.json,
# .vscode/settings.json).
_AUDIT38_APP_DATA_PARENTS = frozenset({
    "adata", "adt", "aqara", "arista", "arlo", "aruba", "asrock",
    "asustor", "auralic", "avigilon", "axis", "barracuda", "blink",
    "bluesound", "bosch", "bose", "brocade", "carrier", "checkpoint",
    "control4", "corsair", "crestron", "crucial", "dahua", "daikin",
    "ddwrt", "dell", "denon", "devialet", "ecobee", "elan", "emerson",
    "eufy", "evga", "ewelink", "exacq", "frigate", "fujitsu", "genetec",
    "gigabyte", "govee", "gree", "gskill", "haier", "harman", "hisense",
    "hitachi", "honeywell", "hpe", "hubitat", "jbl", "juniper", "kingston",
    "knx", "lennox", "lenovo", "lexar", "lg", "lifx", "linn", "loxone",
    "lumin", "marantz", "meraki", "midea", "mikrotik", "milestone",
    "mitsubishi", "mobotix", "msi", "mycloud", "naim", "nanoleaf", "nest",
    "onkyo", "openwrt", "opnsense", "paloalto", "panasonic", "pelco",
    "pfsense", "pioneer", "pny", "powercolor", "reolink", "resideo",
    "ring", "roku", "rti", "ruckus", "samsung", "sapphire", "savant",
    "sengled", "shelly", "simplisafe", "sonicwall", "sonoff", "sonos",
    "sony", "sophos", "supermicro", "synology", "tcl", "teamgroup",
    "toshiba", "tplink", "trane", "tuya", "ubiquiti", "uniview",
    "untangle", "urc", "vivint", "vivotek", "vizio", "watchguard", "wiim",
    "wisenet", "wiz", "wyze", "xfx", "yamaha", "yeelight", "zotac",
})
_AUDIT38_DOC_STEMS = frozenset({
    "adhd-screen", "alcohol-use", "amnioscopy", "ankle-brachial",
    "annuity", "antenatal", "anxiety-screen", "apaar", "apache",
    "autofill", "barthel", "borewell", "browsing-history",
    "captcha-answer", "carotid-duplex", "childhood-nickname",
    "cholangioscopy", "confocal-microscopy", "copeptin",
    "coronary-calcium", "cpgrams", "depression-screen",
    "developmental-screen", "digilocker", "drm-device",
    "electroencephalogram", "electromyography", "electroretinogram",
    "eshram", "exif-gps", "face-template", "factory-licence",
    "favourite-book", "fertilizer-subsidy", "fingerprint-card",
    "first-school", "fractional-flow", "gad7", "gait-template",
    "gambling-disorder", "gdf15", "grandmother", "growth-chart",
    "healthkit", "heart-rate", "hysterosalpingography",
    "impedance-phmetry", "incognito", "iris-scan", "joint-holder",
    "keystroke-template", "lakhpati", "lymphangiography", "magic-link",
    "magnetoencephalography", "mediclaim", "menopause", "methylation",
    "mews", "mgnrega", "moca", "netflix-esn", "newborn-screen", "news2",
    "nfsa", "nihss", "nominee", "onorc", "palm-print", "pews", "phq9",
    "pm-kisan", "postnatal", "presepsin", "pulse-wave", "qsofa", "rankin",
    "resistome", "retina-scan", "rna-sequencing", "saps", "sleep-record",
    "specimen-signature", "supar", "sweat-chloride", "thumb-impression",
    "transcranial-doppler", "trusted-device", "umang", "urea-breath",
    "vein-template", "virome", "vishwakarma", "voice-print", "whole-exome",
    "widevine",
})
_AUDIT38_BARE_SECRET_STEMS = frozenset({
    "amnioscopy", "apaar", "autofill", "barthel", "browsing-history",
    "captcha-answer", "childhood-nickname", "cholangioscopy", "copeptin",
    "digilocker", "electromyography", "electroretinogram", "eshram",
    "exif-gps", "face-template", "fingerprint-card", "gad7",
    "gait-template", "healthkit", "incognito", "lakhpati", "magic-link",
    "mgnrega", "moca", "news2", "nfsa", "nihss", "nominee", "phq9",
    "pm-kisan", "qsofa", "rankin", "specimen-signature", "supar",
    "thumb-impression", "trusted-device", "vishwakarma", "widevine",
})
_AUDIT38_BARE_SECRET_EXTS = frozenset({
    "age", "agekey", "agilekeychain", "asc", "bak", "boto", "cer",
    "checkpoint", "copy", "credentials", "crt", "db-shm", "db-wal", "der",
    "dockercfg", "dump", "envrc", "fifo", "gpg", "jks", "kdbx", "key",
    "keystore", "kubeconfig", "lock", "luks", "minisig", "netrc", "npmrc",
    "old", "opvault", "orig", "p12", "p8", "pem", "pfx", "pgp", "pid",
    "pkcs12", "rage", "s3cfg", "safe", "save", "secrets", "sig", "snap",
    "snapshot", "sock", "sql", "sqlite-wal", "sshkey", "state", "swp",
    "talosconfig", "tfstate", "tfvars", "tmp", "truststore", "vault",
})
_AUDIT38_ARCHIVE_EXTS = ("bz", "bz3", "tar.bz3")
_AUDIT38_ARCHIVE_EXTS_ALL = frozenset(
    _AUDIT37_ARCHIVE_EXTS_ALL) | frozenset(
    _AUDIT38_ARCHIVE_EXTS)
_AUDIT38_SECRET_BASENAMES = frozenset({
    "aws-credentials", "azure-credentials",
    "gcp-credentials", "gcp-key.json",
    "google-credentials.json", "vault.hcl",
    "consul.hcl", "nomad.hcl", ".clearml.conf",
    "clearml.conf", "firebase-adminsdk.json",
    "service-account.json",
})
_AUDIT38_NUMBERED_BASENAME_RE = re.compile(
    r"(?:credentials\.json[0-9]+"
    r"|terraform\.tfstate[0-9]+"
    r"|private-key\.pem[0-9]+"
    r"|id_rsa[0-9]+|id_ed25519_[0-9]+"
    r"|id_ecdsa[0-9]+|id_dsa[0-9]+"
    r"|authorized_keys[0-9]+|known_hosts[0-9]+"
    r"|\.terraformrc[0-9]+|\.dockercfg[0-9]+"
    r"|\.boto[0-9]+|\.s3cfg[0-9]+"
    r"|\.envrc[0-9]+|\.netrc[0-9]+"
    r"|\.npmrc[0-9]+)\Z")
_AUDIT38_DATED_JSON_RE = re.compile(
    r"(.+?)(?: \([0-9]+\)"
    r"|-[0-9]{4}-[0-9]{2}-[0-9]{2})\.json\Z")
# Path-shaped stores: ancestor dir is part of the
# shape, so the same basename elsewhere stays
# ordinary. Basenames are digit-normalised
# (trailing digits of the stem stripped) both sides.
_AUDIT38_PATH_STORES = (
    (frozenset({"firefox", ".mozilla", "thunderbird",
                ".thunderbird"}),
     frozenset({"profiles.ini"})),
    (frozenset({"ultralytics", ".ultralytics"}),
     frozenset({"settings.json"})),
    (frozenset({"snyk", ".snyk"}),
     frozenset({"config"})),
    (frozenset({"circleci", ".circleci"}),
     frozenset({"cli.yml", "cli.yaml"})),
    (frozenset({"rancher", ".rancher"}),
     frozenset({"cli.json"})),
    (frozenset({"stripe", ".stripe"}),
     frozenset({"config.toml"})),
    (frozenset({"huggingface", ".huggingface",
                "kaggle", ".kaggle"}),
     frozenset({"token", "kaggle.json"})),
    (frozenset({"chromium", "google-chrome", "chrome",
                "brave", "brave-browser", "microsoft-edge",
                "edge", "opera", "vivaldi", "arc"}),
     frozenset({"login_data", "cookies", "web_data",
                "top_sites", "shortcuts", "favicons",
                "media_history",
                "network_action_predictor",
                "quotamanager", "local_state",
                "secure_preferences",
                "extension_state", "sync_data",
                "autofill_states"})),
    (frozenset({"gh", ".gh"}),
     frozenset({"hosts.yml", "hosts.yaml"})),
    (frozenset({"composer", ".composer"}),
     frozenset({"auth.json"})),
)
_AUDIT38_SECRET_TREES = frozenset({
    ".ssh", ".gnupg", ".password-store",
})


def _audit38_core_secret(core: str) -> bool:
    """Audit38 L1 basename shapes (see table above)."""
    if core in _AUDIT38_SECRET_BASENAMES:
        return True
    if _AUDIT38_NUMBERED_BASENAME_RE.match(core):
        return True
    if core in _AUDIT38_BARE_SECRET_STEMS:
        return True
    stem, dot, ext = core.rpartition(".")
    if dot and stem in _AUDIT38_BARE_SECRET_STEMS \
            and ext in _AUDIT38_BARE_SECRET_EXTS:
        return True
    if core.endswith("-report.pdf") \
            and core[:-len("-report.pdf")] \
            in _AUDIT38_DOC_STEMS:
        return True
    if dot and stem in _AUDIT38_DOC_STEMS and ext in (
            "json", "csv", "xlsx", "docx"):
        return True
    # Copy spellings of a doc-stem JSON: "copy of
    # stem.json", ".stem.json", "stem.json.txt",
    # "stem.txt.json", "stem (1).json" and dated
    # "stem-2026-01-01.json" carry the same bytes.
    name = core
    if name.startswith("copy of "):
        name = name[len("copy of "):]
    if name.startswith("."):
        name = name[1:]
    if name.endswith(".json.txt"):
        name = name[:-len(".txt")]
    elif name.endswith(".txt.json"):
        name = name[:-len(".txt.json")] + ".json"
    dated = _AUDIT38_DATED_JSON_RE.match(name)
    if dated and dated.group(1) in _AUDIT38_DOC_STEMS:
        return True
    if name.endswith(".json") \
            and name[:-len(".json")] \
            in _AUDIT38_DOC_STEMS:
        return True
    # Archive twins (backup3.bz3): base with trailing
    # digits stripped, extension exact or with one
    # trailing digit stripped (bz3 -> bz).
    base, dot, rest = core.partition(".")
    if dot and base.rstrip("0123456789") \
            in _AUDIT34_ARCHIVE_BASES and (
                rest in _AUDIT38_ARCHIVE_EXTS_ALL
                or (rest[-1:].isdigit()
                    and rest[:-1]
                    in _AUDIT38_ARCHIVE_EXTS_ALL)):
        return True
    return False


def _audit38_path_secret(part_cores, cores) -> bool:
    """Audit38 L1 path-shaped stores (see table)."""
    ancestors = {c for pc in part_cores[:-1] for c in pc}
    if "data.json" in cores and ancestors & \
            _AUDIT38_APP_DATA_PARENTS:
        return True
    # Numbered secret-tree twins (.ssh2/id_rsa,
    # .gnupg2/secring.gpg, numbered password-store entry):
    # the tree is secret under any numbered spelling.
    if any(c.rstrip("0123456789")
           in _AUDIT38_SECRET_TREES for c in ancestors):
        return True
    normed = {_audit37_digit_norm(c) for c in cores}
    for anc_set, names in _AUDIT38_PATH_STORES:
        if ancestors & anc_set and normed & names:
            return True
    return False


def _audit38_secret_excludes() -> tuple:
    """fnmatch mirror of the Audit38 shapes above."""
    patterns = []
    for app in sorted(_AUDIT38_APP_DATA_PARENTS):
        patterns += [f"{app}/data.json",
                     f"*/{app}/data.json"]
    for stem in sorted(_AUDIT38_DOC_STEMS):
        for name in (f"{stem}-report.pdf",
                     f"{stem}.json", f"{stem}.csv",
                     f"{stem}.xlsx", f"{stem}.docx",
                     f"{stem}.json.bak",
                     f"{stem}.json.old",
                     f"{stem}.json~",
                     f"{stem} ([0-9]*).json",
                     f"copy of {stem}.json",
                     f"{stem}-[0-9]*-[0-9]*-[0-9]*.json",
                     f".{stem}.json",
                     f"{stem}.json.txt",
                     f"{stem}.txt.json"):
            patterns += [name, f"*/{name}"]
    for stem in sorted(_AUDIT38_BARE_SECRET_STEMS):
        patterns += [stem, f"*/{stem}"]
        for ext in sorted(_AUDIT38_BARE_SECRET_EXTS):
            patterns += [f"{stem}.{ext}",
                         f"*/{stem}.{ext}"]
    for base in sorted(_AUDIT34_ARCHIVE_BASES):
        for ext in sorted(_AUDIT38_ARCHIVE_EXTS):
            patterns += [f"{base}[0-9]*.{ext}",
                         f"*/{base}[0-9]*.{ext}"]
    for anc_set, names in _AUDIT38_PATH_STORES:
        for anc in sorted(anc_set):
            for name in sorted(names):
                stem, dot, rest = name.partition(".")
                numbered = stem + "[0-9]*" + (
                    dot + rest if dot else "")
                for pat_name in (name, numbered):
                    patterns += [
                        f"{anc}/*/{pat_name}",
                        f"*/{anc}/*/{pat_name}",
                        f"{anc}/{pat_name}",
                        f"*/{anc}/{pat_name}"]
    for tree in sorted(_AUDIT38_SECRET_TREES):
        patterns += [f"{tree}[0-9]*",
                     f"{tree}[0-9]*/*",
                     f"*/{tree}[0-9]*",
                     f"*/{tree}[0-9]*/*"]
    for name in sorted(_AUDIT38_SECRET_BASENAMES):
        patterns += [name, f"*/{name}"]
    patterns += [
        "credentials.json[0-9]*",
        "*/credentials.json[0-9]*",
        "terraform.tfstate[0-9]*",
        "*/terraform.tfstate[0-9]*",
        "private-key.pem[0-9]*",
        "*/private-key.pem[0-9]*",
        "id_rsa[0-9]*", "*/id_rsa[0-9]*",
        "id_ed25519_[0-9]*", "*/id_ed25519_[0-9]*",
        "authorized_keys[0-9]*",
        "*/authorized_keys[0-9]*",
        ".terraformrc[0-9]*", "*/.terraformrc[0-9]*",
        ".dockercfg[0-9]*", "*/.dockercfg[0-9]*",
        ".boto[0-9]*", "*/.boto[0-9]*",
        ".s3cfg[0-9]*", "*/.s3cfg[0-9]*",
    ]
    prior = set(_AUDIT34_SECRET_EXCLUDES) | \
        set(_AUDIT35_SECRET_EXCLUDES) | \
        set(_AUDIT36_SECRET_EXCLUDES) | \
        set(_AUDIT37_SECRET_EXCLUDES)
    return tuple(p for p in dict.fromkeys(patterns)
                 if p not in prior)


_AUDIT38_SECRET_EXCLUDES = _audit38_secret_excludes()


# Task 24 audit H1: secrets are excluded BY DEFAULT, whoever calls us.
# config.json holds the generated server secret; WAL/SHM sidecars can hold
# recent session rows; tmp/extracts are derived data. Only an explicit
# include_secrets=True (red-warning territory) turns this off.
DEFAULT_SECRET_EXCLUDES = (
    "config.json", "config.json.tmp",
    # Audit18 platform L1: a nested copy (sub/config.json) holds
    # the same server secret as the root one; fnmatch "*" crosses
    # "/", so these cover every depth. Sidecars likewise: a
    # SQLite copy under any name (copy.bin) keeps committed rows
    # in copy.bin-wal, so every *-wal/-shm/-journal is excluded,
    # not only the recognised *.db/*.sqlite3 spellings.
    "*/config.json", "*/config.json.tmp",
    "*-wal", "*-shm", "*-journal",
    # Audit20 platform L2: nested runtime/secret trees ship in a
    # plain backup when the excludes are root-scoped -- a copy
    # of the data tree under sub/ carried sub/outbox OTP mail,
    # sub/backups old archives and sub/webhooks.db verbatim.
    # Every tree below is excluded at ANY depth (dir pattern
    # prunes the walk; contents pattern covers the alias
    # pre-pass and any file reached without its parent dir).
    # TLS/private-key files in the data dir (key.pem & friends)
    # are secrets too: excluded by default at any depth, like
    # config.json; include_secrets=True is the explicit opt-in.
    "*.pem", "*.key", "*.p12", "*.pfx",
    # Audit21 platform L1: editor-backup copies of secret files
    # (config.json.bak / config.json~, key.pem.bak) and generic
    # secret files shipped in a plain backup. Every shape below
    # is excluded at ANY depth, mirroring is_secret_restore_path
    # (which strips .bak/~/.orig/.save editor suffixes before
    # judging the core name, so restore catches the same set).
    # Legit neighbours stay: myconfig.json, config.example.json,
    # id_rsa.pub, notes.txt.bak, .aws/config.
    "*.pem.bak", "*.pem~", "*.pem.orig", "*.pem.save",
    "*.key.bak", "*.key~", "*.key.orig", "*.key.save",
    "*.p12.bak", "*.p12~", "*.pfx.bak", "*.pfx~",
    "*.jks", "*.jks.bak", "*.jks~",
    "*.keystore", "*.keystore.bak", "*.keystore~",
    "*.ppk", "*.ppk.bak", "*.ppk~",
    ".env*", "*/.env*",
    ".ssh", ".ssh/*", "*/.ssh", "*/.ssh/*",
    ".aws/credentials", "*/.aws/credentials",
    ".aws/credentials.bak", "*/.aws/credentials.bak",
    ".aws/credentials~", "*/.aws/credentials~",
    ".aws/credentials.json", "*/.aws/credentials.json",
    "firebase-adminsdk-*.json", "*/firebase-adminsdk-*.json",
    "firebase-adminsdk-*.json.bak",
    "*/firebase-adminsdk-*.json.bak",
    "firebase-adminsdk-*.json~", "*/firebase-adminsdk-*.json~",
    # Exact secret basenames, root and any depth, each with its
    # editor-backup spellings.
    "config.json.bak", "*/config.json.bak",
    "config.json~", "*/config.json~",
    "config.json.orig", "*/config.json.orig",
    "config.json.save", "*/config.json.save",
    ".config.json", "*/.config.json",
    ".config.json.bak", "*/.config.json.bak",
    ".config.json~", "*/.config.json~",
    "id_rsa", "*/id_rsa", "id_rsa.bak", "*/id_rsa.bak",
    "id_rsa~", "*/id_rsa~",
    "id_ed25519", "*/id_ed25519",
    "id_ed25519.bak", "*/id_ed25519.bak",
    "id_ed25519~", "*/id_ed25519~",
    "id_ecdsa", "*/id_ecdsa", "id_ecdsa.bak", "*/id_ecdsa.bak",
    "id_ecdsa~", "*/id_ecdsa~",
    "id_dsa", "*/id_dsa", "id_dsa.bak", "*/id_dsa.bak",
    "id_dsa~", "*/id_dsa~",
    ".netrc", "*/.netrc", ".netrc.bak", "*/.netrc.bak",
    ".netrc~", "*/.netrc~",
    ".npmrc", "*/.npmrc", ".npmrc.bak", "*/.npmrc.bak",
    ".npmrc~", "*/.npmrc~",
    "credentials.json", "*/credentials.json",
    "credentials.json.bak", "*/credentials.json.bak",
    "credentials.json~", "*/credentials.json~",
    "service-account.json", "*/service-account.json",
    "service-account.json.bak", "*/service-account.json.bak",
    "service-account.json~", "*/service-account.json~",
    "service_account.json", "*/service_account.json",
    "service_account.json.bak", "*/service_account.json.bak",
    "service_account.json~", "*/service_account.json~",
    "private.der", "*/private.der",
    "private.der.bak", "*/private.der.bak",
    "private.der~", "*/private.der~",
    # Audit23 platform L1: the next generic secret files shipped
    # verbatim (.git-credentials, kubeconfig, tfstate/tfvars,
    # KeePass/OpenVPN/htpasswd files, bare credentials, cookie/
    # session jars, FIDO ssh keys, cloud CLI token stores, and
    # the Audit21-known leftovers secrets.yaml / token.txt /
    # passwords.txt / auth.json / .pypirc / wp-config.php /
    # backup.sql / *.swp). Exact basenames at any depth, plus
    # extension patterns; editor-backup spellings (.bak/~/
    # .orig/.save) are caught create-side by the
    # is_secret_restore_path parity check in _is_excluded,
    # exactly like the Audit21 set above. Legit neighbours
    # stay: id_rsa.pub, notes.txt, credentials.txt,
    # .aws/config, other/config (only .git/config, which can
    # carry a token-in-URL remote, is secret).
    ".git-credentials", "*/.git-credentials",
    "kubeconfig", "*/kubeconfig",
    ".htpasswd", "*/.htpasswd",
    "service-account-key.json", "*/service-account-key.json",
    "service_account_key.json", "*/service_account_key.json",
    "private-key.json", "*/private-key.json",
    "private_key.json", "*/private_key.json",
    "secret.json", "*/secret.json",
    "secrets.json", "*/secrets.json",
    "secrets.yaml", "*/secrets.yaml",
    "secrets.yml", "*/secrets.yml",
    "credentials", "*/credentials",
    "credentials.yaml", "*/credentials.yaml",
    "credentials.yml", "*/credentials.yml",
    "deploy_key", "*/deploy_key",
    "ssh_key", "*/ssh_key",
    "cookies.txt", "*/cookies.txt",
    "session.json", "*/session.json",
    "id_ed25519_sk", "*/id_ed25519_sk",
    "id_ecdsa_sk", "*/id_ecdsa_sk",
    "api-keys.json", "*/api-keys.json",
    "api_keys.json", "*/api_keys.json",
    "vault.yml", "*/vault.yml",
    "vault.yaml", "*/vault.yaml",
    "token.txt", "*/token.txt",
    "passwords.txt", "*/passwords.txt",
    "auth.json", "*/auth.json",
    ".pypirc", "*/.pypirc",
    "wp-config.php", "*/wp-config.php",
    "backup.sql", "*/backup.sql",
    "terraform.tfstate", "*/terraform.tfstate",
    "*.tfstate", "*.tfstate.*",
    "*.tfvars", "*.tfvars.json",
    "*.kdbx", "*.kdbx.bak", "*.kdbx~",
    "*.ovpn", "*.ovpn.bak", "*.ovpn~",
    "*.swp", "*.swo",
    # Audit24 platform L1: next secret files (cloud/browser/
    # wallet/seed/key shapes). Basenames/extensions at any
    # depth; editor copies (.old/.swp/.tmp*/.txt of a known
    # core) and *.env (minus example/sample/template) are
    # caught create-side by the is_secret_restore_path parity
    # check in _is_excluded, like the Audit21/23 sets above.
    # Legit neighbours stay: notes.txt, id_rsa.pub,
    # credentials.txt, .aws/config, other/config,
    # other/settings.xml, other/hosts.yml, app.example.env.
    ".vault-token", "*/.vault-token",
    ".authinfo", "*/.authinfo",
    "wallet.dat", "*/wallet.dat",
    "seed.txt", "*/seed.txt",
    "seed-phrase.txt", "*/seed-phrase.txt",
    "recovery-codes.txt", "*/recovery-codes.txt",
    "recovery_codes.txt", "*/recovery_codes.txt",
    "logins.json", "*/logins.json",
    "key4.db", "*/key4.db",
    "login data", "*/login data",
    "private_key", "*/private_key",
    "private-key", "*/private-key",
    "id_xmss", "*/id_xmss",
    "credentials.toml", "*/credentials.toml",
    "application_default_credentials.json",
    "*/application_default_credentials.json",
    "secring.gpg", "*/secring.gpg",
    "wireguard.conf", "*/wireguard.conf",
    "wg*.conf", "*/wg*.conf",
    "*.p8", "*.keytab", "key.der", "*/key.der",
    ".gnupg", ".gnupg/*", "*/.gnupg", "*/.gnupg/*",
    # Path-shaped token stores (parent dir is part of the
    # secret shape; the same basename elsewhere is ordinary).
    ".git/config", "*/.git/config",
    ".kube/config", "*/.kube/config",
    ".m2/settings.xml", "*/.m2/settings.xml",
    ".config/gh/hosts.yml", "*/.config/gh/hosts.yml",
    ".config/gh/hosts.yaml", "*/.config/gh/hosts.yaml",
    ".git/config.bak", "*/.git/config.bak",
    ".git/config~", "*/.git/config~",
    ".azure/accessTokens.json", "*/.azure/accessTokens.json",
    ".config/gcloud/credentials.db",
    "*/.config/gcloud/credentials.db",
    # Audit25 platform L1: next secret/history/wallet files
    # (shell/DB histories, rc files with credentials, password
    # manager exports/stores, browser profile stores, cloud
    # token caches, wallet/seed material, Kerberos cache).
    # Basenames/extensions at any depth; path-shaped stores
    # below; editor copies caught by the classifier parity
    # check in _is_excluded. Legit neighbours stay:
    # notes.txt, id_rsa.pub, .aws/config.
    ".bash_history", "*/.bash_history",
    ".zsh_history", "*/.zsh_history",
    ".mysql_history", "*/.mysql_history",
    ".psql_history", "*/.psql_history",
    ".python_history", "*/.python_history",
    ".curlrc", "*/.curlrc",
    ".yarnrc", "*/.yarnrc",
    ".yarnrc.yml", "*/.yarnrc.yml",
    ".terraformrc", "*/.terraformrc",
    "fish_variables", "*/fish_variables",
    "login.keychain-db", "*/login.keychain-db",
    "mnemonic.txt", "*/mnemonic.txt",
    "seed_phrase.txt", "*/seed_phrase.txt",
    "default_wallet", "*/default_wallet",
    "msal_token_cache.json", "*/msal_token_cache.json",
    "access_tokens.db", "*/access_tokens.db",
    "Cookies", "*/Cookies", "cookies", "*/cookies",
    "Web Data", "*/Web Data", "web data", "*/web data",
    "History", "*/History", "history", "*/history",
    "*.gpg", "*.1pux", "*.wallet", "*.keyring", "*.sec",
    "bitwarden_export*.json", "*/bitwarden_export*.json",
    "krb5cc_*", "*/krb5cc_*",
    "UTC--*", "*/UTC--*",
    ".password-store", ".password-store/*",
    "*/.password-store", "*/.password-store/*",
    ".electrum", ".electrum/*", "*/.electrum", "*/.electrum/*",
    ".aws/sso/cache/token.json", "*/.aws/sso/cache/token.json",
    ".azure/msal_token_cache.json",
    "*/.azure/msal_token_cache.json",
    ".config/gcloud/access_tokens.db",
    "*/.config/gcloud/access_tokens.db",
    ".age/keys.txt", "*/.age/keys.txt",
    ".config/fish/fish_variables",
    "*/.config/fish/fish_variables",
    # Audit26 platform L1: next credential files (DB/cloud
    # CLI rc files, browser Local State/cert9, wallet/key
    # shapes, history tail). Basenames/extensions at any
    # depth; path-shaped stores below; editor copies caught
    # by the classifier parity check in _is_excluded.
    # Weak/benign neighbours stay: notes.txt, .gitconfig,
    # .vscode/settings.json, profiles.yml/config.toml/
    # id.json/gradle.properties outside their stores.
    ".pgpass", "*/.pgpass", ".my.cnf", "*/.my.cnf",
    ".databrickscfg", "*/.databrickscfg",
    ".boto", "*/.boto", ".s3cfg", "*/.s3cfg",
    ".viminfo", "*/.viminfo",
    ".lesshst", "*/.lesshst", ".wget-hsts", "*/.wget-hsts",
    ".condarc", "*/.condarc", ".renviron", "*/.renviron",
    ".erlang.cookie", "*/.erlang.cookie",
    ".xauthority", "*/.xauthority",
    ".iceauthority", "*/.iceauthority",
    "credentials.tfrc.json", "*/credentials.tfrc.json",
    "rclone.conf", "*/rclone.conf",
    "secrets.toml", "*/secrets.toml",
    "adbkey", "*/adbkey",
    "bitcoin.conf", "*/bitcoin.conf",
    "pip.conf", "*/pip.conf",
    "datasources.local.xml", "*/datasources.local.xml",
    "state.vscdb", "*/state.vscdb",
    "kdewallet.kwl", "*/kdewallet.kwl",
    "local state", "*/local state",
    "cert9.db", "*/cert9.db",
    "login.keychain", "*/login.keychain",
    "wallet.json", "*/wallet.json",
    "keyfile.json", "*/keyfile.json",
    "*.mobileprovision", "*.pgp", "*.asc", "*.age",
    "*.secret", "*.token", "*.cred", "*.passwd",
    "*.jceks", "*.bks", "*.pkcs12", "*.keychain",
    "*.kwl",
    # History basename shape, not an enumeration of shells:
    # dotfile histories and *_history at any depth (the
    # classifier applies the same shape; fnmatch "*" crosses
    # "/", the "*/" forms keep the any-depth spelling clear).
    ".*history", "*/.*history",
    "*_history", "*/*_history",
    # Path-shaped stores (parent dir is part of the shape).
    ".config/glab-cli/config.yml",
    "*/.config/glab-cli/config.yml",
    "glab-cli/config.yml", "*/glab-cli/config.yml",
    ".dbt/profiles.yml", "*/.dbt/profiles.yml",
    ".snowflake/config.toml", "*/.snowflake/config.toml",
    "snowflake/config.toml", "*/snowflake/config.toml",
    ".oci/config", "*/.oci/config",
    ".android/adbkey", "*/.android/adbkey",
    ".subversion/auth", ".subversion/auth/*",
    "*/.subversion/auth", "*/.subversion/auth/*",
    ".solana/id.json", "*/.solana/id.json",
    "solana/id.json", "*/solana/id.json",
    ".gradle/gradle.properties",
    "*/.gradle/gradle.properties",
    ".m2/settings-security.xml",
    "*/.m2/settings-security.xml",
    ".nuget/nuget.config", "*/.nuget/nuget.config",
    ".bundle/config", "*/.bundle/config",
    "bundle/config", "*/bundle/config",
    "tdata/key_datas", "*/tdata/key_datas",
    "storage/tmp", "storage/tmp/*",
    "*/storage/tmp", "*/storage/tmp/*",
    "storage/extracts", "storage/extracts/*",
    "*/storage/extracts", "*/storage/extracts/*",
    "backups", "backups/*", "*/backups", "*/backups/*",
    # Audit27 platform L1: next secret files (cloud/SSO and
    # kube/helm/op stores, password-manager exports, browser
    # session/leveldb stores, remote-access configs, VPN/
    # network credentials, DB/service configs, HF/Kaggle/
    # Jupyter tokens, package-manager rc files, shell rc
    # files, ssh/gpg public-side stores, and plain-text
    # secret/PII names). Basenames/extensions/shapes at any
    # depth; path-shaped stores below; editor copies caught
    # by the classifier parity check in _is_excluded. Weak
    # neighbours stay: notes.txt, credentials.txt,
    # .gitconfig, .vscode/settings.json, Bookmarks/
    # Preferences, *.crt public certs, jwks.json, photo
    # images. Bare gradle.properties/NuGet.Config now
    # exclude too (Audit27 supersedes the Audit26 weak-
    # neighbour call: both carry cleartext credentials).
    "kubeconfig.yaml", "*/kubeconfig.yaml",
    "kubeconfig.json", "*/kubeconfig.json",
    "terraform.rc", "*/terraform.rc",
    ".consul-token", "*/.consul-token",
    ".nomad-token", "*/.nomad-token",
    ".boundary-token", "*/.boundary-token",
    "1password.sqlite", "*/1password.sqlite",
    "op.sqlite", "*/op.sqlite",
    "keepass.kdb", "*/keepass.kdb",
    "keepass.xml", "*/keepass.xml",
    "bitwarden.json", "*/bitwarden.json",
    "bitwarden.csv", "*/bitwarden.csv",
    "lastpass.csv", "*/lastpass.csv",
    "dashlane.csv", "*/dashlane.csv",
    "nordpass.csv", "*/nordpass.csv",
    "protonpass.json", "*/protonpass.json",
    "sessionstore.jsonlz4", "*/sessionstore.jsonlz4",
    "places.sqlite", "*/places.sqlite",
    "formhistory.sqlite", "*/formhistory.sqlite",
    "current session", "*/current session",
    "last session", "*/last session",
    "sitemanager.xml", "*/sitemanager.xml",
    "recentservers.xml", "*/recentservers.xml",
    "confcons.xml", "*/confcons.xml",
    "datasources.xml", "*/datasources.xml",
    "putty.reg", "*/putty.reg",
    "passwd", "*/passwd",
    "ngrok.yml", "*/ngrok.yml",
    "cloudflared-credentials.json",
    "*/cloudflared-credentials.json",
    "tailscaled.state", "*/tailscaled.state",
    "wireguard-client.conf", "*/wireguard-client.conf",
    "openvpn-client.conf", "*/openvpn-client.conf",
    "wpa_supplicant.conf", "*/wpa_supplicant.conf",
    "hostapd.conf", "*/hostapd.conf",
    ".mylogin.cnf", "*/.mylogin.cnf",
    "redis.conf", "*/redis.conf",
    "my.cnf", "*/my.cnf",
    "mysqld.cnf", "*/mysqld.cnf",
    "postgresql.conf", "*/postgresql.conf",
    "pg_hba.conf", "*/pg_hba.conf",
    ".pg_service.conf", "*/.pg_service.conf",
    "pg_service.conf", "*/pg_service.conf",
    ".odbc.ini", "*/.odbc.ini",
    "odbc.ini", "*/odbc.ini",
    ".freetds.conf", "*/.freetds.conf",
    "mongosh.conf", "*/mongosh.conf",
    "airflow.cfg", "*/airflow.cfg",
    "kaggle.json", "*/kaggle.json",
    "jupyter_server_config.py",
    "*/jupyter_server_config.py",
    "jupyter_notebook_config.json",
    "*/jupyter_notebook_config.json",
    "jupyter_server_config.json",
    "*/jupyter_server_config.json",
    "ipython_config.py", "*/ipython_config.py",
    ".bunfig.toml", "*/.bunfig.toml",
    "bunfig.toml", "*/bunfig.toml",
    ".pnpmrc", "*/.pnpmrc",
    "gradle.properties", "*/gradle.properties",
    ".credentials", "*/.credentials",
    "credentials.properties", "*/credentials.properties",
    "nuget.config", "*/nuget.config",
    "pip.ini", "*/pip.ini",
    "mambarc", "*/mambarc",
    ".bashrc", "*/.bashrc", ".zshrc", "*/.zshrc",
    ".profile", "*/.profile",
    ".bash_profile", "*/.bash_profile",
    ".zprofile", "*/.zprofile",
    "config.fish", "*/config.fish",
    "config.nu", "*/config.nu",
    "microsoft.powershell_profile.ps1",
    "*/microsoft.powershell_profile.ps1",
    "authorized_keys", "*/authorized_keys",
    "known_hosts", "*/known_hosts",
    "known_hosts2", "*/known_hosts2",
    "pubring.kbx", "*/pubring.kbx",
    "trustdb.gpg", "*/trustdb.gpg",
    "random_seed", "*/random_seed",
    "sshcontrol", "*/sshcontrol",
    "seed-phrase", "*/seed-phrase",
    "mnemonic", "*/mnemonic",
    "env.local", "*/env.local",
    "bluetooth-info", "*/bluetooth-info",
    "slack-settings", "*/slack-settings",
    "rustdesk.toml", "*/rustdesk.toml",
    "rustdesk2.toml", "*/rustdesk2.toml",
    "azureprofile.json", "*/azureprofile.json",
    "signature.png", "*/signature.png",
    "fingerprint.png", "*/fingerprint.png",
    "*.nmconnection", "*.remmina", "*.jwk", "*.psk",
    "*.pkcs8", "*.rdp", "*.vscdb", "*.kdb",
    # Plain-text secret/PII basename shapes (fnmatch "*"
    # crosses "/", so these cover every depth).
    "*password*.txt", "*passwd*.txt", "*secret*.txt",
    "*token*.txt", "*session*.txt", "*cookie*.txt",
    "cookies.json", "*/cookies.json",
    "pass.txt", "*/pass.txt", "pwd.txt", "*/pwd.txt",
    "login.txt", "*/login.txt",
    "logins.txt", "*/logins.txt",
    "account.txt", "*/account.txt",
    "accounts.txt", "*/accounts.txt",
    "api-key.txt", "*/api-key.txt",
    "api_key.txt", "*/api_key.txt",
    "apikey.txt", "*/apikey.txt",
    "otp.txt", "*/otp.txt",
    "otp-codes.txt", "*/otp-codes.txt",
    "backup-codes.txt", "*/backup-codes.txt",
    "recovery.txt", "*/recovery.txt",
    "recovery-key.txt", "*/recovery-key.txt",
    "master-key.txt", "*/master-key.txt",
    "master_password.txt", "*/master_password.txt",
    "wallet.txt", "*/wallet.txt",
    "wallet-seed.txt", "*/wallet-seed.txt",
    "secret-key.txt", "*/secret-key.txt",
    "secret_key.txt", "*/secret_key.txt",
    "signing-key.txt", "*/signing-key.txt",
    "encryption-key.txt", "*/encryption-key.txt",
    "database-url.txt", "*/database-url.txt",
    "db-url.txt", "*/db-url.txt",
    "connection-string.txt", "*/connection-string.txt",
    "dsn.txt", "*/dsn.txt", "smtp.txt", "*/smtp.txt",
    "aadhaar.txt", "*/aadhaar.txt",
    "pan.txt", "*/pan.txt",
    "passport.txt", "*/passport.txt",
    "voter-id.txt", "*/voter-id.txt",
    "ration-card.txt", "*/ration-card.txt",
    "bank-account.txt", "*/bank-account.txt",
    "account-number.txt", "*/account-number.txt",
    "salary.txt", "*/salary.txt",
    "payslip.pdf", "*/payslip.pdf",
    "bank-statement.pdf", "*/bank-statement.pdf",
    "statement.pdf", "*/statement.pdf",
    "itr.pdf", "*/itr.pdf",
    "form16.pdf", "*/form16.pdf",
    "id-card.pdf", "*/id-card.pdf",
    "aadhaar-card.pdf", "*/aadhaar-card.pdf",
    "pan-card.pdf", "*/pan-card.pdf",
    "passport.pdf", "*/passport.pdf",
    "driving-licence.pdf", "*/driving-licence.pdf",
    "driving-license.pdf", "*/driving-license.pdf",
    "voter-card.pdf", "*/voter-card.pdf",
    "ration-card.pdf", "*/ration-card.pdf",
    # Path-shaped stores (parent dir is part of the shape;
    # the classifier below is the parity source and also
    # covers case-folded twins like .config/Bitwarden/).
    ".aws/sso/cache", ".aws/sso/cache/*",
    "*/.aws/sso/cache", "*/.aws/sso/cache/*",
    ".config/kube/config", "*/.config/kube/config",
    "kube/config", "*/kube/config",
    ".helm/registry.json", "*/.helm/registry.json",
    "helm/registry.json", "*/helm/registry.json",
    "helm/repositories.yaml", "*/helm/repositories.yaml",
    ".config/op/config", "*/.config/op/config",
    "op/config", "*/op/config",
    "bitwarden/data.json", "*/bitwarden/data.json",
    "leveldb", "leveldb/*", "*/leveldb", "*/leveldb/*",
    "sessions", "sessions/*", "*/sessions", "*/sessions/*",
    "tdata", "tdata/*", "*/tdata", "*/tdata/*",
    "signal/sql/db.sqlite", "*/signal/sql/db.sqlite",
    "signal/ephemeral.json", "*/signal/ephemeral.json",
    "filezilla", "filezilla/*",
    "*/filezilla", "*/filezilla/*",
    "putty/sessions", "putty/sessions/*",
    "*/putty/sessions", "*/putty/sessions/*",
    "anydesk/service.conf", "*/anydesk/service.conf",
    "rustdesk", "rustdesk/*", "*/rustdesk", "*/rustdesk/*",
    "cloudflared/config.yml", "*/cloudflared/config.yml",
    "cloudflared/config.yaml",
    "*/cloudflared/config.yaml",
    "openvpn/client.conf", "*/openvpn/client.conf",
    "bluetooth/keys", "*/bluetooth/keys",
    "huggingface/token", "*/huggingface/token",
    "huggingface/stored_tokens",
    "*/huggingface/stored_tokens",
    "vault/token", "*/vault/token",
    "vault/config.hcl", "*/vault/config.hcl",
    "streamlit/config.toml", "*/streamlit/config.toml",
    "gradio/config.json", "*/gradio/config.json",
    "pnpm/rc", "*/pnpm/rc",
    "cargo/config.toml", "*/cargo/config.toml",
    "mill/mill.properties", "*/mill/mill.properties",
    "micromamba/config.yaml",
    "*/micromamba/config.yaml",
    "prefect/profiles.toml", "*/prefect/profiles.toml",
    "dagster/dagster.yaml", "*/dagster/dagster.yaml",
    "mlflow/config", "*/mlflow/config",
    "wandb/settings", "*/wandb/settings",
    "hub/config", "*/hub/config",
    ".config/hub", "*/.config/hub",
    "direnv/allow", "direnv/allow/*",
    "*/direnv/allow", "*/direnv/allow/*",
    ".azure/clouds.config", "*/.azure/clouds.config",
    # Audit28 platform L1: next secret files (cloud/AI-tool
    # CLI configs, ACME/htpasswd stores, browser/mail
    # session stores, PII documents, SQL dumps, plain
    # credential databases, Cardano keys, phrase/PIN/
    # authenticator exports, rc files). Basenames/shapes
    # at any depth; path-shaped stores below; editor
    # copies (.bak2 twins included) caught by the
    # classifier parity check in _is_excluded. Weak
    # neighbours stay: notes.txt, credentials.txt,
    # other/settings.json, other/config.yaml,
    # other/mcp.json, other/hosts.json,
    # other/account.json, other/contacts.db,
    # other/data.sqlite, other/root-state.json,
    # other/vault.json, other/configuration.yml,
    # other/db.sqlite3 and GharBase's own gharbase.db/
    # audit.db/jobs.db (snapshot/auxiliary handling),
    # so *.db is NOT blanket-excluded -- only the
    # named plain credential databases below.
    ".vultr-cli.yaml", "*/.vultr-cli.yaml", ".ovh.conf", "*/.ovh.conf", "ovh.conf", "*/ovh.conf",
    "pulumi-state.json", "*/pulumi-state.json", ".vault_pass", "*/.vault_pass", "vault_pass.txt", "*/vault_pass.txt",
    ".ansible-vault-pass", "*/.ansible-vault-pass", "knife.rb", "*/knife.rb", "insecure_private_key", "*/insecure_private_key",
    "talosconfig", "*/talosconfig", ".claude.json", "*/.claude.json", ".aider.conf.yml", "*/.aider.conf.yml",
    "acme.json", "*/acme.json", "traefik-acme.json", "*/traefik-acme.json", "letsencrypt.json", "*/letsencrypt.json",
    "htpasswd", "*/htpasswd", ".htdigest", "*/.htdigest", "cookies.sqlite", "*/cookies.sqlite",
    "webappsstore.sqlite", "*/webappsstore.sqlite", "abook.sqlite", "*/abook.sqlite", "global-messages-db.sqlite", "*/global-messages-db.sqlite",
    ".zoomus.conf", "*/.zoomus.conf", "zoomus.conf", "*/zoomus.conf", ".kmail2rc", "*/.kmail2rc", "kmail2rc", "*/kmail2rc",
    "enpass-vault.json", "*/enpass-vault.json", "realm-export.json", "*/realm-export.json", "keycloak-realm.json", "*/keycloak-realm.json",
    "form16a.pdf", "*/form16a.pdf", "form26as.pdf", "*/form26as.pdf", "ais.pdf", "*/ais.pdf",
    "tis.pdf", "*/tis.pdf", "capital-gains.pdf", "*/capital-gains.pdf", "demat-statement.pdf", "*/demat-statement.pdf",
    "holding-statement.pdf", "*/holding-statement.pdf", "loan-statement.pdf", "*/loan-statement.pdf", "credit-card-statement.pdf", "*/credit-card-statement.pdf",
    "credit-report.pdf", "*/credit-report.pdf", "cibil-report.pdf", "*/cibil-report.pdf", "experian-report.pdf", "*/experian-report.pdf",
    "salary-slip.pdf", "*/salary-slip.pdf", "offer-letter.pdf", "*/offer-letter.pdf", "appointment-letter.pdf", "*/appointment-letter.pdf",
    "relieving-letter.pdf", "*/relieving-letter.pdf", "experience-letter.pdf", "*/experience-letter.pdf", "marksheet.pdf", "*/marksheet.pdf",
    "degree-certificate.pdf", "*/degree-certificate.pdf", "migration-certificate.pdf", "*/migration-certificate.pdf", "transfer-certificate.pdf", "*/transfer-certificate.pdf",
    "birth-certificate.pdf", "*/birth-certificate.pdf", "marriage-certificate.pdf", "*/marriage-certificate.pdf", "caste-certificate.pdf", "*/caste-certificate.pdf",
    "income-certificate.pdf", "*/income-certificate.pdf", "domicile-certificate.pdf", "*/domicile-certificate.pdf", "abha-card.pdf", "*/abha-card.pdf",
    "health-insurance-card.pdf", "*/health-insurance-card.pdf", "ayushman-card.pdf", "*/ayushman-card.pdf", "e-shram-card.pdf", "*/e-shram-card.pdf",
    "labour-card.pdf", "*/labour-card.pdf", "property-registry.pdf", "*/property-registry.pdf", "sale-deed.pdf", "*/sale-deed.pdf",
    "rent-agreement.pdf", "*/rent-agreement.pdf", "land-record.pdf", "*/land-record.pdf", "khatauni.pdf", "*/khatauni.pdf",
    "khasra.pdf", "*/khasra.pdf", "electricity-bill.pdf", "*/electricity-bill.pdf", "gas-bill.pdf", "*/gas-bill.pdf",
    "water-bill.pdf", "*/water-bill.pdf", "broadband-bill.pdf", "*/broadband-bill.pdf", "thumb-impression.png", "*/thumb-impression.png",
    "retina-scan.png", "*/retina-scan.png", "dump.sql", "*/dump.sql", "database.sql", "*/database.sql",
    "db-dump.sql", "*/db-dump.sql", "mysqldump.sql", "*/mysqldump.sql", "pgdump.sql", "*/pgdump.sql",
    "app.db", "*/app.db", "prod.db", "*/prod.db", "data.db", "*/data.db",
    "main.db", "*/main.db", "users.db", "*/users.db", "auth.db", "*/auth.db",
    "sessions.db", "*/sessions.db", "vault.db", "*/vault.db", "keystore.json", "*/keystore.json",
    "mnemonic-phrase.txt", "*/mnemonic-phrase.txt", "recovery-phrase.txt", "*/recovery-phrase.txt", "passphrase.txt", "*/passphrase.txt",
    "bluetooth-pin.txt", "*/bluetooth-pin.txt", "sim-pin.txt", "*/sim-pin.txt", "puk-code.txt", "*/puk-code.txt",
    "2fa-codes.txt", "*/2fa-codes.txt", "authenticator-export.json", "*/authenticator-export.json", "aegis-vault.json", "*/aegis-vault.json",
    "freeotp-tokens.xml", "*/freeotp-tokens.xml", "andotp-backup.json", "*/andotp-backup.json", "authy-backup.json", "*/authy-backup.json",
    ".wgetrc", "*/.wgetrc", "wgetrc", "*/wgetrc", ".ftpconfig", "*/.ftpconfig",
    "_netrc", "*/_netrc", ".hgrc", "*/.hgrc", "hgrc", "*/hgrc",
    ".p4config", "*/.p4config", "env.txt", "*/env.txt", "credential.json", "*/credential.json",
    "tokens.json", "*/tokens.json",
    "*.tfplan", "*.skey", "*dump*.sql",
    "*vault*pass*", "*pass*vault*", "*phrase*.txt",
    "*-pin.txt", "*.history.md",
    "*indexeddb.leveldb", "*indexeddb.leveldb/*",
    "local extension settings",
    "local extension settings/*",
    "*/local extension settings",
    "*/local extension settings/*",
    "azure/accesstokens.json", "*/azure/accesstokens.json", "doctl/config.yaml", "*/doctl/config.yaml",
    ".doctl/config.yaml", "*/.doctl/config.yaml", "linode-cli/config", "*/linode-cli/config",
    ".linode-cli/config", "*/.linode-cli/config", "hcloud/cli.toml", "*/hcloud/cli.toml",
    "scaleway/config.yaml", "*/scaleway/config.yaml", "scw/config.yaml", "*/scw/config.yaml",
    ".scw/config.yaml", "*/.scw/config.yaml", "ovh/ovh.conf", "*/ovh/ovh.conf",
    "chef/knife.rb", "*/chef/knife.rb", ".chef/knife.rb", "*/.chef/knife.rb",
    "vagrant/config", "*/vagrant/config", "talos/config", "*/talos/config",
    ".talos/config", "*/.talos/config", "argocd/config", "*/argocd/config",
    ".argocd/config", "*/.argocd/config", "skaffold/config", "*/skaffold/config",
    ".skaffold/config", "*/.skaffold/config", "claude/settings.json", "*/claude/settings.json",
    ".claude/settings.json", "*/.claude/settings.json", "aider/chat.history.md", "*/aider/chat.history.md",
    ".aider/chat.history.md", "*/.aider/chat.history.md", "cursor/mcp.json", "*/cursor/mcp.json",
    ".cursor/mcp.json", "*/.cursor/mcp.json", "windsurf/mcp.json", "*/windsurf/mcp.json",
    ".windsurf/mcp.json", "*/.windsurf/mcp.json", "github-copilot/hosts.json", "*/github-copilot/hosts.json",
    "copilot/hosts.json", "*/copilot/hosts.json", ".copilot/hosts.json", "*/.copilot/hosts.json",
    "restic/password", "*/restic/password", "borg/config", "*/borg/config",
    ".borg/config", "*/.borg/config", "duplicacy/preferences", "*/duplicacy/preferences",
    ".duplicacy/preferences", "*/.duplicacy/preferences", "kopia/repository.config", "*/kopia/repository.config",
    ".kopia/repository.config", "*/.kopia/repository.config", "acme.sh/account.conf", "*/acme.sh/account.conf",
    ".acme.sh/account.conf", "*/.acme.sh/account.conf", "discord/settings.json", "*/discord/settings.json",
    "slack/storage/root-state.json", "*/slack/storage/root-state.json", "evolution/sources/account.source", "*/evolution/sources/account.source",
    "evolution/addressbook/system/contacts.db", "*/evolution/addressbook/system/contacts.db", "enpass/vault.json", "*/enpass/vault.json",
    "vaultwarden/db.sqlite3", "*/vaultwarden/db.sqlite3", "authelia/configuration.yml", "*/authelia/configuration.yml",
    "aptos/config.yaml", "*/aptos/config.yaml", ".aptos/config.yaml", "*/.aptos/config.yaml",
    "near-credentials/mainnet/account.json", "*/near-credentials/mainnet/account.json", "lftp/rc", "*/lftp/rc",
    ".lftp/rc", "*/.lftp/rc", "tea/config.yml", "*/tea/config.yml",
    "mercurial/hgrc", "*/mercurial/hgrc", "gcloud/legacy_credentials/admin/adc.json", "*/gcloud/legacy_credentials/admin/adc.json",
    "kind/config", "*/kind/config", ".kind/config", "*/.kind/config",
    "k3d/config.yaml", "*/k3d/config.yaml", ".k3d/config.yaml", "*/.k3d/config.yaml",
    "yarn/rc", "*/yarn/rc", "mamba/config.yaml", "*/mamba/config.yaml",
    ".mamba/config.yaml", "*/.mamba/config.yaml",
    ".kube/cache/*", "*/.kube/cache/*",
    "legacy_credentials/*/adc.json",
    "*/legacy_credentials/*/adc.json",
    ".near-credentials/*/account.json",
    "*/.near-credentials/*/account.json",
    "slack/*/root-state.json", "*/slack/*/root-state.json",
    "evolution/*/contacts.db", "*/evolution/*/contacts.db",
    "evolution/*/account.source",
    "*/evolution/*/account.source",
    # Audit29 platform L1: next secret files (Chrome
    # Login_Data/session/bookmarks, macaroons, channel
    # backups, plain DB/dump extensions, seed/phrase/
    # pin/code text, .copy twins, wallet.db.*, hf/dbt
    # parity, age/rage keys, certbot/jenkins/gitea/
    # pgpass/mongorc/sentry configs, editor settings,
    # Indian PII document names, generic .config tool
    # configs). Classifier parity in _is_excluded is
    # the source; these mirror the basename shapes.
    # Legit neighbours stay: notes.txt, credentials.txt,
    # other/config.yaml, other/db.sqlite3, photo.png,
    # report.pdf, marriage/family photos.
    "login_data*", "*/login_data*",
    "current_session", "*/current_session",
    "last_session", "*/last_session",
    "secure_preferences", "*/secure_preferences",
    "bookmarks", "*/bookmarks",
    "top_sites", "*/top_sites",
    "*.macaroon", "channel.backup", "*/channel.backup",
    "static-channel.backup", "*/static-channel.backup",
    "*.db3", "*.mdb", "*.accdb", "*.fdb", "*.rdb",
    "*.aof", "*.seed", "*dump*.archive", "*dump*.tar",
    "*snapshot*.tar", "*backup*.tar",
    "wallet.db", "*/wallet.db", "wallet.db.*",
    "*/wallet.db.*", "*.copy",
    "credentials.xml", "*/credentials.xml",
    "credentials.ini", "*/credentials.ini",
    ".mongorc.js", "*/.mongorc.js",
    ".sentryclirc", "*/.sentryclirc",
    "pgpass.conf", "*/pgpass.conf",
    "*seed*.txt", "*mnemonic*.txt", "*wallet*.txt",
    "*pin*.txt", "*otp*.txt", "*code*.txt",
    "private.txt", "*/private.txt",
    "priv.txt", "*/priv.txt",
    "words.txt", "*/words.txt",
    "magic-link.txt", "*/magic-link.txt",
    "nsec.txt", "*/nsec.txt",
    "hf/token", "*/hf/token", ".hf/token", "*/.hf/token",
    "dbt/profiles.yml", "*/dbt/profiles.yml",
    "age/keys.txt", "*/age/keys.txt",
    "rage/keys.txt", "*/rage/keys.txt",
    ".config/*/config.*", "*/.config/*/config.*",
    ".config/*/settings.json",
    "*/.config/*/settings.json",
    ".config/*/*/settings.json",
    "*/.config/*/*/settings.json",
    # Audit30 platform L1: the 615-surviving shipped set
    # (174/428) -- password-manager/remote-access/wallet/
    # chain/messenger/Indian-document/browser/datastore
    # shapes below. Classifier parity in _is_excluded is
    # the source; these mirror the basename shapes.
    # Supersedes the Audit21-28 legit pins for
    # .aws/config, other/vault.json and other/data.sqlite
    # (SSO/role config, vault export and a named plain
    # database are secret material). notes.txt control,
    # other/settings.json, other/db.sqlite3, id_rsa.pub,
    # photo.png and report.pdf still ship.
    "keychain.db", "*/keychain.db",
    "cert.cer", "*/cert.cer",
    "winscp.ini", "*/winscp.ini",
    "mobaxterm.ini", "*/mobaxterm.ini",
    "securecrt.ini", "*/securecrt.ini",
    "teamviewer.ini", "*/teamviewer.ini",
    "anydesk.ini", "*/anydesk.ini",
    "msgstore.db", "*/msgstore.db",
    "wa.db", "*/wa.db",
    "signal.db", "*/signal.db",
    "element.json", "*/element.json",
    "metamask-vault.json", "*/metamask-vault.json",
    "phantom-wallet.json", "*/phantom-wallet.json",
    "bluewallet.json", "*/bluewallet.json",
    "trustwallet.json", "*/trustwallet.json",
    "ledger-live.json", "*/ledger-live.json",
    "trezor.json", "*/trezor.json",
    "coldcard.json", "*/coldcard.json",
    "hs_ed25519_secret_key", "*/hs_ed25519_secret_key",
    "hs_ed25519_public_key", "*/hs_ed25519_public_key",
    "torrc", "*/torrc",
    "openvpn.conf", "*/openvpn.conf",
    "arweave-keyfile.json", "*/arweave-keyfile.json",
    "id.json", "*/id.json",
    "keypair.json", "*/keypair.json",
    "priv_validator_key.json", "*/priv_validator_key.json",
    "priv_validator_state.json", "*/priv_validator_state.json",
    "node_key.json", "*/node_key.json",
    "validator_key.json", "*/validator_key.json",
    "sui_config.yaml", "*/sui_config.yaml",
    "secret_keys", "*/secret_keys",
    "public_keys", "*/public_keys",
    "wallet.keys", "*/wallet.keys",
    "plot-keys.json", "*/plot-keys.json",
    "profile.tox", "*/profile.tox",
    "web_data", "*/web_data",
    "current_tabs", "*/current_tabs",
    "last_tabs", "*/last_tabs",
    "favicons", "*/favicons",
    "visited_links", "*/visited_links",
    "storage.sqlite", "*/storage.sqlite",
    "permissions.sqlite", "*/permissions.sqlite",
    "content-prefs.sqlite", "*/content-prefs.sqlite",
    "protections.sqlite", "*/protections.sqlite",
    "kdewallet.salt", "*/kdewallet.salt",
    "identity.txt", "*/identity.txt",
    "age-identity.txt", "*/age-identity.txt",
    "rage-identity.txt", "*/rage-identity.txt",
    "mongo.archive.gz", "*/mongo.archive.gz",
    "redis.rdb.gz", "*/redis.rdb.gz",
    "neostore.db", "*/neostore.db",
    "app.sqlite", "*/app.sqlite",
    "prod.sqlite", "*/prod.sqlite",
    "data.sqlite", "*/data.sqlite",
    "main.sqlite", "*/main.sqlite",
    "users.sqlite", "*/users.sqlite",
    "auth.sqlite", "*/auth.sqlite",
    "sessions.sqlite", "*/sessions.sqlite",
    "settings.json.bak", "*/settings.json.bak",
    "secrets.ini", "*/secrets.ini",
    "vault.json", "*/vault.json",
    "ansible-vault.yaml", "*/ansible-vault.yaml",
    "ansible-vault.yml", "*/ansible-vault.yml",
    "stack-state.json", "*/stack-state.json",
    "cdk.context.json", "*/cdk.context.json",
    "samconfig.toml", "*/samconfig.toml",
    "serverless.yml", "*/serverless.yml",
    "serverless.yaml", "*/serverless.yaml",
    "npmrc", "*/npmrc",
    "bazelrc", "*/bazelrc",
    ".bazelrc", "*/.bazelrc",
    "password.png", "*/password.png",
    "abha-card.png", "*/abha-card.png",
    "kisan-card.pdf", "*/kisan-card.pdf",
    "pm-kisan.pdf", "*/pm-kisan.pdf",
    "senior-citizen-card.pdf", "*/senior-citizen-card.pdf",
    "udid-card.pdf", "*/udid-card.pdf",
    "disability-certificate.pdf", "*/disability-certificate.pdf",
    "transgender-certificate.pdf", "*/transgender-certificate.pdf",
    "death-certificate.pdf", "*/death-certificate.pdf",
    "divorce-decree.pdf", "*/divorce-decree.pdf",
    "adoption-deed.pdf", "*/adoption-deed.pdf",
    "will.pdf", "*/will.pdf",
    "registered-will.pdf", "*/registered-will.pdf",
    "property-deed.pdf", "*/property-deed.pdf",
    "gift-deed.pdf", "*/gift-deed.pdf",
    "lease-deed.pdf", "*/lease-deed.pdf",
    "loan-agreement.pdf", "*/loan-agreement.pdf",
    "mortgage-deed.pdf", "*/mortgage-deed.pdf",
    "power-of-attorney.pdf", "*/power-of-attorney.pdf",
    "affidavit.pdf", "*/affidavit.pdf",
    "court-order.pdf", "*/court-order.pdf",
    "fir-copy.pdf", "*/fir-copy.pdf",
    "chargesheet.pdf", "*/chargesheet.pdf",
    "bail-order.pdf", "*/bail-order.pdf",
    "summons.pdf", "*/summons.pdf",
    "legal-notice.pdf", "*/legal-notice.pdf",
    "lab-report.pdf", "*/lab-report.pdf",
    "pathology-report.pdf", "*/pathology-report.pdf",
    "radiology-report.pdf", "*/radiology-report.pdf",
    "cowin-certificate.pdf", "*/cowin-certificate.pdf",
    "rc-book.pdf", "*/rc-book.pdf",
    "dl-copy.pdf", "*/dl-copy.pdf",
    "visa-copy.pdf", "*/visa-copy.pdf",
    "oci-card.pdf", "*/oci-card.pdf",
    "pio-card.pdf", "*/pio-card.pdf",
    "frro.pdf", "*/frro.pdf",
    "police-verification.pdf", "*/police-verification.pdf",
    "employment-letter.pdf", "*/employment-letter.pdf",
    "experience-certificate.pdf", "*/experience-certificate.pdf",
    "26as.pdf", "*/26as.pdf",
    "gstr3b.pdf", "*/gstr3b.pdf",
    "balance-sheet.pdf", "*/balance-sheet.pdf",
    "profit-loss.pdf", "*/profit-loss.pdf",
    "audit-report.pdf", "*/audit-report.pdf",
    "home-loan.pdf", "*/home-loan.pdf",
    "car-loan.pdf", "*/car-loan.pdf",
    "education-loan.pdf", "*/education-loan.pdf",
    "gold-loan.pdf", "*/gold-loan.pdf",
    "kcc.pdf", "*/kcc.pdf",
    "crop-loan.pdf", "*/crop-loan.pdf",
    "*.vnc",
    "*.psbt",
    "*.vkey",
    "*.duckdb",
    "*.cfs",
    "*.couch",
    "*.tsm",
    "*.sql.gz",
    "*.sql.bz2",
    "*.sql.xz",
    "*.sql.zst",
    "*.archive.gz",
    "*.rdb.gz",
    "seedqr*",
    "*/seedqr*",
    "seed-qr*",
    "*/seed-qr*",
    "ssh_host_*_key",
    "*/ssh_host_*_key",
    ".aws/config",
    "*/.aws/config",
    ".bitwarden/data.json",
    "*/.bitwarden/data.json",
    "*/lastpass/data.json",
    "*/dashlane/data.json",
    "*/nordpass/data.json",
    "*/protonpass/data.json",
    "obs-studio/service.json",
    "*/obs-studio/service.json",
    "*/obs-studio/*/service.json",
    "*/discord/token.json",
    "discord/token.json",
    "*/briar/profile.json",
    "*/simplex/profile.json",
    "*/session/profile.json",
    "*/wire/profile.json",
    "*/ricochet/profile.json",
    "*/cwtch/profile.json",
    "*/threema/backup.zip",
    "threema/backup.zip",
    "*/kafka-logs/*.log",
    "kafka-logs/*.log",
    "*/solr/*/segments_*",
    "solr/*/segments_*",
    "*/cassandra/*/snapshots/*/manifest.json",
    "*/arango/*/CURRENT",
    "*/clickhouse/*/data.bin",
    "WinSCP.ini",
    "*/WinSCP.ini",
    "MobaXterm.ini",
    "*/MobaXterm.ini",
    "SecureCRT.ini",
    "*/SecureCRT.ini",
    "TeamViewer.ini",
    "*/TeamViewer.ini",
    "AnyDesk.ini",
    "*/AnyDesk.ini",
    # Audit31 platform L1: next secret files (password-
    # manager/2FA/VPN/stream/wallet data.json + service
    # .json paths, *.psafe3, hsm_secret, router.keys,
    # xprv/xpub txt, named *-wallet.json, *.backup,
    # snapshot/backup.db|sqlite, dump.sql.7z/.zip,
    # health/legal document names, browser storage
    # trees, cloud *-credentials.json, env config).
    # Classifier parity in _is_excluded is the source;
    # these mirror the basename/path shapes. Deliberate
    # remainders ship: notes.txt, generic data exports
    # (users/customers/orders/payments/invoices/payroll/
    # salary/employees/patients/students.csv, users.json,
    # contacts.vcf, calendar.ics) and data.tar.gz.
    "*.psafe3", "*.mozlz4", "*.backup",
    "*-wallet.json", "*/*-wallet.json",
    "*_wallet.json", "*/*_wallet.json",
    "*-wallet.db", "*/*-wallet.db",
    "*-keypair.json", "*/*-keypair.json",
    "*-credentials.json", "*/*-credentials.json",
    "firebase-adminsdk.json", "*/firebase-adminsdk.json",
    "twofas-backup.json", "*/twofas-backup.json",
    "winauth.xml", "*/winauth.xml",
    "freeotp-backup.json", "*/freeotp-backup.json",
    "kwallet.salt", "*/kwallet.salt",
    "seafile-data.json", "*/seafile-data.json",
    "paper-wallet.pdf", "*/paper-wallet.pdf",
    "xpub.txt", "*/xpub.txt", "xprv.txt", "*/xprv.txt",
    "extended-key.txt", "*/extended-key.txt",
    "derivation-path.txt", "*/derivation-path.txt",
    "hsm_secret", "*/hsm_secret",
    "router.keys", "*/router.keys",
    "mongo.archive", "*/mongo.archive",
    "snapshot.db", "*/snapshot.db",
    "snapshot.sqlite", "*/snapshot.sqlite",
    "backup.db", "*/backup.db",
    "backup.sqlite", "*/backup.sqlite",
    "dump.sql.7z", "*/dump.sql.7z",
    "dump.sql.zip", "*/dump.sql.zip",
    "full-backup.zip", "*/full-backup.zip",
    "search.json.mozlz4", "*/search.json.mozlz4",
    "quotamanager", "*/quotamanager",
    "config.production.json", "*/config.production.json",
    "config.staging.json", "*/config.staging.json",
    "settings.production.json",
    "*/settings.production.json",
    "secrets.production.json",
    "*/secrets.production.json",
    "private-config.json", "*/private-config.json",
    "internal-config.json", "*/internal-config.json",
    "admin-config.json", "*/admin-config.json",
    "master-config.json", "*/master-config.json",
    "dna-report.pdf", "*/dna-report.pdf",
    "genome-report.pdf", "*/genome-report.pdf",
    "allergy-report.pdf", "*/allergy-report.pdf",
    "diagnosis-report.pdf", "*/diagnosis-report.pdf",
    "mental-health-report.pdf",
    "*/mental-health-report.pdf",
    "kundli.pdf", "*/kundli.pdf",
    "horoscope.pdf", "*/horoscope.pdf",
    "divorce-order.pdf", "*/divorce-order.pdf",
    "court-case.pdf", "*/court-case.pdf",
    "fir.pdf", "*/fir.pdf",
    "chargesheet-copy.pdf", "*/chargesheet-copy.pdf",
    "bail-bond.pdf", "*/bail-bond.pdf",
    "summons-copy.pdf", "*/summons-copy.pdf",
    "legal-heir.pdf", "*/legal-heir.pdf",
    "probate-order.pdf", "*/probate-order.pdf",
    "khata.pdf", "*/khata.pdf",
    "mutation-record.pdf", "*/mutation-record.pdf",
    "sale-agreement.pdf", "*/sale-agreement.pdf",
    "rent-receipt.pdf", "*/rent-receipt.pdf",
    "loan-sanction.pdf", "*/loan-sanction.pdf",
    "bank-mandate.pdf", "*/bank-mandate.pdf",
    "nach-mandate.pdf", "*/nach-mandate.pdf",
    "emandate.pdf", "*/emandate.pdf",
    "premium-receipt.pdf", "*/premium-receipt.pdf",
    "drug-licence.pdf", "*/drug-licence.pdf",
    "chassis-report.pdf", "*/chassis-report.pdf",
    "1password8/data.json", "*/1password8/data.json",
    "bitwardendesktop/data.json",
    "*/bitwardendesktop/data.json",
    "enpass/data.json", "*/enpass/data.json",
    "keeper/data.json", "*/keeper/data.json",
    "roboform/data.json", "*/roboform/data.json",
    "stickypassword/data.json",
    "*/stickypassword/data.json",
    "authy/data.json", "*/authy/data.json",
    "2fas/data.json", "*/2fas/data.json",
    "nordvpn/data.json", "*/nordvpn/data.json",
    "protonvpn/data.json", "*/protonvpn/data.json",
    "mullvad/data.json", "*/mullvad/data.json",
    "expressvpn/data.json", "*/expressvpn/data.json",
    "surfshark/data.json", "*/surfshark/data.json",
    "pia/data.json", "*/pia/data.json",
    "zoom/data.json", "*/zoom/data.json",
    "metamask/data.json", "*/metamask/data.json",
    "phantom/data.json", "*/phantom/data.json",
    "obs/service.json", "*/obs/service.json",
    "streamlabs/service.json",
    "*/streamlabs/service.json",
    "xsplit/service.json", "*/xsplit/service.json",
    "syncthing/config.xml", "*/syncthing/config.xml",
    "ipfs/config", "*/ipfs/config",
    "ipfs/datastore_spec", "*/ipfs/datastore_spec",
    "sui/aliases.json", "*/sui/aliases.json",
    "consul/token", "*/consul/token",
    "nomad/token", "*/nomad/token",
    "boundary/token", "*/boundary/token",
    "doppler/token", "*/doppler/token",
    "bitwarden/token", "*/bitwarden/token",
    "lastpass/token", "*/lastpass/token",
    "web_storage", "web_storage/*",
    "*/web_storage", "*/web_storage/*",
    "session_storage", "session_storage/*",
    "*/session_storage", "*/session_storage/*",
    "local_storage", "local_storage/*",
    "*/local_storage", "*/local_storage/*",
    "sync_storage", "sync_storage/*",
    "*/sync_storage", "*/sync_storage/*",
    # Audit32 platform L1: next secret files (KeePass/
    # note-app/wallet-app/messaging data.json paths,
    # diary/therapy/health/hiv/std/fertility/pregnancy/
    # abortion document names, epic/pmjay/eshram/
    # scholarship/admit-card/transcript, emi/gold-loan/
    # demand-draft/neft/upi/lpg/property-tax/water-tax/
    # stamp-paper, vakalatnama/judgement/decree/
    # injunction/stay/arrest/search/remand/custody/
    # maintenance/alimony orders, board-resolution,
    # FD/RD/SCSS/PMVVY, wallet.mnemonic, keys.json,
    # backup.tar.bz2/.xz/.zst, archive/export/data-
    # export/notes-export/diary-export archives).
    # Classifier parity in _is_excluded is the source;
    # these mirror the basename/path shapes. Deliberate
    # remainders ship: notes.txt and generic data
    # exports (users/customers/payroll/salary/patients/
    # students.xlsx, contacts/address-book/calendar.csv)
    # -- ordinary user content / intended backup content,
    # same decision as the Audit31 generic-export set.
    "diary.pdf", "*/diary.pdf", "journal.pdf", "*/journal.pdf", "personal-diary.pdf",
    "*/personal-diary.pdf", "therapy-notes.pdf", "*/therapy-notes.pdf", "counselling-notes.pdf",
    "*/counselling-notes.pdf", "health-record.pdf", "*/health-record.pdf", "patient-record.pdf",
    "*/patient-record.pdf", "biopsy-report.pdf", "*/biopsy-report.pdf", "endoscopy-report.pdf",
    "*/endoscopy-report.pdf", "colonoscopy-report.pdf", "*/colonoscopy-report.pdf",
    "mammogram.pdf", "*/mammogram.pdf", "pap-smear.pdf", "*/pap-smear.pdf", "hiv-report.pdf",
    "*/hiv-report.pdf", "std-report.pdf", "*/std-report.pdf", "fertility-report.pdf",
    "*/fertility-report.pdf", "semen-analysis.pdf", "*/semen-analysis.pdf", "pregnancy-report.pdf",
    "*/pregnancy-report.pdf", "abortion-record.pdf", "*/abortion-record.pdf", "iq-test.pdf",
    "*/iq-test.pdf", "personality-test.pdf", "*/personality-test.pdf", "epic-card.pdf",
    "*/epic-card.pdf", "pmjay-card.pdf", "*/pmjay-card.pdf", "eshram-card.pdf",
    "*/eshram-card.pdf", "scholarship-letter.pdf", "*/scholarship-letter.pdf", "admit-card.pdf",
    "*/admit-card.pdf", "transcript.pdf", "*/transcript.pdf", "emi-schedule.pdf",
    "*/emi-schedule.pdf", "gold-loan-receipt.pdf", "*/gold-loan-receipt.pdf", "demand-draft.pdf",
    "*/demand-draft.pdf", "neft-receipt.pdf", "*/neft-receipt.pdf", "upi-transaction.pdf",
    "*/upi-transaction.pdf", "lpg-receipt.pdf", "*/lpg-receipt.pdf", "property-tax.pdf",
    "*/property-tax.pdf", "water-tax.pdf", "*/water-tax.pdf", "stamp-paper.pdf",
    "*/stamp-paper.pdf", "vakalatnama.pdf", "*/vakalatnama.pdf", "judgement-copy.pdf",
    "*/judgement-copy.pdf", "decree.pdf", "*/decree.pdf", "injunction.pdf", "*/injunction.pdf",
    "stay-order.pdf", "*/stay-order.pdf", "arrest-warrant.pdf", "*/arrest-warrant.pdf",
    "search-warrant.pdf", "*/search-warrant.pdf", "remand-order.pdf", "*/remand-order.pdf",
    "custody-order.pdf", "*/custody-order.pdf", "maintenance-order.pdf", "*/maintenance-order.pdf",
    "alimony-order.pdf", "*/alimony-order.pdf", "child-custody.pdf", "*/child-custody.pdf",
    "board-resolution.pdf", "*/board-resolution.pdf", "fixed-deposit-receipt.pdf",
    "*/fixed-deposit-receipt.pdf", "recurring-deposit.pdf", "*/recurring-deposit.pdf",
    "senior-citizen-savings.pdf", "*/senior-citizen-savings.pdf", "pmvvy-policy.pdf",
    "*/pmvvy-policy.pdf", "wallet.mnemonic", "*/wallet.mnemonic", "keys.json", "*/keys.json",
    "backup.tar.bz2", "*/backup.tar.bz2", "backup.tar.xz", "*/backup.tar.xz", "backup.tar.zst",
    "*/backup.tar.zst", "archive.tar.gz", "*/archive.tar.gz", "export.tar.gz", "*/export.tar.gz",
    "data-export.zip", "*/data-export.zip", "notes-export.zip", "*/notes-export.zip",
    "diary-export.zip", "*/diary-export.zip", "keepass/data.json", "*/keepass/data.json",
    "standardnotes/data.json", "*/standardnotes/data.json", "joplin/data.json",
    "*/joplin/data.json", "obsidian/data.json", "*/obsidian/data.json", "logseq/data.json",
    "*/logseq/data.json", "notion/data.json", "*/notion/data.json", "evernote/data.json",
    "*/evernote/data.json", "onenote/data.json", "*/onenote/data.json", "bear/data.json",
    "*/bear/data.json", "dayone/data.json", "*/dayone/data.json", "exodus/data.json",
    "*/exodus/data.json", "electrum/data.json", "*/electrum/data.json", "sparrow/data.json",
    "*/sparrow/data.json", "wasabi/data.json", "*/wasabi/data.json", "bluewallet/data.json",
    "*/bluewallet/data.json", "green/data.json", "*/green/data.json", "nunchuk/data.json",
    "*/nunchuk/data.json", "specter/data.json", "*/specter/data.json", "coldcard/data.json",
    "*/coldcard/data.json", "ledgerlive/data.json", "*/ledgerlive/data.json",
    "trezorsuite/data.json", "*/trezorsuite/data.json", "keplr/data.json", "*/keplr/data.json",
    "leap/data.json", "*/leap/data.json", "cosmostation/data.json", "*/cosmostation/data.json",
    "solflare/data.json", "*/solflare/data.json", "rabby/data.json", "*/rabby/data.json",
    "frame/data.json", "*/frame/data.json", "bravewallet/data.json", "*/bravewallet/data.json",
    "trustwallet/data.json", "*/trustwallet/data.json", "atomic/data.json", "*/atomic/data.json",
    "guarda/data.json", "*/guarda/data.json", "teams/data.json", "*/teams/data.json",
    "slack/data.json", "*/slack/data.json", "discord/data.json", "*/discord/data.json",
    "telegram/data.json", "*/telegram/data.json", "whatsapp/data.json", "*/whatsapp/data.json",
    "signal/data.json", "*/signal/data.json", "element/data.json", "*/element/data.json",
    "matrix/data.json", "*/matrix/data.json", "briar/data.json", "*/briar/data.json",
    "session/data.json", "*/session/data.json", "threema/data.json", "*/threema/data.json",
    "wire/data.json", "*/wire/data.json", "simplex/data.json", "*/simplex/data.json",
    # Audit33 platform L1: next secret files (password-
    # manager/authenticator/note/mail/chat/exchange
    # data.json paths, health/lab + Indian scheme/legal
    # document names, seed/mnemonic/recovery/totp/otp/
    # pin/passwords.json, api-keys/key/keys/credential/
    # credentials/auth/history/bookmarks text+json,
    # .passage/identities, .age/key.txt, .kube/cache,
    # Firefox addons/extensions/prefs, package caches,
    # *.rar + data/files/documents/photos/videos/music
    # archives, backup.tbz2/.txz/.tzst). Classifier
    # parity in _is_excluded is the source; these mirror
    # the basename/path shapes. Deliberate remainders
    # ship: notes.txt and generic data exports
    # (users/customers/payroll/... .csv) -- ordinary /
    # intended backup content, Audit31-32 decision.
    "alcohol-test.pdf", "*/alcohol-test.pdf", "ancestry-report.pdf", "*/ancestry-report.pdf",
    "answer-sheet.pdf", "*/answer-sheet.pdf", "apaar-card.pdf", "*/apaar-card.pdf",
    "appraisal-letter.pdf", "*/appraisal-letter.pdf", "background-verification.pdf",
    "*/background-verification.pdf", "bone-marrow-report.pdf", "*/bone-marrow-report.pdf",
    "bonus-letter.pdf", "*/bonus-letter.pdf", "brainwave-report.pdf", "*/brainwave-report.pdf",
    "burnout-assessment.pdf", "*/burnout-assessment.pdf", "card-expiry.pdf", "*/card-expiry.pdf",
    "case-file.pdf", "*/case-file.pdf", "cholesterol-report.pdf", "*/cholesterol-report.pdf",
    "cnr-letter.pdf", "*/cnr-letter.pdf", "creatinine-report.pdf", "*/creatinine-report.pdf",
    "dental-record.pdf", "*/dental-record.pdf", "drug-test.pdf", "*/drug-test.pdf",
    "eeg-report.pdf", "*/eeg-report.pdf", "emg-report.pdf", "*/emg-report.pdf", "epfo-letter.pdf",
    "*/epfo-letter.pdf", "exit-interview.pdf", "*/exit-interview.pdf", "exome-report.pdf",
    "*/exome-report.pdf", "fard.pdf", "*/fard.pdf", "glucose-report.pdf", "*/glucose-report.pdf",
    "hall-ticket.pdf", "*/hall-ticket.pdf", "haplogroup-report.pdf", "*/haplogroup-report.pdf",
    "hba1c-report.pdf", "*/hba1c-report.pdf", "hemoglobin-report.pdf", "*/hemoglobin-report.pdf",
    "hepatitis-test.pdf", "*/hepatitis-test.pdf", "hiv-test.pdf", "*/hiv-test.pdf",
    "hrv-report.pdf", "*/hrv-report.pdf", "jamabandi.pdf", "*/jamabandi.pdf", "labour-license.pdf",
    "*/labour-license.pdf", "maiden-name-proof.pdf", "*/maiden-name-proof.pdf", "marks-memo.pdf",
    "*/marks-memo.pdf", "mudra-loan-letter.pdf", "*/mudra-loan-letter.pdf", "nrega-job-card.pdf",
    "*/nrega-job-card.pdf", "omr-sheet.pdf", "*/omr-sheet.pdf", "organ-donor-card.pdf",
    "*/organ-donor-card.pdf", "performance-review.pdf", "*/performance-review.pdf",
    "pin1-letter.pdf", "*/pin1-letter.pdf", "pip-letter.pdf", "*/pip-letter.pdf",
    "platelet-report.pdf", "*/platelet-report.pdf", "plot-registry.pdf", "*/plot-registry.pdf",
    "pm-svanidhi-card.pdf", "*/pm-svanidhi-card.pdf", "pm-vishwakarma-card.pdf",
    "*/pm-vishwakarma-card.pdf", "pmegp-letter.pdf", "*/pmegp-letter.pdf", "pmfby-letter.pdf",
    "*/pmfby-letter.pdf", "puk-letter.pdf", "*/puk-letter.pdf", "rank-card.pdf", "*/rank-card.pdf",
    "samagra-card.pdf", "*/samagra-card.pdf", "seat-allotment.pdf", "*/seat-allotment.pdf",
    "security-question.pdf", "*/security-question.pdf", "sleep-study.pdf", "*/sleep-study.pdf",
    "spouse-id.pdf", "*/spouse-id.pdf", "stool-report.pdf", "*/stool-report.pdf",
    "stress-assessment.pdf", "*/stress-assessment.pdf", "surety-bond.pdf", "*/surety-bond.pdf",
    "survey-map.pdf", "*/survey-map.pdf", "tb-test.pdf", "*/tb-test.pdf", "urine-report.pdf",
    "*/urine-report.pdf", "warning-letter.pdf", "*/warning-letter.pdf", "seed.json", "*/seed.json",
    "mnemonic.json", "*/mnemonic.json", "recovery.json", "*/recovery.json", "backup-codes.json",
    "*/backup-codes.json", "totp.json", "*/totp.json", "otp.json", "*/otp.json", "pin.json",
    "*/pin.json", "passwords.json", "*/passwords.json", "api-keys.txt", "*/api-keys.txt",
    "private.json", "*/private.json", "public.txt", "*/public.txt", "key.txt", "*/key.txt",
    "keys.txt", "*/keys.txt", "key.json", "*/key.json", "credential.txt", "*/credential.txt",
    "credentials.txt", "*/credentials.txt", "auth.txt", "*/auth.txt", "history.txt",
    "*/history.txt", "history.json", "*/history.json", "bookmarks.txt", "*/bookmarks.txt",
    "bookmarks.json", "*/bookmarks.json", "dump.sql.rar", "*/dump.sql.rar", "backup.rar",
    "*/backup.rar", "archive.rar", "*/archive.rar", "export.rar", "*/export.rar", "data.7z",
    "*/data.7z", "data.rar", "*/data.rar", "files.7z", "*/files.7z", "files.rar", "*/files.rar",
    "documents.7z", "*/documents.7z", "documents.rar", "*/documents.rar", "photos.7z",
    "*/photos.7z", "photos.rar", "*/photos.rar", "videos.7z", "*/videos.7z", "videos.rar",
    "*/videos.rar", "music.7z", "*/music.7z", "music.rar", "*/music.rar", "backup.tbz2",
    "*/backup.tbz2", "backup.txz", "*/backup.txz", "backup.tzst", "*/backup.tzst", "data.tar",
    "*/data.tar", "data.tgz", "*/data.tgz", "files.tar", "*/files.tar", "files.tgz", "*/files.tgz",
    "documents.tar", "*/documents.tar", "documents.tgz", "*/documents.tgz", "0x/data.json",
    "*/0x/data.json", "1inch/data.json", "*/1inch/data.json", "aave/data.json", "*/aave/data.json",
    "aegis/data.json", "*/aegis/data.json", "affine/data.json", "*/affine/data.json",
    "akkoma/data.json", "*/akkoma/data.json", "amethyst/data.json", "*/amethyst/data.json",
    "andotp/data.json", "*/andotp/data.json", "anytype/data.json", "*/anytype/data.json",
    "appflowy/data.json", "*/appflowy/data.json", "balancer/data.json", "*/balancer/data.json",
    "beeper/data.json", "*/beeper/data.json", "bigbluebutton/data.json",
    "*/bigbluebutton/data.json", "binance/data.json", "*/binance/data.json", "bitstamp/data.json",
    "*/bitstamp/data.json", "blink/data.json", "*/blink/data.json", "bluemail/data.json",
    "*/bluemail/data.json", "bluesky/data.json", "*/bluesky/data.json", "bria/data.json",
    "*/bria/data.json", "buttercup/data.json", "*/buttercup/data.json", "bybit/data.json",
    "*/bybit/data.json", "calckey/data.json", "*/calckey/data.json", "capacities/data.json",
    "*/capacities/data.json", "chatterino/data.json", "*/chatterino/data.json", "cinny/data.json",
    "*/cinny/data.json", "coinbase/data.json", "*/coinbase/data.json", "coindcx/data.json",
    "*/coindcx/data.json", "coinswitch/data.json", "*/coinswitch/data.json", "compound/data.json",
    "*/compound/data.json", "coracle/data.json", "*/coracle/data.json", "cryptee/data.json",
    "*/cryptee/data.json", "curve/data.json", "*/curve/data.json", "damus/data.json",
    "*/damus/data.json", "deltachat/data.json", "*/deltachat/data.json", "dendron/data.json",
    "*/dendron/data.json", "enteauth/data.json", "*/enteauth/data.json", "fastmail/data.json",
    "*/fastmail/data.json", "ferdium/data.json", "*/ferdium/data.json", "firefish/data.json",
    "*/firefish/data.json", "fluffychat/data.json", "*/fluffychat/data.json", "fluxer/data.json",
    "*/fluxer/data.json", "foam/data.json", "*/foam/data.json", "fractal/data.json",
    "*/fractal/data.json", "franz/data.json", "*/franz/data.json", "freeotp/data.json",
    "*/freeotp/data.json", "gate/data.json", "*/gate/data.json", "gemini/data.json",
    "*/gemini/data.json", "googleauthenticator/data.json", "*/googleauthenticator/data.json",
    "guilded/data.json", "*/guilded/data.json", "hexchat/data.json", "*/hexchat/data.json",
    "iawriter/data.json", "*/iawriter/data.json", "iris/data.json", "*/iris/data.json",
    "irssi/data.json", "*/irssi/data.json", "jami/data.json", "*/jami/data.json",
    "jitsi/data.json", "*/jitsi/data.json", "konversation/data.json", "*/konversation/data.json",
    "kraken/data.json", "*/kraken/data.json", "kucoin/data.json", "*/kucoin/data.json",
    "lemmy/data.json", "*/lemmy/data.json", "lido/data.json", "*/lido/data.json",
    "linphone/data.json", "*/linphone/data.json", "loop/data.json", "*/loop/data.json",
    "mailspring/data.json", "*/mailspring/data.json", "maker/data.json", "*/maker/data.json",
    "marktext/data.json", "*/marktext/data.json", "mastodon/data.json", "*/mastodon/data.json",
    "mattermost/data.json", "*/mattermost/data.json", "mem/data.json", "*/mem/data.json",
    "mexc/data.json", "*/mexc/data.json", "microsip/data.json", "*/microsip/data.json",
    "microsoftauthenticator/data.json", "*/microsoftauthenticator/data.json", "misskey/data.json",
    "*/misskey/data.json", "nextcloudtalk/data.json", "*/nextcloudtalk/data.json",
    "nheko/data.json", "*/nheko/data.json", "nostr/data.json", "*/nostr/data.json",
    "notesnook/data.json", "*/notesnook/data.json", "okx/data.json", "*/okx/data.json",
    "pancakeswap/data.json", "*/pancakeswap/data.json", "paraswap/data.json",
    "*/paraswap/data.json", "passbolt/data.json", "*/passbolt/data.json", "passwordsafe/data.json",
    "*/passwordsafe/data.json", "pleroma/data.json", "*/pleroma/data.json", "polari/data.json",
    "*/polari/data.json", "primal/data.json", "*/primal/data.json",
    "protonauthenticator/data.json", "*/protonauthenticator/data.json", "protonmail/data.json",
    "*/protonmail/data.json", "qtox/data.json", "*/qtox/data.json", "quassel/data.json",
    "*/quassel/data.json", "raivootp/data.json", "*/raivootp/data.json", "rambox/data.json",
    "*/rambox/data.json", "reflect/data.json", "*/reflect/data.json", "revolt/data.json",
    "*/revolt/data.json", "ring/data.json", "*/ring/data.json", "roam/data.json",
    "*/roam/data.json", "rocketchat/data.json", "*/rocketchat/data.json", "rocketpool/data.json",
    "*/rocketpool/data.json", "schildichat/data.json", "*/schildichat/data.json",
    "scrivener/data.json", "*/scrivener/data.json", "sharkey/data.json", "*/sharkey/data.json",
    "shortwave/data.json", "*/shortwave/data.json", "siyuan/data.json", "*/siyuan/data.json",
    "skiff/data.json", "*/skiff/data.json", "snort/data.json", "*/snort/data.json",
    "spacebar/data.json", "*/spacebar/data.json", "spike/data.json", "*/spike/data.json",
    "station/data.json", "*/station/data.json", "stoat/data.json", "*/stoat/data.json",
    "superhuman/data.json", "*/superhuman/data.json", "sushi/data.json", "*/sushi/data.json",
    "tana/data.json", "*/tana/data.json", "thunderbird/data.json", "*/thunderbird/data.json",
    "tox/data.json", "*/tox/data.json", "trilium/data.json", "*/trilium/data.json",
    "tutanota/data.json", "*/tutanota/data.json", "typora/data.json", "*/typora/data.json",
    "ulysses/data.json", "*/ulysses/data.json", "uniswap/data.json", "*/uniswap/data.json",
    "vaultwarden/data.json", "*/vaultwarden/data.json", "wavebox/data.json", "*/wavebox/data.json",
    "wazirx/data.json", "*/wazirx/data.json", "weechat/data.json", "*/weechat/data.json",
    "yearn/data.json", "*/yearn/data.json", "zebpay/data.json", "*/zebpay/data.json",
    "zettlr/data.json", "*/zettlr/data.json", "zoiper/data.json", "*/zoiper/data.json",
    "zulip/data.json", "*/zulip/data.json", ".passage/identities", "*/.passage/identities",
    ".age/key.txt", "*/.age/key.txt", ".kube/cache", "*/.kube/cache", ".kube/cache/*",
    "*/.kube/cache/*", "firefox/*/addons.json", "*/firefox/*/addons.json",
    "firefox/*/extensions.json", "*/firefox/*/extensions.json", "firefox/*/prefs.js",
    "*/firefox/*/prefs.js", "_cacache", "*/_cacache", "_cacache/*", "*/_cacache/*",
    "gcloud/configurations/*", "*/gcloud/configurations/*",
    # Audit34 platform L1 shapes: generated mirror of
    # the shared table above (app data.json, doc stems,
    # bare-secret next extensions, archives, Firefox/
    # Safari/Messages files, Cookies.binarycookies).
) + _AUDIT34_SECRET_EXCLUDES \
    + _AUDIT35_SECRET_EXCLUDES \
    + _AUDIT36_SECRET_EXCLUDES \
    + _AUDIT37_SECRET_EXCLUDES \
    + _AUDIT38_SECRET_EXCLUDES
# Task 68 (rehearsal G3): process state is not data, whoever calls us --
# the CLI path must exclude exactly what the app path excludes
# (app.BACKUP_EXCLUDES). rate.db holds hashed rate-limit buckets whose
# budgets reset on restore by design; *.lock files (jobs.db.lock) are
# dead weight in a restore. These are excluded UNCONDITIONALLY, even
# with include_secrets=True: that flag is about secrets, and a lock
# file or rate bucket is never worth archiving. Old archives that do
# contain them still verify (hashes checked) but restore ignores them
# (see is_runtime_restore_path).
DEFAULT_RUNTIME_EXCLUDES = (
    # Audit20 platform L2: each runtime file/tree at ANY depth
    # ("*/" forms; fnmatch "*" crosses "/"), not only the data
    # root -- a nested copy of the tree is the same OTP/webhook/
    # rate state. Sidecars likewise, so include_secrets=True
    # cannot resurrect them either.
    "rate.db", "*/rate.db",
    "rate.db-wal", "rate.db-shm", "rate.db-journal",
    "*/rate.db-wal", "*/rate.db-shm", "*/rate.db-journal",
    "*.lock",
    # Audit3 H1: OTP state is never archivable, whoever calls us --
    # email.db holds OTP hashes, outbox/*.eml may hold the live code
    # in plaintext. Unconditional (even include_secrets=True): a used
    # OTP must stay dead across backup/restore.
    "email.db", "*/email.db",
    "email.db-wal", "email.db-shm", "email.db-journal",
    "*/email.db-wal", "*/email.db-shm", "*/email.db-journal",
    "outbox", "outbox/*", "*/outbox", "*/outbox/*",
    # Restore staging/output trees must never nest into a new backup.
    "restored", "restored/*", "*/restored", "*/restored/*",
    "restore-tmp", "restore-tmp/*",
    "*/restore-tmp", "*/restore-tmp/*",
    # Task 117: webhook endpoints/deliveries never travel in a backup
    # and never resurrect on restore (outbound URLs + signing salts);
    # re-create endpoints after restore, like API keys (Audit2 M17).
    "webhooks.db", "*/webhooks.db",
    "webhooks.db-wal", "webhooks.db-shm", "webhooks.db-journal",
    "*/webhooks.db-wal", "*/webhooks.db-shm",
    "*/webhooks.db-journal",
    # Task 118: scheduled-report summaries are regenerable, and a
    # restored old summary is not current truth.
    "reports", "reports/*", "*/reports", "*/reports/*",
    # Audit24 platform L1: editor/runtime copies of the
    # runtime files/trees above (email.db.bak, outbox.bak/)
    # are the same OTP/webhook/rate state; the wider editor
    # suffix set is caught by the is_runtime_restore_path
    # parity check in _is_excluded.
    "email.db.bak", "*/email.db.bak",
    "email.db.old", "*/email.db.old",
    "webhooks.db.bak", "*/webhooks.db.bak",
    "webhooks.db.old", "*/webhooks.db.old",
    "rate.db.bak", "*/rate.db.bak",
    "rate.db.old", "*/rate.db.old",
    "outbox.bak", "outbox.bak/*",
    "*/outbox.bak", "*/outbox.bak/*",
    "reports.bak", "reports.bak/*",
    "*/reports.bak", "*/reports.bak/*",
)
# Single shared source (Audit3 H1): app, CLI and scheduled backups all
# use exactly this tuple; no layer keeps its own list to drift.
SHARED_BACKUP_EXCLUDES = DEFAULT_RUNTIME_EXCLUDES + DEFAULT_SECRET_EXCLUDES


def fold_restore_path(restore_rel: str) -> str:
    """Audit8 M2: comparison key for restore/exclude paths.

    Case-insensitive filesystems (Windows/macOS) treat CONFIG.JSON
    and config.json as one file, and NFC/NFD spellings collide too.
    Trailing dots/spaces and ADS colons are Windows aliases for the
    same file, so they fold away for comparison (verify refuses
    those spellings outright; this is defence in depth).
    """
    if not isinstance(restore_rel, str) or any(
            0xD800 <= ord(c) <= 0xDFFF for c in restore_rel):
        # Fuzz round 5 (Task 317): str() of a huge int crashed;
        # a non-string path folds to nothing.
        # Round 13: a lone surrogate folded to unencodable text.
        # Round 28 (Task 472): is_runtime/is_secret judge these
        # shapes protected (fail closed); the fold itself stays "".
        return ""
    if len(restore_rel) > 8192:
        # Round 28: an absurd path folds to one shared sentinel,
        # so seen-fold dedupe refuses the second such entry and
        # the protected-path checks below refuse it outright.
        return "\x00oversize"
    parts = []
    # Round 28: backslash is a separator on Windows, so
    # "outbox\\x.eml" names the same runtime file as the
    # slash spelling and must fold the same way.
    for part in restore_rel.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        part = unicodedata.normalize("NFC", part)
        part = part.split(":", 1)[0].rstrip(". ")
        # Fuzz round 5: a segment that folds to empty ("...", " ",
        # ":ads") was kept, making the fold non-idempotent
        # ("a//b" -> "a/b") and aliasing distinct spellings.
        if part:
            parts.append(part.casefold())
    return "/".join(parts)


# Audit24 platform L1: editor/runtime copy suffixes. A copy
# of a secret/runtime file (config.json.old, id_rsa.swp,
# email.db.bak, outbox.bak/) carries the same bytes as its
# core, so classifiers judge every stripped candidate, not
# only the final spelling. ".txt" strips only for known
# key/secret cores (id_rsa.txt), never generically --
# credentials.txt and notes.txt stay ordinary files.
# Audit29 platform L1: .copy twins join the editor set
# (wallet.db.copy, credentials.json.copy, id_rsa.copy).
_EDITOR_SUFFIXES = (".bak", ".orig", ".save", ".old", ".backup",
                    ".swp", ".swo", ".tmp", ".copy", "~")
_TXT_SECRET_CORES = frozenset({
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "id_ed25519_sk", "id_ecdsa_sk", "id_xmss",
    "private_key", "private-key", "deploy_key", "ssh_key",
    "config.json", ".config.json", "kubeconfig",
    ".netrc", ".npmrc", ".pypirc", ".vault-token",
    ".authinfo", "wallet.dat",
    # Audit25 platform L1: .bash_history.txt-style copies.
    ".bash_history", ".zsh_history", ".mysql_history",
    ".psql_history", ".python_history", ".curlrc",
    ".terraformrc", "mnemonic", "seed_phrase",
    # Audit26 platform L1: .pgpass.txt-style copies.
    ".pgpass", ".my.cnf", ".boto", ".s3cfg", ".viminfo",
    ".condarc", ".renviron", ".erlang.cookie",
    ".xauthority", ".iceauthority", "rclone.conf",
    "bitcoin.conf", "pip.conf", "wallet.json",
    "keyfile.json", "cert9.db",
})


def _editor_cores(name: str) -> list:
    """[name, name-minus-editor-suffix, ...] candidates."""
    cores = [name]
    core = name
    while True:
        stripped = None
        for suffix in _EDITOR_SUFFIXES:
            if core.endswith(suffix) and len(core) > len(suffix):
                stripped = core[:-len(suffix)]
                break
        if stripped is None:
            # Audit27 platform L1: numbered editor backups
            # (.npmrc.bak2) classify by their core too.
            match = re.search(
                r"\.(?:tmp[0-9]+|sw[a-p]|bak[0-9]+|old[0-9]+|copy[0-9]+)\Z",
                core)
            if match and match.start() > 0:
                stripped = core[:match.start()]
        if not stripped:
            break
        core = stripped
        cores.append(core)
    for candidate in list(cores):
        if candidate.endswith(".txt") \
                and candidate[:-4] in _TXT_SECRET_CORES:
            cores.append(candidate[:-4])
    return cores


def is_runtime_restore_path(restore_rel: str) -> bool:
    """True for archive entries restore must ignore, never write.

    Covers what DEFAULT_RUNTIME_EXCLUDES keeps out of new backups
    (rate.db at the data root, any *.lock) plus SQLite sidecars, so
    an old/hand-made archive carrying them restores safely: the
    entries are hash-verified, then skipped -- a restored rate.db
    must not resurrect old rate-limit budgets, and a stale lock
    file must not land in the fresh tree.

    Audit5 M1: canonicalise first. ``./email.db``, ``outbox//x.eml``
    and ``./outbox/./x.eml`` name the same runtime files as their
    plain spellings, so a ``./`` prefix must not smuggle them past
    this check (verify_backup refuses such spellings outright; this
    is defence in depth for callers holding an unverified manifest).
    """
    if not isinstance(restore_rel, str):
        return False
    if len(restore_rel) > 8192 or any(
            0xD800 <= ord(c) <= 0xDFFF for c in restore_rel):
        # Fuzz round 28: absurd string shapes are protected,
        # never an ordinary file restore may write. (Non-string
        # stays unclassified: it cannot name an archive entry,
        # pinned by the round-5 restore_path target.)
        return True
    restore_rel = fold_restore_path(restore_rel)
    # Audit20 platform L2: runtime names at ANY depth, matching
    # the create-side excludes -- sub/outbox/otp.eml and
    # sub/webhooks.db in an old/hand-made archive are ignored
    # on restore exactly like their root spellings.
    parts = restore_rel.split("/")
    # Audit24 platform L1: editor copies classify by core --
    # email.db.bak / webhooks.db.old / outbox.bak/x.eml /
    # reports.bak/report.txt are the same runtime state.
    if any(core in ("outbox", "restored", "restore-tmp",
                    "reports")
           for part in parts for core in _editor_cores(part)):
        return True
    # Audit18 platform L1: sidecars of a SQLite copy under ANY
    # name (copy.bin-wal) are runtime state, like *.db-wal;
    # an editor copy of a sidecar/lock likewise.
    return any(
        core in ("rate.db", "email.db", "webhooks.db")
        or core.endswith((".lock", "-wal", "-shm", "-journal"))
        for core in _editor_cores(parts[-1]))
def is_secret_restore_path(restore_rel: str) -> bool:
    """True for secret/derived paths restore must never write.

    Audit6 M2: config.json holds the server secret; backups/ and
    storage tmp/extracts are derived trees. A plain file entry at
    one of these paths is hash-verified then ignored on restore
    (like runtime state), and a manifest database entry may never
    claim one of these (or a runtime path) as its restore target.
    """
    if not isinstance(restore_rel, str):
        return False
    if len(restore_rel) > 8192 or any(
            0xD800 <= ord(c) <= 0xDFFF for c in restore_rel):
        # Fuzz round 28: absurd string shapes protected (above).
        return True
    restore_rel = fold_restore_path(restore_rel)
    # Audit18 platform L1: config.json at ANY depth is the secret
    # file (a nested copy restored verbatim before); basename
    # match, folded, so sub/CONFIG.JSON is ignored too.
    # Audit20 platform L2: TLS/private-key files likewise, and
    # the backups / storage-tmp / storage-extracts trees at any
    # depth, matching the create-side excludes.
    # Audit21 platform L1: editor-backup copies and generic
    # secret files likewise. Editor suffixes (.bak, ~, .orig,
    # .save, repeated) strip before judging, so
    # config.json.bak / key.pem~ / .env.bak classify by their
    # core name -- while notes.txt.bak and id_rsa.pub (a public
    # key) stay ordinary files.
    # Audit24 platform L1: judge EVERY editor candidate
    # (config.json.old/.swp, key.pem.old, id_rsa.old/.txt),
    # not only the fully stripped core -- token.txt/seed.txt
    # are secret as spelled, id_rsa.txt by its core, while
    # notes.txt.bak, credentials.txt and id_rsa.pub (a
    # public key) stay ordinary files.
    name = restore_rel.rsplit("/", 1)[-1]
    cores = _editor_cores(name)

    def _core_secret(core: str) -> bool:
        # Audit29 platform L1 shapes: macaroons,
        # plain databases/dumps, seed/phrase/pin/code
        # text, Indian PII documents, numbered rc
        # twins. Legit neighbours stay: notes.txt,
        # credentials.txt, history.txt, sales.txt,
        # photo.png, report.pdf, other/db.sqlite3
        # (named credential databases only, no blanket
        # *.sqlite3), marriage/family photos.
        return core in (
            "config.json", "config.json.tmp", ".config.json",
            "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
            ".netrc", ".npmrc", "credentials.json",
            "service-account.json", "service_account.json",
            "private.der",
            # Audit23 platform L1 (see DEFAULT_SECRET_EXCLUDES).
            ".git-credentials", "kubeconfig", ".htpasswd",
            "service-account-key.json",
            "service_account_key.json",
            "private-key.json", "private_key.json",
            "secret.json", "secrets.json",
            "secrets.yaml", "secrets.yml",
            "credentials", "credentials.yaml",
            "credentials.yml", "deploy_key", "ssh_key",
            "cookies.txt", "session.json",
            "id_ed25519_sk", "id_ecdsa_sk",
            "api-keys.json", "api_keys.json",
            "vault.yml", "vault.yaml", "token.txt",
            "passwords.txt", "auth.json", ".pypirc",
            "wp-config.php", "backup.sql",
            "terraform.tfstate",
            # Audit24 platform L1: cloud/browser/wallet/seed/
            # key basenames (path-shaped stores below).
            ".vault-token", ".authinfo", "wallet.dat",
            "seed.txt", "seed-phrase.txt",
            "recovery-codes.txt", "recovery_codes.txt",
            "logins.json", "key4.db", "login data",
            "private_key", "private-key", "id_xmss",
            "credentials.toml",
            "application_default_credentials.json",
            "secring.gpg", "wireguard.conf",
            # Audit25 platform L1 (see DEFAULT_SECRET_EXCLUDES).
            ".bash_history", ".zsh_history", ".mysql_history",
            ".psql_history", ".python_history", ".curlrc",
            ".yarnrc", ".yarnrc.yml", ".terraformrc",
            "fish_variables", "login.keychain-db",
            "mnemonic.txt", "seed_phrase.txt",
            "default_wallet", "msal_token_cache.json",
            "access_tokens.db", "cookies", "web data",
            "history",
            # Audit26 platform L1 basenames (path-shaped
            # stores below; weak neighbours stay).
            ".pgpass", ".my.cnf", ".databrickscfg",
            ".boto", ".s3cfg", ".viminfo", ".lesshst",
            ".wget-hsts", ".condarc", ".renviron",
            ".erlang.cookie", ".xauthority",
            ".iceauthority", "credentials.tfrc.json",
            "rclone.conf", "secrets.toml", "adbkey",
            "bitcoin.conf", "pip.conf",
            "datasources.local.xml", "state.vscdb",
            "kdewallet.kwl", "local state", "cert9.db",
            "login.keychain", "wallet.json",
            "keyfile.json",
            # Audit27 platform L1 basenames (path-shaped
            # stores below; weak neighbours stay).
            "kubeconfig.yaml", "kubeconfig.json",
            "terraform.rc", ".consul-token",
            ".nomad-token", ".boundary-token",
            "1password.sqlite", "op.sqlite",
            "keepass.kdb", "keepass.xml",
            "bitwarden.json", "bitwarden.csv",
            "lastpass.csv", "dashlane.csv",
            "nordpass.csv", "protonpass.json",
            "sessionstore.jsonlz4", "places.sqlite",
            "formhistory.sqlite", "current session",
            "last session", "sitemanager.xml",
            "recentservers.xml", "filezilla.xml",
            "confcons.xml", "datasources.xml",
            "putty.reg", "passwd", "ngrok.yml",
            "cloudflared-credentials.json",
            "tailscaled.state", "wireguard-client.conf",
            "openvpn-client.conf", "wpa_supplicant.conf",
            "hostapd.conf", ".mylogin.cnf", "redis.conf",
            "my.cnf", "mysqld.cnf", "postgresql.conf",
            "pg_hba.conf", ".pg_service.conf",
            "pg_service.conf", ".odbc.ini", "odbc.ini",
            ".freetds.conf", "mongosh.conf",
            "airflow.cfg", "kaggle.json",
            "jupyter_server_config.py",
            "jupyter_notebook_config.json",
            "jupyter_server_config.json",
            "ipython_config.py", ".bunfig.toml",
            "bunfig.toml", ".pnpmrc",
            "gradle.properties", ".credentials",
            "credentials.properties", "nuget.config",
            "pip.ini", "mambarc", ".bashrc", ".zshrc",
            ".profile", ".bash_profile", ".zprofile",
            "config.fish", "config.nu",
            "microsoft.powershell_profile.ps1",
            "authorized_keys", "known_hosts",
            "known_hosts2", "pubring.kbx", "trustdb.gpg",
            "random_seed", "sshcontrol", "seed-phrase",
            "mnemonic", "env.local", "bluetooth-info",
            "slack-settings", "rustdesk.toml",
            "rustdesk2.toml", "azureprofile.json",
            "signature.png", "fingerprint.png",
            "cookies.json", "pass.txt", "pwd.txt",
            "login.txt", "logins.txt", "account.txt",
            "accounts.txt", "api-key.txt", "api_key.txt",
            "apikey.txt", "otp.txt", "otp-codes.txt",
            "backup-codes.txt", "recovery.txt",
            "recovery-key.txt", "master-key.txt",
            "master_password.txt", "wallet.txt",
            "wallet-seed.txt", "secret-key.txt",
            "secret_key.txt", "signing-key.txt",
            "encryption-key.txt", "database-url.txt",
            "db-url.txt", "connection-string.txt",
            "dsn.txt", "smtp.txt", "aadhaar.txt",
            "pan.txt", "passport.txt", "voter-id.txt",
            "ration-card.txt", "bank-account.txt",
            "account-number.txt", "salary.txt",
            "payslip.pdf", "bank-statement.pdf",
            "statement.pdf", "itr.pdf", "form16.pdf",
            "id-card.pdf", "aadhaar-card.pdf",
            "pan-card.pdf", "passport.pdf",
            "driving-licence.pdf", "driving-license.pdf",
            "voter-card.pdf", "ration-card.pdf",
            # Audit28 platform L1 basenames.
            ".vultr-cli.yaml", ".ovh.conf", "ovh.conf", "pulumi-state.json",
            ".vault_pass", "vault_pass.txt", ".ansible-vault-pass", "knife.rb",
            "insecure_private_key", "talosconfig", ".claude.json", ".aider.conf.yml",
            "acme.json", "traefik-acme.json", "letsencrypt.json", "htpasswd",
            ".htdigest", "cookies.sqlite", "webappsstore.sqlite", "abook.sqlite",
            "global-messages-db.sqlite", ".zoomus.conf", "zoomus.conf", ".kmail2rc", "kmail2rc",
            "enpass-vault.json", "realm-export.json", "keycloak-realm.json", "form16a.pdf",
            "form26as.pdf", "ais.pdf", "tis.pdf", "capital-gains.pdf",
            "demat-statement.pdf", "holding-statement.pdf", "loan-statement.pdf", "credit-card-statement.pdf",
            "credit-report.pdf", "cibil-report.pdf", "experian-report.pdf", "salary-slip.pdf",
            "offer-letter.pdf", "appointment-letter.pdf", "relieving-letter.pdf", "experience-letter.pdf",
            "marksheet.pdf", "degree-certificate.pdf", "migration-certificate.pdf", "transfer-certificate.pdf",
            "birth-certificate.pdf", "marriage-certificate.pdf", "caste-certificate.pdf", "income-certificate.pdf",
            "domicile-certificate.pdf", "abha-card.pdf", "health-insurance-card.pdf", "ayushman-card.pdf",
            "e-shram-card.pdf", "labour-card.pdf", "property-registry.pdf", "sale-deed.pdf",
            "rent-agreement.pdf", "land-record.pdf", "khatauni.pdf", "khasra.pdf",
            "electricity-bill.pdf", "gas-bill.pdf", "water-bill.pdf", "broadband-bill.pdf",
            "thumb-impression.png", "retina-scan.png", "dump.sql", "database.sql",
            "db-dump.sql", "mysqldump.sql", "pgdump.sql", "app.db",
            "prod.db", "data.db", "main.db", "users.db",
            "auth.db", "sessions.db", "vault.db", "keystore.json",
            "mnemonic-phrase.txt", "recovery-phrase.txt", "passphrase.txt", "bluetooth-pin.txt",
            "sim-pin.txt", "puk-code.txt", "2fa-codes.txt", "authenticator-export.json",
            "aegis-vault.json", "freeotp-tokens.xml", "andotp-backup.json", "authy-backup.json",
            ".wgetrc", "wgetrc", ".ftpconfig", "_netrc",
            ".hgrc", "hgrc", ".p4config", "env.txt",
            "credential.json", "tokens.json",
            # Audit29 platform L1 basenames.
            "wallet.db", "channel.backup",
            "static-channel.backup", "credentials.xml",
            "credentials.ini", "config.local", "app.ini",
            "eksctl.yaml", "ansible.cfg", ".ansible.cfg", ".mongorc.js",
            ".sentryclirc", "pgpass.conf", "local.ini",
            "login_data", "login_data_for_account",
            "current_session", "last_session",
            "secure_preferences", "bookmarks", "top_sites",
            "shortcuts", "words.txt", "seeds.txt",
            "mnemonics.txt", "recoveries.txt",
            "paper-wallet.txt", "paper-wallet.png",
            "brain-wallet.txt", "private.txt", "priv.txt",
            "pin.txt", "pins.txt", "otps.txt", "code.txt",
            "codes.txt", "magic-link.txt", "nostr-key.txt",
            "nsec.txt", "npub.txt", "macaroon.txt",
            "seed-backup.txt", "wallet.seed",
            "vimrc", "init.el", "init.lua", "kakrc",
            "nanorc", "joerc", "duckdb.db", "sqlite.db",
            "data.sqlite3", "main.sqlite3", "users.sqlite3",
            "auth.sqlite3", "sessions.sqlite3",
            "vault.sqlite3", "app.sqlite3", "prod.sqlite3",
            "database.sqlite3", "school-report.pdf",
            # Audit30 platform L1 basenames (path-shaped
            # stores below). settings.json.bak is secret
            # as spelled; other/settings.json still ships
            # (its only core is settings.json).
            "keychain.db", "cert.cer", "winscp.ini",
            "mobaxterm.ini", "securecrt.ini", "teamviewer.ini",
            "anydesk.ini", "msgstore.db", "wa.db",
            "signal.db", "element.json", "metamask-vault.json",
            "phantom-wallet.json", "bluewallet.json", "trustwallet.json",
            "ledger-live.json", "trezor.json", "coldcard.json",
            "hs_ed25519_secret_key", "hs_ed25519_public_key", "torrc",
            "openvpn.conf", "arweave-keyfile.json", "id.json",
            "keypair.json", "priv_validator_key.json", "priv_validator_state.json",
            "node_key.json", "validator_key.json", "sui_config.yaml",
            "secret_keys", "public_keys", "wallet.keys",
            "plot-keys.json", "profile.tox", "web_data",
            "current_tabs", "last_tabs", "favicons",
            "visited_links", "storage.sqlite", "permissions.sqlite",
            "content-prefs.sqlite", "protections.sqlite", "kdewallet.salt",
            "identity.txt", "age-identity.txt", "rage-identity.txt",
            "mongo.archive.gz", "redis.rdb.gz", "neostore.db",
            "app.sqlite", "prod.sqlite", "data.sqlite",
            "main.sqlite", "users.sqlite", "auth.sqlite",
            "sessions.sqlite", "settings.json.bak", "secrets.ini",
            "vault.json", "ansible-vault.yaml", "ansible-vault.yml",
            "stack-state.json", "cdk.context.json", "samconfig.toml",
            "serverless.yml", "serverless.yaml", "npmrc",
            "bazelrc", ".bazelrc", "password.png",
            "abha-card.png", "kisan-card.pdf", "pm-kisan.pdf",
            "senior-citizen-card.pdf", "udid-card.pdf", "disability-certificate.pdf",
            "transgender-certificate.pdf", "death-certificate.pdf", "divorce-decree.pdf",
            "adoption-deed.pdf", "will.pdf", "registered-will.pdf",
            "property-deed.pdf", "gift-deed.pdf", "lease-deed.pdf",
            "loan-agreement.pdf", "mortgage-deed.pdf", "power-of-attorney.pdf",
            "affidavit.pdf", "court-order.pdf", "fir-copy.pdf",
            "chargesheet.pdf", "bail-order.pdf", "summons.pdf",
            "legal-notice.pdf", "lab-report.pdf", "pathology-report.pdf",
            "radiology-report.pdf", "cowin-certificate.pdf", "rc-book.pdf",
            "dl-copy.pdf", "visa-copy.pdf", "oci-card.pdf",
            "pio-card.pdf", "frro.pdf", "police-verification.pdf",
            "employment-letter.pdf", "experience-certificate.pdf", "26as.pdf",
            "gstr3b.pdf", "balance-sheet.pdf", "profit-loss.pdf",
            "audit-report.pdf", "home-loan.pdf", "car-loan.pdf",
            "education-loan.pdf", "gold-loan.pdf", "kcc.pdf",
            "crop-loan.pdf",
            # Audit31 platform L1 basenames (path-shaped
            # stores below; generic exports/notes ship).
            "twofas-backup.json", "winauth.xml",
            "freeotp-backup.json", "kwallet.salt",
            "seafile-data.json", "paper-wallet.pdf",
            "xpub.txt", "xprv.txt", "extended-key.txt",
            "derivation-path.txt", "hsm_secret",
            "router.keys", "mongo.archive", "snapshot.db",
            "snapshot.sqlite", "backup.db",
            "backup.sqlite", "search.json.mozlz4",
            "quotamanager", "firebase-adminsdk.json",
            "dna-report.pdf", "genome-report.pdf",
            "allergy-report.pdf", "diagnosis-report.pdf",
            "mental-health-report.pdf", "kundli.pdf",
            "horoscope.pdf", "divorce-order.pdf",
            "court-case.pdf", "fir.pdf",
            "chargesheet-copy.pdf", "bail-bond.pdf",
            "summons-copy.pdf", "legal-heir.pdf",
            "probate-order.pdf", "khata.pdf",
            "mutation-record.pdf", "sale-agreement.pdf",
            "rent-receipt.pdf", "loan-sanction.pdf",
            "bank-mandate.pdf", "nach-mandate.pdf",
            "emandate.pdf", "premium-receipt.pdf",
            "drug-licence.pdf", "chassis-report.pdf",
            # Audit32 platform L1 basenames (path-shaped
            # data.json stores below; generic exports and
            # notes.txt ship, see DEFAULT_SECRET_EXCLUDES).
            "diary.pdf", "journal.pdf", "personal-diary.pdf", "therapy-notes.pdf",
            "counselling-notes.pdf", "health-record.pdf", "patient-record.pdf",
            "biopsy-report.pdf", "endoscopy-report.pdf", "colonoscopy-report.pdf", "mammogram.pdf",
            "pap-smear.pdf", "hiv-report.pdf", "std-report.pdf", "fertility-report.pdf",
            "semen-analysis.pdf", "pregnancy-report.pdf", "abortion-record.pdf", "iq-test.pdf",
            "personality-test.pdf", "epic-card.pdf", "pmjay-card.pdf", "eshram-card.pdf",
            "scholarship-letter.pdf", "admit-card.pdf", "transcript.pdf", "emi-schedule.pdf",
            "gold-loan-receipt.pdf", "demand-draft.pdf", "neft-receipt.pdf", "upi-transaction.pdf",
            "lpg-receipt.pdf", "property-tax.pdf", "water-tax.pdf", "stamp-paper.pdf",
            "vakalatnama.pdf", "judgement-copy.pdf", "decree.pdf", "injunction.pdf",
            "stay-order.pdf", "arrest-warrant.pdf", "search-warrant.pdf", "remand-order.pdf",
            "custody-order.pdf", "maintenance-order.pdf", "alimony-order.pdf", "child-custody.pdf",
            "board-resolution.pdf", "fixed-deposit-receipt.pdf", "recurring-deposit.pdf",
            "senior-citizen-savings.pdf", "pmvvy-policy.pdf", "wallet.mnemonic", "keys.json",
            "backup.tar.bz2", "backup.tar.xz", "backup.tar.zst", "archive.tar.gz", "export.tar.gz",
            "data-export.zip", "notes-export.zip", "diary-export.zip",
            # Audit33 platform L1 basenames (path-shaped
            # data.json/cache stores below; notes.txt and
            # generic data exports ship, see
            # DEFAULT_SECRET_EXCLUDES. credentials.txt/
            # history.txt/keys.txt flip from neighbour to
            # secret: Audit33 counts them credential-
            # bearing as spelled.)
            "alcohol-test.pdf", "ancestry-report.pdf", "answer-sheet.pdf", "apaar-card.pdf",
            "appraisal-letter.pdf", "background-verification.pdf", "bone-marrow-report.pdf",
            "bonus-letter.pdf", "brainwave-report.pdf", "burnout-assessment.pdf",
            "card-expiry.pdf", "case-file.pdf", "cholesterol-report.pdf", "cnr-letter.pdf",
            "creatinine-report.pdf", "dental-record.pdf", "drug-test.pdf", "eeg-report.pdf",
            "emg-report.pdf", "epfo-letter.pdf", "exit-interview.pdf", "exome-report.pdf",
            "fard.pdf", "glucose-report.pdf", "hall-ticket.pdf", "haplogroup-report.pdf",
            "hba1c-report.pdf", "hemoglobin-report.pdf", "hepatitis-test.pdf", "hiv-test.pdf",
            "hrv-report.pdf", "jamabandi.pdf", "labour-license.pdf", "maiden-name-proof.pdf",
            "marks-memo.pdf", "mudra-loan-letter.pdf", "nrega-job-card.pdf", "omr-sheet.pdf",
            "organ-donor-card.pdf", "performance-review.pdf", "pin1-letter.pdf", "pip-letter.pdf",
            "platelet-report.pdf", "plot-registry.pdf", "pm-svanidhi-card.pdf",
            "pm-vishwakarma-card.pdf", "pmegp-letter.pdf", "pmfby-letter.pdf", "puk-letter.pdf",
            "rank-card.pdf", "samagra-card.pdf", "seat-allotment.pdf", "security-question.pdf",
            "sleep-study.pdf", "spouse-id.pdf", "stool-report.pdf", "stress-assessment.pdf",
            "surety-bond.pdf", "survey-map.pdf", "tb-test.pdf", "urine-report.pdf",
            "warning-letter.pdf", "seed.json", "mnemonic.json", "recovery.json",
            "backup-codes.json", "totp.json", "otp.json", "pin.json", "passwords.json",
            "api-keys.txt", "private.json", "public.txt", "key.txt", "keys.txt", "key.json",
            "credential.txt", "credentials.txt", "auth.txt", "history.txt", "history.json",
            "bookmarks.txt", "bookmarks.json", "dump.sql.rar", "backup.rar", "archive.rar",
            "export.rar", "data.7z", "data.rar", "files.7z", "files.rar", "documents.7z",
            "documents.rar", "photos.7z", "photos.rar", "videos.7z", "videos.rar", "music.7z",
            "music.rar", "backup.tbz2", "backup.txz", "backup.tzst", "data.tar", "data.tgz",
            "files.tar", "files.tgz", "documents.tar", "documents.tgz",) \
            or core.startswith(".env") \
            or (core.endswith(".env") and not core.endswith(
                (".example.env", ".sample.env",
                 ".template.env"))
                and core not in ("example.env", "sample.env",
                                 "template.env")) \
            or core.endswith((".pem", ".key", ".p12", ".pfx",
                              ".jks", ".keystore", ".ppk",
                              ".tfstate", ".tfvars",
                              ".tfvars.json", ".kdbx", ".ovpn",
                              ".swp", ".swo",
                              ".p8", ".keytab",
                              ".gpg", ".1pux", ".wallet",
                              ".keyring", ".sec",
                              # Audit26 platform L1 key/
                              # wallet extensions.
                              ".mobileprovision", ".pgp",
                              ".asc", ".age", ".secret",
                              ".token", ".cred", ".passwd",
                              ".jceks", ".bks", ".pkcs12",
                              ".keychain", ".kwl")) \
            or core in ("key.der", "secret.der",
                        "private-key.der", "private_key.der") \
            or ".tfstate." in core \
            or re.fullmatch(r"wg[0-9a-z_-]*\.conf", core) \
            or (core.startswith("firebase-adminsdk")
                and core.endswith(".json")) \
            or core.endswith(("-credentials.json",
                              "_credentials.json",
                              "-wallet.json",
                              "_wallet.json",
                              "-wallet.db",
                              "-keypair.json")) \
            or re.fullmatch(
                r"(?:config|settings|secrets)"
                r"\.(?:production|staging|prod|stage|live"
                r"|internal|private)\.json", core) \
            or re.fullmatch(
                r"(?:private|internal|admin|master)"
                r"[-_]config\.json", core) \
            or re.fullmatch(r"\.[a-z0-9_-]*history", core) \
            or core.endswith("_history") \
            or core.startswith("krb5cc_") \
            or re.fullmatch(r"utc--.*--[0-9a-f]+", core) \
            or (core.startswith("bitwarden_export")
                and core.endswith(".json")) \
            or core.endswith((".tfplan", ".skey",
                              ".history.md")) \
            or ("dump" in core and core.endswith(".sql")) \
            or ("vault" in core and "pass" in core) \
            or (core.endswith(".txt") and any(
                stem in core for stem in (
                    "phrase", "-pin", "puk-code",
                    "2fa-code", "otp-secret",
                    "totp-secret"))) \
            or core.endswith((".nmconnection", ".remmina",
                              ".jwk", ".psk", ".pkcs8",
                              ".rdp", ".vscdb", ".kdb")) \
            or (core.endswith(".txt") and any(
                stem in core for stem in (
                    "password", "passwd", "secret",
                    "token", "session", "cookie"))) \
            or core.startswith("login_data") \
            or core.endswith((".macaroon", ".db3", ".mdb",
                              ".accdb", ".fdb", ".rdb",
                              ".aof", ".seed")) \
            or core.endswith((".vnc", ".psbt", ".vkey",
                              ".duckdb", ".cfs", ".couch",
                              ".tsm", ".sql.gz", ".sql.bz2",
                              ".sql.xz", ".sql.zst",
                              ".archive.gz", ".rdb.gz",
                              ".psafe3", ".mozlz4",
                              ".backup")) \
            or core.startswith(("seedqr", "seed-qr")) \
            or re.fullmatch(r"ssh_host_[0-9a-z_-]+_key",
                            core) \
            or (core.endswith((".archive", ".dump", ".tar",
                               ".tgz", ".tar.gz",
                               ".tar.bz2", ".tar.xz",
                               ".tar.zst",
                               ".zip", ".7z",
                               # Audit33 L1 archive forms.
                               ".rar", ".tbz2", ".txz",
                               ".tzst")) \
                and any(stem in core for stem in (
                    "dump", "snapshot", "backup", "logs",
                    "archive", "export",
                    # Audit33 L1 archive stems
                    # (data.tar.gz flips to secret).
                    "data", "files", "documents",
                    "photos", "videos", "music"))) \
            or re.fullmatch(r"\.(?:netrc|pgpass)[0-9]+", core) \
            or (core.endswith(".txt") and any(
                stem in core for stem in (
                    "seed", "mnemonic", "wallet", "private",
                    "priv", "pin", "otp", "code",
                    "magic-link", "nostr", "nsec",
                    "macaroon", "recover",
                    "xpub", "xprv", "ypub", "zpub",
                    "derivation"))) \
            or (core.endswith((".pdf", ".png", ".jpg",
                               ".jpeg")) \
                and any(stem in core for stem in (
                    "aadhaar", "pan-", "pan_", "passport",
                    "voter", "driving-licen", "ration",
                    "passbook", "cheque", "statement",
                    "credit-card", "debit-card", "atm-card",
                    "upi-qr", "payment-qr", "salary",
                    "pf-", "epf-", "nps-", "ppf-",
                    "fd-receipt", "rd-receipt", "sip-",
                    "mf-", "demat", "portfolio", "pnl",
                    "tax-", "tax_", "itr", "form-16",
                    "form16", "tds", "gst-", "udyam",
                    "msme", "fssai", "trade-licen",
                    "shop-act", "gumasta", "vehicle-",
                    "house-tax", "land-tax",
                    "puc-", "fitness-", "permit",
                    "medical", "blood-", "xray", "mri-",
                    "ct-scan", "ultrasound", "ecg-",
                    "prescription", "discharge",
                    "vaccination", "covid", "health-card",
                    "insurance", "policy-", "claim-",
                    "hospital", "pharmacy", "marksheet",
                    "degree", "diploma", "bonafide",
                    "character-cert", "caste", "income-",
                    "domicile", "residence", "birth-",
                    "age-proof", "identity-proof",
                    "address-proof", "thumb", "iris",
                    "face-photo", "passport-photo",
                    # Audit30 L1 document stems.
                    "password", "certificate", "deed",
                    "kisan", "abha", "cowin", "udid",
                    "dna-", "genome-", "allergy",
                    "diagnosis", "mental-health",
                    "kundli", "horoscope", "divorce-",
                    "court-", "fir-", "chargesheet",
                    "bail-", "summons", "legal-heir",
                    "probate", "khata", "mutation",
                    "sale-agreement", "rent-receipt",
                    "loan-sanction", "mandate",
                    "premium-receipt", "drug-licen",
                    "chassis"))) \
            or _audit34_core_secret(core) \
            or _audit35_core_secret(core) \
            or _audit36_core_secret(core) \
            or _audit37_core_secret(core) \
            or _audit38_core_secret(core)

    # Audit30 platform L1: SQLite sidecars classify
    # secret too, so restore parity agrees with the
    # backup excludes (data.db-wal/-shm, main.db-journal
    # were held by backup yet restore_secret False).
    if any(core.endswith(("-wal", "-shm", "-journal"))
           for core in cores):
        return True
    if any(_core_secret(core) for core in cores):
        return True
    parts = restore_rel.split("/")
    part_cores = [_editor_cores(part) for part in parts]
    if any(core in (".ssh", ".gnupg", "backups", "wireguard",
                    # Audit25 L1: password-store / electrum
                    # trees are secret material whole.
                    ".password-store", ".electrum",
                    # Audit27 platform L1: browser/app
                    # session + leveldb stores, Telegram
                    # tdata, FileZilla and RustDesk trees
                    # are credential material whole.
                    "leveldb", "sessions", "tdata",
                    "filezilla", "rustdesk")
           for pc in part_cores for core in pc):
        return True
    # Path-shaped token stores: the parent dir is part of
    # the shape, so the same basename elsewhere is ordinary
    # (.aws/config, other/config, other/settings.xml,
    # other/hosts.yml ship). Editor copies of the file or
    # of a parent dir classify by core (.kube/config.bak,
    # .kube.bak/config).
    parent = part_cores[-2] if len(parts) >= 2 else []
    grandparent = part_cores[-3] if len(parts) >= 3 else []

    def _under(parents, names) -> bool:
        return any(p in parents for p in parent) \
            and any(c in names for c in cores)

    if _under({".aws"}, {"credentials", "credentials.json",
                         # Audit30 L1: SSO/role config.
                         "config"}):
        return True
    if _under({".git", ".kube"}, {"config"}):
        return True
    if _under({".azure"}, {"accesstokens.json"}):
        return True
    if _under({".m2"}, {"settings.xml"}):
        return True
    if _under({"gh"}, {"hosts.yml", "hosts.yaml"}):
        return True
    # Audit25 platform L1 path-shaped token stores.
    if _under({".age"}, {"keys.txt"}):
        return True
    if _under({"fish"}, {"fish_variables"}):
        return True
    if any(c == "token.json" for c in cores) and any(
            ".aws" in pc for pc in part_cores[:-1]):
        return True
    if any(p == "gcloud" for p in parent) \
            and any(g == ".config" for g in grandparent) \
            and any(c in ("credentials.db",
                          "application_default_credentials.json")
                    for c in cores):
        return True
    # Audit26 platform L1 path-shaped stores: the parent
    # dir is part of the secret shape, so the same basename
    # elsewhere is ordinary (profiles.yml, config.toml,
    # id.json, gradle.properties, nuget.config elsewhere
    # ship; .gitconfig/.vscode/settings.json ship).
    if _under({"glab-cli"}, {"config.yml", "config.yaml"}):
        return True
    if _under({".dbt"}, {"profiles.yml", "profiles.yaml"}):
        return True
    if _under({"snowflake", ".snowflake"},
              {"config.toml"}):
        return True
    if _under({".oci"}, {"config"}):
        return True
    if _under({"solana", ".solana"}, {"id.json"}):
        return True
    if _under({".gradle"}, {"gradle.properties"}):
        return True
    if _under({".m2"}, {"settings-security.xml"}):
        return True
    if _under({".nuget"}, {"nuget.config"}):
        return True
    if _under({"bundle", ".bundle"}, {"config"}):
        return True
    if _under({"tdata"}, {"key_datas"}):
        return True
    if any(".subversion" in part_cores[i]
           and "auth" in part_cores[i + 1]
           for i in range(len(parts) - 1)):
        return True
    # Audit27 platform L1 path-shaped stores: parent dir
    # is part of the shape (folded, so the capitalised
    # Bitwarden/1Password/Signal twins classify too).
    if _under({"kube", ".kube"}, {"config"}):
        return True
    if _under({"helm", ".helm"},
              {"registry.json", "repositories.yaml",
               "repositories.yml"}):
        return True
    if _under({"op", ".op"}, {"config"}):
        return True
    if _under({"bitwarden"}, {"data.json"}):
        return True
    if _under({"signal"}, {"ephemeral.json"}):
        return True
    if _under({"anydesk", ".anydesk"}, {"service.conf"}):
        return True
    if _under({"cloudflared", ".cloudflared"},
              {"config.yml", "config.yaml"}):
        return True
    if _under({"openvpn"}, {"client.conf"}):
        return True
    if _under({"bluetooth"}, {"keys"}):
        return True
    if _under({"huggingface", ".huggingface"},
              {"token", "stored_tokens"}):
        return True
    if _under({"vault", ".vault"},
              {"token", "config.hcl"}):
        return True
    if _under({"streamlit", ".streamlit"}, {"config.toml"}):
        return True
    if _under({"gradio"}, {"config.json"}):
        return True
    if _under({"pnpm"}, {"rc"}):
        return True
    if _under({"cargo", ".cargo"}, {"config.toml"}):
        return True
    if _under({"mill", ".mill"}, {"mill.properties"}):
        return True
    if _under({"micromamba", ".micromamba"}, {"config.yaml"}):
        return True
    if _under({"prefect", ".prefect"},
              {"profiles.toml"}):
        return True
    if _under({"dagster", ".dagster"},
              {"dagster.yaml", "dagster.yml"}):
        return True
    if _under({"mlflow", ".mlflow"}, {"config"}):
        return True
    if _under({"wandb"}, {"settings"}):
        return True
    if _under({"hub"}, {"config"}):
        return True
    if _under({".azure"}, {"clouds.config"}):
        return True
    if any(c == "config" for c in cores) and any(
            ".config" in pc for pc in part_cores[:-1]) \
            and any("hub" in pc for pc in part_cores[:-1]):
        return True
    if any(c == "hub" for c in cores) and any(
            ".config" in pc for pc in part_cores[:-1]):
        return True
    if any(c == "db.sqlite" for c in cores) and any(
            "signal" in pc for pc in part_cores[:-1]):
        return True
    # Audit28 platform L1 path-shaped stores: parent (or
    # named ancestor) is part of the shape, folded, so
    # capital-S Slack / .config/azure spellings classify
    # like their lowercase twins; the same basename
    # elsewhere is ordinary (weak neighbours ship).
    if _under({"azure"}, {"accesstokens.json"}):
        return True
    for _parents28, _names28 in (
            ({"doctl", ".doctl"}, {"config.yaml", "config.yml"}),
            ({"linode-cli", ".linode-cli"}, {"config"}),
            ({"hcloud"}, {"cli.toml"}),
            ({"scaleway", "scw", ".scw"},
             {"config.yaml", "config.yml"}),
            ({"ovh"}, {"ovh.conf"}),
            ({"chef", ".chef"}, {"knife.rb"}),
            ({"vagrant", ".vagrant.d"},
             {"config", "insecure_private_key"}),
            ({"talos", ".talos"}, {"config"}),
            ({"argocd", ".argocd"}, {"config"}),
            ({"skaffold", ".skaffold"}, {"config"}),
            ({"claude", ".claude"}, {"settings.json"}),
            ({"aider", ".aider"}, {"chat.history.md"}),
            ({"cursor", ".cursor"}, {"mcp.json"}),
            ({"windsurf", ".windsurf"}, {"mcp.json"}),
            ({"github-copilot", "copilot", ".copilot"},
             {"hosts.json"}),
            ({"restic"}, {"password"}),
            ({"borg", ".borg"}, {"config"}),
            ({"duplicacy", ".duplicacy"}, {"preferences"}),
            ({"kopia", ".kopia"}, {"repository.config"}),
            ({"acme.sh", ".acme.sh"}, {"account.conf"}),
            ({"discord"}, {"settings.json"}),
            ({"enpass"}, {"vault.json"}),
            ({"vaultwarden"}, {"db.sqlite3"}),
            ({"authelia"}, {"configuration.yml",
                             "configuration.yaml"}),
            ({"aptos", ".aptos"}, {"config.yaml"}),
            ({"lftp", ".lftp"}, {"rc"}),
            ({"tea"}, {"config.yml", "config.yaml"}),
            ({"mercurial"}, {"hgrc"}),
            ({"kind", ".kind"}, {"config"}),
            ({"k3d", ".k3d"}, {"config.yaml"}),
            ({"yarn"}, {"rc"}),
            ({"mamba", ".mamba"}, {"config.yaml"})):
        if _under(_parents28, _names28):
            return True
    def _ancestor28(names, basenames28) -> bool:
        return any(c in basenames28 for c in cores) and any(
            n in pc for pc in part_cores[:-1] for n in names)
    if _ancestor28({"slack"}, {"root-state.json"}):
        return True
    if _ancestor28({"evolution"},
                   {"contacts.db", "account.source"}):
        return True
    if _ancestor28({"legacy_credentials"}, {"adc.json"}):
        return True
    if _ancestor28({".near-credentials", "near-credentials"},
                   {"account.json"}):
        return True
    if _ancestor28({".kube", "kube"}, {"server.json"}):
        return True
    if _ancestor28({".mozilla", "firefox", ".thunderbird",
                    "thunderbird"},
                   {"data.sqlite", "cookies.sqlite",
                    "webappsstore.sqlite", "abook.sqlite",
                    "global-messages-db.sqlite"}):
        return True
    if any(core.endswith(".indexeddb.leveldb")
           or core == "local extension settings"
           for pc in part_cores[:-1] for core in pc):
        return True
    # AWS SSO cache + direnv allow trees: any file under
    # the named parent chain is a live token/approval.
    if any("sso" in part_cores[i]
           and "cache" in part_cores[i + 1]
           for i in range(len(parts) - 1)):
        return True
    if any(("direnv" in part_cores[i]
                or ".direnv" in part_cores[i])
           and "allow" in part_cores[i + 1]
           for i in range(len(parts) - 1)):
        return True
    if any("1password" in pc for pc in part_cores[:-1]):
        return True
    # Audit29 platform L1 path-shaped stores: hf/dbt
    # spelling parity, age/rage keys, editor settings,
    # gitea/databricks/pass/dehydrated/step configs, and
    # generic .config/<tool>/ config-shape files (the
    # same basename outside .config stays ordinary:
    # other/config.yaml, .vscode/settings.json ship).
    for _parents29, _names29 in (
            ({"hf", ".hf"}, {"token", "stored_tokens"}),
            ({"dbt", ".dbt"}, {"profiles.yml",
                               "profiles.yaml"}),
            ({"age", ".age", "rage", ".rage"},
             {"keys.txt"}),
            ({"gitea", ".gitea", "forgejo", ".forgejo"},
             {"app.ini", "config.ini"}),
            ({"databricks", ".databricks"}, {"config"}),
            ({"pass", "gopass"}, {"config", "config.yml",
                                  "config.yaml"}),
            ({"dehydrated"}, {"config"}),
            ({"step", ".step"}, {"defaults.json"}),
            ({"postgres"}, {"pgpass.conf"}),
            ({"couchdb"}, {"local.ini"}),
            ({"jenkins", ".jenkins"},
             {"credentials.xml", "config.xml"}),
            ({"code", "cursor", "windsurf", "zed",
              "vscode"}, {"settings.json"})):
        if _under(_parents29, _names29):
            return True
    if any(".config" in pc for pc in part_cores[:-1]) and any(
            c == "config" or c.startswith("config.")
            or c.startswith("settings.")
            or c.endswith((".cfg", ".ini", ".conf", ".hcl",
                           ".toml", ".yaml", ".yml", ".xml",
                           ".properties", ".rc", ".cf",
                           ".cson", ".conf.py"))
            for c in cores):
        return True
    # Dot-tool config dirs beside .config (.eksctl/,
    # .istioctl/, .nomad/ config shapes), salt minion,
    # step defaults, and whole Chrome-family profiles.
    if any(any(part.startswith(".") for part in pc)
           for pc in part_cores[:-1]) and any(
            c.startswith("config.") for c in cores):
        return True
    if _under({"salt"}, {"minion"}):
        return True
    if any(c == "defaults.json" for c in cores) and any(
            "step" in pc or ".step" in pc
            for pc in part_cores[:-1]):
        return True
    if any(any(part in ("google-chrome", "chromium",
                        "brave-browser", "microsoft-edge",
                        "opera", "vivaldi", "arc")
               for part in pc)
           for pc in part_cores[:-1]):
        return True
    # Audit30 platform L1 path-shaped stores: parent /
    # ancestor is part of the shape (password-manager
    # data.json, OBS service.json, discord token.json,
    # messenger profiles, datastore data files), so the
    # same basename elsewhere stays ordinary where it is
    # a weak neighbour (other/data.json, other/manifest
    # .json, other/CURRENT, other/data.bin ship).
    for _parents30, _names30 in (
            ({".bitwarden", "bitwarden", "lastpass",
              "dashlane", "nordpass", "protonpass"},
             {"data.json"}),
            ({"discord"}, {"token.json"}),
            ({"element"}, {"element.json"}),
            ({"briar", "simplex", "session", "wire",
              "ricochet", "cwtch"}, {"profile.json"}),
            ({"threema"}, {"backup.zip"}),
            ({"cassandra"}, {"manifest.json"})):
        if _under(_parents30, _names30):
            return True
    def _ancestor30(names, basenames30) -> bool:
        return any(c in basenames30 for c in cores) and any(
            n in pc for pc in part_cores[:-1] for n in names)
    if _ancestor30({"obs-studio"}, {"service.json"}):
        return True
    if any(c.endswith(".log") for c in cores) and any(
            "kafka-logs" in pc for pc in part_cores[:-1]):
        return True
    if any(c.startswith("segments_") for c in cores) \
            and any("solr" in pc
                    for pc in part_cores[:-1]):
        return True
    if _ancestor30({"arango"}, {"current"}):
        return True
    if _ancestor30({"clickhouse"}, {"data.bin"}):
        return True
    if any(c == "manifest.json" for c in cores) and any(
            "snapshots" in pc for pc in part_cores[:-1]):
        return True
    # Audit31 platform L1 path-shaped stores: password-
    # manager/2FA/VPN/wallet data.json, stream
    # service.json, cloud-CLI token files, syncthing/
    # ipfs/sui configs, and browser storage trees
    # (parent/ancestor is part of the shape, folded;
    # other/data.json and other/service.json ship).
    for _parents31, _names31 in (
            ({"1password8", "bitwardendesktop", "enpass",
              "keeper", "roboform", "stickypassword",
              "authy", "2fas", "nordvpn", "protonvpn",
              "mullvad", "expressvpn", "surfshark", "pia",
              "zoom", "metamask", "phantom"},
             {"data.json"}),
            ({"obs", "streamlabs", "xsplit"},
             {"service.json"}),
            ({"consul", "nomad", "boundary", "doppler",
              "bitwarden", "lastpass"}, {"token"}),
            ({"syncthing"}, {"config.xml"}),
            ({"ipfs"}, {"config", "datastore_spec"}),
            ({"sui"}, {"aliases.json"})):
        if _under(_parents31, _names31):
            return True
    # Audit32 platform L1 path-shaped stores: KeePass/
    # note-app/wallet-app/messaging data.json (parent is
    # part of the shape, folded; other/data.json ships).
    if _under({"keepass", "standardnotes", "joplin", "obsidian", "logseq", "notion", "evernote", "onenote", "bear", "dayone", "exodus", "electrum", "sparrow", "wasabi", "bluewallet", "green", "nunchuk", "specter", "coldcard", "ledgerlive", "trezorsuite", "keplr", "leap", "cosmostation", "solflare", "rabby", "frame", "bravewallet", "trustwallet", "atomic", "guarda", "teams", "slack", "discord", "telegram", "whatsapp", "signal", "element", "matrix", "briar", "session", "threema", "wire", "simplex"},
              {"data.json"}):
        return True
    # Audit33 platform L1 path-shaped stores: password-
    # manager/authenticator/note/mail/chat/exchange
    # data.json (parent is part of the shape, folded;
    # other/data.json ships), .passage identities,
    # Firefox addons/extensions/prefs, package-manager
    # caches, and the 2 restore-parity disagreements
    # (.age/key.txt age identity, .kube/cache tree).
    if _under({"0x", "1inch", "aave", "aegis", "affine", "akkoma", "amethyst", "andotp", "anytype", 
              "appflowy", "balancer", "beeper", "bigbluebutton", "binance", "bitstamp", "blink", 
              "bluemail", "bluesky", "bria", "buttercup", "bybit", "calckey", "capacities", 
              "chatterino", "cinny", "coinbase", "coindcx", "coinswitch", "compound", "coracle", 
              "cryptee", "curve", "damus", "deltachat", "dendron", "enteauth", "fastmail", 
              "ferdium", "firefish", "fluffychat", "fluxer", "foam", "fractal", "franz", "freeotp", 
              "gate", "gemini", "googleauthenticator", "guilded", "hexchat", "iawriter", "iris", 
              "irssi", "jami", "jitsi", "konversation", "kraken", "kucoin", "lemmy", "lido", 
              "linphone", "loop", "mailspring", "maker", "marktext", "mastodon", "mattermost", 
              "mem", "mexc", "microsip", "microsoftauthenticator", "misskey", "nextcloudtalk", 
              "nheko", "nostr", "notesnook", "okx", "pancakeswap", "paraswap", "passbolt", 
              "passwordsafe", "pleroma", "polari", "primal", "protonauthenticator", "protonmail", 
              "qtox", "quassel", "raivootp", "rambox", "reflect", "revolt", "ring", "roam", 
              "rocketchat", "rocketpool", "schildichat", "scrivener", "sharkey", "shortwave", 
              "siyuan", "skiff", "snort", "spacebar", "spike", "station", "stoat", "superhuman", 
              "sushi", "tana", "thunderbird", "tox", "trilium", "tutanota", "typora", "ulysses", 
              "uniswap", "vaultwarden", "wavebox", "wazirx", "weechat", "yearn", "zebpay", 
              "zettlr", "zoiper", "zulip"},
              {"data.json"}):
        return True
    # Audit34 platform L1 path-shaped stores: next app
    # data.json parents (any root), Safari History and
    # Messages chat.db (parent is part of the shape;
    # other/data.json and other/report.db ship).
    if _under(_AUDIT34_APP_DATA_PARENTS, {"data.json"}):
        return True
    if _under({"safari"}, {"history.db"}):
        return True
    if _under({"messages"}, {"chat.db"}):
        return True
    # Audit35 platform L1 path-shaped stores (next app
    # data.json parents, browser/Safari/Mail/Health/
    # Wallet next files, cloud/dev dotfile next forms;
    # other/data.json and notes.txt ship).
    if _audit35_path_secret(part_cores, cores):
        return True
    # Audit36 platform L1 path-shaped stores (next
    # app data.json parents, browser/Safari/Messages/
    # Wallet next files incl. wallet2.db parity;
    # other/data.json, other/wallet2.db and notes.txt
    # ship).
    if _audit36_path_secret(part_cores, cores):
        return True
    # Audit37 platform L1 path-shaped stores (next
    # app data.json parents, numbered browser/Safari/
    # Messages/Wallet/Keychain and cloud/dev twins
    # incl. wallet3.db / credentials2.tfrc.json
    # parity; other/data.json, other/wallet2.db and
    # notes.txt ship).
    if _audit37_path_secret(part_cores, cores):
        return True
    # Audit38 platform L1 path-shaped stores (next
    # app data.json parents, browser/OS/cloud next
    # files, numbered secret-tree twins; other/
    # data.json, other/wallet2.db and notes.txt ship).
    if _audit38_path_secret(part_cores, cores):
        return True
    if _under({".passage", "passage"}, {"identities"}):
        return True
    if any(c == "gcloud" for pc in part_cores[:-1]
           for c in pc) and any(
            c.startswith("config_") for c in cores):
        return True
    if _under({"age", ".age", "rage", ".rage"},
              {"keys.txt", "key.txt"}):
        return True
    if any(c in (".kube", "kube") for pc in part_cores[:-1]
           for c in pc) and any(
            "cache" in pc for pc in part_cores[:-1]):
        return True
    if any(c in (".mozilla", "firefox")
           for pc in part_cores[:-1] for c in pc) and any(
            c in ("addons.json", "extensions.json",
                  "prefs.js") for c in cores):
        return True
    if any("_cacache" in pc for pc in part_cores[:-1]):
        return True
    for _anc33, _mid33 in (
            ({".yarn", "yarn"}, "cache"),
            ({".gem", "gem"}, "specs"),
            ({".cargo", "cargo"}, "registry"),
            ({".nuget", "nuget"}, "packages"),
            ({".m2", "m2"}, "repository"),
            ({".gradle", "gradle"}, "caches")):
        if any(c in _anc33 for pc in part_cores[:-1]
               for c in pc) and any(
                _mid33 in pc for pc in part_cores[:-1]):
            return True
    if any(core in ("web_storage", "session_storage",
                    "local_storage", "sync_storage")
           for pc in part_cores[:-1] for core in pc):
        return True
    return any(
        "storage" in part_cores[i]
        and any(c in ("tmp", "extracts")
                for c in part_cores[i + 1])
        for i in range(len(parts) - 1))


MAX_MANIFEST_BYTES = 16 * 1024 * 1024


class BackupError(Exception):
    """Base error for backup / verify / restore failures."""


class _VanishedDuringBackup(BackupError):
    """A payload file was deleted between collection and reading.

    Audit22 auth M2: an ordinary file delete during a (scheduled)
    backup must not fail the whole run. Callers either record the
    skip in the manifest or retry the snapshot; the message shape
    is unchanged from the plain BackupError this replaces."""


class _ChangedDuringBackup(BackupError):
    """Payload vanished after collection/snapshot.

    Audit22 auth M2: retryable -- create_backup re-runs the whole
    snapshot a bounded number of times instead of shipping a
    skewed archive or failing a scheduled run on one delete.
    Changed file CONTENT is not retryable: it fails loudly
    (Audit5 M8), exactly as before."""


def _fsync_dir(path: Path) -> None:
    """Best-effort directory fsync (power-loss durability of renames).

    Some filesystems/platforms refuse directory fsync; the rename has
    already happened, so failure here is not fatal.
    """
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _short_repr(value, limit: int = 80) -> str:
    """Bounded ascii repr for error echoes (fuzz round 36).

    Crafted archive/manifest shapes (admin restore upload) echoed
    whole into refusal messages: a 50k manifest entry or duplicate
    key made a 50k error. Short values keep their exact repr;
    longer ones are truncated, never the whole input.
    """
    try:
        text = ascii(value)
    except Exception:
        text = "<unrepr-able>"
    if len(text) > limit:
        return text[:limit - 3] + "..."
    return text

class TamperedBackupError(BackupError):
    """Archive contents do not match the manifest (hash/size/count/rows)."""


_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul", "clock$", "conin$", "conout$"})


class UnsafePathError(BackupError):
    """An archive or manifest path would escape the restore directory."""


# --------------------------------------------------------------------------
# Path safety
# --------------------------------------------------------------------------

def _check_safe_relpath(path: str, what: str = "path") -> str:
    """Validate a POSIX-style relative path; return it unchanged or raise."""
    # Fuzz round 17: an absurd what/path interpolated raw into the
    # error (surrogate/huge message); label + shown path are bounded.
    if not isinstance(what, str) or not what or len(what) > 64 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in what):
        what = "path"
    shown = ascii(path)[:200]
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise UnsafePathError(
            f"{what} is empty, not a string, or too long: {shown}")
    if "\x00" in path:
        raise UnsafePathError(f"{what} contains a NUL byte: {shown}")
    # Fuzz round 5: C0/C1/DEL controls (newline included) in an
    # archive path forge log/manifest lines on restore; no real
    # backup entry name carries them.
    if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in path):
        raise UnsafePathError(
            f"{what} contains control characters: {shown}")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in path):
        raise UnsafePathError(
            f"{what} contains a lone surrogate: {shown}")
    if "\\" in path:
        raise UnsafePathError(f"{what} contains a backslash: {shown}")
    if path.startswith("/") or PurePosixPath(path).is_absolute():
        raise UnsafePathError(f"{what} is absolute: {shown}")
    # Windows drive letter, e.g. "C:/evil" or "C:evil".
    if len(path) >= 2 and path[1] == ":" and path[0].isalpha():
        raise UnsafePathError(f"{what} has a drive letter: {shown}")
    # Audit5 M1: check the RAW segments, not PurePosixPath parts --
    # PurePosixPath normalises "." and empty segments away, so
    # "./config.json", "a//b", "a/./b" and "a/" used to pass here
    # while downstream checks (is_runtime_restore_path, the app's
    # RESTORE_PRESERVED top-segment check) saw a different path and
    # let "./email.db" / "./config.json" / "./backups/..." through.
    # Only the one canonical spelling create_backup writes is valid.
    if any(part in ("..", ".", "") for part in path.split("/")):
        raise UnsafePathError(
            f"{what} is not a canonical relative path "
            f"(empty, '.' or '..' segment): {shown}")
    # Audit8 M2: Windows aliases must never verify as distinct
    # files -- trailing dot/space segments and ADS colons name the
    # same file as the plain spelling on Windows, and reserved
    # device basenames (CON, NUL.txt, COM1, ...) are not files.
    for part in path.split("/"):
        if ":" in part:
            raise UnsafePathError(
                f"{what} contains a colon (Windows ADS/drive alias): "
                f"{_short_repr(path)}")
        if part != part.rstrip(". "):
            raise UnsafePathError(
                f"{what} has a trailing dot/space segment "
                f"(Windows alias): {shown}")
        stem = unicodedata.normalize("NFC", part).split(".", 1)[0]
        stem = stem.rstrip(". ").casefold()
        if stem in _WINDOWS_RESERVED or (
                len(stem) == 4 and stem[:3] in ("com", "lpt")
                and stem[3] in "123456789\u00b9\u00b2\u00b3"):
            raise UnsafePathError(
                f"{what} uses a Windows reserved name: {shown}")
    return path


def _is_symlink_entry(info: zipfile.ZipInfo) -> bool:
    # Unix file type lives in the high 16 bits of external_attr.
    # Fuzz rounds 17+18: absurd info/attr shapes leaked raw errors;
    # unprovable regularity refuses typed (merge v54 union: round 18
    # BackupError + 32-bit bound kept over round 17 return-True).
    attr = getattr(info, "external_attr", None)
    if isinstance(attr, bool) or not isinstance(attr, int) \
            or not (0 <= attr <= 0xFFFFFFFF):
        raise BackupError("archive entry metadata is invalid")
    return (attr >> 16) & 0o170000 == 0o120000


# --------------------------------------------------------------------------
# Hashing / SQLite helpers
# --------------------------------------------------------------------------

def _open_regular_file(path: Path):
    """Open ``path`` for reading, refusing anything but a regular file.

    Audit5 M8: a FIFO/device/socket in the data tree must never hang
    a (scheduled) backup -- a plain ``open()`` on a FIFO blocks until
    a writer appears. O_NONBLOCK makes the open itself return at
    once, fstat then proves regularity before any read, and
    O_NOFOLLOW refuses a symlink swapped in after the walk.
    Returns a binary file object; raises BackupError otherwise.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        # Audit22 auth M2: deleted mid-backup is its own shape so
        # create can skip/retry instead of failing the run.
        raise _VanishedDuringBackup(
            f"cannot read file for backup: {path}: {exc}") from exc
    except OSError as exc:
        raise BackupError(f"cannot read file for backup: {path}: {exc}") \
            from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError(
                f"refusing to back up non-regular file: {path}")
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    # Fuzz round 18 (Task 432): absurd paths crashed open() raw
    # (TypeError/UnicodeEncodeError past the BackupError contract).
    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise BackupError("database path is invalid")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise BackupError("database path is invalid") from None
    with _open_regular_file(path) as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _sha256_stream(fh) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = fh.read(_CHUNK)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def _actual_table_names(conn: sqlite3.Connection) -> dict[str, str]:
    """Lowercase name -> actual table name (Audit13 platform M1).

    SQLite identifiers are ASCII case-insensitive, so a DB carrying
    ``Sessions`` / ``Api_Keys`` (other tooling, a crafted backup) is
    read by the app as ``sessions`` / ``api_keys``. Credential
    scrub/revocation must therefore look tables up case-insensitively
    or the exact-name gate silently skips live credential rows.
    (SQLite cannot hold two tables differing only by case.)"""
    return {name.lower(): name for (name,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'")}


def _quoted_ident(name: str) -> str:
    # Fuzz round 17: a non-text/surrogate/NUL/huge identifier leaked
    # AttributeError or quoted into unencodable SQL; refuse typed.
    if not isinstance(name, str) or not name or len(name) > 512 \
            or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF
                   for c in name):
        raise BackupError("database identifier sahi nahi hai")
    return '"' + name.replace('"', '""') + '"'


# Audit14 platform M1: every table whose live rows are credential
# material. Backup scrub empties the session-shaped subset (API keys
# and recovery codes ship in the archive and die at restore
# revocation); revocation empties/revokes the whole set.
_CREDENTIAL_TABLE_NAMES = frozenset({
    "sessions", "setup_tokens", "mfa_challenges",
    "mfa_recovery_codes", "api_keys", "api_key_rate_events",
    "otp_codes", "otp_issues", "mfa_totp",
})
_SCRUB_TABLE_NAMES = ("sessions", "setup_tokens", "mfa_challenges")

# A trigger body that writes a credential table, wherever the
# trigger itself is attached (trigger SQL cannot use dynamic table
# names, so the target always appears literally -- bare, quoted
# with "/`/[/' (SQLite accepts a single-quoted table name in a
# trigger body), or schema-qualified).
# Audit15 platform M2: SQL comments are token separators too, so
# INSERT/**/INTO sessions, INSERT OR/**/IGNORE INTO sessions and
# DELETE/**/FROM sessions evaded the \s+ separators below, as did
# the comment-free UPDATE OR IGNORE sessions (no OR-clause was
# allowed for UPDATE). _normalise_trigger_sql folds every comment
# to a space before matching, and the pattern allows the
# OR <conflict-clause> form for both INSERT and UPDATE.
_CREDENTIAL_WRITE_RE = re.compile(
    r"\b(?:insert\s+(?:or\s+\w+\s+)?into|replace\s+into"
    r"|delete\s+from|update(?:\s+or\s+\w+)?)\s*"
    r"(?:[\"'`\[]?\w+[\"'`\]]?\s*\.\s*)?[\"'`\[]?"
    r"(?:" + "|".join(sorted(_CREDENTIAL_TABLE_NAMES)) + r")\b"
    # sessions.notes names table notes in schema sessions, not
    # the credential table -- not a credential write.
    r"(?![\"'`\]]?\s*\.)",
    re.IGNORECASE)


def _normalise_trigger_sql(sql: str) -> str:
    """Fold SQL comments to spaces for credential-write matching.

    Audit15 platform M2: a comment between any two tokens
    (``INSERT/**/INTO``, ``UPDATE/**/OR/**/IGNORE/**/sessions``,
    a ``--`` line comment before the target) is whitespace to
    SQLite, so it must be whitespace to the matcher too. String
    literals and quoted identifiers are copied verbatim -- a
    ``/*`` inside ``'...'`` opens no comment, and a single-quoted
    table name (``INSERT INTO 'sessions'``) stays visible to the
    pattern. An unterminated comment (impossible in stored,
    SQLite-validated trigger SQL) folds to a space to the end.

    Fuzz round 25: a non-text / surrogate / overlong stored SQL
    value (crafted schema via writable_schema) leaked raw
    TypeError or ran the char loop unbounded; refuse typed --
    a trigger we cannot read is never judged clean.
    """
    if not isinstance(sql, str) or len(sql) > 65536 or any(
            0xD800 <= ord(c) <= 0xDFFF for c in sql):
        raise BackupError(
            "trigger SQL padha nahi ja saka, refusing "
            "(unreadable trigger definition)")
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            out.append(" ")
            i = n if end < 0 else end + 2
        elif sql.startswith("--", i):
            end = sql.find("\n", i + 2)
            out.append(" ")
            i = n if end < 0 else end
        elif ch in ("'", '"', "`"):
            # Literal / quoted identifier: copy through the
            # closing quote, honouring the doubled-quote escape.
            j = i + 1
            while j < n:
                if sql[j] == ch:
                    if sql.startswith(ch * 2, j):
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(sql[i:j])
            i = j
        elif ch == "[":
            end = sql.find("]", i + 1)
            j = n if end < 0 else end + 1
            out.append(sql[i:j])
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _refuse_credential_views_triggers(conn: sqlite3.Connection) -> None:
    """Audit14 platform M1: refuse resurrecting schema, typed.

    ``_actual_table_names`` sees tables only, so two crafted shapes
    evaded both backup scrub and restore revocation while the app
    still read live credentials through them:

    * a VIEW named like a credential table (``sessions`` over a
      stash table) -- scrub/revoke found no table and skipped it;
    * a TRIGGER that re-inserts credential rows as scrub/revoke
      deletes them (AFTER DELETE ON sessions ...), or that writes
      a credential table when some other table is deleted from
      during revocation.

    Fail closed with BackupError before anything is deleted --
    the same refusal the RAISE(ABORT) trigger already produced
    (Audit10), now before the first DELETE instead of mid-way.
    The app itself creates no view or trigger on these tables
    (FTS/audit triggers write their own tables and pass).

    Audit15 platform M2: trigger SQL is comment-normalised
    before matching (comments are token separators to SQLite),
    and the write pattern allows the OR <conflict-clause> forms,
    so INSERT/**/INTO / UPDATE OR IGNORE shapes refuse too --
    they previously survived scrub/revocation unfired and
    resurrected a live session on the first ordinary delete
    from their table after restore."""
    # Fuzz round 25: a crafted schema (writable_schema) can carry
    # non-text name/tbl_name values; name.lower() leaked raw
    # AttributeError and a huge name echoed unbounded into the
    # refusal. Non-text schema names refuse typed, echoes bounded.
    def _cred_name(value) -> bool:
        return isinstance(value, str) \
            and value.lower() in _CREDENTIAL_TABLE_NAMES

    def _shown(names) -> str:
        text = repr(names)
        return text.encode("utf-8", "replace").decode("utf-8")[:200]

    views = sorted(
        name for (name,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'view'")
        if _cred_name(name))
    if views:
        raise BackupError(
            "credential-named view(s) in database, refusing "
            f"(scrub/revocation cannot empty a view): {_shown(views)}")
    bad = []
    for name, tbl_name, sql in conn.execute(
            "SELECT name, tbl_name, sql FROM sqlite_master "
            "WHERE type = 'trigger'"):
        if not isinstance(name, str) or not isinstance(tbl_name, str):
            raise BackupError(
                "trigger schema padha nahi ja saka, refusing "
                "(unreadable trigger definition)")
        if _cred_name(tbl_name) or (sql and _CREDENTIAL_WRITE_RE.search(
                _normalise_trigger_sql(sql))):
            bad.append(name)
    bad.sort()
    if bad:
        raise BackupError(
            "trigger(s) on/writing credential tables in database, "
            f"refusing (rows could resurrect during scrub/"
            f"revocation): {_shown(bad)}")


def _assert_no_live_rows(conn: sqlite3.Connection, actual: str,
                         where: str = "") -> None:
    """Audit14 platform M1: after DELETE/UPDATE, prove zero live
    rows remain -- a resurrection path the schema check missed
    must fail typed, never ship/restore live credentials."""
    live = conn.execute(
        f"SELECT COUNT(*) FROM {_quoted_ident(actual)}{where}"
    ).fetchone()[0]
    if live:
        raise BackupError(
            f"credential table {_short_repr(actual)} still has {live} live "
            "row(s) after scrub/revocation, refusing")


_SQLITE_HEADER = b"SQLite format 3\x00"
# Audit14 platform M2: auxiliary databases ride the payload as
# plain files (jobs.db, audit.db, storage/metadata.sqlite3, ...).
_AUX_DB_SUFFIXES = (".db", ".sqlite3", ".sqlite")


def _is_aux_db_name(restore_rel: str) -> bool:
    # Fuzz rounds 17+18: non-text/surrogate names crashed raw;
    # refuse typed (merge v54 union: round 18 BackupError kept over
    # round 17 return-False, round 17 surrogate check kept).
    if not isinstance(restore_rel, str) or len(restore_rel) > 4096 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in restore_rel):
        raise BackupError("restore path is invalid")
    return restore_rel.casefold().endswith(_AUX_DB_SUFFIXES)


def _looks_like_sqlite(path: Path) -> bool:
    """True if ``path`` is a SQLite database (or has live sidecars).

    Header-gated so a plain file that merely ends in .db (the
    audit-bytes fixture shape, a user upload) still backs up as a
    file; a non-empty -wal/-journal beside even a headerless main
    file means committed rows may live only in the sidecar, so
    that shape must go through the snapshot API (and refuse if
    it cannot), never a plain copy that drops the WAL."""
    # Fuzz round 18 (Task 432): absurd paths crashed open() raw
    # (TypeError/UnicodeEncodeError past the BackupError contract).
    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise BackupError("database path is invalid")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise BackupError("database path is invalid") from None
    with _open_regular_file(path) as fh:
        if fh.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER:
            return True
    for suffix in ("-wal", "-journal"):
        try:
            if os.path.getsize(str(path) + suffix) > 0:
                return True
        except OSError:
            continue
    return False


def _table_row_counts(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name"
    ).fetchall()
    counts: dict[str, int] = {}
    for (name,) in rows:
        quoted = '"' + name.replace('"', '""') + '"'
        counts[name] = conn.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
    return counts


def _scrub_snapshot_credentials(snapshot_path: Path,
                                table_names) -> dict[str, int]:
    """Audit15 platform L1: empty credential tables in a snapshot
    COPY (live DB untouched) and return post-scrub row counts.

    Main snapshot scrubs the session-shaped subset (API keys /
    recovery codes ship and die at restore revocation). Auxiliary
    snapshots have no restore-revocation path, so they scrub the
    WHOLE credential set -- a stray copy.db must not ship live
    session/API-key/TOTP rows in a plain backup. Credential-named
    views / resurrecting triggers refuse typed before any DELETE
    (Audit14 M1), and zero live rows are asserted after."""
    conn = sqlite3.connect(str(snapshot_path))
    try:
        _refuse_credential_views_triggers(conn)
        tables = _actual_table_names(conn)
        for secret_table in table_names:
            actual = tables.get(secret_table)
            if actual is not None:
                conn.execute(f"DELETE FROM {_quoted_ident(actual)}")
                _assert_no_live_rows(conn, actual)
        conn.commit()
        return _table_row_counts(conn)
    except BackupError:
        raise
    except sqlite3.Error as exc:
        raise BackupError(
            f"backup snapshot credential scrub failed, "
            f"backup refused: {exc}") from exc
    finally:
        conn.close()


def _snapshot_database(db_path: Path, snapshot_path: Path) -> dict[str, int]:
    """Consistent online backup via the sqlite3 backup API.

    Returns per-table row counts read from the snapshot itself, so the
    manifest describes exactly the bytes that were archived.
    """
    # Audit6 L11: quote '?'/'#' in paths out of the URI parameters.
    from urllib.parse import quote as _q
    # Audit9 platform L5: a corrupt/non-SQLite DB raised raw
    # sqlite3.DatabaseError (CLI traceback); callers catch
    # BackupError, so translate here.
    try:
        source = sqlite3.connect(f"file:{_q(str(db_path))}?mode=ro", uri=True)
        try:
            dest = sqlite3.connect(str(snapshot_path))
            try:
                source.backup(dest)
                return _table_row_counts(dest)
            finally:
                dest.close()
        finally:
            source.close()
    except sqlite3.DatabaseError as exc:
        raise BackupError(
            f"database snapshot failed (corrupt database?): {exc}"
        ) from exc


def _check_restored_database(db_file: Path,
                             expected_counts: dict | None,
                             label: str = "restored database"
                             ) -> dict[str, int]:
    """Integrity-check a DB file; row counts must match the
    manifest when ``expected_counts`` is given (Audit14 M2: an
    unlisted SQLite payload in an old/hand-made archive gets the
    integrity check even though no counts were recorded)."""
    from urllib.parse import quote as _q
    conn = sqlite3.connect(f"file:{_q(str(db_file))}?mode=ro", uri=True)
    try:
        result = conn.execute("PRAGMA integrity_check").fetchone()
        if not result or result[0] != "ok":
            raise TamperedBackupError(
                f"{label} failed integrity_check: {_short_repr(result)}"
            )
        counts = _table_row_counts(conn)
    except sqlite3.DatabaseError as exc:
        raise TamperedBackupError(f"{label} does not open: {exc}") from exc
    finally:
        conn.close()
    if expected_counts is not None and counts != expected_counts:
        raise TamperedBackupError(
            f"database row counts do not match manifest: "
            f"manifest={_short_repr(expected_counts)} restored={_short_repr(counts)}"
        )
    return counts


# Audit20 platform L3: canonical auxiliary databases. jobs.db /
# audit.db at the data root are opened by the app as live state
# (job queue + schedules; hash-chained audit log), so an archive
# entry landing there is not an ordinary payload file: restore
# validates the DEFINITIONS that can execute (pending jobs,
# system-schedule rows, triggers on the live tables) and
# neutralises them in staging, below. A foreign/damaged file
# under a canonical name (plain bytes, unrelated tables) stays
# a faithful copy, exactly as before: it carries no executable
# definition, the app creates its tables on open, and refusing
# it would also refuse to back up a damaged install at all
# (create_backup self-verifies through verify_backup).
_CANONICAL_AUX_NAMES = frozenset({"jobs.db", "audit.db"})
# Tables the app writes in each canonical DB; a trigger on one
# is code that fires on the app's own writes. The audit log's
# own append-only triggers are the only expected ones.
_CANONICAL_AUX_LIVE_TABLES = {
    "jobs.db": frozenset({"jobs", "schedules"}),
    "audit.db": frozenset({"audit_events", "audit_checkpoints"}),
}
_CANONICAL_AUX_TRIGGERS = {
    "jobs.db": frozenset(),
    "audit.db": frozenset({
        "audit_events_no_update", "audit_events_no_delete",
        "audit_checkpoints_no_update",
        "audit_checkpoints_no_delete"}),
}


def _canonical_aux_name(restore_rel: str) -> str | None:
    """'jobs.db'/'audit.db' if restore_rel is that canonical
    root path (folded), else None. Nested copies are ordinary
    payload -- the app never opens them as live state."""
    if not isinstance(restore_rel, str):
        return None
    folded = fold_restore_path(restore_rel)
    return folded if folded in _CANONICAL_AUX_NAMES else None


def _aux_table_columns(conn, table: str) -> set | None:
    """Column names (casefolded) of `table`, or None if the
    table does not exist as a table in this database."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name=? COLLATE NOCASE", (table,)).fetchone()
    if row is None or not isinstance(row[0], str):
        return None
    return {r[1].casefold() for r in conn.execute(
        f"PRAGMA table_info({_quoted_ident(row[0])})")
        if isinstance(r[1], str)}


# Audit22 auth M2: storage metadata/bytes consistency. Uploads and
# deletes proceed during a backup (Audit21 M1 removed the write
# fence), so the payload walk and the metadata snapshot can skew:
# a row without its bytes shipped in a verify-passing archive, and
# a delete in the window failed the whole run. Create reconciles
# the snapshot copy against the payload (add late bytes that still
# match their row, drop rows whose bytes are gone, exclude orphan
# bytes with no row, record every such skip), and verify refuses
# an archive whose metadata rows reference absent bytes.
_METADATA_RESTORE_REL = "storage/metadata.sqlite3"
_STORAGE_FILE_RE = re.compile(
    r"storage/files/([0-9a-f]{2})/([0-9a-f]{32})"
    r"(\.[A-Za-z0-9]{1,16})\Z")
_STORAGE_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_STORAGE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,16}\Z")


def _storage_expected_rel(file_id, extension) -> str | None:
    """Restore path of a stored file's bytes, or None if the
    metadata row shape cannot name one (poisoned/foreign row)."""
    if not isinstance(file_id, str) \
            or not _STORAGE_ID_RE.match(file_id) \
            or not isinstance(extension, str) \
            or not _STORAGE_EXT_RE.match(extension):
        return None
    return f"storage/files/{file_id[:2]}/{file_id}{extension}"


def _metadata_file_rows(db_file: Path) -> list[dict] | None:
    """Files-table rows of a storage metadata DB copy.

    None when the DB carries no files table with id+extension
    columns (foreign/damaged schema). Create-side reconcile
    then skips its cross-check, but verify refuses a canonical
    metadata-path entry in this shape (Audit23 auth M3). Each
    row: id, extension, size and sha256 where those columns
    exist (else None)."""
    from urllib.parse import quote as _q
    try:
        conn = sqlite3.connect(
            f"file:{_q(str(db_file))}?mode=ro", uri=True)
    except sqlite3.Error:
        return None
    try:
        cols = _aux_table_columns(conn, "files")
        if cols is None or not {"id", "extension"} <= cols:
            return None
        actual = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name=? COLLATE NOCASE", ("files",)).fetchone()[0]
        wanted = [c for c in ("id", "extension", "size", "sha256")
                  if c in cols]
        rows = conn.execute(
            "SELECT " + ", ".join(_quoted_ident(c) for c in wanted)
            + f" FROM {_quoted_ident(actual)}").fetchall()
        out = []
        for row in rows:
            entry = dict(zip(wanted, row))
            entry.setdefault("size", None)
            entry.setdefault("sha256", None)
            out.append(entry)
        return out
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _drop_metadata_rows(snapshot_path: Path, file_ids) -> dict:
    """Delete files rows (and their extracts rows) from a metadata
    snapshot COPY; returns fresh row counts for the manifest."""
    conn = sqlite3.connect(str(snapshot_path))
    try:
        tables = _actual_table_names(conn)
        files_table = tables.get("files")
        if files_table is not None:
            for file_id in file_ids:
                conn.execute(
                    f"DELETE FROM {_quoted_ident(files_table)}"
                    " WHERE id = ?", (file_id,))
        extracts_table = tables.get("extracts")
        if extracts_table is not None:
            cols = _aux_table_columns(conn, "extracts") or set()
            if "file_id" in cols:
                for file_id in file_ids:
                    conn.execute(
                        f"DELETE FROM {_quoted_ident(extracts_table)}"
                        " WHERE file_id = ?", (file_id,))
        conn.commit()
        return _table_row_counts(conn)
    except sqlite3.Error as exc:
        conn.rollback()
        raise BackupError(
            f"backup metadata reconciliation failed, backup "
            f"refused: {exc}") from exc
    finally:
        conn.close()


def _check_canonical_aux_triggers(db_file: Path, canonical: str,
                                  label: str) -> None:
    """Audit20 L3: refuse unexpected triggers on the live
    tables of a restored canonical aux DB (staging, pre-swap).
    Non-SQLite/foreign files carry no triggers to check and
    restore faithfully (see block comment above)."""
    try:
        with open(db_file, "rb") as fh:
            if fh.read(len(_SQLITE_HEADER)) != _SQLITE_HEADER:
                return
    except OSError:
        return
    from urllib.parse import quote as _q
    try:
        conn = sqlite3.connect(
            f"file:{_q(str(db_file))}?mode=ro", uri=True)
        try:
            unexpected = sorted(
                name for name, tbl in conn.execute(
                    "SELECT name, tbl_name FROM sqlite_master "
                    "WHERE type='trigger'")
                if isinstance(name, str)
                and isinstance(tbl, str)
                and tbl.casefold()
                in _CANONICAL_AUX_LIVE_TABLES[canonical]
                and name.casefold()
                not in _CANONICAL_AUX_TRIGGERS[canonical])
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        return  # header-shaped but unreadable: faithful copy
    if unexpected:
        raise TamperedBackupError(
            f"{label} restores to canonical {canonical} but "
            f"carries unexpected trigger(s) {_short_repr(unexpected)} on "
            "its live tables; refusing")


def _sanitize_restored_jobs_db(db_file: Path) -> dict:
    """Audit20 L3: neutralise execution state in a restored
    canonical jobs.db, in staging before the swap.

    A crafted archive's pending ``backup.create`` job fired on
    the first worker pass and a poisoned system-schedule
    definition broke ensure_interval at startup; a legit backup
    can carry both shapes too, so restore does not refuse --
    it makes them inert and reports the counts, like session
    revocation for the main DB:
    - queued/running jobs are dead-lettered (never carried
      over: queued work from another install must not fire
      here; the admin re-queues deliberately);
    - a system-named schedule whose definition differs from
      SYSTEM_INTERVAL_SCHEDULES is deleted, so startup
      ensure_* recreates the canonical definition. Matching
      system schedules and admin schedules (backup/report)
      keep their rows and next_run untouched.
    Each half applies only when its table carries the columns
    a definition needs to execute; a foreign/damaged schema
    has no executable definition and restores faithfully."""
    result = {"jobs_dead_lettered": 0, "system_schedules_reset": 0}
    try:
        with open(db_file, "rb") as fh:
            if fh.read(len(_SQLITE_HEADER)) != _SQLITE_HEADER:
                return result
    except OSError:
        return result
    conn = sqlite3.connect(str(db_file))
    try:
        job_cols = _aux_table_columns(conn, "jobs")
        if job_cols is not None and {"status", "finished_at",
                                     "last_error"} <= job_cols:
            cur = conn.execute(
                "UPDATE jobs SET status='dead', finished_at=?, "
                "last_error='restore: pending job not carried "
                "over' WHERE status IN ('queued','running')",
                (time.time(),))
            result["jobs_dead_lettered"] = cur.rowcount
        sched_cols = _aux_table_columns(conn, "schedules")
        if sched_cols is not None and {
                "name", "job_name", "payload_json",
                "interval_seconds", "daily_at"} <= sched_cols:
            for name, job_name, seconds in \
                    SYSTEM_INTERVAL_SCHEDULES:
                row = conn.execute(
                    "SELECT job_name, payload_json, "
                    "interval_seconds, daily_at FROM schedules "
                    "WHERE name=?", (name,)).fetchone()
                if row is None:
                    continue
                if row[0] == job_name and row[1] == "{}" \
                        and row[2] == float(seconds) \
                        and row[3] is None:
                    continue
                conn.execute(
                    "DELETE FROM schedules WHERE name=?", (name,))
                result["system_schedules_reset"] += 1
        conn.commit()
        return result
    except sqlite3.Error as exc:
        conn.rollback()
        raise BackupError(
            f"restored jobs.db sanitisation failed, restore "
            f"refused: {exc}") from exc
    finally:
        conn.close()
        # The landed file was 0600 from extraction; any sidecar
        # this connection created must stay private too.
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.chmod(str(db_file) + suffix, 0o600)
            except OSError:
                pass


def _is_utf8_encodable(text: str) -> bool:
    """Audit13 L2: os.walk yields non-UTF-8 filenames with
    surrogateescape; such a name cannot go in the JSON manifest
    or a ZIP arcname (raw UnicodeEncodeError at write time)."""
    if not isinstance(text, str):
        return False  # fuzz rounds 17+18: absurd shape, not encodable
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _recordable_path(rel: str) -> str:
    """Manifest-safe spelling of a skipped path: the exact path
    when UTF-8 encodable, else its surrogateescape bytes shown
    as \\xNN escapes so the skip is recorded, never a crash."""
    if not isinstance(rel, str):
        # Fuzz round 17: a non-text path leaked AttributeError.
        raise BackupError("recordable path sahi nahi hai")
    if _is_utf8_encodable(rel):
        out = rel
    else:
        # Fuzz round 17: os.fsencode itself crashes on a lone
        # surrogate outside the surrogateescape range; escape
        # those first, keep DC80-DCFF byte escapes as before.
        safe = "".join(
            c if not 0xD800 <= ord(c) <= 0xDFFF
            or 0xDC80 <= ord(c) <= 0xDCFF
            else f"\\u{ord(c):04x}" for c in rel)
        out = os.fsencode(safe).decode(
            "utf-8", errors="backslashreplace")
    # verify_backup bounds recorded skips at 4096 chars; a deeper
    # path must still record (truncated) rather than fail verify.
    return out if len(out) <= 4096 else out[:4093] + "..."


# --------------------------------------------------------------------------
# Create
# --------------------------------------------------------------------------

# Audit37 platform L1: indexed exclude matcher. The
# generated secret-exclude mirror is tens of thousands
# of fnmatch patterns; scanning every pattern for
# every non-secret file paid ~11 ms/file. Patterns
# are indexed by shape (exact, */literal suffix,
# *literal, literal*, literal/*, */literal/*) with
# the remaining complex patterns compiled into one
# combined regex. Verdict-identical to
# any(fnmatchcase(folded, pat) for pat in patterns):
# differential-tested on the probe/legit corpora.
_EXCLUDE_MATCHER_CACHE: dict = {}


def _exclude_matcher(patterns):
    key = (len(patterns), hash(patterns))
    cached = _EXCLUDE_MATCHER_CACHE.get(key)
    if cached is not None and cached[0] == patterns:
        return cached[1]
    exact = set()
    suffixes = set()       # */literal
    star_suffix = []       # *literal
    star_prefix = []       # literal*
    dir_prefix = []        # literal/*
    dir_middle = []        # */literal/*
    complex_pats = []
    for pat in patterns:
        if not any(c in pat for c in "*?["):
            exact.add(pat)
        elif pat.startswith("*/") and pat.endswith("/*") \
                and not any(c in pat[2:-2]
                            for c in "*?["):
            dir_middle.append("/" + pat[2:-2] + "/")
        elif pat.startswith("*/") \
                and not any(c in pat[2:] for c in "*?["):
            suffixes.add(pat[2:])
        elif pat.endswith("/*") \
                and not any(c in pat[:-2] for c in "*?["):
            dir_prefix.append(pat[:-1])
        elif pat.startswith("*") \
                and not any(c in pat[1:] for c in "*?["):
            star_suffix.append(pat[1:])
        elif pat.endswith("*") \
                and not any(c in pat[:-1] for c in "*?["):
            star_prefix.append(pat[:-1])
        else:
            complex_pats.append(pat)
    complex_re = None
    if complex_pats:
        complex_re = re.compile("|".join(
            fnmatch.translate(p) for p in complex_pats))
    matcher = (exact, suffixes, tuple(star_suffix),
               tuple(star_prefix), tuple(dir_prefix),
               tuple(dir_middle), complex_re)
    if len(_EXCLUDE_MATCHER_CACHE) > 4:
        _EXCLUDE_MATCHER_CACHE.clear()
    _EXCLUDE_MATCHER_CACHE[key] = (patterns, matcher)
    return matcher


def _exclude_matcher_match(patterns, folded) -> bool:
    (exact, suffixes, star_suffix, star_prefix,
     dir_prefix, dir_middle, complex_re) = \
        _exclude_matcher(patterns)
    if folded in exact:
        return True
    # */literal: some suffix after a '/' is literal.
    start = 0
    while True:
        slash = folded.find("/", start)
        if slash < 0:
            break
        if folded[slash + 1:] in suffixes:
            return True
        start = slash + 1
    if star_suffix and folded.endswith(star_suffix):
        return True
    if star_prefix and folded.startswith(star_prefix):
        return True
    if dir_prefix and folded.startswith(dir_prefix):
        return True
    if dir_middle and any(mid in folded
                          for mid in dir_middle):
        return True
    return complex_re is not None \
        and complex_re.match(folded) is not None


def create_backup(
    data_dir: str | os.PathLike,
    db_path: str | os.PathLike | None,
    output_zip: str | os.PathLike,
    *,
    exclude: tuple[str, ...] | list[str] = (),
    include_secrets: bool = False,
) -> dict:
    """Create a backup, retrying a bounded number of times when
    the live tree changes under the snapshot (Audit22 auth M2).

    One attempt reconciles storage metadata against payload bytes
    and records vanished/orphan skips; a file that vanishes after
    collection raises the retryable _ChangedDuringBackup and the
    whole snapshot re-runs (at most 3 attempts), so an ordinary
    upload/delete during a scheduled backup neither ships a
    skewed archive nor kills the run. Persistent churn, and
    changed file content, still fail loudly with BackupError."""
    last_error: BackupError | None = None
    for _attempt in range(3):
        try:
            return _create_backup_once(
                data_dir, db_path, output_zip,
                exclude=exclude, include_secrets=include_secrets)
        except _ChangedDuringBackup as exc:
            last_error = exc
    raise BackupError(
        f"backup failed: files kept changing during backup "
        f"({last_error}); retry the backup") from last_error


def _create_backup_once(
    data_dir: str | os.PathLike,
    db_path: str | os.PathLike | None,
    output_zip: str | os.PathLike,
    *,
    exclude: tuple[str, ...] | list[str] = (),
    include_secrets: bool = False,
) -> dict:
    """Export ``data_dir`` plus a consistent SQLite snapshot into a ZIP.

    Secrets are excluded BY DEFAULT (audit H1): ``config.json`` (server
    secret), DB sidecars, tmp/extract/backup dirs never enter the archive,
    and live ``sessions``/``setup_tokens`` rows are scrubbed from the DB
    snapshot copy (password hashes remain -- restore needs them to log in;
    the archive is still unencrypted, treat it as the whole data).
    ``include_secrets=True`` disables all of that: explicit, dangerous.
    Process state (``rate.db``, ``*.lock``) is excluded regardless --
    see DEFAULT_RUNTIME_EXCLUDES (Task 68).
    ``exclude`` adds fnmatch patterns (POSIX paths relative to data_dir).
    The database file and its sidecars are handled via the snapshot,
    never copied live. Symlinks in ``data_dir`` are refused.
    Non-regular files (FIFO/device/socket) are skipped, never opened
    (a FIFO open would hang a scheduled backup), and listed in the
    manifest's ``skipped_non_regular`` so the gap is visible.
    Audit13 L2: one odd filename must not block every backup --
    case/NFC-NFD fold-colliding files (and file-vs-directory folds)
    and non-UTF-8 names are skipped and recorded in
    ``skipped_unsafe_paths`` (first spelling in sorted order wins),
    exactly like fold-colliding directories already were.
    ``output_zip`` must not be the live database/config or sit in
    the data payload area: inside ``data_dir`` only ``backups/``
    (the app's own backup folder) is allowed (Audit5 M8).

    Returns the manifest dict that was written into the archive.
    The archive is written to a temp file and renamed into place, so a
    crash never leaves a half-written backup at ``output_zip``.
    """
    exclude = tuple(exclude) + DEFAULT_RUNTIME_EXCLUDES
    if not include_secrets:
        exclude = exclude + DEFAULT_SECRET_EXCLUDES
    data_dir = Path(data_dir).resolve()
    # Resolve once: a symlinked --out (or symlinked parent) must not
    # alias the live database/config/payload past the checks below.
    output_zip = Path(output_zip).resolve()
    if not data_dir.is_dir():
        raise BackupError(f"data directory does not exist: {data_dir}")
    if output_zip.is_dir():
        raise BackupError(f"backup output is a directory: {output_zip}")

    db_resolved: Path | None = None
    db_restore_rel: str | None = None
    db_arcname: str | None = None
    sidecars: set[Path] = set()
    if db_path is not None:
        db_resolved = Path(db_path).resolve()
        if not db_resolved.is_file():
            raise BackupError(f"database file does not exist: {db_resolved}")
        sidecars = {
            Path(str(db_resolved) + suffix)
            for suffix in ("-wal", "-shm", "-journal")
        }
        try:
            rel = db_resolved.relative_to(data_dir)
            db_restore_rel = rel.as_posix()
            db_arcname = "data/" + db_restore_rel
        except ValueError:
            db_restore_rel = "database/" + db_resolved.name
            db_arcname = db_restore_rel
        # Audit13 L2: a non-UTF-8 database name cannot be recorded
        # in the manifest/arcname; refuse typed (the DB is the one
        # payload entry that may not be skipped silently).
        if not _is_utf8_encodable(db_restore_rel):
            raise BackupError(
                "database filename is not valid UTF-8 "
                f"({_recordable_path(db_restore_rel)}); rename it "
                "before backup")

    # Audit5 M8: --out must never overwrite live state or land in
    # the payload set (where this or the next backup would read it
    # back / replace a data file with a ZIP). Equal to the live DB
    # (or a sidecar) or config is refused wherever they live; inside
    # data_dir the only sanctioned spot is backups/ -- everywhere
    # else is payload or live runtime state (email.db, outbox/...).
    protected = {data_dir / "config.json", data_dir / "config.json.tmp"}
    if db_resolved is not None:
        protected.add(db_resolved)
        protected.update(sidecars)
    if output_zip in protected:
        raise BackupError(
            f"refusing to write backup over live file: {output_zip}")
    if output_zip == data_dir or (
            output_zip.is_relative_to(data_dir)
            and output_zip.relative_to(data_dir).parts[:1] != ("backups",)):
        raise BackupError(
            f"refusing backup output inside the data directory "
            f"(payload/live area): {output_zip}; use "
            f"{data_dir / 'backups'} or a path outside {data_dir}")
    if output_zip == data_dir / "backups":
        raise BackupError(
            f"backup output must be a file inside backups/, "
            f"not backups itself: {output_zip}")
    # Hardlink alias of a protected file: same inode, different name.
    output_stat = None
    try:
        output_stat = os.stat(output_zip)
    except OSError:
        pass
    if output_stat is not None:
        for live in protected:
            try:
                live_stat = os.stat(live)
            except OSError:
                continue
            if (live_stat.st_dev, live_stat.st_ino) == \
                    (output_stat.st_dev, output_stat.st_ino):
                raise BackupError(
                    f"refusing to write backup over live file "
                    f"(hardlink): {output_zip}")

    # Collect payload files (sorted for a stable, reviewable manifest).
    payload: list[tuple[Path, str, str]] = []  # (source, arcname, restore_rel)
    directories: list[str] = []
    skipped_non_regular: list[str] = []
    # Audit9 platform L4/L5: hardlink aliases of excluded files
    # (storage/innocent.txt -> config.json) archived the secret
    # by another name; weird/colliding directories (empty a:b,
    # CON, Foo/+foo/) failed the whole backup at self-verify.
    # Both are skipped and RECORDED in the manifest.
    skipped_excluded_aliases: list[str] = []
    skipped_unsafe_paths: list[str] = []
    # Audit22 auth M2: payload that vanished / was orphaned by a
    # concurrent upload/delete is skipped and RECORDED here, so a
    # scheduled backup neither fails on an ordinary delete nor
    # silently pretends completeness.
    skipped_changed: list[str] = []
    excluded_inodes: set[tuple[int, int]] = set()
    # With include_secrets=True the operator explicitly opted
    # config in; only the DB/sidecars stay alias-protected
    # (the scrubbed snapshot replaces them).
    alias_protected = protected if not include_secrets else {
        x for x in protected
        if x.name not in ("config.json", "config.json.tmp")}
    for live in alias_protected:
        try:
            st = os.stat(live)
            excluded_inodes.add((st.st_dev, st.st_ino))
        except OSError:
            continue
    # Audit21 platform L1: create-side parity with the restore
    # classifier, so editor-suffix spellings the fnmatch list
    # does not enumerate (id_rsa.orig, config.json.bak~) are
    # excluded too -- and their hardlink aliases with them.
    def _is_excluded(rel: str) -> bool:
        # Merge v76 fix: a non-UTF-8 name is not a silent secret
        # exclusion -- the walk below records it in
        # skipped_unsafe_paths (Audit13 platform L2).
        if not _is_utf8_encodable(rel):
            return False
        # Audit24 platform L1: runtime parity too, uncondi-
        # tionally -- editor copies (email.db.bak,
        # outbox.bak/) the fnmatch list does not enumerate
        # are the same OTP/webhook/rate state and must not
        # ship even with include_secrets=True.
        if is_runtime_restore_path(rel):
            return True
        if not include_secrets and is_secret_restore_path(rel):
            return True
        # Audit34 L1: fold the pattern list once per backup,
        # not once per pattern per file (the generated
        # mirror makes the list long; folding is pure).
        folded = fold_restore_path(rel)
        # Audit37 L1 indexed matcher (see above);
        # verdict-identical to the fnmatch scan.
        return _exclude_matcher_match(
            _folded_exclude, folded)

    _folded_exclude = tuple(fold_restore_path(pat)
                            for pat in exclude)

    # Pre-pass: an alias may sort before the excluded name.
    for _root, _dirs, _files in os.walk(data_dir):
        for _name in _files:
            _full = Path(_root) / _name
            _rel = _full.relative_to(data_dir).as_posix()
            if _is_excluded(_rel):
                try:
                    _st = os.stat(_full)
                    excluded_inodes.add((_st.st_dev, _st.st_ino))
                except OSError:
                    pass
    seen_dir_folds: set[str] = set()
    # Audit13 L2: fold-colliding FILES (A.txt + a.txt, NFC + NFD
    # cafe.txt) and file-vs-directory folds (Foo/ + foo) used to
    # pass collection and fail the WHOLE backup at self-verify.
    # Track every accepted restore-path fold (directories, files,
    # and the DB snapshot's restore path, reserved up front); a
    # later colliding spelling is skipped + recorded, first in
    # sorted walk order wins. Non-UTF-8 names likewise skip +
    # record (backslash-escaped) instead of crashing manifest
    # writing with a raw UnicodeEncodeError.
    seen_file_folds: set[str] = set()
    if db_restore_rel is not None:
        seen_file_folds.add(fold_restore_path(db_restore_rel))
    for root, dirnames, filenames in os.walk(data_dir):
        dirnames.sort()
        root_path = Path(root)
        for dirname in list(dirnames):
            full = root_path / dirname
            if full.is_symlink():
                raise BackupError(
                    "refusing to back up symlink directory: "
                    f"{_recordable_path(str(full))}")
            rel = full.relative_to(data_dir).as_posix()
            if _is_excluded(rel):
                dirnames.remove(dirname)
                continue
            if not _is_utf8_encodable(rel):
                dirnames.remove(dirname)
                skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            try:
                _check_safe_relpath(rel, "directory")
            except UnsafePathError:
                dirnames.remove(dirname)
                skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            if fold_restore_path(rel) in seen_dir_folds \
                    or fold_restore_path(rel) in seen_file_folds:
                dirnames.remove(dirname)
                skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            seen_dir_folds.add(fold_restore_path(rel))
            directories.append(rel)
        for filename in sorted(filenames):
            full = root_path / filename
            rel = full.relative_to(data_dir).as_posix()
            if _is_excluded(rel):
                continue
            # Audit5 M8: lstat, never open, non-regular files. A FIFO
            # (or device/socket) opened for hashing blocks forever,
            # hanging a scheduled backup; skip it and record the
            # skip in the manifest instead of pretending completeness.
            try:
                mode = os.lstat(full).st_mode
            except FileNotFoundError:
                # Audit22 auth M2: deleted between walk listing
                # and stat -- recorded skip, not a failed run.
                # The metadata DB itself vanishing retries the
                # whole snapshot (its absence would orphan every
                # stored file's bytes).
                if fold_restore_path(rel) == _METADATA_RESTORE_REL:
                    raise _ChangedDuringBackup(
                        "storage metadata changed during backup")
                skipped_changed.append(_recordable_path(rel))
                continue
            except OSError as exc:
                raise BackupError(
                    "cannot stat file for backup: "
                    f"{_recordable_path(str(full))}: {exc}") from exc
            if stat.S_ISLNK(mode):
                raise BackupError(
                    "refusing to back up symlink file: "
                    f"{_recordable_path(str(full))}")
            if not stat.S_ISREG(mode):
                # A non-UTF-8 FIFO name cannot go in
                # skipped_non_regular (verify path-checks that
                # list); record it with the other unsafe skips.
                if _is_utf8_encodable(rel):
                    skipped_non_regular.append(rel)
                else:
                    skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            resolved = full.resolve()
            if db_resolved is not None and (
                resolved == db_resolved or resolved in sidecars
            ):
                continue  # snapshot below replaces the live files
            # Audit9 platform L4: same inode as an excluded/
            # protected file = the secret under another name.
            try:
                st = os.stat(full)
            except FileNotFoundError:
                if fold_restore_path(rel) == _METADATA_RESTORE_REL:
                    raise _ChangedDuringBackup(
                        "storage metadata changed during backup")
                skipped_changed.append(_recordable_path(rel))
                continue
            except OSError as exc:
                raise BackupError(
                    "cannot stat file for backup: "
                    f"{_recordable_path(str(full))}: {exc}") from exc
            if (st.st_dev, st.st_ino) in excluded_inodes:
                skipped_excluded_aliases.append(_recordable_path(rel))
                continue
            if not _is_utf8_encodable(rel):
                skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            try:
                _check_safe_relpath(rel, "file")
            except UnsafePathError:
                skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            if fold_restore_path(rel) in seen_file_folds \
                    or fold_restore_path(rel) in seen_dir_folds:
                skipped_unsafe_paths.append(_recordable_path(rel))
                continue
            seen_file_folds.add(fold_restore_path(rel))
            payload.append((full, "data/" + rel, rel))

    # Audit5 M8 (cont.): output aliasing a payload file by hardlink
    # (the in-data path check above cannot see another name for the
    # same inode outside data_dir). Replacing it would destroy the
    # very file being archived.
    if output_stat is not None:
        for source, _arcname, _rel in payload:
            try:
                source_stat = os.stat(source)
            except OSError:
                continue
            if (source_stat.st_dev, source_stat.st_ino) == \
                    (output_stat.st_dev, output_stat.st_ino):
                raise BackupError(
                    f"refusing to write backup over payload file "
                    f"(hardlink): {output_zip}")

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    # Task 56: snapshot temp lives beside the output ZIP, never in the
    # system temp dir -- on an old laptop /tmp is often a small RAM
    # tmpfs, so a big DB snapshot there eats RAM and can fail (or
    # worse, swap) while the data disk still has room. Same-disk temp
    # also makes the free-space accounting honest.
    with tempfile.TemporaryDirectory(
            prefix=".gharbase-backup-", dir=str(output_zip.parent)) as tmp:
        tmp_dir = Path(tmp)
        # Audit14 platform M2: auxiliary databases (jobs.db,
        # audit.db, storage/metadata.sqlite3, any *.db/*.sqlite3
        # payload) used to ride as plain file copies while their
        # -wal sidecars were excluded -- committed rows living
        # only in the WAL vanished silently and verify still
        # passed. Snapshot every SQLite payload through the
        # online backup API exactly like the main DB, and record
        # row counts in the manifest so verify/restore can prove
        # integrity. A non-SQLite file with a .db name (no header,
        # no live sidecar) is still a plain file copy.
        auxiliary_info: list[dict] = []
        for index, (source, arcname, restore_rel) in enumerate(payload):
            # Audit18 platform L1: sniff the SQLite header on
            # EVERY payload file, whatever its name -- copy.bin,
            # copy.db.bak and extensionless copies shipped live
            # sessions/api_keys verbatim (and lost their WAL)
            # because the snapshot+scrub gate was suffix-scoped.
            # _looks_like_sqlite reads only the 16-byte header
            # (plus sidecar sizes), so plain files cost one open.
            try:
                looks_sqlite = _looks_like_sqlite(source)
            except _VanishedDuringBackup as exc:
                # Audit22 auth M2: deleted after the walk; retry
                # the snapshot rather than failing the run (the
                # next attempt's walk/metadata agree again).
                raise _ChangedDuringBackup(str(exc)) from exc
            if not looks_sqlite:
                continue
            aux_snapshot = tmp_dir / f"aux-snapshot-{index}.db"
            try:
                aux_counts = _snapshot_database(source, aux_snapshot)
            except BackupError:
                if not source.exists():
                    raise _ChangedDuringBackup(
                        f"file vanished during backup: {source}")
                raise
            if not include_secrets:
                # Audit15 platform L1: scrub aux snapshots too --
                # the whole credential set, since restore
                # revocation only reaches the main DB.
                aux_counts = _scrub_snapshot_credentials(
                    aux_snapshot, sorted(_CREDENTIAL_TABLE_NAMES))
            payload[index] = (aux_snapshot, arcname, restore_rel)
            auxiliary_info.append({
                "arcname": arcname,
                "restore_path": restore_rel,
                "row_counts": aux_counts,
                "total_rows": sum(aux_counts.values()),
            })
        auxiliary_info.sort(key=lambda entry: entry["arcname"])
        # Audit22 auth M2: reconcile storage metadata vs payload
        # bytes (see _METADATA_RESTORE_REL block). The metadata
        # snapshot is the storage consistency point: rows it holds
        # must ship their bytes, bytes with no row do not ship.
        meta_snapshot: Path | None = None
        meta_aux_entry: dict | None = None
        meta_rows_by_rel: dict[str, dict] = {}
        for _src, _arc, _rel in payload:
            if fold_restore_path(_rel) == _METADATA_RESTORE_REL:
                for _entry in auxiliary_info:
                    if _entry["restore_path"] == _rel:
                        meta_snapshot = _src
                        meta_aux_entry = _entry
                break
        if meta_snapshot is not None:
            meta_rows = _metadata_file_rows(meta_snapshot)
            if meta_rows is not None:
                drop_ids: list[str] = []
                expected_rels: set[str] = set()
                for row in meta_rows:
                    expected = _storage_expected_rel(
                        row.get("id"), row.get("extension"))
                    if expected is None:
                        # Poisoned/foreign row cannot name its
                        # bytes; drop it from the snapshot copy
                        # rather than ship a dangling reference.
                        if isinstance(row.get("id"), str):
                            drop_ids.append(row["id"])
                        skipped_changed.append(
                            _METADATA_RESTORE_REL)
                        continue
                    expected_rels.add(expected)
                    meta_rows_by_rel[expected] = row
                payload_rels = {rel for _s, _a, rel in payload}
                kept_payload = []
                for source, arcname, restore_rel in payload:
                    if _STORAGE_FILE_RE.match(restore_rel) \
                            and restore_rel not in expected_rels:
                        # Orphan bytes: uploaded after the
                        # metadata snapshot (or row deleted
                        # before it). Not in this backup's
                        # consistency point; recorded, not shipped.
                        skipped_changed.append(restore_rel)
                        continue
                    kept_payload.append(
                        (source, arcname, restore_rel))
                payload = kept_payload
                payload_rels = {rel for _s, _a, rel in payload}
                for expected, row in sorted(
                        meta_rows_by_rel.items()):
                    if expected in payload_rels:
                        continue
                    # Row without bytes: uploaded after the walk
                    # but before the metadata snapshot. Ship the
                    # live bytes only if they still match the
                    # row exactly; otherwise drop the row.
                    live = data_dir / expected
                    try:
                        live_stat = os.stat(live)
                        if (live_stat.st_dev, live_stat.st_ino) \
                                in excluded_inodes:
                            raise BackupError(
                                "late storage file aliases an "
                                "excluded file")
                        live_sha, live_size = _sha256_file(live)
                    except (BackupError, OSError):
                        live_sha, live_size = None, None
                    row_sha = row.get("sha256")
                    row_size = row.get("size")
                    if live_sha is not None and (
                            not isinstance(row_sha, str)
                            or live_sha == row_sha) and (
                            not isinstance(row_size, int)
                            or isinstance(row_size, bool)
                            or live_size == row_size):
                        payload.append(
                            (live, "data/" + expected, expected))
                    else:
                        drop_ids.append(row["id"])
                        skipped_changed.append(expected)
                        del meta_rows_by_rel[expected]
                if drop_ids:
                    counts = _drop_metadata_rows(
                        meta_snapshot, drop_ids)
                    if meta_aux_entry is not None:
                        meta_aux_entry["row_counts"] = counts
                        meta_aux_entry["total_rows"] = sum(
                            counts.values())
        database_info = None
        snapshot_path: Path | None = None
        if db_resolved is not None:
            snapshot_path = tmp_dir / "snapshot.db"
            row_counts = _snapshot_database(db_resolved, snapshot_path)
            if not include_secrets:
                # Scrub live credential material from the snapshot COPY
                # (the live DB is untouched): a restored/shared backup
                # must not carry usable session or setup-token hashes.
                # Audit13 M1 case-variant names and Audit14 M1
                # view/trigger refusal live in the helper; aux
                # snapshots scrub the whole credential set (L1).
                row_counts = _scrub_snapshot_credentials(
                    snapshot_path, _SCRUB_TABLE_NAMES)
            database_info = {
                "arcname": db_arcname,
                "restore_path": db_restore_rel,
                "row_counts": row_counts,
                "total_rows": sum(row_counts.values()),
            }
            payload.append((snapshot_path, db_arcname, db_restore_rel))

        # Audit22 auth M2: hash the metadata snapshot LAST, so a
        # row dropped for a vanished storage file (below) lands
        # before the snapshot's own manifest hash is taken.
        payload.sort(key=lambda entry: fold_restore_path(entry[2])
                     == _METADATA_RESTORE_REL)
        files_meta = []
        kept_payload = []
        for source, arcname, restore_rel in payload:
            _check_safe_relpath(arcname, "archive path")
            _check_safe_relpath(restore_rel, "restore path")
            try:
                sha256, size = _sha256_file(source)
            except _VanishedDuringBackup:
                # Audit22 auth M2: deleted after collection /
                # reconciliation. A live payload file is a
                # recorded skip (dropping its metadata row so
                # the archive stays consistent); a snapshot temp
                # vanishing is an internal failure, never a skip.
                if source.is_relative_to(tmp_dir):
                    raise
                skipped_changed.append(restore_rel)
                row = meta_rows_by_rel.pop(restore_rel, None)
                if row is not None and meta_snapshot is not None:
                    counts = _drop_metadata_rows(
                        meta_snapshot, [row["id"]])
                    if meta_aux_entry is not None:
                        meta_aux_entry["row_counts"] = counts
                        meta_aux_entry["total_rows"] = sum(
                            counts.values())
                continue
            kept_payload.append((source, arcname, restore_rel))
            files_meta.append(
                {
                    "path": arcname,
                    "restore_path": restore_rel,
                    "kind": "database" if source == snapshot_path else "file",
                    "size": size,
                    "sha256": sha256,
                }
            )
        payload = kept_payload
        files_meta.sort(key=lambda entry: entry["path"])
        if len({e["path"] for e in files_meta}) != len(files_meta):
            raise BackupError("duplicate archive paths in backup payload")
        if len({e["restore_path"] for e in files_meta}) != len(files_meta):
            raise BackupError("duplicate restore paths in backup payload")

        manifest = {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "module_version": MODULE_VERSION,
            "created_at": datetime.now(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            "encrypted": False,
            "encryption_note": (
                "NOT encrypted. Python stdlib has no AEAD cipher; "
                "whoever has this file has the whole data."
            ),
            "file_count": len(files_meta),
            "total_bytes": sum(e["size"] for e in files_meta),
            "directories": sorted(directories),
            # Audit5 M8: FIFO/device/socket entries skipped (never
            # opened); named here so nobody mistakes the backup for
            # a complete copy of the tree.
            "skipped_non_regular": sorted(skipped_non_regular),
            # Audit9 platform L4/L5 recorded skips: visible in
            # the manifest, never silent, never restored.
            "skipped_excluded_aliases": sorted(skipped_excluded_aliases),
            "skipped_unsafe_paths": sorted(skipped_unsafe_paths),
            # Audit22 auth M2: concurrent upload/delete skips
            # (vanished payload, orphan bytes, dropped metadata
            # rows) -- visible, never silent, never restored.
            "skipped_changed_during_backup": sorted(
                set(skipped_changed)),
            "files": files_meta,
            "database": database_info,
            # Audit14 platform M2: auxiliary DB snapshots taken
            # via the backup API, with row counts verify/restore
            # integrity-check against (empty for old archives).
            "auxiliary_databases": auxiliary_info,
        }

        fd, tmp_zip_name = tempfile.mkstemp(
            prefix=output_zip.name + ".", suffix=".tmp", dir=str(output_zip.parent)
        )
        os.close(fd)
        tmp_zip = Path(tmp_zip_name)
        try:
            source_by_arcname = {arc: src for src, arc, _ in payload}
            with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    MANIFEST_NAME,
                    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                )
                for entry in files_meta:
                    # Audit5 M8: stream from a safely opened regular
                    # file (zf.write would happily block opening a
                    # FIFO swapped in after the walk) and hash the
                    # bytes actually written. A file that changed
                    # since the manifest hash was taken fails loudly
                    # here instead of producing a silently invalid
                    # archive; the tmp ZIP is verified again below
                    # before it may replace the output.
                    source = source_by_arcname[entry["path"]]
                    try:
                        src_handle = _open_regular_file(source)
                    except _VanishedDuringBackup as exc:
                        # Audit22 auth M2: deleted after hashing;
                        # retry the whole snapshot (bounded).
                        raise _ChangedDuringBackup(str(exc)) from exc
                    with src_handle as src:
                        info = zipfile.ZipInfo(entry["path"])
                        info.compress_type = zipfile.ZIP_DEFLATED
                        info.external_attr = 0o600 << 16
                        mtime = os.fstat(src.fileno()).st_mtime
                        info.date_time = max(
                            time.localtime(mtime)[:6], (1980, 1, 1, 0, 0, 0))
                        digest = hashlib.sha256()
                        size = 0
                        with zf.open(info, "w", force_zip64=True) as dest:
                            while True:
                                chunk = src.read(_CHUNK)
                                if not chunk:
                                    break
                                digest.update(chunk)
                                size += len(chunk)
                                dest.write(chunk)
                    if size != entry["size"] or \
                            digest.hexdigest() != entry["sha256"]:
                        # Changed CONTENT still fails loudly
                        # (Audit5 M8): only a vanished file (an
                        # ordinary delete) retries/skips.
                        raise BackupError(
                            f"file changed during backup: {source}; "
                            f"archive not written, retry the backup")
            # Audit5 M8: never replace the output with an archive
            # that does not verify against its own manifest (the
            # hash-then-write race, torn writes, ...). On failure
            # the tmp file is removed below and any previous backup
            # at output_zip is left untouched.
            try:
                verify_backup(tmp_zip)
            except BackupError as exc:
                raise BackupError(
                    f"new backup failed self-verification, output "
                    f"left untouched: {exc}") from exc
            # Task 56 (bijli jaye to?): rename is atomic, but without
            # fsync a power cut can leave the renamed ZIP with
            # unflushed (zero/torn) contents. Flush file, rename,
            # flush directory.
            fd = os.open(tmp_zip, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_zip, output_zip)
            _fsync_dir(output_zip.parent)
        except BaseException:
            tmp_zip.unlink(missing_ok=True)
            raise

    return manifest


# --------------------------------------------------------------------------
# Verify
# --------------------------------------------------------------------------

# Audit5 L9: zipfile raises these while STREAMING an entry out
# (Bad CRC-32 surfaces as BadZipFile only at EOF, corrupt deflate as
# zlib.error, encrypted/unknown-method as RuntimeError /
# NotImplementedError) -- long after the constructor's BadZipFile
# was wrapped. Every archive read in verify must translate them to
# TamperedBackupError, or callers catching BackupError see a raw
# zipfile/zlib exception escape.
_ZIP_READ_ERRORS = (zipfile.BadZipFile, EOFError, RuntimeError,
                    NotImplementedError, zlib.error, OSError)


def _load_manifest(zf: zipfile.ZipFile) -> dict:
    # Fuzz round 23: an absurd archive object crashed AttributeError
    # raw; format/version echoes below were unbounded (100k chars).
    if not isinstance(zf, zipfile.ZipFile):
        raise TamperedBackupError("archive sahi nahi hai")
    names = zf.namelist()
    if MANIFEST_NAME not in names:
        raise TamperedBackupError("archive has no manifest.json")
    # Audit H4: never read the manifest unbounded into memory.
    info = zf.getinfo(MANIFEST_NAME)
    if info.file_size > MAX_MANIFEST_BYTES:
        raise TamperedBackupError(
            f"manifest.json is {info.file_size} bytes, over the "
            f"{MAX_MANIFEST_BYTES}-byte cap")
    raw = b""
    try:
        with zf.open(MANIFEST_NAME, "r") as fh:
            while True:
                chunk = fh.read(_CHUNK)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > MAX_MANIFEST_BYTES:  # header lied
                    raise TamperedBackupError(
                        "manifest.json exceeds size cap")
    except TamperedBackupError:
        raise
    except _ZIP_READ_ERRORS as exc:
        raise TamperedBackupError(
            f"manifest.json cannot be read from archive: {exc}") from exc
    def _strict_object(pairs):
        # Audit6 L9: duplicate JSON keys must not silently last-win.
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate manifest key {_short_repr(key)}")
            obj[key] = value
        return obj
    try:
        manifest = json.loads(raw.decode("utf-8"),
                              object_pairs_hook=_strict_object)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise TamperedBackupError(f"manifest.json is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise TamperedBackupError("manifest.json is not a JSON object")
    if manifest.get("format") != FORMAT_NAME:
        raise TamperedBackupError(
            "unknown backup format: "
            + repr(manifest.get("format"))[:80])
    # Fuzz round 23: version True / 1.0 == 1 passed as version 1.
    version = manifest.get("version")
    if isinstance(version, bool) or not isinstance(version, int) \
            or version != FORMAT_VERSION:
        raise BackupError(
            "unsupported backup format version: "
            + repr(version)[:80]
            + f" (this module reads version {FORMAT_VERSION})")
    if manifest.get("encrypted"):
        raise BackupError(
            "manifest claims encryption, but this module never writes or "
            "reads encrypted backups (stdlib AEAD gap); refusing"
        )
    return manifest


# Audit19 platform M2: the entry cap is judged on the raw
# central directory BEFORE zipfile.ZipFile materialises a
# ZipInfo per entry. The old verify built the full infolist()
# first (a 300,000-entry archive burned ~17 s / ~174 MB before
# the 100,000 cap refused it); _zipbound walks at most cap+1
# fixed headers, refuses a declared count over the cap from the
# tail record alone, and refuses lying counts fail-closed.
# Caps above _zipbound's own bound are refused typed rather
# than materialising unboundedly; the shipped default
# (100,000) is unchanged.
_MAX_ENTRY_CAP = 10 ** 7


def _validate_backup_caps(max_entries, max_total_bytes) -> None:
    if isinstance(max_entries, bool) \
            or not isinstance(max_entries, int) \
            or not 1 <= max_entries <= _MAX_ENTRY_CAP:
        raise BackupError(
            f"max_entries must be an int in 1..{_MAX_ENTRY_CAP}, "
            f"got {_short_repr(max_entries)}"[:160])
    if isinstance(max_total_bytes, bool) \
            or not isinstance(max_total_bytes, int) \
            or max_total_bytes < 0:
        raise BackupError(
            f"max_total_bytes must be a non-negative int, "
            f"got {_short_repr(max_total_bytes)}"[:160])


@contextmanager
def _bounded_zip(zip_path: Path, max_entries: int):
    """Open an untrusted archive only after its entry count is
    bounded on the same open handle (no path-swap window
    between the bound and the ZipFile constructor). Over-cap
    and malformed/lying directories refuse typed before any
    ZipInfo is built; the exact-count/manifest checks in
    verify_backup then run unchanged on the bounded archive.
    """
    try:
        handle = open(zip_path, "rb")
    except OSError as exc:
        raise TamperedBackupError(
            f"not a valid ZIP archive: {exc}") from exc
    with handle:
        try:
            bounded_zip_entry_count(handle, max_entries)
        except ZipBoundError as exc:
            if exc.kind == "too_many":
                raise TamperedBackupError(
                    f"archive has more than {max_entries} "
                    f"entries, over the {max_entries} cap"
                ) from None
            raise TamperedBackupError(
                f"not a valid ZIP archive ({exc})") from exc
        handle.seek(0)
        try:
            zf = zipfile.ZipFile(handle, "r")
        except (zipfile.BadZipFile, zipfile.LargeZipFile,
                EOFError, OSError) as exc:
            raise TamperedBackupError(
                f"not a valid ZIP archive: {exc}") from exc
        with zf:
            yield zf


def verify_backup(
    zip_path: str | os.PathLike,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict:
    """Verify an archive against its manifest without restoring it.

    Checks: manifest shape/version, zip-slip safety of every entry and
    manifest path, no symlink entries, archive contains exactly the
    manifest's files, file_count/total_bytes agree, and every file's
    size + SHA-256 match. Raises BackupError (or a subclass) on any
    problem. Returns the manifest on success.

    Audit14 platform M2: database payloads (main + auxiliary
    *.db/*.sqlite3) are also integrity-checked here, with row
    counts against the manifest where recorded, so verify alone
    catches a corrupt or WAL-truncated auxiliary database.

    Audit15 platform M1: a non-database entry restoring to the
    canonical gharbase.db (folded) refuses here, so no restore
    path can land live credentials where revocation -- which
    follows the manifest database entry -- never reaches.
    """
    _validate_backup_caps(max_entries, max_total_bytes)
    zip_path = Path(zip_path)
    if not zip_path.is_file():
        raise BackupError(f"backup file does not exist: {zip_path}")

    # Audit19 platform M2: bounded entry count on the raw
    # stream first; infolist() below is now capped by
    # construction (the length check stays as belt-and-braces
    # with the exact count).
    with _bounded_zip(zip_path, max_entries) as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise TamperedBackupError(
                f"archive has {len(infos)} entries, over the {max_entries} cap"
            )
        # Zip-slip / symlink check on the raw entries first, before the
        # manifest is even trusted.
        seen: set[str] = set()
        seen_folded: set[str] = set()
        directory_entries: list[str] = []
        for info in infos:
            name = info.filename
            if name.endswith("/"):
                # Audit11 L4: directory entries used to be
                # path-checked then skipped -- not counted, not
                # symlink-checked, not required to be in the
                # manifest -- so a planted symlink-typed dir
                # (link-dir/ -> /etc) verified clean and a manual
                # extraction could honour it before writing the
                # manifest files under it. Refuse symlink/non-dir
                # types and data-carrying dir entries here; the
                # manifest-membership check runs below once the
                # manifest directories are validated.
                entry = _check_safe_relpath(
                    name[:-1], "archive directory entry")
                mode = (info.external_attr >> 16) & 0o170000
                if _is_symlink_entry(info) \
                        or mode not in (0, 0o040000):
                    raise UnsafePathError(
                        f"archive directory entry is not a plain "
                        f"directory (symlink or special file): "
                        f"{_short_repr(name)}")
                if info.file_size != 0:
                    raise TamperedBackupError(
                        f"archive directory entry carries data: "
                        f"{_short_repr(name)}")
                if fold_restore_path(entry) in seen_folded:
                    raise TamperedBackupError(
                        "archive entries collide case-insensitively: "
                        f"{_short_repr(name)}")
                seen_folded.add(fold_restore_path(entry))
                directory_entries.append(entry)
                continue
            _check_safe_relpath(name, "archive entry")
            if _is_symlink_entry(info):
                raise UnsafePathError(f"archive entry is a symlink: {_short_repr(name)}")
            if name in seen:
                raise TamperedBackupError(f"duplicate archive entry: {_short_repr(name)}")
            if fold_restore_path(name) in seen_folded:
                raise TamperedBackupError(
                    "archive entries collide case-insensitively: "
                    f"{_short_repr(name)}")
            seen.add(name)
            seen_folded.add(fold_restore_path(name))

        manifest = _load_manifest(zf)

        files = manifest.get("files")
        if not isinstance(files, list):
            raise TamperedBackupError("manifest 'files' is not a list")
        directories = manifest.get("directories", [])
        if not isinstance(directories, list):
            raise TamperedBackupError("manifest 'directories' is not a list")
        # Audit2 Low 19: manifest directories become real inodes on
        # restore, so they count against the entry cap too.
        if len(infos) + len(directories) > max_entries:
            raise TamperedBackupError(
                f"archive entries + manifest directories "
                f"({len(infos) + len(directories)}) over the "
                f"{max_entries} cap")
        if len(set(map(str, directories))) != len(directories):
            raise TamperedBackupError("manifest directories repeat")
        # Audit8 M2: casefold/NFC directory spellings collide on
        # case-insensitive filesystems even when distinct here.
        if len({fold_restore_path(str(d)) for d in directories}) \
                != len(directories):
            raise TamperedBackupError(
                "manifest directories collide case-insensitively")
        for directory in directories:
            _check_safe_relpath(directory, "manifest directory")
        # Audit11 L4 (cont.): every archive directory entry must
        # be listed in the manifest -- either as the manifest
        # directory itself or in its payload form data/<dir>
        # (payload files live under data/<restore_path>). Anything
        # else is unlisted archive content and refuses, exactly
        # like an unlisted file.
        allowed_directories = set(directories) | {
            "data/" + directory for directory in directories}
        for entry in directory_entries:
            if entry not in allowed_directories:
                raise TamperedBackupError(
                    f"archive directory entry not listed in "
                    f"manifest directories: {_short_repr(entry)}")
        skipped = manifest.get("skipped_non_regular", [])
        if not isinstance(skipped, list):
            raise TamperedBackupError(
                "manifest 'skipped_non_regular' is not a list")
        for skipped_path in skipped:
            _check_safe_relpath(skipped_path, "manifest skipped path")
        # Audit9 platform L4/L5 recorded skips are informational
        # (never restored) and may name unsafe paths by
        # definition: validate shape, not safety.
        for _key in ("skipped_excluded_aliases", "skipped_unsafe_paths",
                     "skipped_changed_during_backup"):
            _vals = manifest.get(_key, [])
            if not isinstance(_vals, list) or len(_vals) > max_entries \
                    or any(not isinstance(v, str) or len(v) > 4096
                           for v in _vals):
                raise TamperedBackupError(
                    f"manifest {_short_repr(_key)} is not a bounded list of strings")

        expected: dict[str, dict] = {}
        restore_paths: set[str] = set()
        folded_restore_paths: set[str] = set()
        folded_arcnames: set[str] = set()
        for entry in files:
            if not isinstance(entry, dict):
                raise TamperedBackupError(f"manifest file entry is not an object: {_short_repr(entry)}")
            arcname = _check_safe_relpath(entry.get("path"), "manifest file path")
            restore_rel = _check_safe_relpath(
                entry.get("restore_path"), "manifest restore path"
            )
            if arcname == MANIFEST_NAME:
                raise TamperedBackupError("manifest lists itself as a payload file")
            if arcname in expected:
                raise TamperedBackupError(f"manifest lists {_short_repr(arcname)} twice")
            if restore_rel in restore_paths:
                raise TamperedBackupError(
                    f"manifest restore path used twice: {_short_repr(restore_rel)}"
                )
            # Audit8 M2: File.txt + file.txt (or NFC + NFD) are one
            # file on Windows/macOS -- refuse, never overwrite.
            if fold_restore_path(restore_rel) in folded_restore_paths:
                raise TamperedBackupError(
                    "manifest restore paths collide "
                    f"case-insensitively: {_short_repr(restore_rel)}")
            if fold_restore_path(arcname) in folded_arcnames:
                raise TamperedBackupError(
                    "manifest archive paths collide "
                    f"case-insensitively: {_short_repr(arcname)}")
            folded_restore_paths.add(fold_restore_path(restore_rel))
            folded_arcnames.add(fold_restore_path(arcname))
            if entry.get("kind") not in ("file", "database"):
                raise TamperedBackupError(f"bad kind in manifest for {_short_repr(arcname)}")
            if isinstance(entry.get("size"), bool) \
                    or not isinstance(entry.get("size"), int) \
                    or entry["size"] < 0:
                raise TamperedBackupError(f"bad size in manifest for {_short_repr(arcname)}")
            sha = entry.get("sha256")
            if (
                not isinstance(sha, str)
                or len(sha) != 64
                or any(c not in "0123456789abcdef" for c in sha)
            ):
                raise TamperedBackupError(f"bad sha256 in manifest for {_short_repr(arcname)}")
            expected[arcname] = entry
            restore_paths.add(restore_rel)

        # Audit6 L9: a manifest directory must not collide with a
        # file restore path (equal, or nested under a file) -- that
        # verified OK then died raw mid-restore. A file UNDER a
        # manifest directory is the normal shape.
        # Audit8 M1: trie of folded restore paths, O(total
        # segments) -- the old dirs x files loop was quadratic
        # inside the stated caps (crafted archive CPU DoS), and
        # ancestor-string building would be quadratic on one deep
        # path. A directory collides iff walking its segments
        # reaches a terminal (file) node at or before its end.
        trie: dict = {}
        for restore_rel in restore_paths:
            node = trie
            parts = fold_restore_path(restore_rel).split("/")
            for depth, part in enumerate(parts):
                # Audit25 data-L5: file-vs-directory prefix
                # collision between two file restore paths
                # (data/a and data/a/b.txt) verified OK,
                # then restore died with a raw
                # FileExistsError at target.parent.mkdir.
                # A terminal node met before this path ends
                # is an ancestor file; children already
                # under this path's end are descendant
                # files. Either order refuses typed here,
                # folded like the duplicate check above.
                if node.get(None):
                    raise TamperedBackupError(
                        "manifest restore paths collide "
                        "file-vs-directory: "
                        f"{_short_repr(restore_rel)} is under "
                        "another file restore path")
                node = node.setdefault(part, {})
                if depth == len(parts) - 1 and node:
                    raise TamperedBackupError(
                        "manifest restore paths collide "
                        "file-vs-directory: "
                        f"{_short_repr(restore_rel)} is a "
                        "directory prefix of another file "
                        "restore path")
            node[None] = True
        for directory in directories:
            node = trie
            for part in fold_restore_path(directory).split("/"):
                node = node.get(part)
                if node is None:
                    break
                if node.get(None):
                    raise TamperedBackupError(
                        f"manifest directory {_short_repr(directory)} collides "
                        "with a file restore path")
        # Audit6 L9: bool is an int subclass -- True must not pass
        # as file_count/total_bytes/size/row_counts.
        if isinstance(manifest.get("file_count"), bool) \
                or manifest.get("file_count") != len(files):
            raise TamperedBackupError(
                f"manifest file_count {_short_repr(manifest.get('file_count'))} "
                f"does not match {len(files)} listed files"
            )
        total_bytes = sum(e["size"] for e in files)
        if isinstance(manifest.get("total_bytes"), bool) \
                or manifest.get("total_bytes") != total_bytes:
            raise TamperedBackupError(
                f"manifest total_bytes {_short_repr(manifest.get('total_bytes'))} "
                f"does not match {total_bytes} from listed files"
            )
        if total_bytes > max_total_bytes:
            raise TamperedBackupError(
                f"backup payload {total_bytes} bytes exceeds the "
                f"{max_total_bytes}-byte cap (possible zip bomb)"
            )

        actual = seen - {MANIFEST_NAME}
        if actual != set(expected):
            missing = sorted(set(expected) - actual)
            extra = sorted(actual - set(expected))
            raise TamperedBackupError(
                f"archive contents do not match manifest; "
                f"missing={_short_repr(missing)} unlisted={_short_repr(extra)}"
            )

        database = manifest.get("database")
        if database is not None:
            if not isinstance(database, dict):
                raise TamperedBackupError("manifest 'database' is not an object")
            db_arc = _check_safe_relpath(database.get("arcname"), "database arcname")
            db_restore = _check_safe_relpath(
                database.get("restore_path"), "database restore path")
            if db_arc not in expected:
                raise TamperedBackupError(
                    "manifest database arcname is not among the listed files"
                )
            # Audit5 M7: the database block and the file entry for
            # its arcname must describe the SAME restore target.
            # Otherwise restore writes the snapshot to the entry's
            # restore_path but row-count-checks (and the app then
            # opens) database.restore_path -- a crafted manifest
            # could land the DB at e.g. config-adjacent or runtime
            # paths while claiming gharbase.db, or vice versa.
            db_entry = expected[db_arc]
            if db_entry.get("restore_path") != db_restore:
                raise TamperedBackupError(
                    f"manifest database restore_path {_short_repr(db_restore)} "
                    f"does not match file entry restore_path "
                    f"{_short_repr(db_entry.get('restore_path'))} for {_short_repr(db_arc)}")
            if is_runtime_restore_path(db_restore) or \
                    is_secret_restore_path(db_restore):
                raise TamperedBackupError(
                    f"manifest database restore_path {_short_repr(db_restore)} "
                    "is a runtime/secret path; refusing")
            if db_entry.get("kind") != "database":
                raise TamperedBackupError(
                    f"manifest database entry {_short_repr(db_arc)} has kind "
                    f"{_short_repr(db_entry.get('kind'))}, not 'database'")
            stray = [arc for arc, e in expected.items()
                     if e.get("kind") == "database" and arc != db_arc]
            if stray:
                raise TamperedBackupError(
                    f"manifest lists extra database entries: {_short_repr(stray)}")
            row_counts = database.get("row_counts")
            if not isinstance(row_counts, dict) or not all(
                isinstance(v, int) and not isinstance(v, bool)
                and v >= 0 for v in row_counts.values()
            ):
                raise TamperedBackupError("manifest database row_counts are invalid")
            if isinstance(database.get("total_rows"), bool) \
                    or database.get("total_rows") != sum(
                        row_counts.values()):
                raise TamperedBackupError(
                    "manifest database total_rows does not match row_counts"
                )
        elif any(e.get("kind") == "database" for e in expected.values()):
            raise TamperedBackupError(
                "manifest lists a database entry but has no "
                "'database' block")

        # Audit15 platform M1: only the manifest database entry
        # may restore to the canonical gharbase.db -- the exact
        # file the app opens as its main DB. An auxiliary/plain
        # entry landing there (decoy database block pointing at
        # other.db, or no database block at all) evaded restore
        # revocation, which revokes only database_path: CLI and
        # encrypted restore reported sessions_revoked while the
        # restored gharbase.db kept live sessions/API keys.
        # Refuse here, in verify, so every restore path (CLI,
        # encrypted, app upload -- all verify/restore through
        # this function) refuses before anything is written and
        # no report can claim a revocation that did not happen.
        # Folded comparison: GHARBASE.DB is the same file on
        # case-insensitive filesystems. A database entry itself
        # may restore to gharbase.db (the normal shape) or to a
        # custom name (revocation follows database_path); a
        # nested sub/gharbase.db is not the canonical file.
        database_arc = database.get("arcname") \
            if isinstance(database, dict) else None
        for arcname, entry in expected.items():
            if arcname != database_arc and fold_restore_path(
                    entry["restore_path"]) == "gharbase.db":
                raise TamperedBackupError(
                    f"manifest entry {_short_repr(arcname)} restores to "
                    f"{_short_repr(entry['restore_path'])}, the canonical "
                    "database path, but is not the manifest "
                    "database entry; refusing (restore revocation "
                    "would not reach it)")

        # Audit14 platform M2: auxiliary DB snapshots recorded by
        # create_backup; validate the block like the main database
        # block (same restore target, kind, counts) and integrity-
        # check every DB payload below. Old archives have no
        # block: their *.db/*.sqlite3 payloads still get an
        # integrity check when they carry a SQLite header, so
        # omitting the block cannot smuggle a corrupt/stale DB
        # past verify (runtime/secret entries restore ignores
        # are exempt -- they never land).
        auxiliary = manifest.get("auxiliary_databases", [])
        if not isinstance(auxiliary, list):
            raise TamperedBackupError(
                "manifest 'auxiliary_databases' is not a list")
        # arcname -> (expected row counts or None, label, required)
        db_checks: dict[str, tuple[dict | None, str, bool]] = {}
        if database is not None:
            db_checks[database["arcname"]] = (
                database["row_counts"], "database", True)
        for aux in auxiliary:
            if not isinstance(aux, dict):
                raise TamperedBackupError(
                    "manifest auxiliary database entry is not an "
                    f"object: {_short_repr(aux)}")
            aux_arc = _check_safe_relpath(
                aux.get("arcname"), "auxiliary database arcname")
            aux_restore = _check_safe_relpath(
                aux.get("restore_path"),
                "auxiliary database restore path")
            if aux_arc in db_checks or aux_arc not in expected:
                raise TamperedBackupError(
                    "manifest auxiliary database arcname is not a "
                    f"distinct listed file: {_short_repr(aux_arc)}")
            aux_entry = expected[aux_arc]
            if aux_entry.get("restore_path") != aux_restore \
                    or aux_entry.get("kind") != "file" \
                    or is_runtime_restore_path(aux_restore) \
                    or is_secret_restore_path(aux_restore):
                raise TamperedBackupError(
                    "manifest auxiliary database entry does not "
                    f"match its file entry: {_short_repr(aux_arc)}")
            aux_counts = aux.get("row_counts")
            if not isinstance(aux_counts, dict) or not all(
                    isinstance(v, int) and not isinstance(v, bool)
                    and v >= 0 for v in aux_counts.values()):
                raise TamperedBackupError(
                    "manifest auxiliary database row_counts are "
                    f"invalid: {_short_repr(aux_arc)}")
            if isinstance(aux.get("total_rows"), bool) \
                    or aux.get("total_rows") != sum(
                        aux_counts.values()):
                raise TamperedBackupError(
                    "manifest auxiliary database total_rows does "
                    f"not match row_counts: {_short_repr(aux_arc)}")
            db_checks[aux_arc] = (
                aux_counts, f"auxiliary database {_short_repr(aux_restore)}",
                True)
        # Audit18 platform L1: an UNLISTED payload entry gets the
        # integrity check whenever its bytes carry a SQLite
        # header, whatever its restore name (copy.bin) -- the
        # tee below is lazy (first chunk decides), so plain
        # files are never copied to the verify temp dir.
        sniff_checks: dict[str, str] = {}
        for arcname, entry in expected.items():
            if arcname not in db_checks \
                    and entry.get("kind") == "file" \
                    and not is_runtime_restore_path(
                        entry["restore_path"]) \
                    and not is_secret_restore_path(
                        entry["restore_path"]):
                sniff_checks[arcname] = (
                    f"auxiliary database {_short_repr(entry['restore_path'])}")

        actual_total = 0
        # Audit22 auth M2: expected storage-bytes paths from the
        # metadata DB, collected while it is teed below and
        # cross-checked against the manifest after the loop.
        # Audit23 auth M3: each entry also carries the row's
        # size/sha256 -- presence alone let bytes contradicting
        # their metadata row ship verify-passing.
        metadata_expected: list[tuple] | None = None
        # Audit14 platform M2: DB payloads are teed to a temp file
        # while hashing so verify itself integrity-checks them
        # (main + auxiliary, counts against the manifest) instead
        # of passing an archive whose jobs.db lost its WAL or is
        # corrupt. Temp lives beside the archive (Task 56
        # same-disk rule; system temp only if that is read-only);
        # sizes are capped by the streaming checks as bytes land.
        try:
            verify_tmp = tempfile.mkdtemp(
                prefix=".gharbase-verify-",
                dir=str(zip_path.resolve().parent))
        except OSError:
            # Archive on read-only media: verify must stay
            # usable; fall back to the system temp dir.
            verify_tmp = tempfile.mkdtemp(prefix=".gharbase-verify-")
        try:
            for arcname, entry in expected.items():
                # Audit H4: cap ACTUAL decompressed bytes while
                # streaming; manifest sizes are attacker-controlled.
                digest = hashlib.sha256()
                size = 0
                tee = None
                tee_path = None
                if arcname in db_checks or fold_restore_path(
                        entry["restore_path"]) \
                        == _METADATA_RESTORE_REL:
                    # Audit23 auth M3: the storage metadata entry
                    # is always teed, header or not -- a corrupt
                    # (non-SQLite) metadata.sqlite3 used to skip
                    # the sniff tee and verify clean.
                    tee_path = Path(verify_tmp) / "payload.db"
                    tee = open(tee_path, "wb")
                try:
                    try:
                        with zf.open(arcname, "r") as fh:
                            while True:
                                chunk = fh.read(_CHUNK)
                                if not chunk:
                                    break
                                if tee is None and arcname in sniff_checks \
                                        and chunk.startswith(
                                            _SQLITE_HEADER):
                                    tee_path = Path(verify_tmp) \
                                        / "payload.db"
                                    tee = open(tee_path, "wb")
                                size += len(chunk)
                                actual_total += len(chunk)
                                if size > entry["size"]:
                                    raise TamperedBackupError(
                                        f"{_short_repr(arcname)} decompresses past "
                                        f"its claimed {entry['size']} "
                                        "bytes (zip bomb / tampered)")
                                if actual_total > max_total_bytes:
                                    raise TamperedBackupError(
                                        "actual decompressed bytes "
                                        f"exceed the {max_total_bytes}"
                                        "-byte cap (zip bomb)")
                                digest.update(chunk)
                                if tee is not None:
                                    tee.write(chunk)
                    except TamperedBackupError:
                        raise
                    except _ZIP_READ_ERRORS as exc:
                        # Audit5 L9: Bad CRC-32 etc. land here, at EOF.
                        raise TamperedBackupError(
                            f"{_short_repr(arcname)} cannot be read from archive "
                            f"(corrupt/tampered): {exc}") from exc
                finally:
                    if tee is not None:
                        tee.close()
                sha256 = digest.hexdigest()
                if size != entry["size"] or sha256 != entry["sha256"]:
                    raise TamperedBackupError(
                        f"hash/size mismatch for {_short_repr(arcname)}: manifest "
                        f"says size={entry['size']} "
                        f"sha256={entry['sha256']}, archive has "
                        f"size={size} sha256={sha256}")
                if tee_path is not None:
                    if arcname in db_checks:
                        counts, label, required = db_checks[arcname]
                        if required or _looks_like_sqlite(tee_path):
                            _check_restored_database(
                                tee_path, counts, label=label)
                    else:
                        _check_restored_database(
                            tee_path, None,
                            label=sniff_checks[arcname])
                    if fold_restore_path(entry["restore_path"]) \
                            == _METADATA_RESTORE_REL:
                        rows = _metadata_file_rows(tee_path)
                        if rows is None:
                            # Audit23 auth M3: an entry restoring
                            # to the canonical metadata path must
                            # be a readable SQLite DB with a files
                            # table; anything else is corruption
                            # discovered here, not at swap time.
                            raise TamperedBackupError(
                                "storage metadata entry is not a "
                                "readable SQLite database with a "
                                "files table; refusing")
                        metadata_expected = []
                        for row in rows:
                            expected_rel = \
                                _storage_expected_rel(
                                    row.get("id"),
                                    row.get("extension"))
                            if expected_rel is None:
                                raise TamperedBackupError(
                                    "storage metadata row "
                                    "cannot name its file "
                                    f"bytes: {_short_repr(row.get('id'))}; "
                                    "archive is inconsistent, "
                                    "refusing")
                            metadata_expected.append(
                                (expected_rel, row.get("size"),
                                 row.get("sha256")))
                    tee_path.unlink(missing_ok=True)
        finally:
            shutil.rmtree(verify_tmp, ignore_errors=True)
        # Audit22 auth M2: a metadata row whose bytes are absent
        # from the archive must fail verify here, not be
        # discovered at restore time. (Bytes with no row are
        # orphan payload; create excludes them, verify tolerates
        # them in old archives.)
        # Audit23 auth M3: presence is not enough -- where the
        # row's size/sha256 are well-formed they must agree with
        # the manifest entry for those bytes (whose own size/
        # sha256 were just verified against the actual archive
        # bytes above), or the archive ships wrong bytes under
        # the owner's file. Malformed/absent row values (NULL,
        # text, negative: poisoned-row shapes) carry nothing to
        # contradict and keep the presence-only check.
        if metadata_expected is not None:
            entry_by_restore = {
                fold_restore_path(e["restore_path"]): e
                for e in expected.values()}
            missing_bytes = sorted(
                rel for rel, _size, _sha in metadata_expected
                if fold_restore_path(rel) not in entry_by_restore)
            if missing_bytes:
                raise TamperedBackupError(
                    "storage metadata references file bytes "
                    "absent from the archive: "
                    f"{_short_repr(missing_bytes)}; refusing")
            for rel, row_size, row_sha in metadata_expected:
                entry = entry_by_restore[fold_restore_path(rel)]
                if isinstance(row_size, int) \
                        and not isinstance(row_size, bool) \
                        and row_size >= 0 \
                        and row_size != entry["size"]:
                    raise TamperedBackupError(
                        "storage metadata row size contradicts "
                        f"the archived bytes for {_short_repr(rel)}: "
                        f"row says {row_size}, archive has "
                        f"{entry['size']}; refusing")
                if isinstance(row_sha, str) \
                        and len(row_sha) == 64 \
                        and all(c in "0123456789abcdefABCDEF"
                                for c in row_sha) \
                        and row_sha.lower() != entry["sha256"]:
                    raise TamperedBackupError(
                        "storage metadata row sha256 contradicts "
                        f"the archived bytes for {_short_repr(rel)}; "
                        "refusing")

    return manifest


# --------------------------------------------------------------------------
# Restore
# --------------------------------------------------------------------------

def restore_backup(
    zip_path: str | os.PathLike,
    dest_dir: str | os.PathLike,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict:
    """Restore a verified backup into a fresh directory.

    ``dest_dir`` must not exist, or must be an empty directory; restore
    never overwrites existing data. The archive is fully verified
    (hashes, zip-slip, counts) before anything is written, extracted
    into a staging directory with hashes re-checked as bytes land, and
    the database must open, pass integrity_check, and match the
    manifest row counts before the staging directory is moved into
    place. On any failure the staging directory is removed and
    ``dest_dir`` is left as it was.

    Entries that are process state (rate.db, *.lock, DB sidecars --
    only possible in old/hand-made archives, new backups exclude
    them) are hash-verified by verify_backup, then ignored: never
    written into the restored tree (Task 68).

    Returns a report dict: destination, files_restored, total_bytes
    (bytes actually restored), ignored_files, database restore path
    (or None), and verified row_counts.
    """
    _validate_backup_caps(max_entries, max_total_bytes)
    zip_path = Path(zip_path)
    dest_dir = Path(dest_dir)
    # Audit6 L10: a symlinked dest died with raw NotADirectoryError
    # at rmdir() after full verification. Refuse it up front.
    if dest_dir.is_symlink():
        raise BackupError(
            f"restore destination is a symlink, refusing: {dest_dir}")
    if dest_dir.exists():
        if not dest_dir.is_dir():
            raise BackupError(f"restore destination is not a directory: {dest_dir}")
        if any(dest_dir.iterdir()):
            raise BackupError(
                f"restore destination is not empty, refusing to overwrite: {dest_dir}"
            )

    manifest = verify_backup(
        zip_path, max_entries=max_entries, max_total_bytes=max_total_bytes
    )

    dest_parent = dest_dir.resolve().parent
    try:
        dest_parent.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix=dest_dir.name + ".restore-",
                             dir=str(dest_parent))
        )
    except OSError as exc:
        # Audit25 data-L5: filesystem failures restore typed
        # (BackupError), never raw OSError; the staging path
        # stays out of the message.
        raise BackupError(
            "restore staging could not be created: "
            f"{exc.strerror or type(exc).__name__}") from exc
    try:
        os.chmod(staging, 0o700)  # audit M9: restored tree stays private
        for directory in manifest.get("directories", []):
            if is_runtime_restore_path(directory) or \
                    is_secret_restore_path(directory):
                continue
            target_dir = staging / directory
            target_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(target_dir, 0o700)

        actual_total = 0
        ignored_files: list[str] = []
        restored_bytes = 0
        database = manifest.get("database") or {}
        # Audit19 platform M2: re-bound before this second
        # ZipFile too -- the file could have been swapped for
        # a many-entry archive since verify_backup ran, and
        # the constructor would materialise every entry.
        with _bounded_zip(zip_path, max_entries) as zf:
            for entry in manifest["files"]:
                # Task 68: old archives may carry rate.db / *.lock /
                # sidecars. Verified above; never written. The
                # manifest database entry is exempt -- if someone
                # backed up a DB under such a name, it IS the data.
                if is_runtime_restore_path(entry["restore_path"]) or \
                        is_secret_restore_path(entry["restore_path"]):
                    ignored_files.append(entry["restore_path"])
                    continue
                target = staging / entry["restore_path"]
                # Defence in depth: resolved target must stay in staging.
                if not target.resolve().is_relative_to(staging.resolve()):
                    raise UnsafePathError(
                        f"restore path escapes destination: {_short_repr(entry['restore_path'])}"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                # Audit M9: intermediate dirs not listed in the
                # manifest must not keep umask modes either.
                parent = target.parent
                while parent != staging and staging in parent.parents:
                    os.chmod(parent, 0o700)
                    parent = parent.parent
                digest = hashlib.sha256()
                size = 0
                # 0600 from birth (M9); abort the moment ACTUAL bytes pass
                # the claimed size or the total cap (H4) -- never write a
                # zip bomb to disk and only then notice.
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600)
                with zf.open(entry["path"], "r") as src, \
                        os.fdopen(fd, "wb") as out:
                    while True:
                        chunk = src.read(_CHUNK)
                        if not chunk:
                            break
                        size += len(chunk)
                        actual_total += len(chunk)
                        if size > entry["size"] or \
                                actual_total > max_total_bytes:
                            raise TamperedBackupError(
                                f"{_short_repr(entry['path'])} decompresses past its "
                                f"claimed size / the total cap (zip bomb); "
                                f"restore aborted, staging removed")
                        digest.update(chunk)
                        out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())  # Task 56: power-cut safe
                if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
                    raise TamperedBackupError(
                        f"hash/size mismatch while restoring {_short_repr(entry['path'])}"
                    )
                restored_bytes += size

        row_counts: dict[str, int] = {}
        database = manifest.get("database")
        if database is not None:
            row_counts = _check_restored_database(
                staging / database["restore_path"], database["row_counts"]
            )
        # Audit14 platform M2: auxiliary DBs get the same
        # staging integrity/row-count gate as the main DB before
        # the tree moves into place (verify already checked the
        # archive bytes; this proves what actually landed).
        auxiliary_restored: list[str] = []
        for aux in manifest.get("auxiliary_databases", []):
            _check_restored_database(
                staging / aux["restore_path"], aux["row_counts"],
                label=f"auxiliary database {_short_repr(aux['restore_path'])}")
            auxiliary_restored.append(aux["restore_path"])
        # Audit20 platform L3: canonical aux DBs that landed in
        # staging get definition validation on the landed
        # bytes (triggers on live tables refuse), and jobs.db
        # execution state is neutralised before swap.
        canonical_aux_sanitized = {
            "jobs_dead_lettered": 0, "system_schedules_reset": 0}
        for entry in manifest["files"]:
            canonical = _canonical_aux_name(entry["restore_path"])
            if canonical is None or entry["restore_path"] \
                    in ignored_files:
                continue
            landed = staging / entry["restore_path"]
            _check_canonical_aux_triggers(
                landed, canonical,
                label=f"auxiliary database "
                      f"{_short_repr(entry['restore_path'])}")
            if canonical == "jobs.db":
                canonical_aux_sanitized = \
                    _sanitize_restored_jobs_db(landed)

        # Audit19 platform L4: re-check at swap time -- a
        # destination filled during verify/extract made rmdir()
        # raise raw OSError (contents untouched, error type
        # escaped the typed contract). Refuse typed, leaving
        # whatever appeared exactly as found.
        if dest_dir.is_symlink() or (dest_dir.exists()
                                     and not dest_dir.is_dir()):
            raise BackupError(
                "restore destination changed during restore "
                f"(no longer an empty directory): {dest_dir}")
        if dest_dir.exists():
            try:
                if any(dest_dir.iterdir()):
                    raise BackupError(
                        "restore destination is not empty, "
                        "refusing to overwrite: "
                        f"{dest_dir}")
                dest_dir.rmdir()
            except BackupError:
                raise
            except OSError as exc:
                raise BackupError(
                    "restore destination could not be cleared "
                    f"for the swap: {dest_dir} ({exc})") from exc
        try:
            os.replace(staging, dest_dir)
        except OSError as exc:
            raise BackupError(
                "restore could not be moved into place: "
                f"{dest_dir} ({exc})") from exc
    except BackupError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    except OSError as exc:
        # Audit25 data-L5: a filesystem failure mid-restore
        # (mkdir/chmod/open/write/fsync) is a typed
        # BackupError, not a raw OSError 500, and the
        # staging path is not leaked in the message.
        shutil.rmtree(staging, ignore_errors=True)
        raise BackupError(
            "restore failed while writing restored files: "
            f"{exc.strerror or type(exc).__name__}") from exc
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    return {
        "destination": str(dest_dir),
        "files_restored": manifest["file_count"] - len(ignored_files),
        "total_bytes": restored_bytes,
        "ignored_files": sorted(ignored_files),
        "database_path": (
            str(dest_dir / database["restore_path"]) if database else None
        ),
        "row_counts": row_counts,
        "auxiliary_databases": sorted(auxiliary_restored),
        # Audit20 L3: execution state neutralised in a restored
        # canonical jobs.db (zeros when none landed).
        "canonical_aux_sanitized": canonical_aux_sanitized,
        "created_at": manifest.get("created_at"),
        "version": manifest.get("version"),
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def revoke_restored_credentials_detailed(db_file) -> dict:
    """Kill restored sessions/keys/MFA state, schema-variant safe.

    Audit7 M1: the old inline CLI code deleted from api_key_rate_events
    unconditionally and assumed mfa_totp columns, so a legacy/hand-made
    backup crashed AFTER the swap and the uncommitted revocations
    rolled back -- restored sessions and API keys stayed live. Every
    table/column is checked first and each table commits separately,
    so one variant table can never resurrect the others. A mfa_totp
    table without the expected columns is emptied (enrolment dies;
    safer than a replayable counter).

    Audit10 platform M1: this is now the ONE revocation path for
    every restore (CLI, app upload/by-name, encrypted) -- the app
    path used to DELETE FROM sessions/setup_tokens unconditionally,
    so a schema-variant DB raised a raw OperationalError and left
    the staged tree behind with unrevoked API keys. API keys are
    revoked first (defence in depth if destination cleanup ever
    fails), and any sqlite failure (e.g. a RAISE(ABORT) trigger in
    a crafted DB) is wrapped as BackupError so callers refuse
    cleanly and remove the destination. Returns a counts dict.

    Audit14 platform M1: credential-named views and triggers
    on/writing credential tables refuse typed before anything is
    deleted (they evaded the table-only lookup / resurrected rows
    mid-DELETE), and zero live rows are verified after the
    DELETE/UPDATE pass, failing typed if any remain.
    """
    counts = {"api_keys_revoked": 0, "mfa_recovery_codes_revoked": 0,
              "mfa_enrolments_restored": 0}
    try:
        conn = sqlite3.connect(str(db_file))
    except sqlite3.Error as exc:
        raise BackupError(
            f"restored database cannot be opened for credential "
            f"revocation: {exc}") from exc
    try:
        # Audit14 platform M1: refuse credential views/triggers
        # before the first DELETE/UPDATE (see helper).
        _refuse_credential_views_triggers(conn)
        # Audit13 platform M1: table (and column) names match
        # case-insensitively, exactly as SQLite resolves them --
        # Api_Keys / Sessions / Mfa_Totp must not slip past.
        tables = _actual_table_names(conn)

        def actual_cols(actual: str) -> set[str]:
            return {r[1].lower() for r in conn.execute(
                f"PRAGMA table_info({_quoted_ident(actual)})")}

        api_keys = tables.get("api_keys")
        if api_keys is not None:
            if "revoked_at" in actual_cols(api_keys):
                counts["api_keys_revoked"] = conn.execute(
                    f"UPDATE {_quoted_ident(api_keys)}"
                    " SET revoked_at = ? WHERE revoked_at IS NULL",
                    (time.time(),)).rowcount
            else:
                counts["api_keys_revoked"] = conn.execute(
                    f"DELETE FROM {_quoted_ident(api_keys)}").rowcount
            conn.commit()
        rate_events = tables.get("api_key_rate_events")
        if rate_events is not None:
            conn.execute(
                f"DELETE FROM {_quoted_ident(rate_events)}")
            conn.commit()
        for table in ("sessions", "setup_tokens", "mfa_challenges",
                      # Audit3 M3: recovery codes never survive.
                      "mfa_recovery_codes",
                      # OTP rows normally live in email.db (excluded
                      # from backups); a hand-made main DB carrying
                      # them must not resurrect a used OTP either
                      # (encrypted path already cleared these).
                      "otp_codes", "otp_issues"):
            actual = tables.get(table)
            if actual is not None:
                cur = conn.execute(
                    f"DELETE FROM {_quoted_ident(actual)}")
                if table == "mfa_recovery_codes":
                    counts["mfa_recovery_codes_revoked"] = cur.rowcount
                conn.commit()
        mfa_totp = tables.get("mfa_totp")
        if mfa_totp is not None:
            quoted = _quoted_ident(mfa_totp)
            if {"status", "last_counter"} <= actual_cols(mfa_totp):
                counts["mfa_enrolments_restored"] = conn.execute(
                    f"SELECT COUNT(*) FROM {quoted}"
                    " WHERE status = 'active'").fetchone()[0]
                # NULL status is not 'active' either (NULL != x
                # is NULL, so the bare != kept such rows live).
                conn.execute(
                    f"DELETE FROM {quoted} WHERE status IS NULL"
                    " OR status != 'active'")
                conn.execute(
                    f"UPDATE {quoted} SET last_counter ="
                    " MAX(last_counter, ?) WHERE status = 'active'",
                    (int(time.time()) // 30,))
            else:
                conn.execute(f"DELETE FROM {quoted}")
            conn.commit()
        # Audit14 platform M1: prove zero live credential rows
        # remain (unrevoked keys, pending enrolments, any table
        # meant to be empty) -- fail typed if a resurrection path
        # the schema check missed put rows back.
        tables = _actual_table_names(conn)
        for table in sorted(_CREDENTIAL_TABLE_NAMES):
            actual = tables.get(table)
            if actual is None:
                continue
            if table == "api_keys" \
                    and "revoked_at" in actual_cols(actual):
                _assert_no_live_rows(
                    conn, actual, " WHERE revoked_at IS NULL")
            elif table == "mfa_totp" and {"status", "last_counter"} \
                    <= actual_cols(actual):
                _assert_no_live_rows(
                    conn, actual,
                    " WHERE status IS NULL OR status != 'active'")
            else:
                _assert_no_live_rows(conn, actual)
    except sqlite3.Error as exc:
        raise BackupError(
            f"credential revocation on the restored database "
            f"failed, restore refused: {exc}") from exc
    finally:
        conn.close()
    return counts


def _revoke_restored_credentials(db_file) -> int:
    """Keys-revoked count wrapper (CLI report shape)."""
    return revoke_restored_credentials_detailed(
        db_file)["api_keys_revoked"]


def clear_restored_destination(dest_dir, existed_before: bool) -> None:
    """Remove a failed restore's destination tree (Audit10 M1).

    ``restore_backup`` only accepts a fresh/empty destination, so
    everything under it came from the archive: if revocation (or
    anything after extraction) fails, none of it -- above all
    unrevoked credential material -- may be left sitting in
    staging/destination. A destination that existed (empty)
    before is emptied and kept; a new one is removed whole.
    Symlinks are unlinked, never followed.
    """
    dest = Path(dest_dir)
    if dest.is_symlink() or not dest.exists():
        if dest.is_symlink():
            dest.unlink()
        return
    if not existed_before:
        shutil.rmtree(dest, ignore_errors=True)
        return
    for entry in dest.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            entry.unlink(missing_ok=True)
        else:
            shutil.rmtree(entry, ignore_errors=True)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="backup",
        description=(
            "GharBase backup/export/restore. Plain backups are NOT "
            "encrypted -- whoever has the file has the data. "
            "--encrypted makes a password-encrypted .gbenc where "
            "libsodium exists (Task 61/66); a lost password means a "
            "lost backup."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="export data dir + DB into a ZIP")
    p_create.add_argument("--data", required=True, help="data directory")
    p_create.add_argument("--db", default=None, help="SQLite database file")
    p_create.add_argument("--out", required=True, help="output .zip path")
    p_create.add_argument(
        "--encrypted", action="store_true",
        help="password-encrypted .gbenc banao (password prompt se; "
             "kam se kam 12 akshar; kho gaya to backup gaya)")
    p_create.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="fnmatch pattern (relative to --data) to leave out; repeatable",
    )

    p_verify = sub.add_parser("verify", help="verify a backup against its manifest")
    p_verify.add_argument("zip")

    p_restore = sub.add_parser("restore", help="restore into a fresh directory")
    p_restore.add_argument("zip")
    p_restore.add_argument("--dest", required=True, help="fresh destination directory")

    args = parser.parse_args(argv)
    # Task 66: encrypted helpers imported lazily (encrypted_backup
    # imports this module; no cycle at import time).
    from .encrypted_backup import (MAGIC as _ENC_MAGIC,
                                   create_encrypted_backup,
                                   decrypt_backup_file)
    import getpass as _getpass

    def _plain_path(path, dest_dir=None):
        """(path_to_plain_zip, temp_or_None); decrypts .gbenc via prompt.

        Audit10 platform L6: the decrypted plaintext temp lives
        beside the destination (restore) or beside the encrypted
        file (verify), never in system temp."""
        with open(path, "rb") as fh:
            if fh.read(len(_ENC_MAGIC)) != _ENC_MAGIC:
                return path, None
        print("Ye encrypted backup hai.", file=sys.stderr)
        password = _getpass.getpass("Backup password: ")
        if dest_dir is not None:
            tmp_dir = Path(dest_dir).parent
            tmp_dir.mkdir(parents=True, exist_ok=True)
        else:
            tmp_dir = Path(path).parent
        fd, tmp = tempfile.mkstemp(prefix=".gharbase-decrypted-",
                                   suffix=".zip", dir=str(tmp_dir))
        os.close(fd)
        try:
            decrypt_backup_file(path, tmp, password)
        except BaseException:
            os.unlink(tmp)
            raise
        return tmp, tmp

    try:
        if args.command == "create" and args.encrypted:
            print("Dhyan do: password kho gaya to backup hamesha ke "
                  "liye gaya — koi recovery nahi hai.", file=sys.stderr)
            password = _getpass.getpass(
                "Backup password (kam se kam 12 akshar): ")
            if password != _getpass.getpass("Password dobara likho: "):
                print("error: dono password alag hain; kuch nahi "
                      "banaya gaya.", file=sys.stderr)
                return 1
            info = create_encrypted_backup(
                args.data, args.db, args.out, password,
                exclude=tuple(args.exclude))
            print(json.dumps({"encrypted": True, "output": args.out,
                              "file_count": info["manifest_file_count"],
                              "total_bytes": info["manifest_total_bytes"],
                              # Audit23 auth L2: skipped surfacing
                              "skipped_changed_count": len(info.get(
                                  "skipped_changed_during_backup", [])),
                              "skipped_changed_during_backup": info.get(
                                  "skipped_changed_during_backup", [])[:20],
                              "skipped_non_regular_count": len(info.get(
                                  "skipped_non_regular", [])),
                              "skipped_non_regular": info.get(
                                  "skipped_non_regular", [])[:20]},
                             indent=2, ensure_ascii=False))
        elif args.command == "create":
            manifest = create_backup(
                args.data, args.db, args.out, exclude=tuple(args.exclude)
            )
            print(
                "WARNING: backup is NOT encrypted. "
                "Ye file jiske paas gayi, uske paas pura data gaya.",
                file=sys.stderr,
            )
            print(json.dumps(manifest, indent=2, ensure_ascii=False))
        elif args.command == "verify":
            plain, tmp = _plain_path(args.zip)
            try:
                manifest = verify_backup(plain)
            finally:
                if tmp:
                    os.unlink(tmp)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "file_count": manifest["file_count"],
                        "total_bytes": manifest["total_bytes"],
                        "created_at": manifest.get("created_at"),
                        "database": manifest.get("database"),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        elif args.command == "restore":
            dest_existed = Path(args.dest).exists()
            plain, tmp = _plain_path(args.zip, dest_dir=args.dest)
            try:
                report = restore_backup(plain, args.dest)
            finally:
                if tmp:
                    os.unlink(tmp)
            # Audit2 M17: a restored install must not resurrect old
            # logins or revoked API keys, on this CLI path too.
            # Audit10 M1: if revocation fails, the destination tree
            # (with any unrevoked credential material) is removed,
            # never left behind.
            db_file = Path(report["database_path"]) if report.get("database_path") else None
            keys_revoked = 0
            try:
                if db_file is not None and db_file.is_file():
                    keys_revoked = _revoke_restored_credentials(db_file)
            except BaseException:
                clear_restored_destination(args.dest, dest_existed)
                raise
            report["sessions_revoked"] = bool(db_file is not None and db_file.is_file())
            report["api_keys_revoked"] = keys_revoked
            print(json.dumps(report, indent=2, ensure_ascii=False))
            print("Purane session aur saari API keys band kar di gayi "
                  f"hain ({keys_revoked} keys); nayi keys banani hongi. "
                  "Saare MFA recovery codes bhi band ho gaye hain; "
                  "authenticator se login karke naye banao. "
                  "/ Old sessions, API keys and MFA recovery codes "
                  "were revoked.",
                  file=sys.stderr)
    except BackupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
