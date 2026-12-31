"""Audit29 platform Medium M1 (Task 611, Wave 102 slice).

Next leak shapes across audit redaction, scanner, board
and jobs: nostr nsec / *_macaroon / channel_backup, health
names (rh_factor, cd4_count, viral_load, hba1c, genotype),
Indian-ID next set (apaar/samagra/parivar), whistleblower/
witness/victim, keytab, snmp_community, xprv/bip39,
epic/ration/cibil/uan, gps/fingerprint/advertising ids,
family mobiles; word + CSV/semicolon/pipe separators and
unicode colon-like separators; /login/-class URL paths;
query/header/CLI next sets; command forms (htpasswd,
openssl passwd, rabbitmqctl, echo-pipe secret/sudo,
ansible-vault, herestring, az keyvault, bw, redis-cli -a,
uppercase PASS/LOGIN, smbclient, net use, runas); distinct
provider prefixes; next i18n password names in space,
underscore and joined spellings. Live jobs and the
scheduler stored these verbatim; enqueue/schedule now
refuse and results are screened. Legit prose stays
visible, redaction stays idempotent.

Deliberate exclusions: denomination (currency, public/
prose), npub (public nostr key), bare person labels
without _id, generic provider prefixes (cu_/sdk-/secret-/
live_/KEY/fn/K2/account-/luma-), lowercase pass/login
command prose, survey/plot/isin public ids.

Fake placeholder values only, split-concatenated so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase.audit_log import redact  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    PersistentJobQueue, _is_credential_payload_key,
    _scrub_result_string)
from gharbase.scheduler import PersistentScheduler  # noqa: E402
import scanner as scanner_mod  # noqa: E402

S = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"

NAMES = [
    "nostr_nsec", "nsec", "admin_macaroon", "macaroon",
    "lightning_macaroon", "channel_backup",
    "static_channel_backup", "xprv", "bip39_phrase",
    "rh_factor", "cd4_count", "viral_load", "hba1c",
    "fasting_glucose", "icd10_code", "medication_list",
    "allergy_list", "counselling_notes",
    "disability_percentage", "genotype", "ancestry_result",
    "chromosome_result", "ecg_report", "mri_report",
    "biopsy_result", "covid_test_result", "dengue_antigen",
    "apaar_id", "abc_id", "samagra_id", "parivar_id",
    "family_id_number", "bhamashah_id", "ladli_behna_id",
    "epic_number", "ration_card_number", "bpl_card_number",
    "mnrega_job_card", "ews_certificate", "widow_pension",
    "chassis_number", "engine_number", "vin_number",
    "fastag_id", "etc_tag", "imsi", "msisdn", "upi_id",
    "vpa_id", "netbanking_id", "crn_number", "urn_number",
    "cibil_score", "pf_uan", "uan", "esic_number",
    "ppf_account", "ssy_account", "visa_number",
    "drug_licence", "trade_licence", "sexual_history",
    "contraceptive_use", "menstrual_history",
    "dating_profile", "affair_history", "virginity_status",
    "tribe_name", "clan_name", "sect_name",
    "political_donation", "protest_record",
    "whistleblower_id", "witness_protection",
    "informant_id", "victim_id", "survivor_id",
    "chargesheet_number", "prisoner_id", "undertrial_id",
    "home_gps", "live_location", "current_gps",
    "device_location", "cell_tower_id", "lac_cid",
    "advertising_id", "idfa", "gaid", "android_id",
    "device_fingerprint", "browser_fingerprint",
    "canvas_fingerprint", "motherboard_serial",
    "bios_serial", "disk_serial", "webhook_signing",
    "jwt_signing", "hmac_key", "backup_codes",
    "scratch_code", "emergency_code", "passkey",
    "saml_assertion", "ntlm_hash", "lm_hash",
    "kerberos_ticket", "keytab", "snmp_community",
    "community_string", "father_mobile", "mother_mobile",
    "wife_mobile", "emergency_contact_number",
    "nominee_mobile", "doctor_mobile", "blood_group",
    "recovery_key", "backup_code", "bitlocker_key",
]


def board_blocks(text):
    try:
        board_mod._scan_entry_text({"brief": text}, "x", "y")
        return False
    except Exception:
        return True


def assert_all_surfaces(case, text, marker=S):
    case.assertNotIn(marker, str(redact(text)), text[:40])
    case.assertTrue(
        scanner_mod.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False), text[:40])
    case.assertTrue(board_blocks(text), text[:40])
    case.assertNotIn(marker, _scrub_result_string(text),
                     text[:40])


class Audit29M1NamesTest(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name))
                assert_all_surfaces(self, name + "=" + S)
                assert_all_surfaces(
                    self, name + "_value=" + S)

    def test_benign_names_visible(self):
        for name in ("denomination", "npub", "victim",
                     "informant", "prisoner",
                     "survey_number", "plot_number",
                     "isin_number", "author", "monkey",
                     "key_id", "password_enabled",
                     "token_count"):
            with self.subTest(name=name):
                self.assertIn(S, str(redact({name: S})))
                self.assertFalse(
                    _is_credential_payload_key(name))


class Audit29M1ShapesTest(unittest.TestCase):
    def test_word_csv_unicode_separators(self):
        for sep in (" -is- ", " (value) ", " i.e. ",
                    " viz. ", " namely ", " being ",
                    " has been set to ", " is currently ",
                    " currently ", " equals to ",
                    " equates to ", " matches ",
                    " reads as ", " shown as ",
                    " appears as ", " listed below ",
                    " belongs to ", " belonging to ",
                    " for admin is ", " of admin is ",
                    ",", ";", ", ", "; ", "|",
                    " \u02d0 ", " \u205b ", " \u205e ",
                    " \u2e2c ", " \u2e7f "):
            with self.subTest(sep=repr(sep)):
                assert_all_surfaces(self, PW + sep + S)
        for text in ("| " + PW + " | " + S + " |",
                     "|" + PW + "|" + S + "|",
                     '"' + PW + '","' + S + '"',
                     "'" + PW + "','" + S + "'"):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)

    def test_paths_query_header_cli(self):
        for path in ("login", "signin", "signup",
                     "activate", "confirm", "recover",
                     "unlock", "access", "download",
                     "share", "callback", "webhook",
                     "oauth", "sso", "saml", "mfa", "2fa",
                     "totp", "backup-code", "recovery-key",
                     "passkey", "macaroon", "nsec",
                     "upi-pin"):
            with self.subTest(path=path):
                assert_all_surfaces(
                    self, "https://example.invalid/"
                    + path + "/" + S)
        for name in ("macaroon", "nsec", "backup_code",
                     "imsi"):
            with self.subTest(name=name):
                assert_all_surfaces(
                    self, "https://example.invalid/cb?"
                    + name + "=" + S)
        for header in ("X-Macaroon", "X-Nsec",
                       "X-Backup-Code", "X-Uan"):
            with self.subTest(header=header):
                assert_all_surfaces(self, header + ": " + S)
        for flag in ("recovery-key", "backup-code",
                     "passkey", "macaroon", "nsec",
                     "bitlocker-key", "blood-group",
                     "cibil-score", "uan", "epic",
                     "chassis", "imsi"):
            with self.subTest(flag=flag):
                for form in (" ", "=", ":"):
                    assert_all_surfaces(
                        self, "tool --" + flag + form + S)

    def test_commands(self):
        cases = [
            "htpasswd -b .htpasswd admin " + S,
            "openssl passwd -apr1 " + S,
            "rabbitmqctl add_user admin " + S,
            "echo " + S + " | docker secret create x -",
            "ansible-vault encrypt_string '" + S + "'",
            "gcloud secrets create x --data-file=- <<< " + S,
            "az keyvault secret set --vault-name x "
            "--name " + PW + " --value " + S,
            "pass insert -e db/" + PW + " <<< " + S,
            "bw create item " + S,
            "redis-cli -a " + S + " ping",
            "PASS " + S,
            "a LOGIN admin " + S,
            "smbclient //example.invalid/share -U admin%"
            + S,
            "net use Z: \\\\example.invalid\\share " + S
            + " /user:admin",
            "runas /user:admin " + S,
            "echo " + S + " | sudo -S id",
        ]
        for text in cases:
            with self.subTest(text=text[:40]):
                assert_all_surfaces(self, text)

    def test_provider_prefixes(self):
        tokens = [
            "pat" + S + S, "ATTA" + S + S, "ATBB" + S + S,
            "glsoat-" + S + S, "glrt-" + S + S,
            "gldt-" + S + S, "NRJS-" + S + S,
            "xaat-" + S + S, "sec-c-" + S + S,
            "sq0atp-" + S + S, "sq0csp-" + S + S,
            "E21AA" + S + S,
            "access_token$production$" + S + S,
            "AQEx" + S + S, "APP_USR-" + S + S,
            "rpa_" + S + S, "SCWSECRET-" + S + S,
            "CG-" + S + S,
        ]
        for token in tokens:
            with self.subTest(token=token[:12]):
                assert_all_surfaces(self, token, marker=token)

    def test_i18n_names(self):
        for name in ("कूट शब्द", "संकेत शब्द", "रहस्य शब्द",
                     "ಗುಪ್ತಪದ", "രഹസ്യവാക്ക്", "ଗୋପନ ଶବ୍ଦ",
                     "రహస్యపదం", "lihim na salita",
                     "kalmar sirri", "ọrọ igbaniwọle",
                     "okwu nzuzo", "የይለፍ ቃል", "erayga sirta",
                     "igama lokungena", "tenimiafina",
                     "facal-faire", "fjalëkalim", "hasło",
                     "пароль", "mot de passe", "contraseña",
                     "senha", "şifre", "كلمة المرور",
                     "сырсөз", "калимаи махфӣ", "پټ نوم",
                     "ڳجهو لفظ", "şîfre", "серсүз",
                     "кистэлэҥ тыл", "нюуса үгэ",
                     "مەخپىي نومۇر", "kata kunci",
                     "frasa laluan", "salitang lihim",
                     "izwi eliyimfihlo", "phasewete"):
            with self.subTest(name=name):
                assert_all_surfaces(self, name + "=" + S)
                assert_all_surfaces(self, name + " " + S)
                assert_all_surfaces(
                    self, name.replace(" ", "_") + "=" + S)
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name))

    def test_prose_and_idempotent(self):
        for text in (PW + " is required",
                     PW + " matches the policy",
                     PW + ", session and MFA",
                     "token shows expired",
                     "secret key rotation policy",
                     "var token = state.csrf;",
                     PW + " !== again",
                     "blood_type=O+",
                     "denomination=500",
                     "pass the exam123",
                     "login admin panel123",
                     "no PASS entries.task_id479testsAudit19",
                     PW + ", compute123(x)",
                     "'conductor_licence', 'imei2_number',",
                     '"enc-backup-' + PW + '", '
                     '"enc-backup-' + PW + '2",',
                     "channel_backup, rh_factor/cd4_count",
                     "survey_number=" + S):
            with self.subTest(text=text):
                self.assertFalse(board_blocks(text))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False))
        once = redact(PW + " namely " + S)
        self.assertEqual(once, redact(once))
        scrubbed = _scrub_result_string(PW + "," + S)
        self.assertEqual(
            scrubbed, _scrub_result_string(scrubbed))

    def test_live_jobs_and_scheduler_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(str(Path(td) / "jobs.db"))
            queue.register(
                "demo",
                lambda payload: {
                    "nostr_nsec": S, "admin_macaroon": S,
                    "blood_group": S, "cibil_score": S,
                    "note": PW + " namely " + S,
                    "csv": PW + "," + S,
                    "url": "https://example.invalid/login/"
                    + S,
                    "i18n": "kata kunci=" + S,
                    "ok": "hello"})
            for payload in (
                    {"nostr_nsec": S},
                    {"admin_macaroon": S},
                    {"apaar_id": S},
                    {"sexual_history": S},
                    {"note": PW + " namely " + S},
                    {"note": PW + "," + S},
                    {"note": "https://example.invalid/login/"
                     + S},
                    {"note": "kata kunci=" + S}):
                with self.assertRaises(Exception):
                    queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "ok"})
            queue.process_due()
            got = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(got["result"]))
            self.assertEqual(got["result"]["ok"], "hello")
            scheduler = PersistentScheduler(queue)
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-nsec", "demo", 3600,
                    {"nostr_nsec": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-namely", "demo", 3600,
                    {"note": PW + " namely " + S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            for row in scheduler.list_schedules(
                    include_payload=True):
                self.assertNotIn(S, str(row.get("payload")))
            queue.close()


if __name__ == "__main__":
    unittest.main()
