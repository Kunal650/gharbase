"""Audit31 platform Medium M1 (Task 635, Wave 108 slice).

Next leak shapes across audit redaction, scanner, board
and jobs: health/genome/Indian-ID/crypto-extended/
mandate/legal names (ecg_trace, xpub/ypub/zpub,
kundli_chart, nach_mandate, bail_number, will_number,
vendor_id, idfv, thesis_title and the board/jobs tail:
prescription_list, precise_location, spouse_dob,
birth_place/time, blood_group_certificate, nominee_dob,
llpin, gstin_number, court_case_number) plus bare
genome/ecg/kundli/cin/din/gstin/folio/demat/vin/udyam/
fssai-class names for query/header/CLI forms; key-emoji/
ZWJ/bidi-control/variation-selector/keycap and
repeated-symbol separators without surrounding spaces;
is-set-to, colon-the-value-is, strikethrough-holder and
pass-is phrasings; PASSWORD_APP env-suffix names;
/genome/-class URL paths; command forms (mkpasswd,
passwd --stdin / gpasswd / smbpasswd echo pipes incl.
the chained echo, pdbedit herestring, ldapmodify -w,
sqlcmd -P, isql, drush user:password, vault login,
pgbouncer quoted userlist pair); distinct provider
prefixes (dp.st./dp.pt./hvs./hvr./fw_/sbp_/nfp_/cfut_/
rnd_/ATATT3xFfGF0/sl./bpk-/xapp-/rk_live_/whsec_ plus
shorter tails for csk-/ak-/as-/rpa_/HRKU-/gldt-/
glsoat-/SCWSECRET-/oauth:); next i18n password names
and the name_V underscore tail for every i18n name.
Live jobs and the scheduler stored 10/12 of these
verbatim; enqueue/schedule now refuse and results are
screened. Legit prose stays visible, redaction stays
idempotent.

Deliberate exclusions: generic provider shapes with no
distinct prefix (bare sk<token>, upstash_ word prefix)
are not flagged; password metadata tails
(password_policy/length/count/type/method/enabled/
strength) stay visible on board/jobs, and
boarding_pass is not a credential payload key -- only
pass-is/pass=/pass: token forms match; school_name /
college_name / employer_name /
job_title / designation / department /
reporting_manager / survey_number / plot_number / npub
/ denomination stay visible (Audit30 exclusions).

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
    'chromosome_karyotype', 'ecg_trace', 'eeg_trace', 'heart_rhythm',
    'dental_record', 'sclera_pattern', 'odor_profile', 'blood_sugar',
    'cholesterol_level', 'treatment_plan', 'prescription_list',
    'surgery_record', 'discharge_summary', 'mental_health_status',
    'tumor_marker', 'surrogacy_record', 'adoption_status',
    'foster_status', 'widow_status', 'orphan_certificate',
    'transgender_id', 'divyang_id', 'pmay_id', 'ujjwala_id',
    'ladli_id', 'kanya_id', 'widow_pension_id', 'old_age_pension_id',
    'domicile_certificate', 'tribe_certificate', 'loan_default_status',
    'cheque_bounce_count', 'overdraft_limit', 'fd_amount', 'rd_amount',
    'sip_amount', 'demat_holding', 'trading_account_id',
    'margin_amount', 'collateral_value', 'xpub', 'ypub', 'zpub',
    'derivation_path', 'taproot_address', 'inscription_id',
    'bolt12_offer', 'bolt12', 'blinded_path', 'node_pubkey',
    'channel_point', 'funding_txid', 'commitment_txid',
    'form16_amount', 'tds_amount', 'gratuity_id', 'pension_id',
    'precise_location', 'gps_coordinates', 'wifi_ssid', 'vendor_id',
    'idfv', 'contact_list', 'friend_list', 'follower_list',
    'blocked_list', 'mute_list', 'report_history', 'appeal_history',
    'spouse_dob', 'marriage_date', 'divorce_date', 'passport_expiry',
    'birth_place', 'birth_time', 'kundli_chart', 'horoscope_chart',
    'manglik_status', 'blood_group_certificate',
    'organ_donation_status', 'bank_mandate_id', 'nach_mandate',
    'upi_mandate_id', 'autopay_mandate', 'emandate_id',
    'insurance_claim_amount', 'premium_amount', 'sum_assured',
    'nominee_dob', 'policy_holder_dob', 'registration_certificate',
    'pollution_certificate', 'route_permit', 'national_permit',
    'drug_licence_number', 'llpin', 'gstin_number',
    'customs_broker_id', 'school_admission_id',
    'university_enrollment', 'thesis_title', 'dissertation_id',
    'court_case_number', 'bail_number', 'summons_number',
    'legal_notice_number', 'property_survey_number', 'mutation_number',
    'registry_number', 'deed_number', 'will_number', 'probate_number',
    'succession_certificate', 'legal_heir_certificate', 'dna_profile',
    'genome', 'ecg', 'eeg', 'allergy', 'vaccination', 'diagnosis',
    'kundli', 'horoscope', 'cin', 'din', 'gstin', 'folio', 'demat',
    'vin', 'udyam', 'fssai',
]

I18N_NEW = [
    'focal faire', 'ҡайла дош', 'نهێنی وشە', 'गुप्य शब्द',
    'খুপ্ত শব্দ', 'ଗୋପନୀୟ ଶବ୍ଦ', 'രഹസ്യ വാക്ക്', 'இரகசிய வார்த்தை',
    'రహస్య పదము', 'ಗುಪ್ತ ಪದ', 'mật mã', 'kupu huna',
    'isissutissaaq', 'ger kuzh', 'ger tremen', 'fockle fille',
    'pled clav', 'ktien buhrieh', 'thuruk thu', 'ꯑꯔꯣꯟꯕ ꯋꯥꯍꯩ',
    'गुप्त सोदोब', 'ᱥᱚᱨᱟᱥ ᱠᱟᱛᱷᱟ', 'രഹസ്യപദം', 'இரகசியம்',
    'kennwort', 'passwort', 'haslo',
]

# Underscore tail must hold for names fixed in earlier
# audits too, not only the new set.
I18N_TAIL = I18N_NEW + [
    'lykilorð', 'cyfrinair', 'pasahitza', 'contrasenya',
    'fjalëkalim', 'hasło', 'пароль', 'şifrə', 'şifre',
    'серсүз', 'गुप्त शब्द', 'গোপন শব্দ', 'kata laluan',
    'κωδικός', 'wachtwurd', 'wagwoord', 'pasvorto',
    'Passwuert', 'mot de passe', 'contraseña', 'senha',
    'Wachtwoord', 'adgangskode', 'passord', 'lösenord',
    'salasana', 'parool', 'parole', 'slaptažodis',
    'jelszó', 'parolă', 'парола', 'лозинка', 'lozinka',
    'geslo', 'heslo', 'գաղտնաբառ', 'პაროლი', 'סיסמה',
    'كلمة السر', 'خفیہ لفظ', 'گذرواژه', 'رمز عبور',
    'kata sandi', 'facal-faire', "parola d'ordine",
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


class Audit31M1NamesTest(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name))
                assert_all_surfaces(self, name + "=" + S)

    def test_names_value_suffix_subset(self):
        for name in NAMES[::17]:
            with self.subTest(name=name):
                assert_all_surfaces(
                    self, name + "_value=" + S)

    def test_benign_names_visible(self):
        for name in ("school_name", "college_name",
                     "employer_name", "job_title",
                     "designation", "department",
                     "reporting_manager", "author",
                     "monkey", "denomination", "npub",
                     "survey_number", "plot_number",
                     "password_policy", "password_length",
                     "password_count", "password_type",
                     "password_method", "password_enabled",
                     "token_count"):
            with self.subTest(name=name):
                self.assertIn(S, str(redact({name: S})))
                self.assertFalse(
                    _is_credential_payload_key(name))
        # Metadata neighbours: not credential payload
        # keys and board-visible (audit/scanner other
        # tables already caught password_strength).
        for name in ("password_strength", "boarding_pass"):
            with self.subTest(name=name):
                self.assertFalse(
                    _is_credential_payload_key(name))
                self.assertFalse(board_blocks(name + "=" + S))
                self.assertIn(
                    S, _scrub_result_string(name + "=" + S))


class Audit31M1ShapesTest(unittest.TestCase):
    def test_separators(self):
        for sep in ("\U0001f511", " \U0001f511 ", "÷",
                    "¦", "•", "＿", "¯", "‾", "⁄",
                    "​", "‌", "‍", "⁠", "᠎",
                    "͏", "؜", "⁦", "⁧", "⁨",
                    "⁩", "‪", "‫", "‬", "‭",
                    "‮", "️", "⃣", "<--", "==>",
                    "===>", "//", "///", "\\\\", "||",
                    "&&", "@@", "##", "%%", "^^", "~~",
                    "``", "''", '""', "-:-", "_:_",
                    "=|=", "|:|", "; ;", ", ,"):
            with self.subTest(sep=repr(sep)):
                assert_all_surfaces(self, PW + sep + S)

    def test_phrasings(self):
        for text in (PW + " is set to " + S,
                     "~~" + PW + "~~ " + S,
                     PW + ": the value is " + S,
                     "pass is " + S,
                     "pass=" + S,
                     "PASSWORD_APP=" + S,
                     "password_app=" + S):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)
        self.assertTrue(
            _is_credential_payload_key("PASSWORD_APP"))

    def test_url_paths(self):
        for word in (
                "card ifsc micr folio demat epf uan nps "
                "ppf form16 itr gstin cin din llpin udyam "
                "msme fssai drug-licence trade-licence "
                "birth death marriage divorce will deed "
                "fir court bail summons dna genome ecg "
                "prescription discharge vaccination "
                "allergy diagnosis xpub bolt12 kundli "
                "horoscope chassis engine vin khata "
                "khasra mutation registry probate "
                "succession nach mandate emandate").split():
            with self.subTest(word=word):
                assert_all_surfaces(
                    self, "https://example.invalid/"
                    + word + "/" + S)

    def test_query_headers_cli(self):
        for name in ("genome ecg allergy vaccination "
                     "xpub bolt12 kundli vin cin din "
                     "udyam fssai").split():
            with self.subTest(query=name):
                assert_all_surfaces(
                    self, "https://example.invalid/cb?"
                    + name + "=" + S)
        for header in ("X-Genome", "X-Ecg", "X-Xpub",
                       "X-Kundli", "X-Vin", "X-Folio",
                       "X-Cin", "X-Udyam", "X-Fssai"):
            with self.subTest(header=header):
                assert_all_surfaces(self, header + ": " + S)
        for flag in ("dna-profile genome ecg diagnosis "
                     "xpub bolt12 kundli vin folio gstin "
                     "cin udyam fssai").split():
            for form in (" ", "=", ":"):
                with self.subTest(flag=flag, form=form):
                    assert_all_surfaces(
                        self, "tool --" + flag + form + S)

    def test_commands(self):
        for text in (
                "mkpasswd -m sha-512 " + S,
                "echo " + S + " | passwd --stdin admin",
                "echo " + S + " | gpasswd admin",
                "(echo " + S + "; echo " + S
                + ") | smbpasswd -s admin",
                "pdbedit -a -u admin -t <<< " + S,
                "ldapmodify -x -w " + S + " -D cn=admin",
                "sqlcmd -S db -U admin -P " + S,
                "isql -v dsn admin " + S,
                "drush user:password admin " + S,
                "vault login " + S,
                '"admin" "' + S + '"'):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)

    def test_provider_distinct_prefixes(self):
        for prefix in ("dp." + "st.", "dp." + "pt.",
                       "hv" + "s.", "hv" + "r.",
                       "fw" + "_", "csk" + "-",
                       "ak" + "-", "as" + "-",
                       "rpa" + "_", "sbp" + "_",
                       "nfp" + "_", "cfut" + "_",
                       "rnd" + "_", "HRKU" + "-",
                       "gldt" + "-", "glsoat" + "-",
                       "ATATT3x" + "FfGF0",
                       "bpk" + "-", "xapp" + "-",
                       "rk_" + "live_", "whsec" + "_",
                       "SCWSECRET" + "-",
                       "oauth" + ":"):
            with self.subTest(prefix=prefix):
                assert_all_surfaces(self, prefix + S)
        assert_all_surfaces(self, "sl" + "." + S + S)

    def test_provider_generic_prefixes_visible(self):
        # Audit33 superseded: ck_ long-tail now flags
        # (WooCommerce consumer key).
        for prefix in ("s" + "k", "upstash" + "_",
                       "msg91" + "_",
                       "phonepe" + "_", "convex" + "_",
                       "ghost" + "_"):
            with self.subTest(prefix=prefix):
                text = prefix + S + S
                self.assertIn(S, str(redact(text)))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False))
                self.assertFalse(board_blocks(text))
                self.assertIn(S, _scrub_result_string(text))

    def test_i18n_names(self):
        for name in I18N_NEW:
            for text in (name + "=" + S, name + " " + S,
                         name + "_" + S):
                with self.subTest(text=text[:30]):
                    assert_all_surfaces(self, text)

    def test_i18n_underscore_tail(self):
        for name in I18N_TAIL:
            with self.subTest(name=name):
                assert_all_surfaces(self, name + "_" + S)

    def test_prose_visible_and_idempotent(self):
        for text in ("the will was read in 2026",
                     "din ka kaam kal hoga",
                     "report_history is older reports",
                     "school_name is GBSS",
                     "department meeting at noon",
                     "the genome project starts Monday",
                     "see the record office for forms"):
            with self.subTest(text=text):
                self.assertEqual(text, redact(text))
                self.assertFalse(board_blocks(text))
        once = redact(PW + "\U0001f511" + S)
        self.assertNotIn(S, once)
        self.assertEqual(once, redact(once))


class Audit31M1LiveJobsTest(unittest.TestCase):
    def test_payloads_refused_result_screened(self):
        payloads = [
            {"xpub": S}, {"ecg_trace": S},
            {"kundli_chart": S},
            {"note": PW + "\U0001f511" + S},
            {"note": PW + "‍" + S},
            {"note": "https://example.invalid/genome/" + S},
            {"note": "dp." + "st." + S},
            {"note": "focal faire=" + S},
            {"note": "mot de passe_" + S},
            {"note": "echo " + S + " | passwd --stdin"},
        ]
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(td + "/jobs.db")

            def handler(payload):
                return {"xpub": S, "ecg_trace": S,
                        "kundli_chart": S,
                        "note": PW + "\U0001f511" + S,
                        "note2": PW + "‍" + S,
                        "url": "https://example.invalid"
                               "/genome/" + S,
                        "provider": "dp." + "st." + S,
                        "i18n": "focal faire=" + S,
                        "i18n_us": "mot de passe_" + S,
                        "cmd": "echo " + S
                               + " | passwd --stdin admin",
                        "ok": "hello"}

            queue.register("demo", handler)
            for payload in payloads:
                with self.subTest(payload=str(payload)[:30]):
                    with self.assertRaises(Exception):
                        queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "hello"})
            queue.process_due()
            job = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(job.get("result")))
            self.assertEqual(
                "hello", job["result"]["ok"])
            scheduler = PersistentScheduler(queue)
            for payload in ({"xpub": S},
                            {"note": PW + "\U0001f511" + S}):
                with self.assertRaises(Exception):
                    scheduler.add_interval(
                        "sched", "demo", 3600, payload)
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
