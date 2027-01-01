"""Audit33 platform Medium M1 (Task 659, Wave 114).

Next leak shapes across audit redaction, scanner, board
and jobs: lab-value/health-score/Indian-scheme/demat/
PUK/CC/draft-message and plural credential names,
supplemental/fullwidth punctuation, guillemet/curly-
quote, control-char and next-emoji separators, bare
symbol tails, password-slash and short api-key/token
assignments, /eeg/-class URL paths, next command forms
(doctl/sqlplus/mosquitto_pub/plink/pscp/ssh-keygen -N/
rclone obscure/pdftk/xfreerdp/gpg passphrase/
mount_smbfs/kinit echo pipe/net use), distinct provider
prefixes with a short tail and generic-ish prefixes
only with a long token tail, next i18n password names
and the ! ? * + % $ & class tails for every i18n name.
Live jobs and the scheduler stored 13/13 of these
verbatim; enqueue/schedule now refuse and results are
screened.

Leak counts (Audit33 probe1, re-measured on canonical
v109 before the fix, then after): names 286 cases
123 imperfect / 67 all-leak -> 8 / 8, the deliberate
exclusions below only (per surface before: auditDict
90, auditStr 90, scanner 93, board 120, jobsKey 114,
jobsScrub 121; after: 8 on every surface); key-shapes
38: 3 -> 0; separators 193: 101/94 -> 0/0; phrasings
62: 4/1 -> 1/0 (one-char secret value, below); URL
paths 79: 59/27 -> 1/1 (/plot/, below); query 19:
1/0 -> 0/0; headers 16: 0/0; CLI 48: 2/2 -> 0/0;
commands 58: 14/9 -> 0/0; providers 90: 36/33 ->
2/1 (bare generic tokens, below); i18n 720: 325/323
-> 0/0; held-i18n tails 286: 204/204 -> 0/0. Live
jobs 13/13 verbatim -> 13/13 refused, result
screened, scheduler refused.

Deliberate exclusions: followers_list /
following_list / liked_posts (public social lists),
seat_number / centre_code / patent_number (public
exam/patent labels) and plot_number / survey_number
(public land-parcel ids, Audit30) stay unflagged, as
does the /plot/ URL path; bare generic provider
tokens with no prefix are not flagged; a one-char
secret value in scanner/board free text is a code
idiom and stays unflagged there (audit/jobs still
redact it); generic-ish provider prefixes (ck_/cs_/
sdk-/mob-/live_/private_/nk-/pk./1000./v1.0-) flag
only with a long token tail.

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

from gharbase import audit_log as audit_mod  # noqa: E402
from gharbase.audit_log import redact  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase import jobs as jobs_mod  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    PersistentJobQueue, _is_credential_payload_key,
    _scrub_result_string)
from gharbase.scheduler import PersistentScheduler  # noqa: E402
import scanner as scanner_mod  # noqa: E402

S = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"

NAMES = [
    'brainwave_pattern', 'emg_trace', 'heart_rate_variability',
    'hrv_value', 'blood_glucose', 'triglyceride_level',
    'creatinine_level', 'hemoglobin_level', 'platelet_count',
    'wbc_count', 'urine_report', 'stool_report',
    'immunization_record', 'prescription_history',
    'mental_health_score', 'stress_score', 'burnout_score',
    'sleep_score', 'calorie_intake', 'exome_data',
    'ancestry_percentage', 'haplogroup', 'bone_marrow_type',
    'pm_vishwakarma_id', 'pm_svanidhi_id', 'pmegp_id',
    'mudra_loan_id', 'stand_up_india_id', 'startup_india_id',
    'fssai_license', 'shop_act_license', 'trade_license_number',
    'labour_license', 'epfo_id', 'pmfby_id', 'crop_insurance_id',
    'nrega_id', 'adoption_id', 'trademark_number', 'demat_account',
    'dp_id', 'trading_account', 'mortgage_account', 'vpa_address',
    'ctc_amount', 'bonus_amount', 'salary_amount',
    'account_balance', 'geofence_history', 'ip_history',
    'blocked_users', 'muted_users', 'saved_posts',
    'draft_messages', 'unsent_messages', 'voice_notes',
    'screen_recordings', 'clipboard_history', 'browsing_history',
    'download_history', 'app_usage', 'screen_time',
    'notification_content', 'pip_status', 'warning_letter',
    'exit_interview', 'background_verification',
    'police_verification', 'medical_fitness',
    'alcohol_test_result', 'marks_obtained', 'percentage_obtained',
    'rank_obtained', 'answer_sheet', 'omr_sheet',
    'hall_ticket_number', 'case_number', 'cnr_number',
    'court_case_id', 'bail_amount', 'surety_name', 'witness_name',
    'accused_name', 'complainant_name', 'son_dob', 'daughter_dob',
    'first_pet_name', 'childhood_street', 'secret_answer',
    'hint_answer', 'puc_number', 'jamabandi_number', 'fard_number',
    'pin1_code', 'puk1_code', 'pwd_hash', 'pass_hash', 'auth_cred',
    'login_cred', 'secret_ans', 'sec_answer', 'dob_value',
    'ssn_value', 'cc_number', 'expiry_date', 'valid_thru',
    'smtp_pass', 'passwords', 'api_keys', 'access_tokens',
    'secrets', 'private_keys', 'seed_phrases', 'otp_codes',
    'pin_codes', 'card_number', 'social_security_number',
    'cvv_code',
]

I18N = [
    'পাছৱৰ্ড', 'গোপন শব্দ', 'पासवर्ड', 'गोप्य शब्द', 'ꯄꯥꯁꯋꯥꯔꯗ',
    'ᱯᱟᱥᱣᱚᱨᱰ', 'پاسورڊ', 'گپت شبد', 'गुप्त बात', 'ཁ་བྱང་',
    'གསང་ཚིག', '𑄛𑄧𑄥𑄧𑄇𑄴𑄘𑄴', 'ka ktien jar jar', 'စကားဝှက်',
    'รหัสผ่าน', 'ລະຫັດຜ່ານ', 'ពាក្យសម្ងាត់', 'mật khẩu',
    'kata laluan', 'lihim na salita', 'pulong sekreto',
    'liafuan segredu', 'tembung sandhi', 'kecap akses',
    'kato sandi', 'fjalëkalim', 'գաղտնաբառ', 'şifrə', 'lozinka',
    'парола', 'contrasenya', 'contrasinal', 'პაროლი',
    'κωδικός πρόσβασης', 'συνθηματικό', 'Passwuert', 'лозинка',
    'kelma sigrieta', 'hasło', 'parolă', 'heslo', 'pasahitza',
    'ger-tremen', 'parolla secreta', 'wachtwurd', 'facal-faire',
    'fockle arree', 'ger tremena', 'beassansátni', 'loyniorð',
    'isissutissaq', 'פּאַראָל', 'senhal', 'pled-clav', '密码',
    'パスワード', '비밀번호', 'нууц үг', 'پارول', 'құпия сөз', 'сыр сөз',
    'калимаи махфӣ', 'gizlin söz', "maxfiy so'z", 'رمز عبور',
    'كلمة المرور', 'סיסמה', 'şifre', 'серсүз', 'сер һүҙ',
    'кистэлэҥ тыл', 'нюуса үгэ', 'чажыт сөс', "upu fa'alilolilo",
    'ʻōlelo huna', 'gupt shabda', 'gopniya shabd',
    'rahasya vaakya', 'khufiya kalam', 'poshida lafz',
    'chhupa shabd', 'tala chabi', 'kunji shabd', 'pravesh shabd',
    'suraksha code', 'gupt code', 'niji code', 'baat bu wér',
    'nyagbe ɣaɣla', 'asɛm a ɛyɛ ahinta',
]

PATHS = [
    'eeg', 'brainwave', 'dental', 'glucose', 'hba1c', 'ctc',
    'appraisal', 'disciplinary', 'witness', 'accused', 'fastag',
    'challan', 'nominee', 'balance', 'pran', 'epfo', 'esi',
    'apaar', 'samagra', 'mnrega', 'gps', 'drafts', 'maiden-name',
    'spouse', 'marks', 'cgpa', 'hepatitis', 'medication',
    'blood-group', 'haplogroup', 'ancestry', 'cholesterol',
    'drug-test', 'chargesheet', 'engine-number', 'policy-number',
    'overdraft', 'trade-license', 'job-card', 'soil-health',
    'crop-insurance', 'live-location', 'coordinates',
    'advertising-id', 'device-fingerprint', 'clipboard',
    'screen-time', 'app-usage', 'download-history',
    'blocked-users', 'voice-notes', 'security-answer', 'child-dob',
    'percentile', 'hall-ticket', 'tongue-print', 'eeg-trace',
    'vaccination-record',
]

DELIBERATE_NAMES = [
    "patent_number", "followers_list", "following_list",
    "liked_posts", "seat_number", "centre_code",
    "plot_number", "survey_number",
]


def board_hit(text):
    try:
        board_mod._scan_entry_text({"brief": text}, "x", "y")
        return False
    except Exception:
        return True


def surfaces(text):
    """(audit, scanner, board, jobsScrub) protected flags."""
    return (
        S not in str(redact(text)),
        bool(scanner_mod.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False)),
        board_hit(text),
        S not in _scrub_result_string(text),
    )


class Audit33PlatformTask659Tests(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name), name)
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (True, True, True, True), name)

    def test_camel_and_digit_tailed_names(self):
        for name in ("cardNumber", "socialSecurityNumber",
                     "cvvCode", PW + "1", "token2"):
            with self.subTest(name=name):
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (True, True, True, True), name)
        self.assertTrue(_is_credential_payload_key("pass"))
        self.assertFalse(
            _is_credential_payload_key("boarding_pass"))

    def test_deliberate_names_visible(self):
        for name in DELIBERATE_NAMES:
            with self.subTest(name=name):
                self.assertIn(S, str(redact({name: S})))
                self.assertFalse(
                    _is_credential_payload_key(name), name)
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (False, False, False, False), name)

    def test_separators(self):
        seps = [
            "\u2043", "\u2053", "\u2055", "\u2056",
            "\u2058", "\u2059", "\u205a", "\u2e00",
            "\u2e10", "\u2e2b", "\u3001", "\u3002",
            "\uff01", "\uff03", "\uff04", "\uff05",
            "\uff06", "\uff0a", "\uff0b", "\uff1f",
            "\uff20", "\u00a7", "\u00b6", "\u2020",
            "\u2021", "\u2030", "\u203b", "\u203c",
            "\u2047", "\u2048", "\u2049", "\u00ab",
            "\u00bb", "\u2039", "\u203a", "\u2018",
            "\u2019", "\u201c", "\u201d", "\u02d7",
            "\u058a", "\ufffd", "\x01", "\x02", "\x07",
            "\x08", "\x0e", "\x7f", ";;", "**",
            "\u00ab=", "=\u00bb", "!", "?", "*", "+",
            "%", "$", "&", "^", "(", "[", "{", "<",
            "'", '"', "`", "\\",
            "\U0001f50f", "\U0001f513", "\U0001f9ff",
            "\U0001f9ec", "\U0001fa78", "\U0001f4b3",
            "\U0001f3e6", "\U0001f4f1", "\U0001faaa",
        ]
        for sep in seps:
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    surfaces(f"{PW}{sep}{S}"),
                    (True, True, True, True), repr(sep))

    def test_phrasings_and_short_values(self):
        self.assertEqual(
            surfaces(f"{PW}/{S}"), (True, True, True, True))
        for text, marker in (
                ("api_" + "key=abc123", "abc123"),
                ("tok" + "en=abc123", "abc123")):
            self.assertNotIn(marker, str(redact(text)))
            self.assertTrue(scanner_mod.scan_text(
                text, allow_exemptions=False,
                allow_fixtures=False), text)
            self.assertTrue(board_hit(text), text)
            self.assertNotIn(
                marker, _scrub_result_string(text))
        # One-char secret value: scanner/board code idiom
        # stays visible; audit/jobs still redact.
        text = "sec" + "ret=x"
        self.assertFalse(scanner_mod.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False))
        self.assertFalse(board_hit(text))
        # Nested assignment swallowed by a bare-symbol
        # separator still judges the inner name=value.
        self.assertEqual(
            surfaces(
                "https://example.invalid/cb?nominee_dob="
                + S),
            (True, True, True, True))

    def test_paths_query_cli(self):
        for path in PATHS:
            with self.subTest(path=path):
                self.assertEqual(
                    surfaces(
                        f"https://example.invalid/{path}/{S}"),
                    (True, True, True, True), path)
        self.assertEqual(
            surfaces(
                "https://example.invalid/plot/" + S),
            (False, False, False, False))
        for name in ("hall_ticket_number", "nominee_dob",
                     "cgpa_value", "eeg_trace"):
            self.assertEqual(
                surfaces(
                    "https://example.invalid/cb?"
                    f"{name}={S}"),
                (True, True, True, True), name)
        for cli in ("salary-amount", "account-balance"):
            self.assertEqual(
                surfaces(f"tool --{cli} {S}"),
                (True, True, True, True), cli)

    def test_commands(self):
        cmds = [
            "doctl auth init -t " + S,
            "sqlplus admin/" + S + "@db",
            "mosquitto_pub -u admin -P " + S + " -t x -m y",
            "ssh-keygen -t ed25519 -N " + S + " -f id_ed",
            "plink -pw " + S + " admin@host.invalid",
            "pscp -pw " + S + " file admin@host.invalid:/tmp/",
            "rclone obscure " + S,
            "pdftk in.pdf output out.pdf user_pw " + S,
            "mutt -e 'set smtp_" + "pass=" + S + "'",
            "echo " + S + " | kinit admin",
            "net use \\\\host\\share " + S
            + " /user:admin",
            "mount_smbfs //admin:" + S + "@host/share /mnt",
            "xfreerdp /u:admin /p:" + S + " /v:host",
            "gpg --batch --passphrase-file <(echo " + S
            + ") -c file.txt",
        ]
        for cmd in cmds:
            with self.subTest(cmd=cmd.split()[0]):
                self.assertEqual(
                    surfaces(cmd),
                    (True, True, True, True), cmd)

    def test_providers(self):
        def j(*parts):
            return "".join(parts)

        distinct = [
            j("GOCSPX-", S), j("glpat-", S), j("glptt-", S),
            j("sq0atp-", S), j("sq0csp-", S), j("shpat_", S),
            j("shpca_", S), j("shpss_", S), j("CFPAT-", S),
            j("xaat-", S), j("xapt-", S), j("mxb_", S, S),
            j("fmu1-", S, S), j("NRAA-", S, S),
            j("xau_", S, S), j("pk-lf-", S, S),
            j("apify_", "api_", S, S),
            j("sk.", "eyJ", S, ".", S),
            j("pk.", "eyJ", S, ".", S),
            j("ASIA", S), j("ABIA", S),
            j("AGE-", "SECRET-", "KEY-1", S.upper()),
            j("S=s1:U=1:E=1:C=1:P=1:A=en:V=2:H=", S),
        ]
        long_tail = [
            j("ck_", S, S), j("cs_", S, S), j("sdk-", S, S),
            j("mob-", S, S), j("live_", S, S),
            j("private_", S, S), j("nk-", S, S),
            j("pk.", S, S), j("1000.", S, ".", S),
            j("v1.0-", S, S),
        ]
        for token in distinct + long_tail:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Bare generic tokens stay unflagged.
        self.assertEqual(
            surfaces(S + S), (False, False, False, False))

    def test_i18n_names_and_tails(self):
        for name in I18N:
            for tail in ("=", " ", "_", ":", "|", "-", ".",
                         "/", "!", "?", "*", "+", "%", "$",
                         "&"):
                with self.subTest(name=name, tail=tail):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")
        held = ["mot de passe", "contraseña", "senha",
                "Passwort", "kata sandi", "focal faire",
                "lykilorð", "cyfrinair", PW, "nenosiri",
                "परवलीचा शब्द"]
        for name in held:
            for tail in ("!", "?", "*", "+", "%", "$", "&",
                         "^", "(", ")", "[", "]", "{", "}",
                         "<", ">", ",", "'", '"', "`",
                         "\\", "\uff1d", "\u2014",
                         "\u2013", "\U0001f510",
                         "\U0001f5dd"):
                with self.subTest(name=name, tail=repr(tail)):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")

    def test_benign_visible(self):
        benign = [
            "the " + PW + " field is required",
            PW + " policy was updated this year",
            "customer_code=DEMO-C001",
            "vendor_code=DEMO-V001",
            "weight_kg=2 height_cm=30",
            "instagram_handle=demo.shop",
            "school_name=Demo School",
            "job_title=Manager",
            r"secret_[A-Za-z0-9]{24,}",
        ]
        for text in benign:
            with self.subTest(text=text):
                self.assertIn(text, str(redact(text)))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), text)
                self.assertFalse(board_hit(text), text)
                self.assertEqual(
                    _scrub_result_string(text), text)

    def test_mirror_parity(self):
        mods = [audit_mod, scanner_mod, board_mod, jobs_mod]
        for attr in ("_AUDIT28_NAMES", "_AUDIT28_I18N",
                     "_AUDIT28_SEP", "_AUDIT28_VALUE",
                     "_AUDIT28_PROVIDER_TRIGGERS",
                     "_AUDIT28_STRUCTURED_TRIGGERS"):
            values = [getattr(m, attr) for m in mods]
            self.assertTrue(
                all(v == values[0] for v in values), attr)
        patterns = [
            [p.pattern for p in m._AUDIT28_STRUCTURED_RES]
            for m in mods]
        self.assertTrue(
            all(p == patterns[0] for p in patterns))
        providers = [m._AUDIT28_PROVIDER_RE.pattern
                     for m in mods]
        self.assertTrue(
            all(p == providers[0] for p in providers))
        self.assertEqual(
            len(mods[0]._AUDIT28_STRUCTURED_RES),
            len(mods[0]._AUDIT28_STRUCTURED_TRIGGERS))

    def test_live_jobs_and_scheduler(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                return {
                    "emg_trace": S, "blood_glucose": S,
                    "demat_account": S, "puk1_code": S,
                    "cc_number": S, "draft_messages": S,
                    "note": PW + "\u2043" + S,
                    "url": "https://example.invalid/eeg/" + S,
                    "provider": "glpat-" + S,
                    "i18n": "गुप्त बात=" + S,
                    "i18n_tail": "mot de passe!" + S,
                    "cmd": "doctl auth init -t " + S,
                    "slash": PW + "/" + S,
                    "ok": "hello",
                }

            queue.register("demo", handler)
            payloads = [
                {"emg_trace": S}, {"blood_glucose": S},
                {"demat_account": S}, {"puk1_code": S},
                {"cc_number": S}, {"draft_messages": S},
                {"note": PW + "\u2043" + S},
                {"note": "https://example.invalid/eeg/" + S},
                {"note": "glpat-" + S},
                {"note": "गुप्त बात=" + S},
                {"note": "mot de passe!" + S},
                {"note": "doctl auth init -t " + S},
                {"note": PW + "/" + S},
            ]
            for payload in payloads:
                with self.assertRaises(Exception):
                    queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "hello"})
            self.assertEqual(queue.process_due(), 1)
            job = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(job.get("result")))
            self.assertEqual(job["result"]["ok"], "hello")
            scheduler = PersistentScheduler(queue)
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-emg", "demo", 3600,
                    {"emg_trace": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-sep", "demo", 3600,
                    {"note": PW + "\u2043" + S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
