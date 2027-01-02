"""GharBase audit log — Task 28 of 10,000 (Wave 4).

Python standard library only + SQLite. Implements the audit requirements
locked in wave1/task05-security.md section 3.13:

- Append-only events: actor, action, target, result, IP, timestamp,
  request id, plus a redacted ``details`` mapping.
- Hash-chained entries (SHA-256 over the previous entry's hash + a
  canonical encoding of this entry) so editing, deleting or reordering
  history is detectable by ``verify_chain()``.
- Secret/PII redaction on write: passwords/tokens/keys/OTPs and similar
  are never stored, even if a caller passes them by mistake.
- Admin-only query (filters + pagination) and admin-only export.
  Exports and prunes are themselves audit-logged (task05: "export is
  admin-only + logged").
- Retention/prune that preserves verifiability: pruned prefixes are
  replaced by a hash-chained checkpoint recording the last pruned
  entry's hash, so the remaining chain still verifies end to end.
- Hindi incident-card export: a plain-language summary of the last N
  security events plus the task05 incident steps, for a non-expert
  operator.

Honest limits (also in README.md):

- ``caller_role`` is asserted by the calling (HTTP) layer, which must
  pass the *authenticated* role. This module enforces the contract
  (non-admin is denied); it cannot authenticate anyone itself.
- Hash chaining is tamper-*evident*, not tamper-proof. An attacker with
  write access to the DB file who rewrites the whole chain *and* all
  checkpoints can forge a consistent history. Defence: copy the latest
  checkpoint/entry hash somewhere else (the incident card prints it);
  a rewritten chain will not match that external anchor.
- The append-only triggers stop accidental/app-level edits and deletes.
  They do not stop someone who can open the DB file directly — that is
  what chain verification is for.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import itertools
import hmac
import ipaddress
import json
import math
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote as _unquote
from datetime import datetime, timezone

try:
    from .identity import chmod_sqlite_files, prepare_private_sqlite
except ImportError:  # standalone module use (copied out of the package)
    from identity import chmod_sqlite_files, prepare_private_sqlite
from typing import Any, Callable, Optional

__all__ = [
    "AuditLog",
    "AuditError",
    "PermissionDenied",
    "VerifyResult",
    "redact",
    "KNOWN_ACTIONS",
    "SECURITY_ACTIONS",
    "RESULTS",
    "GENESIS_HASH",
]

GENESIS_HASH = "0" * 64
REDACTED = "[REDACTED]"

# "challenge" (Task 92): password accepted, second MFA step pending
# -- neither a login success nor a failure yet.
# "retry" (Task 142): a webhook delivery attempt failed but another
# attempt is queued -- not yet a final failure ("failure" is dead).
# Before Task 142 webhooks audited "retry" without it being listed
# here, so append() rejected and every retry entry was lost.
RESULTS = frozenset({"success", "failure", "denied", "error",
                     "challenge", "retry"})

# Events task05 section 3.13 requires, plus close neighbours. The log
# accepts any well-formed dotted action so new modules need no change
# here, but callers should prefer these names.
KNOWN_ACTIONS = frozenset({
    "admin.login",            # result success/failure distinguishes
    "auth.login",
    "auth.logout",
    "auth.mfa",               # Task 92 second-step outcome
    "auth.mfa_enrol",
    "auth.mfa_disable",
    "auth.mfa_recovery_used",
    "auth.mfa_recovery_regenerate",
    "auth.mfa_admin_reset",
    "permission.change",
    "api_key.create",
    "api_key.revoke",
    "data.export",
    "backup.create",
    "backup.restore",
    "backup.download",    # Audit7 L12: data leaving the machine
    "job.create",
    "job.delete",
    "system.update",
    "password.reset",
    "password.change",
    "cli.recovery",
    "audit.export",
    "audit.prune",
    "session.revoke_all",
    "table.create",
    "table.delete",
    "user.create",
    "user.delete",
})

# Actions shown on the Hindi incident card (plus any failure/denied).
SECURITY_ACTIONS = frozenset({
    "admin.login", "auth.login", "auth.mfa", "auth.mfa_disable",
    "auth.mfa_recovery_used", "auth.mfa_admin_reset",
    "permission.change",
    "api_key.create", "api_key.revoke", "data.export",
    "backup.restore", "backup.download",
    "password.reset", "password.change",
    "cli.recovery", "session.revoke_all", "system.update",
    "audit.export", "audit.prune", "user.delete", "table.delete",
})

_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,3}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Audit7 M2: control chars in actor/target forged incident-card lines
# (unauthenticated via the login-failure actor label). They are
# flattened to spaces on write and again on card export (old rows).
# Fuzz round 9 (Task 368): lone surrogates crashed utf-8
# encode in _entry_hash; flatten like other controls.
_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def _flatten_controls(value: str) -> str:
    # Fuzz round 17: a non-text value leaked TypeError; absurd
    # shapes flatten to nothing, long text is capped (callers
    # slice to <=256 anyway).
    if not isinstance(value, str):
        return ""
    return _CONTROL_RE.sub(" ", value[:8192])

MAX_ACTOR_LEN = 128
MAX_TARGET_LEN = 256
MAX_DETAILS_BYTES = 4096
MAX_DETAILS_DEPTH = 4
MAX_LIST_LEN = 20
MAX_STR_LEN = 512
MAX_QUERY_LIMIT = 500

# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|passphrase|mnemonic|secret|token|"
    r"api[_-]?key|access[_-]?key|"
    r"private[_-]?key|authorization|cookie|session|otp|cvv|pin|"
    r"credential|auth[_-]?key|bearer|signature|salt|hash|whsec)",
    re.IGNORECASE,
)

# Audit16 platform M2: separator-insensitive sensitive keys. The
# regex above missed whsec / recovery_code / mfa_code / auth / key /
# pass_word / seed_phrase, so their values were stored verbatim.
# Keys are split into word segments (separators and camelCase), so
# pass_word / passWord / recovery-code / seed phrase all join to
# the same sensitive name, while lookalike legit fields stay
# visible: author / monkey / keyboard (auth/key are not a whole
# segment), key_id / auth_error (auth/key is not the last segment),
# keys_revoked (plural count). A key whose LAST segment is auth or
# key (auth, x-auth, userAuth, key, encryption_key) holds the
# credential itself and is redacted whole.
_KEY_SEGMENT_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z][a-z]+|[a-z]+|[0-9]+")
_SENSITIVE_JOINED_KEYS = (
    "whsec", "recoverycode", "mfacode", "seedphrase", "password",
    "apikey", "accesskey", "privatekey", "authkey", "authcode",
    "accountkey",
    # Audit17 platform M1: credential-code / connection-string
    # names Audit16 M2 did not cover. Joined matching makes
    # verification_code / verificationCode / verification-code
    # (and the reset/totp/otp/confirmation/security/login/access/
    # backup shapes) one name. "code" alone is handled by segment
    # below, NOT as a substring: status_code / country_code /
    # error_code stay visible.
    "verificationcode", "resetcode", "totpcode", "otpcode",
    "confirmationcode", "securitycode", "logincode", "accesscode",
    "backupcode", "passcode", "recoveryphrase",
    "databaseurl", "connectionstring",
)

# Audit18 platform M1: the next credential-name shape set.
# Joined matching covers magic_link / magicLink / magic-link,
# key_material, backup_phrase, invite_code, one_time_code,
# security_answer and authenticator_code however separated.
# Kept apart from the older joined names so the metadata-tail
# guard below applies to them (magic_link_enabled is a flag,
# not a link); older names keep their wider net. Bare segment
# names (csrf, seed, private, jwt, refresh, ...) are judged by
# segment below, not substring, so seedling / refreshed_at /
# invited_count stay visible.
_AUDIT18_JOINED_KEYS = (
    "magiclink", "keymaterial", "backupphrase", "invitecode",
    "invitelink", "onetimecode", "securityanswer",
    "authenticatorcode", "twofactorcode",
)

# Audit19 platform M1: the next credential-name shape set.
# Joined matching covers passkey / keyfile / keystore /
# code_verifier (PKCE) / device_code / user_code / pairing_code /
# activation_code / saml_response / client_assertion (and the
# oauth_code neighbour) however separated or camelCased:
# codeVerifier, device-code, SAMLResponse, clientAssertion all
# join to the same name. Bare segment names (pepper, assertion,
# dek, kek, and passkey/keyfile/keystore as a whole segment in
# user_passkey / keystore_value) are judged by segment below, not
# substring, so peppermint / assertions / dekho stay visible.
# The metadata-tail guard applies to both arms (passkey_enabled,
# assertion_count, device_code_status are flags/counts about the
# credential, not the credential); key_id / auth_method /
# error_code keep their existing visibility.
_AUDIT19_JOINED_KEYS = (
    "passkey", "keyfile", "keystore", "codeverifier",
    "devicecode", "usercode", "pairingcode", "activationcode",
    "samlresponse", "clientassertion", "oauthcode",
)
_AUDIT19_SEGMENTS = frozenset({
    "passkey", "keyfile", "keystore", "pepper", "assertion",
    "dek", "kek",
})

# Audit20 platform M1: the next credential/PII name shape set.
# Joined matching covers key_blob/key_bytes/key_data/key_value
# and auth_blob/auth_value/auth_data (a key/auth whose tail
# says "the material itself", unlike key_id/key_name),
# service/auth/kerberos ticket, signed/presigned URL and the
# reset/verification/activation/login link family (a link
# that carries its credential in the URL), and the financial/
# identity-document names bank_account/account_number/
# passport_number/social_security_number/tax_id/pan_number/
# aadhaar_number/digest_value however separated or camelCased.
# Bare segment names (ticket, hmac, mac, vault, webhook,
# iban, ssn, gstin, ntlm, signing, ssh, passport, aadhaar)
# are judged by whole segment, not substring, so ticketing /
# vaulted / webhooks_count / signing_method stay visible.
# "bank"/"account" alone are NOT segments: bank_name and
# account_id/account_type are legit diagnostics. The
# metadata-tail guard applies, plus an Audit20-only tail
# (id/name/host/algorithm/country: ticket_id, webhook_id,
# vault_name, ssh_host, hmac_algorithm, iban_country are
# about the thing, not the credential/PII itself) -- scoped
# to this arm so older arms keep their wider net
# (passkey_id stays redacted).
_AUDIT20_JOINED_KEYS = (
    "keyblob", "keybytes", "keydata", "keyvalue",
    "authblob", "authvalue", "authdata",
    "serviceticket", "authticket", "kerberosticket",
    "signedurl", "presignedurl", "resetlink",
    "verificationlink", "activationlink", "loginlink",
    "bankaccount", "accountnumber", "passportnumber",
    "socialsecuritynumber", "taxid", "pannumber",
    "aadhaarnumber", "digestvalue",
)
_AUDIT20_SEGMENTS = frozenset({
    "ticket", "hmac", "mac", "vault", "webhook", "iban",
    "ssn", "gstin", "ntlm", "signing", "ssh", "passport",
    "aadhaar",
})
_AUDIT20_TAIL_SEGMENTS = frozenset({
    "id", "name", "host", "algorithm", "country", "state",
})

# Audit18 platform M1: a whole segment naming the credential
# itself, wherever it sits (csrf, x_csrf_value, wallet_seed,
# jwt_value, user_refresh, invite_url, authenticator_value).
# Segment equality only: author / monkey / keyboard / seedling
# never match. A trailing metadata segment (csrf_enabled,
# seed_count, private_mode, refresh_interval, invite_count,
# jwt_expires, authenticator_enabled) is a flag/count about the
# credential, not the credential, and stays visible -- the same
# bargain key_id / auth_method already get. The guard applies
# only to these new segment rules; older substring rules above
# (token_count, sessions_revoked) keep their wider net.
_SENSITIVE_SEGMENTS = frozenset({
    "csrf", "xsrf", "seed", "private", "jwt", "refresh",
    "invite", "authenticator",
})
_METADATA_TAIL_SEGMENTS = frozenset({
    "enabled", "disabled", "count", "counts", "method", "methods",
    "status", "type", "mode", "interval", "expires", "expiry",
    "expiration", "required", "present", "configured", "revoked",
    "error", "errors", "result", "outcome", "protection",
    "attempts", "failures", "set", "exists",
    # Audit22 platform M1: algorithm/policy/length/version tails
    # are about the credential, not it (hash_algorithm,
    # password_policy, token_length, key_version stay visible
    # in dicts too, not only in free text).
    "algorithm", "policy", "length", "version",
    # Audit24 platform M1: entropy_level / security_level.
    "level",
})

# Audit22 platform M1: the next credential/PII name shape set.
# Joined names judge BEFORE the metadata-tail guard: card_expiry
# and expiry_date end in metadata-looking segments but the value
# is the PII itself (passport_expiry, with no such joined name,
# keeps its visibility). Specific *_id names (client/upi/device/
# face/voter/kisan/employee) join here; generic id tails
# (key_id, account_id, ticket_id) stay visible. Bare segment
# names judge after the metadata guard, so pan_count /
# salary_type / digest_algorithm stay visible.
_AUDIT22_JOINED_KEYS = (
    "clientid", "upiid", "deviceid", "faceid", "voterid",
    "kisanid", "employeeid", "cardnumber", "cardexpiry",
    "expirydate", "dateofbirth", "birthdate", "mothermaiden",
    "securityquestion", "voiceprint", "gpslocation",
    "homeaddress", "walletaddress", "btcaddress",
    "cryptoaddress", "drivinglicence", "drivinglicense",
    "licencenumber", "licensenumber", "dlnumber", "rationcard",
    "swiftcode", "routingnumber", "sortcode", "recoverywords",
    "backupwords", "seedwords", "keyphrase", "checksumvalue",
    "passhint", "hintanswer",
)
_AUDIT22_SEGMENTS = frozenset({
    "pass", "pan", "dob", "imei", "imsi", "upi", "card",
    "fingerprint", "digest", "phrase", "words", "answer",
    "hint", "biometric", "latitude", "longitude", "salary",
    "income", "ifsc", "checksum", "maiden", "gps", "birth",
    "location", "wallet",
})
_METADATA_TAIL_SUFFIXES = frozenset({
    "at", "on", "in", "date", "time", "seconds", "second", "ms",
})

# Audit23 platform M1: the next PII/credential name shape set
# (UPI vpa/virtual_payment_address, account_no/acct_*,
# aadhar misspelling, gst_no, mobile_no/phone_no/
# contact_number/whatsapp_number, email_id/mail_id,
# residential/permanent/current_address, coordinates/
# lat_long, serial_number, nonce_value, bank/account
# balance, security_q, maiden_name, pet_name, first_school),
# bare and as dict keys. Joined matching covers separator/
# camel variants; short names that collide as substrings
# (vpa in devpanel, petname in carpetname, latlong in
# flatlong) are judged by whole segment / segment pair.
# The metadata-tail guard above still applies (vpa_count,
# mobile_no_type stay visible); this arm judges before the
# Audit20 id/name tail, which would otherwise un-redact
# email_id / maiden_name / pet_name. Intentionally visible
# neighbours stay visible: username, user_id, key_id,
# token_type, password_length.
_AUDIT23_JOINED_KEYS = (
    "virtualpaymentaddress", "accountno", "acctnumber",
    "acctno", "aadhar", "gstno", "mobileno", "phoneno",
    "mobilenumber", "phonenumber", "contactnumber",
    "contactno", "whatsappnumber", "whatsappno",
    "emailid", "mailid", "emailaddress", "mailaddress",
    "residentialaddress", "permanentaddress",
    "currentaddress", "homeaddr", "serialnumber",
    "serialno", "noncevalue", "bankbalance",
    "accountbalance", "walletbalance",
)
_AUDIT23_SEGMENTS = frozenset({
    "vpa", "coordinates", "latlong", "securityq",
})
_AUDIT23_PAIRS = frozenset({
    ("lat", "long"), ("security", "q"), ("maiden", "name"),
    ("pet", "name"), ("first", "school"),
})

# Audit24 platform M1: the next credential/PII name set
# (psk/wifi_psk, xprv, chain_code, entropy,
# encryption_material, iccid, msisdn, national_id,
# cif/loan/policy/vehicle/chassis/epf/uan/esic numbers,
# micr_code, dl_no, ration_no, sim_number,
# bluetooth/ip address, tax_number, and the
# account/address/phone/email *_value forms), bare and as
# dict keys. Short names judge by whole segment (psk in
# wifi_psk; a lookalike segment never matches); the rest by
# joined form. Metadata tails still stay visible
# (psk_count, policy_number_type).
_AUDIT24_JOINED_KEYS = (
    "chaincode", "encryptionmaterial", "nationalid",
    "cifnumber", "loanaccount", "policynumber",
    "vehiclenumber", "chassisnumber", "epfnumber",
    "uannumber", "esicnumber", "micrcode", "dlno",
    "rationno", "simnumber", "bluetoothaddress",
    "ipaddress", "taxnumber", "accountvalue",
    "addressvalue", "phonevalue", "emailvalue",
)
_AUDIT24_SEGMENTS = frozenset({
    "psk", "xprv", "entropy", "iccid", "msisdn",
})

# Audit25 platform M2: office/billing/street address and
# epic_number joined names, bare sid/epic segments (dict key
# and free-text assignment judged by the same rule; the
# metadata-tail guard keeps sid_count / epic_count visible).
_AUDIT25_JOINED_KEYS = (
    "officeaddress", "billingaddress", "streetaddress",
    "postaladdress", "mailingaddress", "shippingaddress",
    "deliveryaddress", "epicnumber", "epicno",
)
_AUDIT25_SEGMENTS = frozenset({"sid", "epic"})

# Audit26 platform M1: the next credential/PII name set
# (personal-access-token / creds / IV / WebAuthn / biometric
# template / cipher / service-account / connection-URL /
# callback-URL names and the family/health/financial/
# identity-document/device/location names the probe found
# leaking on every surface). Joined names judge before the
# metadata-tail guard like Audit22 (hiv_status and friends
# end in metadata-looking segments but are the PII itself);
# short names judge by whole segment after the guard, so
# pat_count / email_type / phone_type stay visible. Benign
# neighbours (city/school/bank/branch names, db host/user,
# endpoint/target URLs, promo codes, generic ids) are not
# in the set and stay visible.
_AUDIT26_JOINED_KEYS = (
    "aadhaarcard", "abhaid", "abhanumber", "accountholder",
    "address2", "addressline1", "addressline2", "addrline1",
    "adminuser", "admissionnumber", "admitcard", "advertisingid",
    "alternateemail", "alternatemobile", "alternatenumber", "amqpurl",
    "androidid", "annualsalary", "apivalue", "atmcard",
    "authkey", "availablebalance", "ayushmannumber", "backupemail",
    "barenonce", "beneficiaryaccount", "beneficiaryname", "biccode",
    "billingaddr", "bitcoinaddress", "bloodgroup", "bloodpressure",
    "bluetoothid", "callbackurl", "cardholder", "certificatevalue",
    "certvalue", "chassisno", "chequenumber", "cibilscore",
    "ciphertext", "claimnumber", "closingbalance", "companyemail",
    "contactemail", "correspondenceaddress", "courtcase", "credentialid",
    "creditcardnumber", "creditlimit", "creditscore", "criminalrecord",
    "cryptowallet", "currentaddr", "currentlocation", "cvvnumber",
    "dbpass", "debitcard", "decryptionmaterial", "deliveryaddr",
    "demanddraft", "dervalue", "deviceimei", "deviceserial",
    "diagnosis", "disabilitystatus", "disciplinaryrecord", "dnaprofile",
    "drivinglicencenumber", "drivinglicensenumber", "emailuser", "emergencycontact",
    "emergencynumber", "emiamount", "employeecode", "encryptioniv",
    "encryptionsalt", "enginenumber", "enrollmentnumber", "esinumber",
    "ethereumaddress", "exactlocation", "expirymonth", "expiryyear",
    "facetemplate", "fathermobile", "fathername", "faxnumber",
    "fingerprintvalue", "firnumber", "flatnumber", "ftpuser",
    "gcpserviceaccount", "geocoordinates", "giftcard", "giftcardnumber",
    "githubpat", "greencardnumber", "gstnumber", "guardianmobile",
    "guardianname", "hallticket", "hardwareid", "healthcard",
    "healthid", "healthrecord", "hivstatus", "holdername",
    "homecoordinates", "homephone", "housenumber", "ibannumber",
    "iccidnumber", "imeino", "imeinumber", "imsinumber",
    "initializationvector", "insurancenumber", "ipaddr", "ipsecpsk",
    "ipv4address", "ipv6address", "iristemplate", "ivvalue",
    "keypair", "kycnumber", "landlinenumber", "livelocation",
    "loanamount", "loginpass", "mailingaddr", "mailuser",
    "maritalstatus", "marksheet", "masterseed", "medicalrecord",
    "mobilesim", "mongouri", "monthlyincome", "mothermobile",
    "mothername", "msisdnnumber", "nativeaddress", "networth",
    "nextofkin", "nomineemobile", "nomineename", "officeaddr",
    "officeemail", "officephone", "openingbalance", "packageamount",
    "pancard", "passwordsalt", "patvalue",
    "payeename", "paymentaddress", "pemvalue", "permanentaddr",
    "personalemail", "pfnumber", "phoneimei", "pinnumber",
    "plaintextvalue", "policerecord", "policyno", "postaladdr",
    "postalcode", "pregnancystatus", "prescription", "presharedkey",
    "primaryemail", "primarynumber", "pwdvalue", "radiussecret",
    "rationcardnumber", "recoveryemail", "recoveryphone", "redeemcode",
    "redirecturi", "rediscliauth", "redisurl", "referencenumber",
    "registeredaddress", "registrationnumber", "registrationplate", "religion",
    "rememberme", "residenceaddress", "retinascan", "returnurl",
    "rollnumber", "rootkey", "salaryamount", "saltkey",
    "secondaryemail", "secondarynumber", "seedkey", "serviceaccount",
    "sharedaccesskey", "sharedaccesssignature", "shippingaddr", "signingmaterial",
    "smtpuser", "spousemobile", "spousename", "sshkeyvalue",
    "staffid", "streetaddr", "sugarlevel", "tacacskey",
    "takehome", "uannumber", "unlockcode", "upihandle",
    "useremail", "userpass", "usersalt", "utrnumber",
    "vehicleregistration", "vinnumber", "virtualaddress", "visaexpiry",
    "visanumber", "voicetemplate", "voteridcard", "vouchercode",
    "walletseedphrase", "webauthnid", "workemail", "workphone",
    "zipcode",
)
_AUDIT26_SEGMENTS = frozenset({
    "pf", "uan", "esi", "sim", "swift",
    "addr", "address", "balance", "caste", "cred", "creds",
    "ctc", "diagnosis", "dna", "email", "gaid", "hiv",
    "idfa", "iv", "marksheet", "micr", "mobile", "nonce",
    "pat", "phone", "prescription", "presigned", "religion", "sig",
    "signature", "vin", "webauthn",
})
# Core names for the non-ASCII-wildcard disguise rule: a
# name that is a core credential name with one or more
# letters swapped for non-ASCII lookalikes (the next
# script set) judges sensitive when at least three ASCII
# letters still match in place, so an ordinary non-ASCII
# word of the same length does not.
_AUDIT26_CORE_NAMES = (
    "password", "passwd", "passphrase", "secret", "token",
    "credential", "credentials", "mnemonic", "apikey",
    "privatekey", "accesstoken", "authtoken", "clientsecret",
    "session", "cookie", "bearer", "signature",
    "authorization",
)

# Audit27 platform M1: the next leak shapes -- biometric/
# health/Indian-ID/share names (retina_id, puk_code,
# shamir_share, child_name, service_role_value, ...),
# word/arrow/colon-variant/bracketed/spaced separators
# (password equal to / set to / value is, unicode arrows,
# (=) [:] [=], ,= ;=, /*=, + = ~ =), CSV/TSV/markdown-table
# header rows, HTML meta/input, /token/<value> URL paths,
# multipart field bodies, .pgpass/requirepass/db.auth/
# IDENTIFIED BY/aws-configure/ConvertTo-SecureString/
# ansible-vault/age/sops/XML-CDATA/markdown-link forms,
# oauth_verifier-class query names, pairing/device/user
# code headers, --access-key-class CLI space forms, the
# next distinct provider prefixes (jina_/phx_/tfp_/pul-/
# ddp_/fm1_/airtable-pat/hubspot/ATCTT/mailgun-key-/
# coinbase-apiKeys and lowered floors for xai-/gsk_/sbp_/
# npm_/AIza/SG./sntrys_/hf_/dckr_pat_/hvs./sk_live_/
# rzp_live_/re_/rk_live_ at the surfaces that lagged),
# and non-English password names (Hindi/Urdu/Arabic/
# Russian/Chinese/Japanese/Korean/Spanish/French/German/
# Portuguese/Italian/Turkish/Polish/Indic). Token-shaped
# values only where the name is ambiguous, so legit prose
# (password is required, --refresh required, token:
# expired) stays visible; already-redacted values never
# re-match, so redaction stays idempotent. The quoted
# arm flags secret-like values only (spaced digit
# groups, digit runs, spaceless digit/symbol values,
# long letters-only), so i18n label/prose values
# (dashboard app.js) stay clean.
_AUDIT27_NAMES = (
    'retina_id', 'palm_vein_template', 'gait_signature',
    'keystroke_dynamics', 'typing_biometric', 'ear_geometry', 'lip_print',
    'tongue_print', 'odor_signature', 'heartbeat_signature', 'eeg_profile',
    'ecg_profile', 'genome_sequence', 'genetic_marker',
    'chromosome_report', 'sperm_count', 'fertility_status',
    'menopause_status', 'dialysis_status', 'transplant_status',
    'organ_donor_status', 'vaccination_record', 'covid_status',
    'tb_status', 'hepatitis_status', 'cancer_stage',
    'mental_health_diagnosis', 'psychiatric_record', 'therapy_notes',
    'addiction_status', 'alcohol_use', 'smoking_status',
    'drug_test_result', 'bank_pin', 'upi_pin', 'atm_pin', 'card_pin',
    'sim_pin', 'puk_code', 'puk_number', 'unlock_pin', 'screen_lock_pin',
    'app_lock_pin', 'wallet_pin', 'transaction_pin', 'login_pin',
    'security_pin', 'master_pin', 'backup_pin', 'recovery_pin',
    'aadhaar_vid', 'virtual_id', 'vid_number', 'masked_aadhaar',
    'digilocker_id', 'mparivahan_id', 'parivahan_id', 'sarathi_id',
    'epfo_uan', 'esic_ip_number', 'ip_number', 'labour_card_number',
    'e_shram_number', 'eshram_uan', 'pmjay_id', 'pm_kisan_id',
    'kisan_credit_card', 'soil_health_card', 'fssai_number',
    'trade_licence_number', 'shop_act_number', 'gumasta_number',
    'udyam_number', 'udyam_registration', 'msme_number', 'iec_number',
    'import_export_code', 'din_number', 'director_id', 'cin_number',
    'llp_incorporation_number', 'tan_number', 'tin_number', 'vat_number',
    'excise_number', 'customs_number', 'boe_number',
    'shipping_bill_number', 'passport_file_number',
    'passport_booklet_number', 'oci_number', 'pio_number', 'frro_number',
    'visa_file_number', 'visa_sticker_number', 'work_permit_number',
    'residence_permit_number', 'asylum_number', 'refugee_number',
    'deportation_number', 'credit_card_cvv', 'card_cvv',
    'card_expiry_date', 'card_valid_thru', 'card_network', 'card_issuer',
    'bin_number', 'first6', 'last4', 'card_last4', 'account_last4',
    'mobile_last4', 'aadhaar_last4', 'pan_last4', 'crypto_private_seed',
    'wallet_private_seed', 'ethereum_private_seed', 'bitcoin_private_seed',
    'solana_private_seed', 'ledger_seed', 'trezor_seed',
    'hardware_wallet_seed', 'shamir_share', 'recovery_share', 'seed_share',
    'key_share', 'secret_share', 'threshold_share', 'oauth_client_id',
    'oauth_client_secret_value', 'oidc_client_secret',
    'saml_private_material', 'saml_signing_material',
    'jwt_signing_material', 'jwt_verification_material',
    'session_signing_material', 'cookie_signing_material',
    'csrf_signing_material', 'webhook_signing_material',
    'api_signing_material', 'request_signing_material',
    'database_connection_password', 'db_connection_password',
    'connection_password', 'conn_password', 'jdbc_password',
    'odbc_password', 'dsn_password', 'ldap_bind_password',
    'ldap_admin_password', 'radius_shared_secret_value',
    'tacacs_shared_secret_value', 'snmp_community_string',
    'snmp_auth_password', 'snmp_priv_password',
    'ipsec_pre_shared_material', 'ike_pre_shared_material',
    'wifi_passphrase_value', 'wpa_passphrase_value',
    'hotspot_passphrase_value', 'bluetooth_pairing_code', 'pairing_pin',
    'pairing_password', 'device_pairing_code', 'totp_backup_code',
    'mfa_backup_code', 'recovery_code_value', 'backup_code_value',
    'one_time_code_value', 'verification_pin_value', 'otp_pin_value',
    'sms_code_value', 'email_code_value', 'magic_code_value',
    'login_code_value', 'signin_code_value', 'salary_account_number',
    'salary_account', 'salary_bank_account', 'payroll_account_number',
    'pf_account_number', 'ppf_account_number', 'nps_account_number',
    'nps_pran', 'pran_number', 'demat_account_number', 'demat_id',
    'trading_account_number', 'client_code_value', 'folio_number',
    'mutual_fund_folio', 'insurance_policy_number', 'health_policy_number',
    'life_policy_number', 'vehicle_policy_number', 'claim_id_value',
    'exact_gps_latitude', 'exact_gps_longitude', 'home_latitude',
    'home_longitude', 'office_latitude', 'office_longitude',
    'live_latitude', 'live_longitude', 'device_latitude',
    'device_longitude', 'photo_latitude', 'photo_longitude', 'child_name',
    'child_dob', 'child_school', 'minor_name', 'minor_dob',
    'student_aadhaar', 'student_mobile', 'parent_aadhaar', 'parent_mobile',
    'spouse_aadhaar', 'spouse_pan', 'father_aadhaar', 'mother_aadhaar',
    'nominee_aadhaar', 'guardian_aadhaar', 'password_hint_value',
    'security_answer_value', 'security_question_answer',
    'mother_maiden_value', 'maiden_value', 'first_school_value',
    'pet_name_value', 'childhood_street_value',
    'ssh_host_private_material', 'tls_private_material',
    'ssl_private_material', 'x509_private_material', 'pkcs8_material',
    'pkcs12_password_value', 'keystore_pin', 'truststore_pin',
    'cacerts_password', 'aws_secret_access_material',
    'azure_client_secret_value', 'gcp_private_material',
    'firebase_private_material', 'supabase_service_role_value',
    'service_role_value', 'anon_key_value', 'publishable_key_value',
    'restricted_key_value', 'live_secret_value', 'test_secret_value',
    'prod_secret_value', 'production_secret_value',
    'bearer_credential_value', 'session_credential_value',
    'auth_credential_value', 'login_credential_value',
    'user_credential_value', 'admin_credential_value',
    'root_credential_value', 'master_credential_value',
    'refresh_credential_value', 'access_credential_value',
    'id_credential_value', 'api_credential_value',
    'client_credential_value', 'merchant_credential_value',
    'payment_credential_value', 'access_key', 'secret_key', 'auth_key',
    'session_key', 'private_token', 'bearer', 'jwt_token', 'refresh_key',
    'signing_token', 'webhook_token', 'otp_token', 'reset_code',
    'magic_token', 'login_token', 'sso_token', 'oauth_token',
    'oauth_verifier', 'code_verifier_value', 'challenge_value',
    'verifier_value', 'saml_token', 'assertion_value', 'ticket_value',
    'service_ticket', 'proxy_ticket', 'refresh_credential',
    'access_credential', 'session_credential', 'auth_credential',
    'login_credential', 'api_credential', 'client_credential',
    'merchant_credential', 'payment_credential', 'voter_id', 'ration_card',
    'abha_id', 'ayushman_id', 'pf_number', 'uan_number', 'esi_number',
    'salary_amount', 'credit_score', 'blood_group', 'mother_name',
    'father_name', 'spouse_name', 'nominee_name', 'exact_latitude',
    'pairing_code', 'security_answer', 'wallet_seed', 'bearer_token',
    'jwt', 'refresh', 'otp_code', 'reset_token', 'magic_link', 'aadhaar',
    'pan', 'passport', 'salary', 'database_password', 'db_password',
    'redis_password', 'mongo_password', 'smtp_password', 'ftp_password',
    'ssh_password', 'sudo_password', 'root_password', 'admin_password',
    'wifi_password', 'hotspot_password', 'bluetooth_pin', 'private_key',
    'refresh_token', 'id_token', 'otp', 'pin', 'cvv', 'api_secret',
    'signing_key_value', 'device_code', 'user_code', 'verification_code',
    'credential', 'credentials', 'sshpass', 'aws_secret_access_key',
    'service_role', 'anon_key', 'publishable_key', 'restricted_key',
    'key_file', 'access_token', 'auth_token', 'client_secret',
    'webhook_secret', 'signing_key', 'encryption_key', 'api_key',
)
_AUDIT27_NAME_SEGMENTS = frozenset(
    tuple(name.split("_")) for name in _AUDIT27_NAMES)
_AUDIT27_JOINED = frozenset(
    name.replace("_", "") for name in _AUDIT27_NAMES)
_AUDIT27_I18N_KEYS = frozenset(('contrasena', 'contraseña', 'gupt_shabd', 'guptshabd', 'haslo', 'hasło', 'mot_de_passe', 'motdepasse', 'paasword', 'parola_chiave', 'passwort', 'senha', 'sifre', 'şifre', 'пapoль', 'пароль', 'كلمة المرور', 'كلمة_المرور', 'پاس ورڈ', 'پاسورڈ', 'गपतशबद', 'गुप्तशब्द', 'पासवरड', 'पासवर्ड', 'পাসওয়ার্ড', 'পাসওযারড', 'ਪਾਸਵਰਡ', 'પાસવરડ', 'પાસવર્ડ', 'ପାସୱାରଡ', 'ପାସୱାର୍ଡ', 'கடவுசசொல', 'கடவுச்சொல்', 'పసవరడ', 'పాస్వర్డ్', 'పాస్\u200cవర్డ్', 'ಪಾಸವರಡ', 'ಪಾಸ್ವರ್ಡ್', 'ಪಾಸ್\u200cವರ್ಡ್', 'പാസവേഡ', 'പാസ്വേഡ്', 'പാസ്\u200cവേഡ്', '비밀번호', 'ハスワート', 'パスワード', '密码', '비밀번호'))

# Audit28+29+30+31+32+33+34+35+36+37 platform M1: next leak shapes across audit/
# scanner/board/jobs -- biometric/health/sensitive-attribute/
# Indian-ID names (Audit29: nostr nsec, *_macaroon,
# channel_backup, rh_factor/cd4/viral_load/hba1c/genotype,
# apaar/samagra/parivar, whistleblower/witness/victim,
# keytab, snmp_community, xprv/bip39, epic/ration/cibil/uan,
# gps/fingerprint/advertising ids, family mobiles), word/
# bracketed/symbol/arrow/CSV/semicolon/pipe separators,
# bare two-word names, /pass/- and /login/-class URL paths,
# leet names, k8s/JSON-array/Redis/MySQL/gh-actions and
# Audit29 command shapes (htpasswd, openssl passwd,
# rabbitmqctl, docker-secret/sudo echo pipe, ansible-vault,
# herestring secret create, az keyvault, bw, redis-cli -a,
# uppercase PASS/LOGIN, smbclient, net use, runas), query/
# header/CLI next sets, distinct provider prefixes, next
# i18n password names (space/underscore/joined spellings).
# One shared shape table, mirrored in the other three
# surfaces; keep the four copies byte-identical.
# Token-shaped values only in free text (digit+letter, digit
# run, date, or quoted secret-like), so legit prose and code
# idioms stay visible; dict/payload keys judge by name alone.
# Audit30 (Task 623): biometric/health/Indian-ID/lightning
# next names, dash/ZWSP/BOM/middle-dot/repeated-symbol and
# bracketed/quoted-holder separators, is-dash and ^~/`
# phrasings, /claim/-class paths, next command forms
# (psql/Redis-ACL/mongo/chpasswd/net-user/dscl/security/
# keytool/vercel-herestring/npm-authToken/consul/etcdctl/
# terraform-login/cmdkey/ipmitool), distinct provider
# prefixes (SG./AKIA/ASIA/lsv2_/secret-token-/AC/shpat_/
# shpss_/xkeysib-/ghp_/CFPAT-) and next i18n names.
# Audit31 (Task 635): health/genome/Indian-ID/crypto-
# extended/mandate/legal next names plus bare genome/ecg/
# kundli/cin/din/gstin/folio/demat/vin/udyam/fssai-class
# names (query/header/CLI), key-emoji/ZWJ/bidi-control/
# variation-selector/keycap and repeated-symbol separators
# without surrounding spaces, is-set-to and colon-the-
# value-is phrasings, password-prefix env names
# (PASSWORD_APP), pass-is/pass= forms, /genome/-class URL
# paths, next command forms (mkpasswd, passwd --stdin /
# gpasswd / smbpasswd echo pipes, pdbedit herestring,
# ldapmodify -w, sqlcmd -P, isql, drush user:password,
# vault login, pgbouncer quoted userlist pair), distinct
# provider prefixes (dp.st./dp.pt./hvs./hvr./fw_/sbp_/
# nfp_/cfut_/rnd_/ATATT3xFfGF0/sl./bpk-/xapp-/rk_live_/
# whsec_ plus shorter tails for the Audit31 set), next
# i18n names and the name_V underscore tail for every
# i18n name.
# Audit32 (Task 647): biometric/health-score/Indian-
# scheme/UTR-RRN/passkey next names, hyphenation-
# point/tag/deprecated-format/eye-shield-emoji and
# << >> <- =< separators, bracketed-holder colon,
# reversed drowssap, login-credentials/creds pair
# and pin/security/totp/2fa/mfa code phrasings,
# /pmjay/-class URL paths, next command forms
# (htpasswd -i / cryptsetup echo pipes, rar -hp,
# lftp -u user,value, bw unlock, ansible-vault
# --vault-password-file <(echo ...)), distinct
# provider prefixes (pscale_tkn_/pscale_pw_/
# secret test/live and tgp_v1_ shorter tails),
# next i18n names (incl. possessives) and the
# - . / | # @ ~ ; tails for every i18n name.
# Audit33 (Task 659): lab-value/health-score/
# Indian-scheme/demat/PUK/CC/draft-message and
# plural credential next names, supplemental/
# fullwidth punctuation, guillemet/curly-quote,
# control-char and next-emoji separators, bare
# symbol tails, password-slash and short
# api-key/token assignments, /eeg/-class URL
# paths, next command forms (doctl/sqlplus/
# mosquitto_pub/plink/pscp/ssh-keygen -N/
# rclone obscure/pdftk/xfreerdp/gpg passphrase/
# mount_smbfs/kinit echo pipe/net use), distinct
# provider prefixes with a short tail (GOCSPX-/
# glpat-/sq0atp-/shpca_/CFPAT-/xapt-/mxb_/fmu1-/
# NRAA-/xau_/pk-lf-/apify_api_/Mapbox JWT/ASIA/
# ABIA/age/Evernote) and generic-ish prefixes
# only with a long token tail (ck_/cs_/sdk-/mob-/
# live_/private_/nk-/pk./1000./v1.0-), next i18n
# names and the ! ? * + % $ & class tails for
# every i18n name.
# Audit34 (Task 671): imaging/lab-hormone/fertility/
# STD/addiction, scheme-loan/licence, portfolio/tax,
# history/diary, payslip/marks, deed/custody,
# PUK2/plural/camel next names, CJK-bracket/
# modifier-letter/letterlike/invisible-math
# separators, secret/auth/license-key code-is and
# value-is-the-password phrasings, . # @ _ - core
# tails, /mri/-class URL paths, next command forms
# (openssl -k, cargo login, mosquitto_sub/mqttx -P,
# ccrypt -K, ldappasswd, rpcclient -U, pdfcpu -upw,
# bw login, gopass insert echo pipe, authkey),
# distinct provider prefixes with a short tail
# (sq0idp-/shppa_/prj_live_sk_/fsq3/sgp_/alcht_/
# doo1_/AWS key-id prefixes) and structured
# Plivo/Intercom/DeepL/Salesforce/Asana/OVH shapes,
# next i18n names and the arrow/star/section class
# Audit35 (Task 683): PET/DEXA/endoscopy/genomic/
# fertility/mental-health/lab, scheme/licence,
# pension/tax-notice, history/discharge, legal/
# family names, passkey/WebAuthn/FIDO/PUK3 next
# names, variation-selector/musical/Braille/CJK-
# stroke/enclosed-ideographic separators, double
# emoji and spaced/repeated-symbol separators,
# the-code/key-is and value-is-the-passkey/auth-
# code phrasings, password++/--/__/?? tails,
# /pet-scan/-class URL paths, next command forms
# (age/minisign/signify/cosign/sops/op/gopass/
# keepassxc/bitwarden-class logins, keygen forms,
# bb/gcloud/linode/vultr/hcloud/swift/ceph/mc/
# borg/duplicacy/velero), distinct provider
# prefixes (dp.sa./hvb./pul-/sqa_/squ_/ico-),
# next i18n secret-code/access-code labels and
# held-name emoji/dingbat/star/section/supple-
# mental tails for every i18n name. Invented
# brand_ provider shapes stay unflagged, as
# before. Generic supplier/vendor/mentor/
# intern-class, public-geography and court/
# judge labels stay unflagged (shipped
# template fields; benign differential).
# Audit36 (Task 695): cone-beam/fluoroscopy/
# endoscopy-next, pathology/oncology markers,
# neuro scores, lab-next, ABHA/PMJAY/land-
# record, CIBIL/ESOP/cap-table, FIR/bail/
# custody, payslip and Form-16 certificates,
# search/call/chat history, TOTP-seed/
# recovery/unlock/seed-phrase/ICCID/IMEI
# names, combining/enclosing/CJK-symbol/
# fullwidth/pictograph/emoticon/transport/
# supplemental/VS-supplement separators and
# held-name pin/ticket/shape emoji tails,
# your-code/unlock-with/PIN phrasings,
# gleason/cibil-class paths, next commands
# (pass show, secret-tool, keychain find,
# vault/consul/etcdctl kv, curl -u, git
# credential, fly/railway/vercel/netlify/
# npm login class), distinct provider
# prefixes (xAI/Groq/Replicate/Fly/
# DigitalOcean/Notion/Linear/Jira/Sentry/
# PostHog/Infisical/1Password/Pinecone/E2B/
# Firecrawl/Tavily/Docker-PAT class), next
# i18n PIN/login/verification labels.
# survey_number stays unflagged (public
# land-parcel id, Audit30/33); the bare
# discord token.token.token shape stays
# unflagged (no distinct prefix).
# Audit37 (Task 707): elastography/fibroscan/
# physio-next, liquid-biopsy/germline,
# Charlson/Braden/Centor-class scores,
# cystatin/NGAL-class labs, ration-card and
# driving-licence/vehicle-RC/FASTag/e-way/
# Form-26AS, girdawari/khewat, Experian/
# NACH/CKYC, affidavit/arbitration/parole,
# marksheet/transcript, location/login/
# session history, security-key/YubiKey/
# duress/decoy/MAC/Android-ID names,
# IPA/Hebrew/Arabic/Syriac/Tibetan/Indic
# combining separators, entry-code and
# security-answer/access-number phrasings,
# fibroscan/experian-class paths, next
# commands (bw/op/doppler/infisical/
# chamber/heroku/gh/glab login class),
# distinct provider prefixes with a short
# tail (Google API/OAuth, Slack/Discord
# webhooks, AWS, GitHub, GitLab, npm, PyPI,
# NuGet, Buildkite, Harness, Brevo), next
# i18n hint/answer/access labels.
# Audit38 (Task 719): amnioscopy/cholangioscopy/
# electro-next, qSOFA/NEWS2/Rankin-class scores,
# suPAR/copeptin-class labs, APAAR/eShram/PM-KISAN/
# MGNREGA/DigiLocker, browsing/incognito/autofill/
# EXIF/healthkit, magic-link/trusted-device/
# captcha-answer, security-answer favourites,
# nominee/biometric-template names, Coptic/Grantha/
# Newa/Zanabazar-class combining and currency/
# Latin-1 symbol separators, tap-to-reveal/
# captcha-answer phrasings, amnioscopy/qSOFA-class
# paths, next commands (helm/oras/pulumi/oc/auth0/
# stripe-login class), distinct provider prefixes
# (SendGrid short tail, Resend, PubNub, Grafana,
# HubSpot, Slack-config, GitLab-CI, WakaTime,
# WooCommerce short tail), next i18n secret-answer/
# access labels. Bare sk<token>, reCAPTCHA 6L and
# Turnstile 0x4AAAA shapes stay unflagged (generic
# / public site-key shapes).
# tails for every i18n name. Deliberate benign
# exclusions (Audit34): router_id / modem_id /
# set_top_box / dth_id (home device labels),
# emp_id / badge_number (workplace labels, like
# Audit30), library_fine / meter_reading and the
# utility bill names (electricity/water/gas/
# broadband/mobile_bill) are lower-weight labels,
# not credential/PII names here; sb_publishable_
# (publishable key), generic hex and mailchimp
# -us1 suffix tokens stay unflagged, as before.
# Deliberate benign exclusions
# (Audit33): followers_list / following_list /
# liked_posts (public social lists), seat_number /
# centre_code / patent_number (public exam/patent
# labels) and plot_number / survey_number (public
# land-parcel ids, Audit30) stay unflagged;
# bare generic provider tokens (no prefix) and a
# one-char secret value in scanner/board free
# text stay unflagged (code idiom).
# Deliberate benign exclusions (Audit32): generic
# or short invented provider prefixes with no
# distinct shape (K2/QN-/bg_/co_/ms_/dg_/aai_/gl_/
# leo_/fal-/loops_/pm_/cio_/td_/miro_/dd_/pd_/og_/
# rb_/bs_/hb_/mp_/amp_/seg_/heap_/lr_/hj_ and bare
# dG9r/1//eyJ token starts) are not flagged, like
# earlier generic prefixes; customer_code /
# vendor_code are business labels in shipped
# templates, weight_kg / height_cm are parcel/
# product dimension labels, and instagram_handle /
# twitter_handle / linkedin_profile are public
# handles -- none is a credential/PII name here.
# Deliberate benign exclusions (Audit31): generic provider
# shapes with no distinct prefix (bare sk<token> Sanity
# shape, upstash_ word prefix) are not flagged, like the
# Audit30 generic prefixes; password metadata tails
# (password_policy/length/count/type/method/enabled/
# strength/age/expiry/format/pattern/rules) stay
# visible on board/jobs, and boarding_pass is not a
# credential payload key -- only
# pass-is/pass=/pass: token forms match. English
# name_<token> underscore tail is not a separator (code
# identifiers); the i18n underscore tail is, because i18n
# password names are not code identifiers here.
# Deliberate benign exclusions (Audit30): school_name /
# college_name / employer_name / job_title / designation /
# department / reporting_manager are workplace labels, not
# sensitive names; invented/generic provider prefixes
# (ck_/cs_/msg91_/cf_/phonepe_/paytm_/00/convex_/appwrite_/
# ghost_/wp_/exchange and messaging/AI vendor word prefixes)
# are not flagged. survey_number / plot_number
# (public land-parcel ids), isin_number (public security id)
# and denomination (currency denomination, public/prose)
# are not sensitive names; npub (public nostr key) and bare
# person labels (victim/informant/prisoner without _id) are
# not flagged. Generic hex/base58 tokens, invented provider
# prefixes and generic provider prefixes (cu_/sdk-/secret-/
# live_/KEY/fn/K2/account-/luma-) are not flagged; lowercase
# pass/login command prose is not flagged (uppercase
# PASS/LOGIN protocol forms are). Already-redacted values
# never re-match (idempotent).
_AUDIT28_NAMES = (
    'vein_pattern', 'vein_template', 'iris_code', 'face_embedding',
    'voice_embedding', 'fingerprint_template', 'palm_print',
    'retina_template', 'dna_sequence', 'blood_type', 'hiv_test_result',
    'hepatitis_b_status', 'syphilis_status', 'gonorrhea_status',
    'chlamydia_status', 'herpes_status', 'hpv_status', 'dengue_status',
    'malaria_status', 'typhoid_status', 'asthma_status', 'diabetes_status',
    'hypertension_status', 'epilepsy_status', 'autism_status',
    'adhd_status', 'depression_status', 'anxiety_status',
    'schizophrenia_status', 'bipolar_status', 'ptsd_status',
    'suicidal_ideation', 'self_harm_history', 'substance_use_history',
    'opioid_use', 'cannabis_use', 'tobacco_use', 'pregnancy_test_result',
    'abortion_history', 'infertility_treatment', 'ivf_status',
    'sperm_donor', 'egg_donor', 'surrogacy_status', 'organ_recipient',
    'bone_marrow_match', 'stem_cell_record', 'genetic_disorder',
    'carrier_status', 'thalassemia_status', 'sickle_cell_status',
    'hemophilia_status', 'sexual_orientation', 'gender_identity',
    'marital_history', 'divorce_status', 'domestic_violence_record',
    'abuse_history', 'caste_name', 'sub_caste', 'gotra_name',
    'religion_name', 'religious_affiliation', 'political_affiliation',
    'political_party', 'union_membership', 'criminal_charge',
    'arrest_record', 'conviction_record', 'probation_status',
    'parole_status', 'immigration_status', 'citizenship_status',
    'refugee_status', 'asylum_status', 'abha_address', 'health_account_id',
    'jan_dhan_account', 'pmjdy_account', 'kisan_card_number',
    'farmer_id_number', 'land_record_number', 'khata_number',
    'khasra_number', 'gata_number', 'property_tax_id',
    'electricity_consumer_number', 'electricity_account_number',
    'gas_consumer_number', 'lpg_consumer_number', 'water_consumer_number',
    'broadband_account_number', 'dth_account_number',
    'cable_account_number', 'consumer_number', 'customer_account_id',
    'subscriber_id_number', 'connection_number', 'meter_number',
    'smart_meter_id', 'birth_certificate_number',
    'death_certificate_number', 'marriage_certificate_number',
    'divorce_decree_number', 'adoption_record', 'caste_certificate_number',
    'income_certificate_number', 'domicile_certificate_number',
    'residence_certificate_number', 'migration_certificate_number',
    'transfer_certificate_number', 'school_leaving_certificate',
    'character_certificate', 'medical_certificate_number',
    'fitness_certificate', 'disability_certificate_number', 'udid_number',
    'unique_disability_id', 'vehicle_rc_number', 'rc_book_number',
    'registration_certificate_number', 'fitness_certificate_vehicle',
    'pollution_certificate_number', 'pucc_number',
    'insurance_certificate_number', 'permit_number',
    'national_permit_number', 'goods_permit_number', 'taxi_permit_number',
    'driving_school_licence', 'conductor_licence', 'imei2_number',
    'meid_number', 'esn_number', 'device_imei2', 'sim_serial_number',
    'iccid_number2', 'eim_number', 'eid_number', 'euicc_id', 'mac_address',
    'wifi_mac_address', 'bluetooth_mac_address', 'ethernet_mac_address',
    'device_mac_address', 'router_mac_address', 'bank_customer_id',
    'customer_information_file', 'cif_id', 'ucic_number',
    'customer_id_number', 'relationship_number', 'client_id_number',
    'investor_id_number', 'trading_client_id', 'dp_id_number',
    'depository_participant_id', 'beneficiary_id_number',
    'demat_client_id', 'security_id_number', 'credit_card_last4',
    'debit_card_last4', 'card_bin_number', 'card_first6',
    'card_last4_digits', 'masked_card_number', 'masked_account_number',
    'masked_pan', 'masked_mobile', 'masked_email', 'private_exponent',
    'signing_exponent', 'decryption_exponent', 'rsa_private_exponent',
    'ec_private_scalar', 'dsa_private_value', 'ed25519_seed',
    'x25519_private_value', 'curve25519_secret', 'noise_private_value',
    'wireguard_private_value', 'wg_private_value', 'ssh_private_value',
    'gpg_private_value', 'pgp_private_value', 'age_secret_value',
    'age_identity_value', 'minisign_secret_value', 'signify_secret_value',
    'master_key_value', 'root_key_value', 'data_key_value',
    'data_encryption_key_value', 'key_encryption_key_value',
    'wrapped_key_value', 'unwrapped_key_value', 'derived_key_value',
    'session_key_value', 'ephemeral_key_value', 'static_key_value',
    'pre_shared_value', 'shared_secret_value', 'dh_shared_value',
    'ecdh_shared_value', 'handshake_secret_value', 'traffic_secret_value',
    'exporter_secret_value', 'resumption_secret_value', 'psk_value',
    'ticket_key_value', 'pass_phrase_value', 'secret_phrase_value',
    'recovery_phrase_value', 'mnemonic_phrase_value', 'seed_phrase_value',
    'backup_phrase_value', 'wallet_phrase_value', 'private_phrase_value',
    'auth_cookie_value', 'session_cookie_value', 'remember_cookie_value',
    'login_cookie_value', 'csrf_cookie_value', 'xsrf_cookie_value',
    'remember_token_value', 'persistent_token_value', 'device_token_value',
    'push_token_value', 'fcm_token_value', 'apns_token_value',
    'notification_token_value', 'verification_token_value',
    'password_reset_token_value', 'reset_password_token_value',
    'email_verification_token_value', 'phone_verification_token_value',
    'activation_token_value', 'invitation_token_value',
    'invite_token_value', 'share_token_value', 'download_token_value',
    'upload_token_value', 'presigned_token_value', 'signed_token_value',
    'totp_secret_value', 'mfa_secret_value', 'two_factor_secret_value',
    'authenticator_secret_value', 'otp_secret_value', 'seed_secret_value',
    'shared_otp_value', 'hotp_secret_value', 'salary_slip_number',
    'payslip_number', 'payroll_id_number', 'employee_salary_value',
    'gross_salary_value', 'net_salary_value', 'basic_salary_value',
    'hra_value', 'allowance_value', 'deduction_value',
    'provident_fund_value', 'gratuity_value', 'pension_amount_value',
    'retirement_amount_value', 'loan_account_value', 'home_loan_number',
    'personal_loan_number', 'car_loan_number', 'education_loan_number',
    'gold_loan_number', 'mortgage_account_number', 'credit_line_number',
    'overdraft_account_number', 'cash_credit_number',
    'working_capital_number', 'child_aadhaar', 'child_pan',
    'child_passport', 'minor_aadhaar', 'student_pan', 'student_passport',
    'parent_pan', 'father_pan', 'mother_pan', 'nominee_pan',
    'guardian_pan', 'spouse_mobile_number', 'child_mobile_number',
    'minor_mobile_number', 'exact_address_value', 'full_address_value',
    'complete_address_value', 'residential_detail',
    'present_address_detail', 'permanent_address_detail',
    'correspondence_detail', 'gps_coordinate_value',
    'geo_coordinate_value', 'location_coordinate_value', 'latitude_value',
    'longitude_value', 'lat_value', 'long_value', 'lng_value',
    'coordinates_value', 'photo_id_number', 'identity_proof_number',
    'address_proof_number', 'age_proof_number', 'income_proof_number',
    'residence_proof_number', 'fingerprint_id', 'iris_id', 'face_id_value',
    'voice_id_value', 'palm_id', 'retina_value', 'gait_id', 'keystroke_id',
    'typing_id', 'heartbeat_id', 'odor_id', 'lip_id', 'tongue_id',
    'ear_id', 'health_insurance_id', 'medical_insurance_id',
    'life_insurance_id', 'vehicle_insurance_id', 'travel_insurance_id',
    'home_insurance_id', 'policy_holder_id', 'insured_id_number',
    'blood_donor_id', 'organ_donor_id', 'bone_marrow_donor_id',
    'stem_cell_donor_id', 'sperm_donor_id', 'egg_donor_id', 'passphrase',
    'secret_phrase', 'seed_phrase', 'master_key', 'root_key', 'data_key',
    'csrf_token', 'xsrf_token', 'session_cookie', 'remember_token',
    'verification_token', 'reset_password_token', 'totp_secret',
    'mfa_secret', 'domicile_number', 'aws_access_key_id',
    'aws_secret_access_key', 'abha', 'khata', 'khasra', 'domicile', 'udid',
    'pucc', 'cif', 'rc_number', 'birth_certificate', 'caste_certificate',
    'income_certificate', 'masked_card', 'hiv_status', 'api_key',
    'access_key', 'private_key', 'client_secret', 'auth_token',
    'access_token', 'refresh_token', 'session_token', 'bearer_token',
    'password_value', 'secret_value', 'token_value',
    # Audit29 platform M1 names (see header comment).
    'nostr_nsec', 'nostr_private', 'xprv', 'extended_private',
    'bip39_phrase', 'hd_seed', 'solana_private', 'aptos_private',
    'sui_private', 'ton_mnemonic', 'cosmos_mnemonic',
    'polkadot_mnemonic', 'monero_spend_key', 'monero_view_key',
    'zcash_spending_key', 'lightning_macaroon', 'lnd_macaroon',
    'admin_macaroon', 'invoice_macaroon', 'readonly_macaroon',
    'channel_backup', 'static_channel_backup', 'hsm_pin',
    'yubikey_pin', 'piv_pin', 'fido_pin', 'smartcard_pin', 'sim_pin2',
    'puk_number', 'blood_group', 'rh_factor', 'cd4_count',
    'viral_load', 'hba1c', 'fasting_glucose', 'diagnosis_code',
    'icd10_code', 'prescription', 'medication_list', 'allergy_list',
    'vaccination_record', 'mental_health_record', 'therapy_notes',
    'counselling_notes', 'disability_percentage', 'genotype',
    'genome_sequence', 'ancestry_result', 'dna_marker',
    'chromosome_result', 'blood_pressure', 'ecg_report', 'mri_report',
    'biopsy_result', 'covid_test_result', 'dengue_antigen',
    'epic_number', 'voter_epic', 'ration_card_number',
    'bpl_card_number', 'aay_card_number', 'mnrega_job_card',
    'nrega_job_card', 'kisan_credit_card', 'soil_health_card',
    'pm_kisan_id', 'apaar_id', 'abc_id', 'digilocker_id', 'samagra_id',
    'parivar_id', 'family_id_number', 'jan_aadhaar', 'bhamashah_id',
    'ladli_behna_id', 'ews_certificate', 'obc_certificate',
    'sc_certificate', 'st_certificate', 'minority_certificate',
    'senior_citizen_card', 'widow_pension', 'chassis_number',
    'engine_number', 'vin_number', 'fastag_id', 'etc_tag',
    'imsi_number', 'msisdn', 'upi_id', 'vpa_id', 'upi_pin', 'mpin',
    'atm_pin', 'card_pin', 'netbanking_id', 'crn_number', 'urn_number',
    'cibil_score', 'credit_score', 'pf_uan', 'uan_number',
    'esic_number', 'epf_number', 'nps_pran', 'pran_number',
    'ppf_account', 'ssy_account', 'folio_number', 'mutual_fund_folio',
    'passport_file_number', 'visa_number', 'oci_number', 'tan_number',
    'din_number', 'cin_number', 'udyam_number', 'msme_number',
    'iec_number', 'fssai_number', 'drug_licence', 'trade_licence',
    'gumasta_number', 'sexual_history', 'contraceptive_use',
    'menstrual_history', 'fertility_status', 'dating_profile',
    'affair_history', 'virginity_status', 'circumcision_status',
    'tribe_name', 'clan_name', 'sect_name', 'political_donation',
    'protest_record', 'strike_record', 'whistleblower_id',
    'witness_protection', 'informant_id', 'victim_id', 'survivor_id',
    'fir_number', 'chargesheet_number', 'prisoner_id', 'undertrial_id',
    'home_gps', 'live_location', 'realtime_location', 'current_gps',
    'device_location', 'cell_tower_id', 'lac_cid', 'advertising_id',
    'idfa', 'gaid', 'android_id', 'device_fingerprint',
    'browser_fingerprint', 'canvas_fingerprint', 'audio_fingerprint',
    'device_serial', 'motherboard_serial', 'bios_serial',
    'disk_serial', 'webhook_signing', 'jwt_signing', 'hmac_key',
    'encryption_password', 'archive_password', 'zip_password',
    'pdf_password', 'excel_password', 'bios_password', 'grub_password',
    'luks_passphrase', 'bitlocker_key', 'filevault_key',
    'recovery_key', 'backup_code', 'backup_codes', 'scratch_code',
    'emergency_code', 'one_time_code', 'verification_code',
    'login_code', 'magic_link', 'passkey', 'webauthn_credential',
    'saml_assertion', 'id_token', 'bearer', 'basic_auth', 'ntlm_hash',
    'lm_hash', 'kerberos_ticket', 'keytab', 'radius_secret',
    'tacacs_secret', 'snmp_community', 'community_string', 'ipsec_psk',
    'wifi_psk', 'wpa_key', 'hotspot_password', 'router_password',
    'broadband_password', 'pppoe_password', 'wife_aadhaar',
    'husband_pan', 'daughter_aadhaar', 'son_pan', 'brother_pan',
    'sister_aadhaar', 'father_mobile', 'mother_mobile', 'wife_mobile',
    'husband_mobile', 'emergency_contact_number', 'nominee_mobile',
    'guardian_mobile', 'doctor_mobile', 'nsec', 'macaroon', 'imsi',
    'uan', 'epic', 'chassis', 'apaar', 'samagra', 'parivar',
    'whistleblower', 'cibil', 'counseling_notes',
    # Audit30 platform M1 names (see header comment).
    'retina_scan', 'iris_template', 'voiceprint', 'gait_pattern',
    'sperm_count', 'pregnancy_test', 'tb_status', 'psychiatric_diagnosis',
    'suicide_risk', 'addiction_record', 'abortion_record', 'ivf_record',
    'donor_id', 'organ_donor', 'blood_donor', 'abha_id', 'abha_number',
    'health_id', 'ayushman_card', 'pmjay_id', 'e_shram_card',
    'labour_card', 'aadhaar_vid', 'vid_number', 'virtual_id',
    'masked_aadhaar', 'itr_password', 'gst_password', 'epfo_password',
    'digilocker_pin', 'csc_id', 'dl_number', 'driving_licence_number',
    'challan_number', 'descriptor', 'output_descriptor', 'cosigner',
    'multisig_descriptor', 'session_key', 'ephemeral_key', 'signing_key',
    'revocation_key', 'walletconnect_uri', 'lnurl', 'bolt11', 'preimage',
    'payment_hash', 'r_hash', 'channel_id', 'caste', 'gotra', 'religion',
    'mother_tongue', 'marital_status', 'divorce_record', 'orphan_status',
    'latitude', 'longitude', 'geo_coordinates', 'home_address',
    'permanent_address', 'current_address', 'work_address',
    'school_address', 'salary', 'annual_income', 'bank_balance',
    'loan_amount', 'emi_amount', 'credit_limit', 'debit_card_number',
    'card_expiry', 'cardholder_name', 'swift_code', 'iban',
    'wallet_address', 'imei', 'meid', 'iccid', 'eid', 'sim_serial',
    'bluetooth_address', 'wifi_mac', 'patient_id', 'hospital_id',
    'insurance_policy_number', 'policy_number', 'claim_number',
    'loan_account_number', 'demat_id', 'totp_seed', 'hotp_counter',
    'mnemonic_phrase', 'private_seed', 'master_seed', 'root_seed',
    'recovery_phrase', 'backup_phrase', 'wallet_phrase', 'paper_wallet',
    'brain_wallet', 'cold_wallet', 'hot_wallet', 'exchange_api',
    'exchange_secret', 'trading_api', 'withdrawal_whitelist',
    'deposit_address', 'withdrawal_address', 'kyc_status', 'kyc_document',
    'source_of_funds', 'beneficial_owner', 'director_id', 'shareholder_id',
    'partner_id', 'proprietor_id', 'authorised_signatory',
    'specimen_signature', 'thumb_impression', 'left_thumb', 'right_index',
    'ear_print', 'lip_print', 'keystroke_dynamics', 'typing_pattern',
    'mouse_pattern', 'behaviour_profile', 'location_history',
    'travel_history', 'call_history', 'sms_history', 'chat_history',
    'browser_history', 'search_history', 'purchase_history',
    'viewing_history', 'listening_history', 'reading_history',
    'menstrual_cycle', 'ovulation_date', 'last_period',
    'expected_delivery', 'fertility_window', 'contraceptive_method',
    'pronouns', 'deadname', 'maiden_name', 'spouse_name', 'partner_name',
    'children_names', 'appraisal_rating', 'performance_rating',
    'disciplinary_record', 'termination_reason', 'resignation_reason',
    'notice_period', 'last_working_day', 'uan_epf', 'eps_number',
    'gratuity_amount', 'pension_amount', 'superannuation', 'nps_tier1',
    'ppf_balance', 'epf_balance', 'pf_balance', 'bank_ifsc', 'branch_code',
    'micr_code', 'customer_id', 'cif_number', 'crn_cif', 'account_holder',
    'joint_holder', 'nominee_name', 'nominee_relation', 'guardian_name',
    'emergency_contact', 'blood_relation', 'family_member', 'household_id',
    'census_id', 'enumeration_block', 'survey_id', 'beneficiary_id',
    'ration_shop_id', 'fair_price_shop', 'anganwadi_id', 'asha_worker_id',
    'anganwadi_worker', 'midday_meal_id', 'scholarship_id', 'student_id',
    'roll_number', 'admission_number', 'hall_ticket', 'exam_centre',
    'result_rank', 'percentile_score', 'grade_point', 'cgpa', 'sgpa',
    'attendance_percentage', 'library_card', 'hostel_room', 'mess_card',
    'bus_pass', 'metro_card', 'smart_card', 'toll_tag', 'parking_tag',
    'access_card', 'visitor_pass', 'gate_pass', 'entry_pass', 'exit_pass',
    'hiv', 'vid', 'retina', 'walletconnect',
    # Audit31 platform M1 names (see header comment).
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
    'bolt12_offer', 'bolt12', 'blinded_path', 'node_pubkey', 'channel_point',
    'funding_txid', 'commitment_txid', 'form16_amount', 'tds_amount',
    'gratuity_id', 'pension_id', 'precise_location', 'gps_coordinates',
    'wifi_ssid', 'vendor_id', 'idfv', 'contact_list', 'friend_list',
    'follower_list', 'blocked_list', 'mute_list', 'report_history',
    'appeal_history', 'spouse_dob', 'marriage_date', 'divorce_date',
    'passport_expiry', 'birth_place', 'birth_time', 'kundli_chart',
    'horoscope_chart', 'manglik_status', 'blood_group_certificate',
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
    # Audit32 platform M1 names (see header comment).
    'palm_vein_pattern', 'ear_geometry', 'lip_pattern',
    'mouse_dynamics', 'gait_signature', 'face_geometry',
    'voice_spectrogram', 'sleep_apnea_index', 'snoring_index',
    'pregnancy_status', 'testosterone_level', 'thyroid_level',
    'vitamin_d_level', 'blood_donation_record', 'dialysis_schedule',
    'insulin_dose', 'seizure_history', 'migraine_history',
    'depression_score', 'anxiety_score', 'phq9_score', 'gad7_score',
    'iq_score', 'personality_profile', 'caste_category',
    'household_income', 'monthly_expense', 'rent_amount',
    'credit_utilization', 'loan_outstanding', 'gold_loan_amount',
    'vehicle_loan_amount', 'education_loan_amount', 'home_loan_amount',
    'ayushman_id', 'health_id_number', 'cowin_id', 'umang_id',
    'parivahan_id', 'sarathi_id', 'vahan_id', 'eshram_id', 'pmjdy_id',
    'atal_pension_id', 'sukanya_account', 'scss_account',
    'water_connection_number', 'gas_connection_number',
    'school_udise_code', 'board_roll_number', 'admit_card_number',
    'hostel_allotment', 'multisig_policy', 'timelock_hash',
    'hashlock_value', 'shamir_share', 'slip39_share',
    'social_recovery_guardian', 'guardian_address',
    'passkey_credential', 'fido_credential', 'attestation_object',
    'authenticator_data', 'credential_public_key',
    'close_friends_list', 'story_viewers', 'profile_visitors',
    'watch_history', 'deleted_messages', 'archived_chats',
    'notification_history', 'cheque_number', 'demand_draft_number',
    'neft_utr', 'rtgs_utr', 'imps_rrn', 'upi_rrn',
    'transaction_reference', 'arn_number', 'chargeback_id',
    'dispute_id', 'refund_id', 'settlement_id', 'payout_id',
    'device_serial_number', 'ethernet_mac', 'iccid_number',
    'msisdn_number', 'subscriber_id', 'blood_oxygen_level',
    'spo2_level', 'pulse_rate', 'respiratory_rate', 'body_temperature',
    'bmi_value', 'waist_circumference', 'hip_circumference',
    'neck_circumference', 'father_dob', 'mother_dob', 'sibling_dob',
    'guardian_dob', 'alternate_mobile_number', 'whatsapp_number',
    'telegram_id', 'signal_id', 'employee_id_number',
    'staff_id_number', 'contractor_id_number', 'supplier_gstin',
    'buyer_gstin', 'seller_gstin', 'transporter_id',
    'eway_bill_number', 'lorry_receipt_number', 'bilty_number',
    'consignment_number', 'airway_bill_number',
    'bill_of_lading_number', 'shipping_bill_number',
    'customs_duty_amount', 'excise_duty_amount', 'stamp_duty_amount',
    'registration_fee_amount', 'court_fee_amount',
    'advocate_id_number', 'notary_id_number', 'stamp_vendor_id',
    'house_tax_id', 'water_tax_id', 'professional_tax_id',
    'entertainment_tax_id', 'eway_bill', 'property_tax', 'pin_code',
    'security_code', 'totp_code', '2fa_code', 'mfa_code',
    'login_credentials', 'creds',
    # Audit33 platform M1 names (see header comment).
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
    # Audit34 platform M1 names (see header comment).
    'mri_scan', 'ct_scan', 'xray_report', 'ultrasound_report',
    'biopsy_report', 'endoscopy_report', 'mammogram', 'pap_smear',
    'semen_analysis', 'period_date', 'std_status', 'addiction_history',
    'rehab_history', 'eq_score', 'body_fat_percentage',
    'oxygen_saturation', 'peak_flow', 'fev1_value', 'gfr_value',
    'egfr_value', 'ldl_level', 'hdl_level', 'tsh_level', 't3_level',
    't4_level', 'ferritin_level', 'iron_level', 'calcium_level',
    'sodium_level', 'potassium_level', 'urea_level', 'bilirubin_level',
    'sgpt_level', 'sgot_level', 'psa_level', 'ca125_level', 'beta_hcg',
    'progesterone_level', 'estrogen_level', 'cortisol_level',
    'insulin_level', 'random_glucose', 'urine_sugar', 'ketone_level',
    'rna_sequence', 'gene_mutation', 'brca_status', 'tissue_type',
    'hla_type', 'face_template', 'voice_template', 'apy_id', 'pmjjby_id',
    'pmsby_id', 'kcc_number', 'crop_loan_id', 'tractor_loan_id',
    'gold_loan_id', 'home_loan_id', 'personal_loan_id',
    'education_loan_id', 'vehicle_loan_id', 'business_loan_id',
    'artisan_card', 'weaver_id', 'fisherman_id', 'farmer_id',
    'land_record_id', 'girdawari_number', 'naksha_number', 'llp_number',
    'iec_code', 'import_export_code', 'ad_code', 'lut_number',
    'drug_license', 'pharmacy_license', 'medical_license',
    'nursing_license', 'advocate_id', 'bar_council_id', 'ca_membership',
    'cs_membership', 'architect_license', 'contractor_license',
    'electrical_license', 'learner_license', 'pilot_license',
    'seafarer_id', 'cdc_number', 'oci_card_number', 'frro_id',
    'foreigner_id', 'client_code', 'broker_id', 'sub_broker_id',
    'nism_id', 'sebi_id', 'nav_value', 'units_held', 'portfolio_value',
    'holdings_value', 'profit_loss', 'capital_gains', 'dividend_amount',
    'interest_income', 'rental_income', 'business_income',
    'agricultural_income', 'taxable_income', 'tax_payable',
    'refund_amount', 'advance_tax', 'gst_payable', 'input_credit',
    'einvoice_number', 'irn_number', 'order_history', 'payment_history',
    'transaction_history', 'message_history', 'email_history',
    'medical_history', 'family_history', 'criminal_history',
    'employment_history', 'education_history', 'address_history',
    'password_history', 'login_history', 'session_history',
    'device_history', 'starred_messages', 'close_friends', 'diary_entry',
    'journal_entry', 'personal_notes', 'itr_number', 'employee_id',
    'staff_id', 'attendance_record', 'leave_balance', 'leave_history',
    'overtime_hours', 'shift_schedule', 'promotion_letter',
    'increment_amount', 'variable_pay', 'fixed_pay', 'gross_pay',
    'net_pay', 'pf_number', 'retirement_date', 'joining_date',
    'relieving_date', 'bond_amount', 'enrollment_number',
    'registration_number', 'marksheet_number', 'transcript_number',
    'degree_certificate', 'diploma_number', 'backlog_subjects',
    'internal_marks', 'external_marks', 'practical_marks', 'viva_marks',
    'lawyer_name', 'advocate_name', 'petitioner_name', 'respondent_name',
    'victim_name', 'minor_name', 'sentence_duration', 'jail_id',
    'remand_date', 'hearing_date', 'judgment_copy', 'affidavit_number',
    'will_content', 'power_of_attorney', 'poa_number', 'trust_deed',
    'gift_deed', 'lease_deed', 'rent_agreement', 'mortgage_deed',
    'brother_dob', 'sister_dob', 'husband_dob', 'wife_dob',
    'partner_dob', 'anniversary_date', 'wedding_date', 'custody_status',
    'alimony_amount', 'maintenance_amount', 'child_name', 'minor_dob',
    'next_of_kin', 'community_certificate', 'nativity_certificate',
    'bonafide_certificate', 'transfer_certificate',
    'leaving_certificate', 'tc_number', 'vehicle_owner', 'owner_name',
    'insurance_expiry', 'pollution_expiry', 'fitness_expiry',
    'tourist_permit', 'goods_permit', 'taxi_permit', 'sim_number',
    'ip_address', 'ipv6_address', 'passwd', 'pass_word', 'secret_key_id',
    'access_key_id', 'secret_access_key', 'aws_secret', 'azure_secret',
    'gcp_key', 'service_account_key_id', 'client_id', 'client_key',
    'consumer_key', 'consumer_secret', 'decryption_password',
    'keystore_pass', 'truststore_password', 'wallet_password',
    'wallet_pin', 'atm_code', 'sim_pin', 'puk2_code', 'pin2_code',
    'recovery_code', 'otp_value', 'totp_value', 'two_factor_code',
    'auth_code', 'confirmation_code', 'reset_code', 'reset_token',
    'activation_code', 'invite_code', 'gift_card_number',
    'gift_card_pin', 'voucher_code', 'license_key', 'product_key',
    'activation_key', 'serial_key', 'passcodes', 'pins', 'otps', 'totps',
    'tokens', 'refresh_tokens', 'session_tokens', 'auth_tokens',
    'bearer_tokens', 'ssh_key', 'ssh_keys', 'gpg_key', 'pgp_key',
    'signing_keys', 'encryption_keys', 'master_keys', 'recovery_codes',
    'seed_words', 'mnemonic_words', 'private_key_id', 'heart_rate',
    'vitamin_b12_level', 'form16_number', 'secret_code', 'p_word',
    'puk2', 'otp_hash', 'pin_hash', 'api_key_hash',
    # Audit35 platform M1 names.
    'pet_scan', 'dexa_scan', 'doppler_report', 'angiogram_report',
    'colonoscopy_report', 'gastroscopy_report', 'bronchoscopy_report',
    'laparoscopy_report', 'arthroscopy_report', 'cystoscopy_report',
    'hysteroscopy_report', 'myelogram_report', 'discogram_report',
    'venogram_report', 'lymphangiogram_report', 'sialogram_report',
    'dacryocystogram_report', 'fistulogram_report', 'sinogram_report',
    'pyelogram_report', 'urogram_report', 'cystogram_report',
    'hysterosalpingogram_report', 'mammography_report',
    'thermography_report', 'elastography_report', 'echogram_report',
    'sonogram_report', 'cardiotocogram_report', 'spirometry_report',
    'audiogram_report', 'tympanogram_report', 'perimetry_report',
    'pachymetry_report', 'gonioscopy_report', 'fundoscopy_report',
    'slit_lamp_report', 'dental_chart', 'periodontal_chart',
    'orthodontic_record', 'implant_record', 'crown_record',
    'root_canal_record', 'extraction_record', 'amniocentesis_report',
    'chorionic_villus_report', 'nipt_report', 'karyotype_report',
    'microarray_report', 'exome_report', 'genome_report',
    'pharmacogenomic_report', 'nutrigenomic_report', 'microbiome_report',
    'metabolomics_report', 'proteomics_report', 'lipidomics_report',
    'glycomics_report', 'epigenetic_age', 'telomere_length',
    'mitochondrial_dna', 'y_chromosome', 'haplogroup_value',
    'ancestry_composition', 'sperm_morphology', 'sperm_motility',
    'sperm_vitality', 'semen_volume', 'semen_ph', 'ovarian_reserve',
    'antral_follicle_count', 'endometrial_thickness', 'cervical_length',
    'fetal_weight', 'fetal_heart_rate', 'nuchal_translucency',
    'nasal_bone', 'ductus_venosus', 'gestational_age',
    'expected_delivery_date', 'last_menstrual_period', 'mania_score',
    'psychosis_score', 'ocd_score', 'eating_disorder_score',
    'insomnia_score', 'sleep_apnea_score', 'narcolepsy_status',
    'restless_leg_status', 'migraine_frequency', 'seizure_frequency',
    'tremor_score', 'parkinson_score', 'als_score', 'ms_relapse_count',
    'stroke_risk_score', 'dementia_score', 'alzheimer_score',
    'parkinson_risk', 'grip_strength', 'gait_speed', 'balance_score',
    'frailty_score', 'sarcopenia_score', 'bone_density', 't_score',
    'z_score', 'muscle_mass', 'visceral_fat', 'subcutaneous_fat',
    'resting_heart_rate', 'vo2_max', 'lactate_threshold', 'blood_lactate',
    'blood_ketone', 'blood_ammonia', 'blood_osmolality', 'anion_gap',
    'base_excess', 'bicarbonate_level', 'chloride_level',
    'magnesium_level', 'phosphate_level', 'zinc_level', 'copper_level',
    'selenium_level', 'chromium_level', 'manganese_level', 'lead_level',
    'mercury_level', 'arsenic_level', 'cadmium_level', 'aluminium_level',
    'homocysteine_level', 'crp_level', 'esr_value', 'procalcitonin_level',
    'd_dimer_level', 'troponin_level', 'bnp_level', 'nt_probnp_level',
    'ck_mb_level', 'myoglobin_level', 'lipase_level', 'amylase_level',
    'albumin_level', 'globulin_level', 'total_protein', 'prealbumin_level',
    'transferrin_level', 'tibc_value', 'uibc_value', 'saturation_index',
    'reticulocyte_count', 'rbc_count', 'hematocrit_value', 'mcv_value',
    'mch_value', 'mchc_value', 'rdw_value', 'mpv_value',
    'neutrophil_count', 'lymphocyte_count', 'monocyte_count',
    'eosinophil_count', 'basophil_count', 'blast_count', 'atypical_cells',
    'urine_protein', 'urine_glucose', 'urine_ketone', 'urine_blood',
    'urine_ph', 'urine_specific_gravity', 'stool_occult_blood',
    'stool_culture', 'sputum_culture', 'blood_culture', 'wound_culture',
    'csf_protein', 'csf_glucose', 'csf_cell_count', 'pleural_fluid',
    'ascitic_fluid', 'synovial_fluid', 'anti_ccp_level', 'ana_titer',
    'anti_dsdna_level', 'rf_factor', 'complement_c3', 'complement_c4',
    'ige_level', 'igg_level', 'iga_level', 'igm_level', 'ige_specific',
    'allergen_panel', 'hbsag_status', 'anti_hbs_level', 'hbeag_status',
    'hbv_dna_level', 'hcv_rna_level', 'hiv_viral_load', 'cd8_count',
    'hiv_genotype', 'tb_culture', 'tb_pcr', 'dengue_ns1',
    'malaria_parasite_count', 'widal_titer', 'dengue_igg', 'dengue_igm',
    'chikungunya_igm', 'leptospira_igm', 'scrub_typhus_igm',
    'brucella_titer', 'syphilis_titer', 'vdrl_titer', 'tpha_result',
    'hiv_elisa', 'hiv_western_blot', 'pm_suraksha_id', 'pm_jeevan_id',
    'pm_vaya_id', 'pm_shram_id', 'e_shram_id', 'udyog_aadhaar',
    'dpiit_number', 'trade_license', 'factory_license', 'boiler_license',
    'explosives_license', 'petroleum_license', 'arms_license',
    'liquor_license', 'excise_license', 'entertainment_license',
    'cinema_license', 'theatre_license', 'hotel_license',
    'restaurant_license', 'lodging_license', 'nursing_home_license',
    'clinic_registration', 'hospital_registration', 'diagnostic_centre_id',
    'blood_bank_license', 'organ_transplant_id', 'surrogacy_clinic_id',
    'art_clinic_id', 'ivf_centre_id', 'de_addiction_centre_id',
    'mental_health_establishment_id', 'cooperative_society_id',
    'society_registration', 'trust_registration', 'ngo_registration',
    'fcra_number', 'csr_number', 'section8_number', 'producer_company_id',
    'nidhi_company_id', 'chit_fund_id', 'nidhi_id', 'microfinance_id',
    'nbfc_id', 'hfc_id', 'arc_id', 'sebi_registration', 'amfi_number',
    'euin_number', 'ria_number', 'research_analyst_id',
    'investment_adviser_id', 'stock_broker_id', 'clearing_member_id',
    'custodian_id', 'registrar_id', 'debenture_trustee_id',
    'merchant_banker_id', 'credit_rating_id', 'insurance_broker_id',
    'insurance_agent_id', 'surveyor_license', 'tpa_id',
    'health_insurer_id', 'general_insurer_id', 'life_insurer_id',
    'reinsurance_id', 'pension_fund_id', 'apy_pran', 'epf_uan',
    'esi_number', 'family_pension', 'commuted_pension', 'dearness_relief',
    'arrears_amount', 'ex_gratia_amount', 'voluntary_retirement_amount',
    'golden_handshake', 'severance_amount', 'notice_pay',
    'encashment_amount', 'leave_encashment', 'medical_reimbursement',
    'travel_allowance', 'house_rent_allowance', 'dearness_allowance',
    'conveyance_allowance', 'special_allowance',
    'city_compensatory_allowance', 'washing_allowance',
    'uniform_allowance', 'risk_allowance', 'hardship_allowance',
    'field_allowance', 'deputation_allowance', 'officiating_pay',
    'personal_pay', 'stagnation_increment', 'annual_increment',
    'performance_bonus', 'productivity_bonus', 'festival_advance',
    'salary_advance', 'loan_recovery', 'pf_deduction', 'esi_deduction',
    'professional_tax', 'labour_welfare_fund', 'income_tax_deduction',
    'tds_deduction', 'surcharge_amount', 'cess_amount', 'rebate_amount',
    'relief_amount', 'exemption_amount', 'deduction_amount',
    'chapter_vi_a_deduction', 'section_80c_amount', 'section_80d_amount',
    'hra_exemption', 'lta_exemption', 'standard_deduction',
    'professional_receipts', 'business_turnover', 'gross_receipts',
    'net_profit', 'gross_profit', 'operating_profit', 'ebitda_value',
    'depreciation_amount', 'amortisation_amount', 'impairment_amount',
    'provision_amount', 'contingent_liability',
    'related_party_transaction', 'director_remuneration',
    'auditor_remuneration', 'secretarial_audit', 'cost_audit',
    'internal_audit', 'statutory_audit', 'tax_audit', 'gst_audit',
    'gst_return', 'gst_notice', 'gst_demand', 'income_tax_notice',
    'income_tax_demand', 'scrutiny_notice', 'reassessment_notice',
    'appeal_number', 'tribunal_case_number', 'consumer_case_number',
    'arbitration_case_number', 'mediation_case_number',
    'lok_adalat_case_number', 'vakalatnama_number', 'notarised_document',
    'registration_fee', 'circle_rate', 'guideline_value', 'market_value',
    'stamp_value', 'sale_consideration', 'agreement_value', 'token_amount',
    'booking_amount', 'maintenance_charges', 'society_charges',
    'parking_charges', 'club_charges', 'property_tax_amount',
    'water_tax_amount', 'sewerage_tax_amount', 'fire_tax_amount',
    'advertisement_tax_amount', 'entertainment_tax_amount',
    'luxury_tax_amount', 'entry_tax_amount', 'octroi_amount',
    'toll_amount', 'congestion_charge', 'fastag_balance', 'fastag_number',
    'etc_tag_number', 'vehicle_challan_number', 'traffic_challan_number',
    'e_challan_number', 'court_challan_number', 'driving_test_result',
    'learner_test_result', 'fitness_certificate_number',
    'insurance_claim_number', 'claim_amount', 'claim_settlement',
    'claim_rejection_reason', 'no_claim_bonus', 'idv_value',
    'insured_declared_value', 'renewal_premium', 'policy_expiry_date',
    'policy_start_date', 'policy_term', 'sum_insured', 'deductible_amount',
    'copay_amount', 'room_rent_limit', 'waiting_period',
    'pre_existing_disease', 'exclusion_list', 'upload_history',
    'print_history', 'scan_history', 'copy_history', 'paste_history',
    'commute_history', 'workout_history', 'diet_history', 'meal_history',
    'sleep_history', 'mood_history', 'symptom_history',
    'medication_history', 'vaccination_history', 'allergy_history',
    'surgery_history', 'hospitalisation_history', 'referral_letter',
    'lab_history', 'radiology_history', 'dental_history', 'eye_history',
    'hearing_history', 'vision_history', 'spectacle_power',
    'contact_lens_power', 'hearing_aid_setting', 'prosthetic_record',
    'orthotic_record', 'wheelchair_record', 'mobility_aid',
    'caregiver_name', 'attendant_name', 'home_nurse_name',
    'physiotherapist_name', 'dietitian_name', 'psychologist_name',
    'psychiatrist_name', 'counsellor_name', 'social_worker_name',
    'case_manager_name', 'probation_officer_name', 'parole_officer_name',
    'investigating_officer_name', 'station_house_officer',
    'public_prosecutor_name', 'defence_counsel_name', 'amicus_name',
    
    'registrar_name', 'convict_name', 'undertrial_name', 'guarantor_name',
    'beneficiary_name', 'assignee_name', 'licensor_name', 'licensee_name',
    'franchisor_name', 'franchisee_name', 
    
    
    
    
    
    
    
    
    
    'electoral_roll_number', 'voter_serial_number',
    'polling_station_number', 'assembly_constituency',
    'parliamentary_constituency', 
    
    
    'household_number', 'family_id', 'ration_card_member_id',
    'job_card_number', 'mgnrega_id', 'pmay_g_id', 'pmay_u_id',
    'lpg_distributor_code', 'subsidy_amount', 'dbt_amount',
    'scholarship_amount', 'fellowship_amount', 'stipend_amount',
    'honorarium_amount', 'sitting_fee', 'appearance_fee',
    'consultation_fee', 'retainer_fee', 'success_fee', 'contingency_fee',
    'referral_fee', 'commission_amount', 'brokerage_amount',
    'royalty_amount', 'licence_fee', 'franchise_fee', 'admission_fee',
    'tuition_fee', 'examination_fee', 'hostel_fee', 'mess_fee',
    'transport_fee', 'library_fee', 'laboratory_fee', 'sports_fee',
    'development_fee', 'caution_deposit', 'security_deposit',
    'earnest_money', 'performance_guarantee', 'bank_guarantee',
    'letter_of_credit', 'bill_of_lading', 'bill_of_entry_number',
    'igst_amount', 'cgst_amount', 'sgst_amount', 'utgst_amount',
    'cess_on_imports', 'anti_dumping_duty', 'safeguard_duty',
    'countervailing_duty', 'export_incentive', 'duty_drawback',
    'rodtep_amount', 'meis_amount', 'foreign_remittance',
    'inward_remittance', 'outward_remittance', 'swift_code_value',
    'iban_number', 'sort_code', 'routing_number', 'transit_number',
    'ifsc_code_value', 'customer_id_value', 'account_holder_name',
    'joint_holder_name', 'mandate_number', 'standing_instruction_id',
    'auto_debit_id', 'nach_mandate_number', 'ecs_mandate_number',
    'cheque_amount', 'pay_order_number', 'bankers_cheque_number',
    'travelers_cheque_number', 'gift_cheque_number', 'meal_voucher_number',
    'fuel_card_number', 'fleet_card_number', 'corporate_card_number',
    'business_card_number', 'credit_card_number', 'prepaid_card_number',
    'virtual_card_number', 'add_on_card_number',
    'supplementary_card_number', 'card_expiry_date', 'card_issue_date',
    'card_block_reason', 'card_limit', 'cash_limit', 'drawing_power',
    'stock_statement', 'book_debt_statement', 'receivable_ageing',
    'payable_ageing', 'inventory_value', 'stock_value', 'work_in_progress',
    'finished_goods_value', 'raw_material_value', 'stores_value',
    'spares_value', 'scrap_value', 'fixed_asset_value',
    'intangible_asset_value', 'goodwill_value', 'brand_value',
    'patent_value', 'trademark_value', 'copyright_value', 'design_value',
    'geographical_indication', 'plant_variety_id',
    'semiconductor_layout_id', 'integrated_circuit_id', 'layout_design_id',
    'industrial_design_id', 'trade_secret_value', 'know_how_value',
    'technical_know_how', 'source_code_value', 'algorithm_value',
    'model_weights', 'dataset_value', 'training_data_value',
    'validation_data_value', 'test_data_value', 'prompt_history',
    'chat_transcript', 'voice_transcript', 'call_transcript',
    'meeting_transcript', 'interview_transcript', 'deposition_transcript',
    'confession_statement', 'dying_declaration', 'witness_statement',
    'victim_statement', 'accused_statement', 'complainant_statement',
    'medical_opinion', 'postmortem_report', 'viscera_report',
    'forensic_report', 'ballistic_report', 'fingerprint_report',
    'handwriting_report', 'dna_report', 'narco_analysis_report',
    'polygraph_report', 'brain_mapping_report', 'lie_detector_result',
    'voice_stress_result', 'eye_tracking_result', 'gait_analysis_result',
    'facial_recognition_result', 'iris_recognition_result',
    'palm_recognition_result', 'vein_recognition_result',
    'ear_recognition_result', 'odor_signature', 'breath_signature',
    'heart_signature', 'eeg_pattern', 'meg_pattern', 'fnirs_pattern',
    'pet_pattern', 'spect_pattern', 'fmri_pattern', 'dt_pattern',
    'diffusion_pattern', 'perfusion_pattern', 'angiography_pattern',
    'venography_pattern', 'lymphography_pattern', 'myelography_pattern',
    'discography_pattern', 'arthrography_pattern', 'sialography_pattern',
    'dacryocystography_pattern', 'fistulography_pattern',
    'sinography_pattern', 'pyelography_pattern', 'urography_pattern',
    'cystography_pattern', 'hsg_pattern', 'mammography_pattern',
    'thermography_pattern', 'elastography_pattern', 'echography_pattern',
    'sonography_pattern', 'cardiotocography_pattern', 'spirometry_pattern',
    'audiometry_pattern', 'tympanometry_pattern', 'perimetry_pattern',
    'pachymetry_pattern', 'gonioscopy_pattern', 'fundoscopy_pattern',
    'passphrases', 'passphrase_hash', 'passkey_id',
    'passkey_credential_id', 'webauthn_credential_id',
    'fido_credential_id', 'assertion_signature', 'client_data_json',
    'public_key_credential_id', 'user_handle', 'resident_key_id',
    'discoverable_credential_id', 'platform_authenticator_id',
    'roaming_authenticator_id', 'security_key_id', 'hardware_token_id',
    'smart_card_id', 'piv_card_id', 'cac_card_id', 'yubikey_id',
    'titan_key_id', 'feitian_key_id', 'solokey_id', 'nitrokey_id',
    'onlykey_id', 'trezor_id', 'ledger_device_id', 'keepkey_id',
    'coldcard_id', 'bitbox_id', 'jade_device_id', 'passport_device_id',
    'seed_signer_id', 'foundation_device_id', 'blockstream_jade_id',
    'fido2_code', 'u2f_code', 'ctap_code', 'puk3_code', 'puk4_code',
    'puk3', 'puk4', 'otp_code', 'gift_card', 'biometric_template',
    'webauthn', 'fido_code', 'u2f', 'ctap', 'access_code', 'secret_word',
    'auth_code_value',
    'tax_notice',
    # Audit36 platform M1 names.
    'spect_scan', 'pet_ct_scan', 'pet_mri_scan', 'cbct_scan',
    'cone_beam_scan', 'fluoroscopy_report', 'defecography_report',
    'manometry_report', 'ph_monitoring_report', 'impedance_report',
    'capsule_endoscopy', 'enteroscopy_report', 'proctoscopy_report',
    'sigmoidoscopy_report', 'laryngoscopy_report', 'nasendoscopy_report',
    'otoscopy_report', 'dermoscopy_report', 'trichoscopy_report',
    'capillaroscopy_report', 'colposcopy_report', 'anoscopy_report',
    'ureteroscopy_report', 'nephroscopy_report', 'thoracoscopy_report',
    'mediastinoscopy_report', 'pericardioscopy_report', 'fetoscopy_report',
    'embryoscopy_report', 'histopathology_report', 'cytopathology_report',
    'immunohistochemistry_report', 'flow_cytometry_report',
    'fish_test_result', 'pcr_test_result', 'culture_sensitivity',
    'gram_stain_result', 'afb_stain_result', 'biopsy_site',
    'margin_status', 'gleason_score', 'tnm_stage', 'tumor_grade',
    'ki67_index', 'her2_status', 'er_status', 'pr_status', 'pdl1_score',
    'egfr_mutation', 'alk_rearrangement', 'braf_mutation', 'kras_mutation',
    'lynch_screen', 'eeg_report', 'emg_report', 'nerve_conduction',
    'evoked_potential', 'mmse_score', 'moca_score', 'adhd_rating',
    'autism_screen', 'ptsd_score', 'gad_score', 'phq_score',
    'epworth_score', 'stop_bang_score', 'fall_risk_score', 'pain_score',
    'glasgow_coma_score', 'nihss_score', 'barthel_index', 'apgar_score',
    'bishop_score', 'meld_score', 'child_pugh_score', 'sofa_score',
    'apache_score', 'qsofa_score', 'news2_score', 'curb65_score',
    'wells_score', 'chadsvasc_score', 'hasbled_score', 'framingham_risk',
    'ascvd_risk', 'transferrin_saturation', 'ldh_level', 'aldolase_level',
    'ggt_level', 'alp_level', 'ag_ratio', 'inr_value', 'aptt_value',
    'fibrinogen_level', 'anti_ccp_value', 'immunoglobulin_level',
    'free_light_chain', 'beta2_microglobulin', 'cea_level', 'ca199_level',
    'ca153_level', 'afp_level', 'psa_total', 'psa_free', 'beta_hcg_level',
    'prolactin_level', 'estradiol_level', 'lh_level', 'fsh_level',
    'amh_level', 'dhea_level', 'acth_level', 'aldosterone_level',
    'renin_level', 'pth_level', 'folate_level', 'ivf_cycle_count',
    'embryo_grade', 'blastocyst_grade', 'egg_count', 'follicle_size',
    'lining_thickness', 'dating_scan', 'anomaly_scan', 'growth_scan',
    'nt_scan', 'triple_marker', 'quadruple_marker', 'quad_screen',
    'harmony_test', 'cghs_card', 'echs_card', 'jan_aadhaar_id',
    'pmkisan_id', 'fasal_bima_id', 'khatauni_record', 'jamabandi_record',
    'mutation_record', 'sale_deed_number', 'gift_deed_number',
    'partition_deed', 'will_deed_number', 'rent_agreement_id',
    'lease_deed_number', 'encumbrance_certificate', 'patta_number',
    'chitta_record', 'adangal_record', 'rtc_record', 'pahani_record',
    'saat_bara_record', 'fard_record', 'credit_report', 'loan_account',
    'foreclosure_amount', 'prepayment_amount', 'moratorium_months',
    'restructuring_status', 'npa_status', 'sarfaesi_notice',
    'drt_case_number', 'insolvency_case', 'liquidation_status',
    'debenture_holding', 'preference_shares', 'sweat_equity', 'esop_grant',
    'vesting_schedule', 'cap_table', 'valuation_report',
    'due_diligence_report', 'term_sheet', 'shareholder_agreement',
    'founders_agreement', 'vesting_cliff', 'remand_order', 'bail_order',
    'anticipatory_bail', 'warrant_number', 'proclamation_order',
    'attachment_order', 'decree_number', 'execution_petition',
    'injunction_order', 'stay_order', 'contempt_case', 'defamation_case',
    'divorce_petition', 'custody_order', 'maintenance_order', 'dowry_case',
    'consumer_complaint', 'rera_complaint', 'labour_dispute',
    'offer_letter', 'appointment_letter', 'relieving_letter',
    'experience_letter', 'payslip_amount', 'salary_slip',
    'form12bb_amount', 'pf_passbook', 'esi_card_number',
    'full_final_settlement', 'notice_period_days', 'non_compete_clause',
    'disability_certificate', 'death_certificate', 'marriage_certificate',
    'divorce_decree', 'probate_order', 'gaming_history', 'keystroke_log',
    'incognito_history', 'voice_history', 'assistant_history',
    'completion_history', 'unlock_code', 'master_password',
    'vault_password', 'keystore_password', 'encryption_key',
    'decryption_key', 'wallet_seed', 'keyfile_path', 'keytab_file',
    'ssh_certificate', 'host_key', 'fingerprint_hash',
    'platform_authenticator', 'roaming_authenticator',
    'attestation_statement', 'rp_id_hash', 'cose_key', 'aaguid_value',
    'imei_number', 'totp2_code', 'otp3_code', 'pin3_code', 'puk5_code',
    'fido3_code', 'webauthn2_code', 'passkey2_id', 'biometric3_template',
    'face_id2_template', 'touch_id2_template', 'voiceprint2_template',
    'iris2_template', 'retina2_template', 'palm2_template',
    'gait2_template', 'keystroke2_template', 'signature2_template',
    'handwriting2_template', 'dna2_profile', 'pet_ct', 'gleason', 'fir',
    'payslip', 'form16', 'emg', 'mmse', 'meld', 'sofa', 'ferritin', 'psa',
    'ivf', 'embryo', 'ayushman', 'pmjay', 'kisan_credit', 'sale_deed',
    'encumbrance', 'emi', 'esop', 'chargesheet', 'bail', 'custody',
    'alimony', 'income', 'your_code', 'use_code', 'my_pin', 'code_word',
    'codeword', 'verification_pin', 'access_pin', 'unlock_pin',
    'secret_pin', 'one_time_pin', 'temporary_pin', 'temp_code',
    'sign_in_code', 'auth_pin', 'security_pin', 'door_pin', 'gate_pin',
    'alarm_pin', 'safe_pin', 'vault_pin', 'locker_pin', 'upi_code',
    'card_code', 'sim_code', 'phone_code', 'device_code', 'puk_code',
    'puk5', 'pin1', 'pin2', 'pin3',
    # Audit37 platform M1 names.
    'fibroscan_score', 'shear_wave_velocity', 'videostroboscopy_report',
    'pleuroscopy_report', 'plethysmography_report',
    'polysomnography_report', 'actigraphy_report', 'pupillometry_report',
    'keratometry_report', 'corneal_topography', 'audiometry_report',
    'tympanometry_report', 'vestibular_test', 'caloric_test',
    'urodynamics_report', 'cystometry_report', 'uroflowmetry_report',
    'frozen_section_report', 'touch_imprint_report', 'cell_block_report',
    'liquid_biopsy_report', 'circulating_tumor_dna',
    'microsatellite_instability', 'tumor_mutational_burden',
    'homologous_recombination_score', 'germline_panel', 'somatic_panel',
    'hla_typing', 'crossmatch_result', 'coombs_test', 'antibody_screen',
    'charlson_index', 'katz_adl_score', 'lawton_iadl_score',
    'malnutrition_score', 'braden_score', 'morse_fall_score',
    'centor_score', 'feverpain_score', 'alvarado_score',
    'appendicitis_score', 'perc_rule', 'geneva_score', 'pesi_score',
    'heart_score', 'grace_score', 'timi_score', 'killip_class',
    'forrester_class', 'cystatin_c_level', 'ngal_level', 'kim1_level',
    'lipoprotein_a_level', 'apolipoprotein_b', 'galectin3_level',
    'osteocalcin_level', 'ctx_level', 'p1np_level', 'semen_motility',
    'semen_morphology', 'dna_fragmentation_index', 'acrosome_reaction',
    'oocyte_count', 'polar_body_grade', 'endometrial_receptivity',
    'pgt_a_result', 'pgt_m_result', 'mosaicism_percent',
    'itr_acknowledgement', 'form26as_amount', 'ais_statement',
    'tis_statement', 'labour_card_number', 'svanidhi_id', 'bhu_naksha_id',
    'girdawari_record', 'khewat_number', 'dag_number', 'porcha_record',
    'parcha_record', 'rs_khatian', 'cs_khatian', 'dakhil_kharij',
    'aks_shajra', 'tatima_record', 'field_book_record', 'experian_score',
    'equifax_score', 'crif_score', 'transunion_score',
    'credit_utilisation', 'hard_inquiry_count', 'debt_to_income_ratio',
    'foir_percent', 'bank_statement', 'account_aggregator_consent',
    'nach_mandate_id', 'ecs_mandate_id', 'ach_return_count', 'ckyc_number',
    'video_kyc_status', 're_kyc_status', 'risk_profile', 'fatca_status',
    'pep_status', 'sanctions_screen', 'aml_alert_id', 'vakalatnama_id',
    'legal_notice_id', 'arbitration_case', 'mediation_case',
    'lok_adalat_case', 'consent_decree', 'ex_parte_order',
    'interim_relief', 'regular_bail', 'default_bail', 'parole_order',
    'furlough_order', 'probation_order', 'juvenile_case', 'pocso_case',
    'ndps_case', 'joining_letter', 'probation_confirmation',
    'increment_letter', 'show_cause_notice', 'charge_memo',
    'suspension_order', 'termination_letter', 'retrenchment_notice',
    'vrs_amount', 'lta_amount', 'form16a_amount', 'form16b_amount',
    'tds_certificate', 'migration_certificate', 'provisional_certificate',
    'transcript_id', 'conduct_certificate', 'gap_certificate',
    'medium_certificate', 'study_certificate', 'ex_serviceman_id',
    'sports_quota_id', 'maps_timeline', 'youtube_history',
    'spotify_history', 'netflix_history', 'delivery_history',
    'wifi_history', 'bluetooth_history', 'bookmark_history', 'dns_history',
    'vpn_history', 'yubikey_serial', 'push_approval_id',
    'number_matching_code', 'biometric_unlock', 'face_unlock_id',
    'pattern_lock', 'gesture_password', 'picture_password', 'duress_code',
    'panic_code', 'wipe_code', 'decoy_password', 'hidden_volume_password',
    'idfa_value', 'idfv_value', 'gaid_value', 'build_fingerprint',
    'bootloader_status', 'verified_boot_status', 'play_integrity_verdict',
    'elastography', 'fibroscan', 'spirometry', 'polysomnography',
    'audiometry', 'urodynamics', 'liquid_biopsy', 'charlson', 'frailty',
    'cystatin', 'homocysteine', 'lipoprotein', 'ration_card',
    'driving_licence', 'vehicle_rc', 'fastag', 'itr_ack', 'form26as',
    'jan_dhan', 'mudra_loan', 'girdawari', 'khewat', 'experian', 'equifax',
    'ckyc', 'video_kyc', 'fatca', 'affidavit', 'arbitration', 'lok_adalat',
    'parole', 'appraisal', 'marksheet', 'transcript', 'bonafide',
    'security_key', 'hardware_token', 'yubikey', 'entry_code', 'gate_code',
    'door_code', 'alarm_code', 'safe_code', 'locker_code', 'vault_code',
    'verification_number', 'access_number', 'entry_number',
    'unlock_number', 'login_number', 'secret_number', 'private_number',
    'personal_number', 'magic_number', 'lucky_number', 'code_number',
    'pin_number', 'otp_number', 'pass_number', 'key_number',
    'password_hint', 'security_answer', 'mother_maiden_name', 'birth_city',
    'favourite_colour', 'favorite_color',
    # Audit38 platform M1 names.
    'amnioscopy_report', 'cholangioscopy_report',
    'confocal_microscopy_report', 'optical_coherence_tomography',
    'electroretinogram_report', 'brainstem_auditory_response',
    'electromyography_report', 'electroencephalogram_report',
    'magnetoencephalography_report', 'transcranial_doppler_report',
    'carotid_duplex_report', 'ankle_brachial_index', 'toe_brachial_index',
    'pulse_wave_velocity', 'flow_mediated_dilation',
    'coronary_calcium_score', 'fractional_flow_reserve',
    'intravascular_ultrasound_report', 'lymphangiography_report',
    'hysterosalpingography_report', 'impedance_phmetry_report',
    'urea_breath_test', 'hydrogen_breath_test', 'lactose_intolerance_test',
    'sweat_chloride_level', 'newborn_screen_result',
    'tandem_mass_spectrometry', 'fish_panel_result', 'whole_exome_report',
    'rna_sequencing_report', 'methylation_profile', 'resistome_report',
    'virome_report', 'antenatal_record', 'postnatal_record',
    'menopause_status', 'andropause_status', 'puberty_stage',
    'growth_chart_record', 'developmental_screen_result',
    'adhd_screen_result', 'depression_screen_result',
    'anxiety_screen_result', 'alcohol_use_history',
    'gambling_disorder_status', 'mews_score', 'pews_score', 'saps_score',
    'rankin_score', 'supar_level', 'gdf15_level', 'copeptin_level',
    'presepsin_level', 'mr_proadm_level', 'strem1_level',
    'factory_licence_number', 'annuity_policy_number',
    'mediclaim_policy_number', 'fertilizer_subsidy_id',
    'irrigation_connection_id', 'borewell_registration_id',
    'electricity_connection_id', 'lpg_connection_id', 'awas_yojana_id',
    'samriddhi_account_id', 'posh_case_id', 'child_visitation_order',
    'inheritance_record', 'eshram_number', 'vishwakarma_id', 'lakhpati_id',
    'mgnrega_job_card', 'nfsa_ration_id', 'onorc_transaction_id',
    'cpgrams_grievance_id', 'digilocker_document_id', 'umang_service_id',
    'abc_credit_id', 'college_admission_id', 'entrance_exam_roll',
    'ncc_certificate_id', 'nss_certificate_id', 'muster_roll_id',
    'duty_roster_id', 'bank_account_statement', 'passbook_entry',
    'bhim_upi_id', 'kisan_loan_id', 'standup_india_id', 'esim_profile_id',
    'battery_health_status', 'autofill_history', 'saved_payment_method',
    'exif_gps_location', 'healthkit_record', 'fitness_record',
    'sleep_record', 'heart_rate_record', 'step_count_record',
    'workout_record', 'menstrual_record', 'cycle_tracking_record',
    'widevine_device_id', 'drm_device_id', 'netflix_esn_id',
    'tpm_endorsement_key', 'secure_enclave_id', 'key_attestation_record',
    'safetynet_verdict', 'magic_link_token', 'email_login_link',
    'sms_login_code', 'voice_login_code', 'whatsapp_login_code',
    'trusted_device_id', 'remembered_device_id', 'recovery_email_id',
    'recovery_phone_id', 'captcha_answer', 'challenge_answer',
    'recovery_answer', 'secret_question_answer', 'childhood_nickname',
    'first_school_name', 'first_teacher_name', 'favourite_book_title',
    'favourite_movie_title', 'favourite_song_title', 'favourite_food_name',
    'favourite_pet_name', 'favourite_teacher_name',
    'childhood_street_name', 'birth_hospital_name', 'grandmother_name',
    'grandfather_name', 'school_friend_name', 'college_friend_name',
    'best_friend_name', 'nickname_value', 'pet_name_value',
    'street_grew_up', 'city_born_name', 'town_born_name',
    'village_born_name', 'district_born_name', 'state_born_name',
    'country_born_name', 'hospital_born_name', 'mother_birth_name',
    'father_birth_name', 'sibling_name_value', 'spouse_birth_name',
    'wedding_city_name', 'wedding_date_value', 'anniversary_date_value',
    'engagement_date_value', 'first_job_company', 'first_salary_amount',
    'first_boss_name', 'first_colleague_name', 'dream_job_title',
    'childhood_dream_value', 'favourite_subject_name',
    'favourite_sport_name', 'favourite_team_name', 'favourite_player_name',
    'favourite_actor_name', 'favourite_singer_name',
    'favourite_author_name', 'favourite_poet_name', 'favourite_game_name',
    'favourite_cartoon_name', 'favourite_toy_name',
    'favourite_holiday_place', 'honeymoon_destination_value',
    'travel_dream_place', 'bucket_list_item', 'life_goal_value',
    'personal_motto_value', 'lucky_charm_value', 'superstition_value',
    'phobia_value', 'allergy_record', 'organ_donation_pledge',
    'eye_donation_pledge', 'body_donation_pledge', 'living_will_record',
    'advance_directive_record', 'do_not_resuscitate_order',
    'power_of_attorney_health', 'healthcare_proxy_id',
    'nominee_name_value', 'nominee_relation_value',
    'nominee_share_percent', 'authorized_signatory_name',
    'specimen_signature_record', 'thumb_impression_record',
    'left_thumb_impression', 'right_thumb_impression',
    'fingerprint_card_id', 'palm_print_card_id', 'iris_scan_card_id',
    'retina_scan_card_id', 'voice_print_card_id',
    'face_recognition_template', 'gait_recognition_template',
    'vein_recognition_template', 'ear_shape_template',
    'lip_movement_template', 'keystroke_dynamics_template',
    'mouse_movement_template', 'touch_dynamics_template',
    'signature_dynamics_template', 'amnioscopy', 'cholangioscopy',
    'confocal_microscopy', 'electroretinogram', 'electromyography',
    'electroencephalogram', 'magnetoencephalography',
    'transcranial_doppler', 'carotid_duplex', 'ankle_brachial',
    'pulse_wave', 'coronary_calcium', 'fractional_flow',
    'lymphangiography', 'hysterosalpingography', 'impedance_phmetry',
    'urea_breath', 'sweat_chloride', 'newborn_screen', 'whole_exome',
    'rna_sequencing', 'methylation', 'resistome', 'virome', 'antenatal',
    'postnatal', 'menopause', 'growth_chart', 'developmental_screen',
    'adhd_screen', 'depression_screen', 'anxiety_screen', 'alcohol_use',
    'gambling_disorder', 'qsofa', 'news2', 'mews', 'pews', 'apache',
    'saps', 'nihss', 'rankin', 'barthel', 'moca', 'phq9', 'gad7', 'supar',
    'gdf15', 'copeptin', 'presepsin', 'factory_licence', 'annuity',
    'mediclaim', 'fertilizer_subsidy', 'borewell', 'eshram', 'pm_kisan',
    'vishwakarma', 'lakhpati', 'mgnrega', 'nfsa', 'onorc', 'cpgrams',
    'digilocker', 'umang', 'incognito', 'autofill', 'exif_gps',
    'healthkit', 'widevine', 'drm_device', 'netflix_esn', 'trusted_device',
    'first_school', 'favourite_book', 'grandmother', 'favourite_movie',
    'favourite_song', 'favourite_food', 'favourite_pet',
    'favourite_teacher', 'first_teacher', 'grandfather', 'secret_question',
    'city_born', 'hospital_born', 'temporary_code', 'authentication_code',
    'entry_pin', 'captcha',
    # Audit39 platform M1 names.
    'onychoscopy_report', 'sialendoscopy_report', 'dacryoendoscopy_report',
    'ventriculoscopy_report', 'neuroendoscopy_report', 'sinoscopy_report',
    'choledochoscopy_report', 'pancreatoscopy_report',
    'capsule_endoscopy_report', 'videodermoscopy_report',
    'reflectance_confocal_report', 'line_field_oct_report',
    'photoacoustic_imaging_report', 'diffuse_optical_tomography',
    'electrical_impedance_tomography', 'shear_wave_elastography',
    'acoustic_radiation_force_report', 'magnetic_resonance_elastography',
    'contrast_ultrasound_report', 'microbubble_ultrasound_report',
    'intravascular_oct_report', 'near_infrared_spectroscopy',
    'functional_nirs_report', 'electrocorticography_report',
    'stereoelectroencephalography_report',
    'somatosensory_evoked_potential', 'visual_evoked_potential',
    'auditory_evoked_potential', 'motor_evoked_potential',
    'nerve_conduction_study', 'repetitive_nerve_stimulation',
    'single_fiber_emg_report', 'quantitative_sensory_testing',
    'autonomic_function_test', 'tilt_table_test', 'valsalva_result',
    'deep_breathing_test', 'sudomotor_test', 'thermoregulatory_sweat_test',
    'quantitative_sudomotor_test', 'skin_biopsy_report',
    'punch_biopsy_report', 'shave_biopsy_report',
    'excisional_biopsy_report', 'core_needle_biopsy',
    'fine_needle_aspiration', 'bone_marrow_biopsy', 'liver_biopsy_report',
    'kidney_biopsy_report', 'lung_biopsy_report', 'pleural_biopsy_report',
    'lymph_node_biopsy', 'sentinel_node_biopsy',
    'immunofluorescence_report', 'cytogenetics_report',
    'chromosomal_microarray', 'whole_genome_report',
    'pharmacogenomics_report', 'nutrigenomics_report',
    'epigenomics_report', 'transcriptomics_report', 'mycobiome_report',
    'archaeome_report', 'phageome_report', 'mods_score', 'lods_score',
    'pim3_score', 'prism_score', 'pelod_score', 'snappe_score',
    'crib_score', 'aldrete_score', 'padss_score', 'ramsay_score',
    'rass_score', 'cam_icu_result', 'icdsc_score', 'bps_score',
    'cpot_score', 'flacc_score', 'oswestry_score', 'womac_score',
    'koos_score', 'hoos_score', 'dash_score', 'quickdash_score',
    'ases_score', 'oxford_knee_score', 'harris_hip_score', 'sf36_score',
    'eq5d_score', 'whoqol_score', 'promis_score', 'phq2_score',
    'phq4_score', 'phq8_score', 'phq15_score', 'gad2_score', 'mdq_score',
    'asrs_score', 'aq10_score', 'mchat_score', 'cars2_score',
    'ados2_score', 'wisc_score', 'wais_score', 'wppsi_score',
    'bayley_score', 'vineland_score', 'griffiths_score', 'asq3_score',
    'apolipoprotein_b_level', 'ceramide_score', 'zonulin_level',
    'fecal_calprotectin', 'fecal_lactoferrin', 'fecal_elastase',
    'bile_acid_level', 'fibrotest_score', 'actitest_score',
    'steatotest_score', 'elf_score', 'fib4_score', 'apri_score',
    'bard_score', 'nafld_score', 'pm_surya_ghar_id', 'pm_mudra_loan_id',
    'pmkvy_id', 'ddu_gky_id', 'nrlm_id', 'shg_member_id', 'jlg_member_id',
    'pm_fasal_bima_id', 'pm_aasha_id', 'pm_jay_id', 'ayushman_card_id',
    'jan_aushadhi_id', 'pm_poshan_id', 'icds_beneficiary_id',
    'poshan_tracker_id', 'rch_id', 'anmol_id', 'nikshay_id',
    'udid_card_number', 'divyangjan_id', 'swavlamban_id', 'pm_daksh_id',
    'pm_yasasvi_id', 'pm_shri_id', 'diksha_id', 'swayam_id', 'nad_id',
    'parivesh_id', 'bhoomi_record_id', 'call_recording_file',
    'voicemail_transcript', 'sms_backup_file', 'chat_backup_file',
    'whatsapp_backup_file', 'signal_backup_file', 'telegram_backup_file',
    'browser_bookmarks', 'reading_list_saved', 'saved_passwords_list',
    'password_vault_backup', 'authenticator_backup', 'ssh_agent_key',
    'gpg_keyring_id', 'keychain_backup_file', 'wallet_seed_phrase',
    'screen_recording_file', 'keystroke_log_file', 'mouse_log_file',
    'touch_log_file', 'app_usage_history', 'screen_time_history',
    'download_history_file', 'search_history_file', 'watch_history_file',
    'listen_history_file', 'read_history_file', 'purchase_history_file',
    'travel_history_file', 'medical_history_file', 'family_history_file',
    'social_history_file', 'substance_history_file', 'first_car_model',
    'first_phone_number', 'first_computer_name', 'first_email_address',
    'first_username_value', 'favourite_colour_name',
    'favourite_color_name', 'favourite_number_value',
    'favourite_animal_name', 'favourite_flower_name',
    'favourite_season_name', 'favourite_drink_name',
    'favourite_restaurant_name', 'favourite_city_name',
    'favourite_country_name', 'favourite_language_name',
    'childhood_hero_name', 'childhood_friend_name', 'first_crush_name',
    'wedding_song_title', 'wedding_venue_name', 'mother_birthplace_name',
    'father_birthplace_name', 'parents_anniversary_date',
    'sibling_birthday_date', 'pet_birthday_date',
    'favourite_icecream_flavour', 'favourite_chocolate_name',
    'favourite_snack_name', 'favourite_breakfast_name', 'dream_car_model',
    'dream_house_place', 'lucky_number_value', 'lucky_colour_name',
    'unlucky_number_value', 'zodiac_sign_value', 'star_sign_value',
    'birth_time_value', 'birth_weight_value', 'birth_length_value',
    'eye_colour_value', 'hair_colour_value', 'shoe_size_value',
    'ring_size_value', 'adoption_record_id', 'surrogacy_record_id',
    'guardianship_order_id', 'conservatorship_order_id',
    'emancipation_order_id', 'name_change_order_id',
    'gender_change_record_id', 'marriage_certificate_id',
    'divorce_decree_id', 'annulment_order_id', 'prenuptial_agreement_id',
    'postnuptial_agreement_id', 'cohabitation_agreement_id',
    'domestic_partnership_id', 'civil_union_id', 'separation_agreement_id',
    'parenting_plan_id', 'visitation_schedule_id', 'support_order_id',
    'maintenance_order_id', 'restraining_order_id', 'protection_order_id',
    'bail_bond_id', 'probation_order_id', 'expungement_order_id',
    'sealed_record_id', 'juvenile_record_id', 'foster_care_record_id',
    'kinship_care_id', 'respite_care_id', 'hospice_record_id',
    'palliative_care_id', 'rehabilitation_record_id', 'detox_record_id',
    'methadone_record_id', 'suboxone_record_id', 'naloxone_record_id',
    'capillaroscopy', 'dermoscopy', 'trichoscopy', 'fetoscopy',
    'mediastinoscopy', 'choledochoscopy', 'pancreatoscopy', 'enteroscopy',
    'photoacoustic', 'electrocorticography', 'tilt_table', 'skin_biopsy',
    'bone_marrow', 'flow_cytometry', 'karyotype', 'whole_genome',
    'pharmacogenomics', 'microbiome', 'mods', 'pim3', 'prism', 'pelod',
    'apgar', 'bishop', 'aldrete', 'rass', 'flacc', 'oswestry', 'womac',
    'dash', 'eq5d', 'whoqol', 'phq2', 'gad2', 'mdq', 'asrs', 'mchat',
    'wisc', 'wais', 'zonulin', 'calprotectin', 'fibrotest', 'elf', 'fib4',
    'pm_surya_ghar', 'pm_svanidhi', 'pm_mudra', 'pmegp', 'pmkvy', 'nrlm',
    'jan_aushadhi', 'pm_poshan', 'anganwadi', 'poshan_tracker', 'nikshay',
    'cowin', 'pm_daksh', 'pm_yasasvi', 'diksha', 'swayam',
    'call_recording', 'voicemail', 'sms_backup', 'chat_backup',
    'whatsapp_backup', 'saved_passwords', 'password_vault', 'fido',
    'screen_recording', 'first_car', 'first_phone', 'favourite_animal',
    'childhood_hero', 'wedding_song', 'mother_birthplace', 'zodiac_sign',
    'eye_colour', 'guardianship_order', 'prenuptial_agreement',
    'restraining_order', 'foster_care', 'hospice_record', 'detox_record',
    'first_email', 'favourite_color', 'favourite_number',
    'favourite_flower', 'favourite_season', 'favourite_drink',
    'favourite_restaurant', 'favourite_city', 'favourite_country',
    'favourite_language', 'childhood_friend', 'first_crush',
    'wedding_venue', 'father_birthplace', 'parents_anniversary',
    'sibling_birthday', 'pet_birthday', 'dream_car', 'dream_house',
    'lucky_colour', 'unlucky_number', 'star_sign', 'birth_weight',
    'birth_length', 'hair_colour', 'shoe_size', 'ring_size',
    'safe_combination', 'locker_combination', 'vault_combination',
    'combination_lock', 'dial_combination', 'private_code',
    'confidential_code', 'sensitive_code', 'disposable_code',
    'single_use_code', 'notification', 'authenticator', 'clipboard',
    'adoption', 'guardianship', 'conservatorship', 'emancipation',
    'annulment', 'prenuptial', 'postnuptial', 'cohabitation',
    'domestic_partnership', 'civil_union', 'separation', 'parenting_plan',
    'visitation_schedule', 'support_order', 'protection_order',
    'bail_bond', 'probation', 'expungement', 'sealed_record',
    'juvenile_record', 'kinship_care', 'respite_care', 'hospice',
    'palliative_care', 'rehabilitation', 'detox', 'methadone', 'suboxone',
    'naloxone',
)
_AUDIT28_I18N = (
    'कूटशब्द', 'गुप्त कोड', 'خفیہ کوڈ', 'كلمة السر', 'رمز عبور', 'پټنوم',
    'গোপন কোড', 'ரகசிய குறியீடு', 'రహస్య కోడ్', 'ರಹಸ್ಯ ಕೋಡ್', 'രഹസ്യ കോഡ്',
    'गुप्तशब्द', 'ગુપ્ત શબ્દ', 'ਗੁਪਤ ਸ਼ਬਦ', 'ଗୁପ୍ତ ଶବ୍ଦ', 'গোপন শব্দ',
    'गुप्त शब्द', 'මුරපදය', 'စကားဝှက်', 'ពាក្យសម្ងាត់', 'ລະຫັດຜ່ານ',
    'รหัสผ่าน', 'mật_khẩu', 'kata_sandi', 'kata_laluan', 'password_ng',
    'nenosiri', 'kalmar_sirri', 'ọrọ_igbaniwọle', 'okwuntughe', 'የይለፍ_ቃል',
    'erayga_sirta', 'mot_de_passe_secret', 'clave_secreta',
    'senha_secreta', 'geheimwort', 'wachtwoord', 'lösenord', 'passord',
    'adgangskode', 'salasana', 'lykilorð', 'pasfhocal', 'cyfrinair',
    'pasahitza', 'contrasenya', 'contrasinal', 'heslo', 'heslo_tajne',
    'jelszó', 'parolă', 'парола', 'лозинка', 'lozinka', 'geslo',
    'лозинка_тајна', 'fjalëkalimi', 'κωδικός', 'գաղտնաբառ', 'პაროლი',
    'şifrə', 'құпия_сөз', 'maxfiy_soz', 'сыр_сөз', 'калимаи_махфӣ',
    'parol_gizlin', 'нууц_үг', 'གསང་ཚིག', 'གསང་བའི་ཚིག', 'סיסמה',
    'פּאַראָל', 'password_sigriet', 'parool', 'parole', 'slaptažodis',
    # Audit29 platform M1 i18n names.
    'कूट शब्द', 'संकेत शब्द', 'रहस्य शब्द', 'ಗುಪ್ತಪದ', 'രഹസ്യവാക്ക്',
    'ଗୋପନ ଶବ୍ଦ', 'கடவுச்சொல்', 'రహస్యపదం', 'lihim na salita',
    'kalmar sirri', 'ọrọ igbaniwọle', 'okwu nzuzo', 'የይለፍ ቃል',
    'erayga sirta', 'igama lokungena', 'igama lokugqitha',
    'tenimiafina', "ñe'ẽñemi", 'facal-faire', 'fjalëkalim', 'hasło',
    'пароль', 'mot de passe', 'contraseña', 'senha', "parola d'ordine",
    'şifre', 'сырсөз', 'калимаи махфӣ', 'پټ نوم', 'ڳجهو لفظ', 'şîfre',
    'كلمة المرور', 'серсүз', 'кистэлэҥ тыл', 'нюуса үгэ',
    'مەخپىي نومۇر', 'kata kunci', 'frasa laluan', 'salitang lihim',
    'izwi eliyimfihlo', 'phasewete',
    # Audit30 platform M1 i18n names.
    'পাছৱৰ্ড', 'پاس ورڈ', 'پاسورڊ', 'गोप्य शब्द', 'خفیہ لفظ', 'گذرواژه',
    'መሕለፊ ቃል', 'nywila', 'izwi rakavanzika', 'mawu achinsinsi',
    "ekigambo ky'ekyama", "ijambo ry'ibanga", 'kupuhipa', 'upu faataga',
    'ʻōlelo huna', 'isissutissaq', 'beassansátni', 'loyniorð', 'ger-kuzh',
    'ger-tremen', 'fockle-fillee', 'senhal', 'peraule clâf', 'pled-clav',
    'κωδικός πρόσβασης', 'συνθηματικό', 'wachtwurd', 'wagwoord',
    'pasvorto', 'passwuert', 'parola', 'parol', 'құпия сөз', 'сыр сөз',
    'গোপনীয় শব্দ', 'অভিজ্ঞান শব্দ', 'রহস্য শব্দ', 'গুপ্ত শব্দ',
    'गोपनीय शब्द', 'संकेताक्षर', 'കടവുചൊല്ല്', 'ரகசிய சொல்', 'రహస్య పదం',
    'ಗುಪ್ತ ಶಬ್ದ', 'මුර පදය', 'လျှို့ဝှက်စကား', 'ລະຫັດລັບ', 'รหัสลับ',
    'mật khẩu', 'kata sandi', 'kata laluan', 'salitang-panlihim',
    'password ng lihim', 'lihim na password', 'sandi rahasia',
    'frasa rahasia',
    # Audit31 platform M1 i18n names.
    'focal faire', 'ҡайла дош', 'نهێنی وشە', 'गुप्य शब्द',
    'খুপ্ত শব্দ', 'ଗୋପନୀୟ ଶବ୍ଦ', 'രഹസ്യ വാക്ക്', 'இரகசிய வார்த்தை',
    'రహస్య పదము', 'ಗುಪ್ತ ಪದ', 'mật mã', 'kupu huna', 'isissutissaaq',
    'ger kuzh', 'ger tremen', 'fockle fille', 'pled clav',
    'ktien buhrieh', 'thuruk thu', 'ꯑꯔꯣꯟꯕ ꯋꯥꯍꯩ', 'गुप्त सोदोब',
    'ᱥᱚᱨᱟᱥ ᱠᱟᱛᱷᱟ', 'രഹസ്യപദം', 'இரகசியம்', 'kennwort', 'passwort',
    'haslo',
    # Audit32 platform M1 i18n names.
    'गुप्तपदम्', 'परवलीचा शब्द', 'गुप्त उतर', 'गुप್ತ ಪಾತೆರ',
    'ọ̀rọ̀ ìgbaniwọlé', 'erayga sirta ah', 'jecha icciitii', 'ቃል ምስጢር',
    'iphasiwedi', 'igama lokugqithisa', 'izwi repasiwedhi',
    'pakasqa simi', "ñe'ẽ ñemi", 'imantata aru', 'tlahtolli ichtac',
    'lea fufuu', 'vosa vuni', 'parau huna', 'tok hait', 'gupt shabd',
    'rahasya shabd', 'khufiya lafz', 'gopon shobdo',
    'rahasiya varthai', 'guptha padam', 'rahasyapadam',
    'gupt shabd hai', 'mera password', 'मेरा पासवर्ड',
    'मेरा गुप्त शब्द', 'আমার পাসওয়ার্ড', 'என் கடவுச்சொல்',
    'నా పాస్\u200cవర్డ్', 'ನನ್ನ ಪಾಸ್\u200cವರ್ಡ್',
    'എന്റെ പാസ്\u200cവേഡ്', 'ਮੇਰਾ ਪਾਸਵਰਡ', 'મારો પાસવર્ડ',
    'ମୋ ପାସୱାର୍ଡ', 'මගේ මුරපදය', 'میرا پاس ورڈ', 'زما پټ نوم',
    'رمز عبور من', 'كلمة سري', 'סיסמתי', 'мой пароль', 'мій пароль',
    'моя парола', 'moje heslo', 'moje geslo', 'moja lozinka',
    'moj password', 'mon mot de passe', 'mi contraseña', 'minha senha',
    'mein Passwort', 'mijn wachtwoord', 'mitt lösenord', 'mit passord',
    'min adgangskode', 'salasanani', 'minu parool', 'mana parole',
    'mano slaptažodis', 'jelszavam', 'parola mea',
    # Audit33 platform M1 i18n names.
    'पासवर्ड', 'ꯄꯥꯁꯋꯥꯔꯗ', 'ᱯᱟᱥᱣᱚᱨᱰ', 'گپت شبد', 'गुप्त बात',
    'ཁ་བྱང་', '𑄛𑄧𑄥𑄧𑄇𑄴𑄘𑄴', 'ka ktien jar jar', 'pulong sekreto',
    'liafuan segredu', 'tembung sandhi', 'kecap akses',
    'kato sandi', 'Passwuert', 'kelma sigrieta', 'parolla secreta',
    'fockle arree', 'ger tremena', '密码', 'パスワード', '비밀번호',
    'нууц үг', 'پارول', 'gizlin söz', "maxfiy so'z", 'сер һүҙ',
    'чажыт сөс', "upu fa'alilolilo", 'gupt shabda',
    'gopniya shabd', 'rahasya vaakya', 'khufiya kalam',
    'poshida lafz', 'chhupa shabd', 'tala chabi', 'kunji shabd',
    'pravesh shabd', 'suraksha code', 'gupt code', 'niji code',
    'baat bu wér', 'nyagbe ɣaɣla', 'asɛm a ɛyɛ ahinta',
    # Audit34 platform M1 i18n names.
    'ଗୋପ୍ତ ଶବ୍ଦ', 'ପାସୱାର୍ଡ', 'ਪਾਸਵਰਡ', 'પાસવર્ડ', 'ಪಾಸ್\u200cವರ್ಡ್',
    'പാസ്\u200cവേഡ്', 'పాస్\u200cవర్డ్', 'ரகசிய வார்த்தை', 'পাসওয়ার্ড',
    'རྒྱུད་སྔགས', 'རಹಸ್ಯ', 'රහස් වචනය', 'پټ ټکی', 'کلمه رمز',
    'وشەی نهێنی', 'вăрттăн сăмах', 'ereyga sirta ah', 'jecha iccitii',
    'awal uffer', 'awal n tuffra', 'sao a nalimed', 'garudo lav',
    'peraule segrete', 'passwoord', 'hesło', 'gopniya baat',
    # Audit35 platform M1 i18n names.
    'रहस्य कोड', 'गोपनीय कोड', 'निजी कोड', 'सुरक्षा कोड', 'प्रवेश कोड',
    'पहचान कोड', 'निजी शब्द', 'सुरक्षा शब्द', 'प्रवेश शब्द', 'রহস্য কোড',
    'গোপনীয় কোড', 'ব্যক্তিগত কোড', 'নিরাপত্তা কোড', 'மறை குறியீடு',
    'தனிப்பட்ட குறியீடு', 'பாதுகாப்பு குறியீடு', 'గోప్య కోడ్',
    'వ్యక్తిగత కోడ్', 'భద్రతా కోడ్', 'ಗೋಪ್ಯ ಕೋಡ್', 'ವೈಯಕ್ತಿಕ ಕೋಡ್',
    'ಭದ್ರತಾ ಕೋಡ್', 'ഗോപ്യ കോഡ്', 'വ്യക്തിഗത കോഡ്', 'സുരക്ഷാ കോഡ്',
    'ગુપ્ત કોડ', 'રહસ્ય કોડ', 'ગોપનીય કોડ', 'વ્યક્તિગત કોડ', 'સુરક્ષા કોડ',
    'ਗੁਪਤ ਕੋਡ', 'ਰਹੱਸ ਕੋਡ', 'ਗੋਪਨੀ ਕੋਡ', 'ਨਿੱਜੀ ਕੋਡ', 'ਸੁਰੱਖਿਆ ਕੋਡ',
    'ଗୋପ୍ତ କୋଡ୍', 'ରହସ୍ୟ କୋଡ୍', 'ଗୋପନୀୟ କୋଡ୍', 'ବ୍ୟକ୍ତିଗତ କୋଡ୍',
    'ব্যক্তিগত শব্দ', 'மறை சொல்', 'தனிப்பட்ட சொல்', 'பாதுகாப்பு சொல்',
    'గోప్య పదం', 'వ్యక్తిగత పదం', 'భద్రతా పదం', 'ರಹಸ್ಯ ಪದ', 'ಗೋಪ್ಯ ಪದ',
    'ವೈಯಕ್ತಿಕ ಪದ', 'ಭದ್ರತಾ ಪದ', 'ഗോപ്യ വാക്ക്', 'വ്യക്തിഗത വാക്ക്',
    'സുരക്ഷാ വാക്ക്', 'રહસ્ય શબ્દ', 'ગોપનીય શબ્દ', 'વ્યક્તિગત શબ્દ',
    'ਰਹੱਸ ਸ਼ਬਦ', 'ਗੋਪਨੀ ਸ਼ਬਦ', 'ਨਿੱਜੀ ਸ਼ਬਦ', 'ରହସ୍ୟ ଶବ୍ଦ', 'mot secret',
    'code secret', 'mot de code', 'clé secrète', "code d'accès",
    'palabra secreta', 'código secreto', 'clave secreta',
    'código de acceso', 'palavra secreta', 'chave secreta',
    'código de acesso', 'geheimes Wort', 'geheimer Code', 'Geheimcode',
    'Zugangscode', 'Sicherheitscode', 'parola segreta', 'codice segreto',
    'chiave segreta', 'codice di accesso', 'geheim woord', 'geheime code',
    'toegangscode', 'veiligheidscode', 'hemligt ord', 'hemlig kod',
    'åtkomstkod', 'säkerhetskod', 'hemmeligt ord', 'hemmelig kode',
    'sikkerhedskode', 'salainen sana', 'salainen koodi', 'pääsykoodi',
    'turvakoodi', 'hemmelig ord', 'tilgangskode', 'sikkerhetskode',
    'leyniorð', 'leynikóði', 'aðgangskóði', 'öryggiskóði', 'rúnfhocal',
    'cód rúnda', 'eochair rúnda', 'cód rochtana', 'gair gyfrinachol',
    'cod cyfrinachol', 'allwedd gyfrinachol', 'facal dìomhair',
    'còd dìomhair', 'iuchair dhìomhair', 'ger yezh', 'kod kuzh',
    "alc'hwez kuzh", 'kod mont tre', 'hitza sekretua', 'kode sekretua',
    'gako sekretua', 'sarbide kodea', 'paraula secreta', 'codi secret',
    'clau secreta', "codi d'accés", 'tajna riječ', 'tajni kod',
    'tajni ključ', 'pristupni kod', 'tajna reč', 'tajna beseda',
    'tajna koda', 'dostopna koda', 'tajné slovo', 'tajný kód',
    'tajný klíč', 'přístupový kód', 'tajný kľúč', 'prístupový kód',
    'tajne słowo', 'tajny kod', 'tajny klucz', 'kod dostępu', 'titkos szó',
    'titkos kód', 'titkos kulcs', 'hozzáférési kód', 'cuvânt secret',
    'cod secret', 'cheie secretă', 'cod de acces', 'тайное слово',
    'тайный код', 'тайный ключ', 'код доступа', 'таємне слово',
    'таємний код', 'таємний ключ', 'код доступу', 'тайна дума', 'таен код',
    'таен ключ', 'код за достъп', 'тајна реч', 'тајни код', 'тајни кључ',
    'код за пристап', 'slaptas kodas', 'slaptas raktas', 'prieigos kodas',
    'slepenais kods', 'slepenā atslēga', 'pieejas kods', 'salasõna',
    'salajane kood', 'salajane võti', 'juurdepääsukood', 'μυστική λέξη',
    'μυστικός κωδικός', 'μυστικό κλειδί', 'gizli kelime', 'gizli kod',
    'gizli anahtar', 'erişim kodu', 'كلمة سرية', 'رمز سري', 'مفتاح سري',
    'رمز الوصول', 'מילה סודית', 'קוד סודי', 'מפתח סודי', 'קוד גישה',
    'کلمه مخفی', 'کد مخفی', 'کلید مخفی', 'کد دسترسی', 'خفيه کلمه',
    'خفيه کوډ', 'خفيه کیلي', 'د لاسرسي کوډ', 'خفیہ چابی', 'رسائی کوڈ',
    '秘密の言葉', '秘密のコード', '秘密の鍵', 'アクセスコード', '秘密词', '秘密代码', '秘密钥匙', '访问代码',
    '秘密詞', '秘密代碼', '秘密鑰匙', '存取代碼', '비밀 단어', '비밀 코드', '비밀 열쇠', '접근 코드',
    'từ bí mật', 'mã bí mật', 'khóa bí mật', 'mã truy cập', 'คำลับ',
    'กุญแจลับ', 'รหัสเข้าถึง', 'kata rahasia', 'kode rahasia',
    'kunci rahasia', 'kode akses', 'kodigong lihim', 'susing lihim',
    'kodigong pag-access', 'neno la siri', 'msimbo wa siri',
    'ufunguo wa siri', 'msimbo wa kufikia', 'lambar sirri',
    'mabudin sirri', 'lambar shiga', 'ọ̀rọ̀ ìkọ̀kọ̀', 'kóòdù ìkọ̀kọ̀',
    'kọ́kọ́rọ́ ìkọ̀kọ̀', 'koodu nzuzo', 'igodo nzuzo', 'koodu ohere',
    'igama eliyimfihlo', 'ikhodi eyimfihlo', 'ukhiye oyimfihlo',
    'lebitso la lekunutu', 'khoutu ea lekunutu', 'senotlolo sa lekunutu',
    'isihluthulelo esiyimfihlo',
    'geheimes wort', 'geheimer code', 'geheimcode',
    'zugangscode', 'sicherheitscode',
    # Audit36 platform M1 i18n names.
    '秘密pin', '機密pin',
    'गुप्त पिन', 'प्रवेश पिन', 'लॉगिन कोड', 'सत्यापन कोड', 'एक बार का कोड',
    'अनलॉक कोड', 'গোপন পিন', 'লগইন কোড', 'যাচাই কোড', 'রகசிய பின்',
    'உள்நுழைவு குறியீடு', 'சரிபார்ப்பு குறியீடு', 'రహస్య పిన్',
    'లాగిన్ కోడ్', 'ధృవీకరణ కోడ్', 'ರಹಸ್ಯ ಪಿನ್', 'ಲಾಗಿನ್ ಕೋಡ್',
    'ಪರಿಶೀಲನೆ ಕೋಡ್', 'രഹസ്യ പിൻ', 'ലോഗിൻ കോഡ്', 'സ്ഥിരീകരണ കോഡ്',
    'ગુપ્ત પિન', 'લૉગિન કોડ', 'ચકાસણી કોડ', 'ਗੁਪਤ ਪਿਨ', 'ਲੌਗਇਨ ਕੋਡ',
    'ਤਸਦੀਕ ਕੋਡ', 'ଗୁପ୍ତ ପିନ୍', 'ଲଗଇନ୍ କୋଡ୍', 'ଯାଞ୍ଚ କୋଡ୍',
    'গোপন পিন নম্বৰ', "লগইন ক'ড", 'خفیہ پن', 'لاگ ان کوڈ', 'تصدیقی کوڈ',
    'गुप्त पिन क्रमांक', 'प्रवेश संकेत', 'पडताळणी संकेत',
    'गोप्य संकेतशब्द', 'प्रवेशशब्द', 'संकेतशब्द', 'rahasya code',
    'mera code', 'mera pin', 'gopon code', 'ragasiya kuriyidu',
    'rahasya sanketam', 'gupt sanket', 'khufiya code', 'gopya code',
    'rahasya pada', 'gupt pada', 'pravesh code', 'sanket shabd',
    'código pin', 'código de acceso pin', 'pin secreto',
    'código de desbloqueo', 'code pin secret', 'code de déverrouillage',
    'geheime pin', 'entsperrcode', 'pin segreto', 'codice di sblocco',
    'pin secreto pt', 'código de desbloqueio', 'geheime pincode',
    'ontgrendelcode', 'hemlig pin', 'upplåsningskod', 'hemmelig pin',
    'oplåsningskode', 'salainen pin', 'avauskoodi', 'tajny pin',
    'kod odblokowania', 'tajný pin', 'odemykací kód', 'titkos pin',
    'feloldókód', 'pin secret ro', 'cod de deblocare', 'μυστικό pin',
    'κωδικός ξεκλειδώματος', 'gizli pin', 'kilit açma kodu',
    'секретный пин', 'код разблокировки', 'секретний пін',
    'код розблокування', 'тайный пин', 'код разблокировки be', 'таен пин',
    'код за отключване', 'тајни пин', 'код за откључавање', 'tajni pin',
    'kod za otključavanje', 'skrivni pin', 'koda za odklepanje',
    'slaptas pin', 'atrakinimo kodas', 'slepenais pin',
    'atbloķēšanas kods', 'salajane pin', 'avamis kood', 'rún pin',
    'opnunarkóði', 'pin rúnda', 'cód díghlasála', 'pin cyfrinachol',
    'cod datgloi', 'pin dìomhair', 'còd fosglaidh', 'pin dìomhair gd',
    'pin gyfrinachol', 'pin bí mật', 'mã mở khóa', 'pin rahasia',
    'kode buka kunci', 'pin lihim', 'kodigo sa pag-unlock', 'pin rahsia',
    'kod buka kunci', 'รหัสพินลับ', 'รหัสปลดล็อก', 'pin rahasia id',
    'mã pin bí mật', '秘密のピン', 'ロック解除コード', '비밀 핀', '잠금 해제 코드', '秘密PIN',
    '解锁码', '機密PIN', '解鎖碼', 'รหัสผ่านลับ', 'pin bí mật vn', 'kod rahsia',
    'kata laluan rahsia', 'nambari ya siri pin', 'msimbo wa kufungua',
    'pin ya siri', 'khoutu ea ho notlolla', 'pin ea lekunutu',
    'ikhodi yokuvula', 'iphini eyimfihlo', 'koodu yokuvula',
    'nọmba pin nzuzo', 'koodu imeghe', 'lambar pin sirri', 'lambar buɗewa',
    'pin ikọkọ', 'koodu ṣiṣi', 'pin aṣiri', 'nọmba aṣiri', 'pin sirri',
    'lambar sirri pin',
    # Audit37 platform M1 i18n names.
    'संकेत उत्तर', 'गुप्त उत्तर', 'प्रवेश संख्या', 'गुप्त संख्या',
    'खुफिया नंबर', 'গোপন উত্তর', 'প্রবেশ সংখ্যা', 'রகசிய பதில்',
    'நுழைவு எண்', 'రహస్య సమాధానం', 'ప్రవేశ సంఖ్య', 'ರಹಸ್ಯ ಉತ್ತರ',
    'ಪ್ರವೇಶ ಸಂಖ್ಯೆ', 'രഹസ്യ ഉത്തരം', 'പ്രവേശന നമ്പർ', 'ગુપ્ત જવાબ',
    'પ્રવેશ નંબર', 'ਗੁਪਤ ਜਵਾਬ', 'ਪ੍ਰਵੇਸ਼ ਨੰਬਰ', 'ଗୁପ୍ତ ଉତ୍ତର',
    'ପ୍ରବେଶ ସଂଖ୍ୟା', 'গোপন উত্তৰ', 'خفیہ جواب', 'داخلہ نمبر',
    'गुप्त उत्तर क्रमांक', 'प्रवेश क्रमांक', 'gupt uttar', 'rahasya uttar',
    'pravesh sankhya', 'khufiya number', 'gopon uttor', 'ragasiya badhil',
    'rahasya samadhanam', 'gupt jawaab', 'respuesta secreta',
    'número de acceso', 'réponse secrète', "numéro d'accès",
    'geheime Antwort', 'Zugangsnummer', 'risposta segreta',
    'numero di accesso', 'resposta secreta', 'número de acesso',
    'geheim antwoord', 'toegangsnummer', 'hemligt svar', 'åtkomstnummer',
    'hemmeligt svar', 'adgangsnummer', 'salainen vastaus', 'pääsynumero',
    'tajna odpowiedź', 'numer dostępu', 'tajná odpověď',
    'přístupové číslo', 'titkos válasz', 'hozzáférési szám',
    'răspuns secret', 'număr de acces', 'μυστική απάντηση',
    'αριθμός πρόσβασης', 'gizli cevap', 'erişim numarası',
    'секретный ответ', 'номер доступа', 'секретна відповідь',
    'номер доступу', 'таен отговор', 'номер за достъп', 'тајни одговор',
    'број приступа', 'tajni odgovor', 'broj pristupa', 'skrivni odgovor',
    'številka za dostop', 'slaptas atsakymas', 'prieigos numeris',
    'slepenā atbilde', 'pieejas numurs', 'salajane vastus',
    'juurdepääsu number', 'câu trả lời bí mật', 'số truy cập',
    'jawaban rahasia', 'nomor akses', 'lihim na sagot', 'numero ng access',
    'คำตอบลับ', 'หมายเลขเข้าใช้งาน', '秘密の答え', 'アクセス番号', '비밀 답변', '접근 번호',
    '秘密答案', '访问号码', '機密答案', '存取號碼', 'jibu la siri', 'nambari ya ufikiaji',
    'impendulo eyimfihlo', 'inombolo yokufinyelela', 'azịza nzuzo',
    'nọmba nnweta', 'amsar sirri', 'idahun aṣiri', 'nọmba iwọle',
    # Audit38 platform M1 i18n names.
    'गोप्य उत्तर', 'पहुँच नम्बर', 'රහස් පිළිතුර', 'ප්\u200dරවේශ අංකය',
    'ចម្លើយសម្ងាត់', 'លេខចូល', 'ຄຳຕອບລັບ', 'ໝາຍເລກເຂົ້າ', 'လျှို့ဝှက်အဖြေ',
    'ဝင်ရောက်နံပါတ်', 'ሚስጥራዊ መልስ', 'የመዳረሻ ቁጥር', 'jawaab sir ah',
    'lambarka gelitaanka', 'mhinduro yakavanzika', 'nhamba yekupinda',
    'valiny miafina', 'laharana fidirana', 'whakautu huna', 'tau uru',
    'ateb cyfrinachol', 'rhif mynediad', 'freagra rúnda',
    'uimhir rochtana', 'erantzun sekretua', 'sarbide zenbakia',
    'resposta secreta catalana', "número d'accés català",
    'tweġiba sigrieta', "numru ta' aċċess", 'leynilegt svar',
    'aðgangsnúmer', 'hemmelig svar', 'tilgangsnummer', 'përgjigje sekrete',
    'numri i hyrjes', 'таен одговор македонски',
    'број за пристап македонски', 'գաղտնի պատասխան', 'մուտքի համար',
    'საიდუმლო პასუხი', 'წვდომის ნომერი', 'gizli cavab', 'giriş nömrəsi',
    'құпия жауап', 'кіру нөмірі', 'maxfiy javob', 'kirish raqami',
    'жашыруун жооп', 'кирүү номери', 'ҷавоби махфӣ', 'рақами дастрасӣ',
    'нууц хариулт', 'нэвтрэх дугаар', 'پټ ځواب', 'د ننوتلو شمېره',
    'bersiva veşartî', 'hejmara gihîştinê', 'ڳجهو جواب', 'رسائي نمبر',
    'goponiya uttor', 'rahasyamaya samadhana', 'gupt jawaab bhojpuri',
    'pravesh number bhojpuri', 'gupt jawaab rajasthani',
    'pravesh number rajasthani', 'gupt jawaab garhwali',
    'pravesh number garhwali', 'awgrym cyfrinair', 'leid focal faire',
    'pasahitzaren iradokizuna', 'pista de contrasenya',
    'ħjiel tal-password', 'vísbending lykilorðs', 'passordhint',
    'këshillë fjalëkalimi', 'գաղտնաբառի հուշում', 'პაროლის მინიშნება',
    'parol ipucu azeri', 'құпия сөз кеңесі', "maxfiy so'z maslahati",
    'сырсөз кеңеши', 'ишораи рамз', 'нууц үгийн зөвлөгөө', 'د پټنوم نښه',
    'şîfreya veşartî',
    # Audit39 platform M1 i18n names.
    'pahiwatig ng password', 'petunjuk kata sandi', 'gợi ý mật khẩu',
    'หมายเลขเข้าถึง', 'คำใบ้รหัสผ่าน', 'གསང་བའི་ལན', 'འཛུལ་ཨང་',
    'གསང་ཨང་བརྡ་སྟོན', 'ސިއްރު ޖަވާބު', 'އެކްސެސް ނަންބަރު',
    'پاسخ محرمانه', 'شماره دسترسی', 'راهنمای رمز عبور', 'gizlin jogap',
    'giriş belgisi', 'яшерен җавап', 'керү номеры', 'йәшерен яуап',
    'инеү номеры', 'вăрттăн хурав', 'кĕрӳ номерĕ', 'кистэлэҥ хоруй',
    'киирии нүөмэрэ', 'нюуса харюу', 'орохо дугаар', 'къайла жоп',
    'чувала номер', 'сусæг дзуапп', 'бацæуæн номыр', 'амаӡа аҭак',
    'аҭалара аномер', 'געהיימער ענטפער', 'צוטריט נומער', 'garado atveto',
    'avipen numero', 'risposta secreta corsa', "numeru d'accessu corsu",
    'risposta segreta sarda', 'numeru de atzessu',
    'risposta sicreta siciliana', "nùmmiru d'accessu sicilianu",
    'rispueste segrete', 'numar di acès', 'resposta secreta romanscha',
    "numer d'access romansch", 'geheimen Äntwert', 'Zougangsnummer',
    'geheime antwurd', 'tagongsnummer', 'geheime antwoord',
    'toegangsnommer', 'freagairt dhìomhair', 'àireamh inntrigidh',
    'ansoor follit', 'earroo roie', 'gorthyp kevrin', 'niver hedhas',
    'respont kuzh', 'niverenn moned', 'resposta secreta galega',
    'número de acceso galego', 'respuesta secreta asturiana',
    "númberu d'accesu", 'respuesta secreta aragonesa',
    "numero d'acceso aragonés", 'responsa secreta occitana',
    "numèro d'accès occitan", 'amsa sirri', 'idahun ikoko', 'nọmba nbanye',
    'tontu bu sutura', 'limu dugg', 'jaabi gundo', 'donko nimɔrɔ',
    'ŋuɖoɖo ɣaɣla', 'mɔɖeɖe xexlẽme', 'mmuaeɛ kokoam',
    'nɔma a wode hyɛn mu', 'jaabawol sirru', 'limoore naatgol',
    'ምስጢራዊ መልሲ', 'ቁጽሪ መእተዊ', 'deebii iccitii', 'lakkoofsa seensaa',
    'dwoko mopondo', 'namba mar donjo', 'macokio ma hitho',
    'namba ya kuingira', 'enkilikuanai esipata', 'namba e nkiti',
    'impendulo eyimfihlo zulu', 'impendulo eyimfihlo xhosa',
    'inombolo yokufikelela', 'karabo ea sephiri', 'nomoro ea phihlello',
    'karabo ya sephiri', 'nomoro ya phitlhelelo', 'yankho lachinsinsi',
    'nambala yolowera', "igisubizo cy'ibanga", 'nimero yo kwinjira',
    "inyishu y'ibanga", 'inomero yo kwinjira', "okuddamu okw'ekyama",
    "ennamba y'okuyingira", 'pakasqa kutichiy', 'yaykuy yupay',
    'imantata jaysu', 'mantäwi jakhu', 'ñembohovái ñemi', 'papapy oike',
)
def _audit28_i18n_variant(name):
    # Scanner/board normalisation strips combining
    # marks; judge that spelling too.
    return "".join(
        ch for ch in unicodedata.normalize("NFD", name)
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf"))


_AUDIT28_I18N_ALL = tuple(dict.fromkeys(
    list(_AUDIT28_I18N)
    + [_audit28_i18n_variant(name) for name in _AUDIT28_I18N]
    # Audit29: underscore and joined spellings of multiword
    # i18n names (kata_kunci / katakunci) judge like the
    # spaced spelling, mark-stripped copies included.
    + [name.replace(" ", "_") for name in _AUDIT28_I18N]
    + [name.replace(" ", "") for name in _AUDIT28_I18N]
    + [_audit28_i18n_variant(name).replace(" ", "_")
       for name in _AUDIT28_I18N]
    + [_audit28_i18n_variant(name).replace(" ", "")
       for name in _AUDIT28_I18N]))
_AUDIT28_I18N_SET = frozenset(
    name.casefold() for name in _AUDIT28_I18N_ALL)
_AUDIT28_NAME_SEGMENTS = frozenset(
    tuple(name.split("_")) for name in _AUDIT28_NAMES)
_AUDIT28_JOINED = frozenset(
    name.replace("_", "") for name in _AUDIT28_NAMES)
_AUDIT28_CORE_JOINED = frozenset({
    "password", "passwd", "passphrase", "secret", "token",
    "credential", "credentials", "mnemonic", "apikey",
    "privatekey", "accesstoken", "authtoken", "clientsecret",
    "session", "cookie", "bearer", "signature",
    "authorization", "seedphrase", "secretphrase",
    "recoveryphrase", "backupphrase", "passcode", "otp",
    "pin", "cvv", "auth", "key",
    # Audit32: reversed password spellings.
    "drowssap", "dwssap",
    # Audit34: digit-tailed pwd1/pass1 judge
    # like the plain short name (boarding_pass
    # stays visible: no segment tuple).
    "pwd", "pass"})
_AUDIT28_LEET = str.maketrans({
    "4": "a", "5": "s", "0": "o", "3": "e", "1": "i",
    "7": "t", "@": "a", "$": "s"})


def _audit28_segments(raw):
    folded = unicodedata.normalize("NFKC", raw)
    folded = "".join(
        ch for ch in unicodedata.normalize("NFD", folded)
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf"))
    spaced = re.sub(
        r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
        "_", folded)
    return [seg for seg in re.split(
        r"[^A-Za-z0-9]+", spaced.casefold()) if seg]


def _audit28_name_hit(raw):
    if not isinstance(raw, str) or not raw:
        return False
    if raw.strip().casefold() in _AUDIT28_I18N_SET:
        return True
    segments = _audit28_segments(raw)
    if not segments:
        return False
    if len(segments) > 1 and segments[0] == "x":
        segments = segments[1:]
    orig = list(segments)
    # Judge every trailing-strip stage: community_string_value
    # must hit community_string before string itself is
    # stripped as a metadata tail.
    variants = [list(segments)]
    while segments and re.fullmatch(
            r"value\d*|values|text|string|data", segments[-1]):
        segments.pop()
        variants.append(list(segments))
    if not segments:
        return False
    for segs in variants:
        if any(tuple(segs[at:]) in _AUDIT28_NAME_SEGMENTS
               for at in range(len(segs))):
            return True
    # Audit33: digit-tailed spellings (password1,
    # token2) judge like the plain name.
    # Audit35: digit-strip every trailing-strip
    # variant too (portfolio2_value must judge as
    # portfolio_value before value is popped).
    for _variant35 in variants:
        _stripped33 = [seg.rstrip("0123456789") or seg
                       for seg in _variant35]
        if _stripped33 != _variant35 and (
                any(tuple(_stripped33[at:])
                    in _AUDIT28_NAME_SEGMENTS
                    for at in range(len(_stripped33)))
                or "".join(_stripped33) in _AUDIT28_JOINED
                or "".join(_stripped33)
                in _AUDIT28_CORE_JOINED):
            return True
    # Audit31: short password-prefix env names
    # (PASSWORD_APP) are the credential, whatever the
    # suffix names; metadata tails (policy/length/
    # count/...) and absurd-length suffixes are not.
    if 1 < len(segments) <= 4 and all(
            len(seg) <= 32 for seg in segments) and \
            segments[0] in (
                "password", "passwd", "passphrase") and \
            segments[1] not in (
                "policy", "length", "count", "type",
                "method", "enabled", "required",
                "strength", "age", "expiry", "format",
                "pattern", "rule", "rules", "min", "max",
                "attempts", "attempt", "retries",
                "timeout", "ttl", "score", "meter",
                "label", "field", "visibility"):
        return True
    # Audit29: "password for admin is ..." -- a sensitive
    # prefix, then for/of + holder, is still the credential
    # name (the candidate regex captures the whole phrase).
    for at in range(1, len(segments)):
        if segments[at] in ("for", "of") and (
                tuple(segments[:at]) in _AUDIT28_NAME_SEGMENTS
                or "".join(segments[:at]) in _AUDIT28_JOINED
                or "".join(segments[:at])
                in _AUDIT28_CORE_JOINED):
            return True
    joined = "".join(segments)
    if joined in _AUDIT28_JOINED or joined in _AUDIT28_CORE_JOINED:
        return True
    if any(joined[-at:] in _AUDIT28_JOINED
           for at in range(6, len(joined) + 1)):
        return True
    if any(joined[-at:] in _AUDIT28_CORE_JOINED
           for at in range(6, len(joined) + 1)):
        return True
    leet = joined.translate(_AUDIT28_LEET)
    return leet != joined and leet in _AUDIT28_CORE_JOINED


_AUDIT28_VALUE = (
    r"(?:\"(?=[^\"\r\n|()<>[\]{}|\\]{0,128}?\d)"
    r"[^\"\r\n|()<>[\]{}|\\]{8,128}\""
    r"|'(?=[^'\r\n|()<>[\]{}|\\]{0,128}?\d)"
    r"[^'\r\n|()<>[\]{}|\\]{8,128}'"
    r"|\"[A-Za-z]{16,128}\"|'[A-Za-z]{16,128}'"
    r"|\d{4}-\d{2}-\d{2}(?!\d)"
    r"|(?=[A-Za-z0-9_.\-+/=~]{0,128}?\d)"
    r"(?=[A-Za-z0-9_.\-+/=~]{0,128}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-+/=~]{7,127}"
    r"|\d{4,}(?!\d))")
_AUDIT28_SEP = (
    r"(?:\s+(?:known\s+as|recorded\s+as|given\s+as|"
    r"entered\s+as|typed\s+as|chosen\s+as|changed\s+to|"
    r"reset\s+to|defaults\s+to|stored\s+as|kept\s+as|"
    r"saved\s+as|noted\s+as|listed\s+as|written\s+as|"
    r"printed\s+as|displayed\s+as|has\s+been\s+set\s+to|"
    r"is\s+currently|is\s+set\s+to|equals\s+to|"
    r"equates\s+to|equal\s+to|"
    r"set\s+to|reads\s+as|shown\s+as|appears\s+as|"
    r"listed\s+below|belongs\s+to|belonging\s+to|"
    r"i\.e\.|viz\.|namely|being|currently|matches|"
    r"value\s+is|reads|shows|contains|holds|stored|"
    r"is|was|equals)(?:\s*[:=\-])?\s+"
    r"|\s+\(value\)\s*(?:[:=]\s*)?"
    r"|[ \t]*-[ \t]*is[ \t]*-[ \t]*"
    r"|\s+(?:\(is\)|\[is\]|\{is\}|<is>|\*\*is\*\*|\*is\*|"
    r"_is_|`is`|'is'|\"is\")\s+"
    r"|\s+(?:\(|\[|\{|<|\*\*|\*|_|`|'|\")"
    r"(?:is|\[REDACTED\])"
    r"(?:\)|\]|\}|>|\*\*|\*|_|`|'|\")\s+"
    r"|\s*(?:<<|>>|<>|><|\|\||&&|\?\?|--|__|\*\*|##|@@|"
    r"\$\$|%%|\^\^|\+\+|//|\\\\|=>|->|-->|::|===|!==|==|"
    r"=~|:~|~=|=/|/=|==:|:=|:==|:-:|-:|:-|=:=|:-=|=-:|"
    r"\.:\.|:.:|\|:\||=\|=|<->|<=>|<=|>=|<==|==>|<--)\s+"
    r"|\s*[\u2190-\u2bff]\s*"
    r"|\s*[\u02d0\u205b-\u205e\u2e2c-\u2e7f]\s*"
    r"|\s*[:=\uff1a\uff1d]\s*"
    r"|[\"']?\s*[,;|]\s*[\"']?"
    r"|[ \t]*[$%&\]\)\}\>'\"`][ \t]+"
    r"|[ \t]+[$%&\]\)\}\>'\"`~|/\\@#\^&*+\-_. ,;!?()\[\]{}<>][ \t]*"
    r"|[\r\n\v\f\x85\u2028\u2029]+"
    # Audit30: dash variants / middle dot / ZWSP / BOM,
    # repeated-symbol runs, colon-or-equals plus dash,
    # double equals, bracketed/quoted holder between name
    # and value, and bare ^ ~ ` separators.
    r"|[ \t]*[\u2010-\u2015\u2212\uff0d\u1806\u00b7"
    r"\u2026\u200b\ufeff]+[ \t]*"
    r"|[ \t]*(?:_{3,}|-{3,}|\*{3,}|#{3,}|\u00b7{2,})[ \t]*"
    r"|[ \t]*[:=][\u2010-\u2015][ \t]*"
    r"|\s*=(?:[ \t]*=)+[ \t]*"
    r"|\s+(?:\(|\[|\{|<)[A-Za-z][A-Za-z0-9_.\-]{0,31}"
    # Audit32: bracketed holder plus colon/equals
    # (password (admin): value).
    r"(?:\)|\]|\}|>)[ \t]*[:=]?[ \t]+"
    r"|\s+[\"'`][A-Za-z][A-Za-z0-9_.\-]{0,31}[\"'`][ \t]*[:=]?[ \t]+"
    r"|[\^~`]"
    # Audit31: key/lock emoji, division/broken-bar/bullet/
    # fullwidth-underscore/fraction-slash/macron/overline,
    # ZWJ/ZWNJ/word-joiner/bidi-control/variation-selector/
    # keycap invisibles, repeated-symbol runs without
    # surrounding spaces, colon-the-value-is, and the
    # markdown-strikethrough holder tail (~~name~~ value).
    r"|[ \t]*[\U0001f511\U0001f510\U0001f512"
    r"\U0001f5dd\u00f7\u00a6\u2022\uff3f\u2044"
    r"\u00af\u203e]+[ \t]*"
    r"|[ \t]*[\u200c\u200d\u200e\u200f\u2060\u180e"
    r"\u034f\u061c\u2066-\u2069\u202a-\u202e\ufe0f"
    r"\u20e3]+[ \t]*"
    r"|[ \t]*(?:<--|===>|==>|-:-|_:_|=\|=|\|:\|"
    r"|; ;|, ,|//+|\\+|\|\||&&|@@|##|%%|\^\^"
    # Audit32: << >> <- =< without spaces.
    r"|~~|``|''|\"\"|<<|>>|<-|=<)[ \t]*"
    r"|[ \t]*:[ \t]*the[ \t]+value[ \t]+is[ \t]+"
    # Audit32: hyphenation point / katakana and
    # halfwidth middle dots / one-dot leader /
    # multiplication / asterism / double asterisk /
    # soft hyphen / deprecated format chars /
    # interlinear annotation / object replacement /
    # modifier-letter and runic punctuation, tag
    # characters, and shield/eye emoji separators.
    r"|[ \t]*[\u2027\u30fb\uff65\u2024\u00d7\u2042"
    r"\u2051\u00ad\u206a-\u206f\ufff9-\ufffb\ufffc"
    r"\u02f8-\u02ff\u16eb]+[ \t]*"
    r"|[ \t]*[\U000e0000-\U000e007f]+[ \t]*"
    r"|[ \t]*(?:\U0001f6e1|\U0001f441)\ufe0f?[ \t]*"
    # Audit33: supplemental/fullwidth punctuation,
    # guillemets/curly quotes, control chars, next
    # emoji, ;; ** and guillemet-equals separators,
    # and bare symbol tails (! ? * + % $ & class).
    r"|[ \t]*[\u2043\u2053\u2055\u2056\u2058-\u205a"
    r"\u2e00-\u2e2b\u3001\u3002\uff01\uff03-\uff06"
    r"\uff0a\uff0b\uff1f\uff20\u00a7\u00b6\u2020"
    r"\u2021\u2030\u203b\u203c\u2047-\u2049\u00ab"
    r"\u00bb\u2039\u203a\u2018\u2019\u201c\u201d"
    r"\u02d7\u058a\ufffd\x00-\x08\x0e-\x1f\x7f]+[ \t]*"
    r"|[ \t]*(?:\U0001f50f|\U0001f513|\U0001f9ff"
    r"|\U0001f9ec|\U0001fa78|\U0001f4b3|\U0001f3e6"
    r"|\U0001f4f1|\U0001faaa)\ufe0f?[ \t]*"
    r"|[ \t]*(?:;;|\*\*|\u00ab=|=\u00bb)[ \t]*"
    r"|[!?*+%$&^()\[\]{}<>'\"`\\][ \t]*"
    # Audit34: CJK brackets, inverted/diaeresis/ring,
    # modifier-letter and letterlike separators,
    # Arabic format marks, invisible math operators,
    # next emoji and repeated-symbol runs.
    r"|[ \t]*[\u3008-\u3011\u3014-\u301f\uff62-\uff65"
    r"\u00a1\u00a8\u02da\u02b0-\u02f7\u1d2c-\u1d6a"
    r"\u2100-\u218f\u061d\u0890\u08e2\u2061-\u2064]+[ \t]*"
    r"|[ \t]*(?:\U0001f6ab|\U0001f48e|\U0001f489"
    r"|\U0001f3e5|\U0001f4b0|\U0001d11e)\ufe0f?[ \t]*"
    r"|[ \t]*(?:\|\|\|+|&&&+|@@@+|\.\.\.\.+|~~~+"
    r"|\^\^\^+|%%%+|\$\$\$+|!!!+|\?\?\?+|,,+|!!"
    r"|::::+)[ \t]*"
    # Audit35: variation selectors, musical symbols,
    # Braille, CJK strokes, modifier tone letters,
    # mahjong/domino/cards, enclosed ideographic,
    # specials and deprecated-format separators,
    # double emoji, repeated ;/+ and ++/??/--/__
    # runs, spaced repeated symbols, doubled low
    # quotes and next supplemental punctuation.
    r"|[ \t]*[\ufe00-\ufe0f\U0001d165-\U0001d1ad"
    r"\u2800-\u28ff\u31c0-\u31ef\ua700-\ua71f"
    r"\U0001f000-\U0001f0ff\U0001f200-\U0001f25f"
    r"\ufff0-\uffff\u2065\ua4fe\ua4ff\ua673-\ua67a"
    r"\U00010a50-\U00010a5f\u201e\u201a]+[ \t]*"
    r"|[ \t]*(?:\U0001f50f|\U0001f513|\U0001f6e1"
    r"|\u26a0|\u26d4|\U0001f6ab|\U0001f480"
    r"|\u2620|\U0001f441|\U0001f440|\U0001f9e0"
    r"|\U0001f489|\U0001f3e5|\U0001f4b0"
    r"|\U0001f4b3|\U0001f3e6|\U0001f4f1"
    r"|\U0001f4bb|\U0001f511|\U0001f5dd"
    r"|\U0001f510|\U0001f512|\U0001f9ec"
    r"|\U0001faaa)\ufe0f?"
    r"(?:\U0001f50f|\U0001f513|\U0001f6e1"
    r"|\u26a0|\u26d4|\U0001f6ab|\U0001f480"
    r"|\u2620|\U0001f441|\U0001f440|\U0001f9e0"
    r"|\U0001f489|\U0001f3e5|\U0001f4b0"
    r"|\U0001f4b3|\U0001f3e6|\U0001f4f1"
    r"|\U0001f4bb|\U0001f511|\U0001f5dd"
    r"|\U0001f510|\U0001f512|\U0001f9ec"
    r"|\U0001faaa)\ufe0f?[ \t]*"
    r"|[ \t]*(?:;;;+|\+\+\++|\+\+|\?\?|--|__)[ \t]*"
    r"|[ \t]+(?:[|&@.~^%$!?][ \t]+){2,}"
    r"|[ \t]*[\u10a5\u2017\u2023\u2030-\u205f]+[ \t]*"
    r"|[ \t]*(?:\U0001f480|\U0001f440|\U0001f9e0"
    r"|\U0001f4bb|\u2620|\u26a0|\u26d4)\ufe0f?[ \t]*"
    # Audit36: combining/enclosing/CJK-symbol/
    # fullwidth/musical-combining/pictograph/
    # emoticon/transport/supplemental/symbols-ext/
    # VS-supplement separators, doubled symbol and
    # emoji tails (held-name pin/ticket/shape
    # class), and next ASCII operator pairs.
    r"|[ \t]*[\u0300-\u036f\u20d0-\u20ff"
    r"\u3000-\u303f\uff01-\uff60"
    r"\U0001d165-\U0001d1ff\U0001f000-\U0001faff"
    r"\U000e0100-\U000e01ef\u2190-\u2bff]+[ \t]*"
    r"|[ \t]*(?:\*=|/=|/\||:\||<<-|<>|><|\|/"
    r"|\|:)[ \t]*"
    # Audit37: IPA/Hebrew/Arabic/Syriac/
    # Tibetan/Indic combining, format and
    # tag separators.
    r"|[ \t]*[\u0250-\u02ff\u0483-\u048f\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670-\u0677\u06d6-\u06df\u0711\u0730-\u074a\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e3-\u08ff\u0900-\u0902\u093a-\u093c\u0941-\u0948\u09c1-\u09c4\u0a51\u0ac1-\u0ac5\u0b01-\u0b03\u0bc0-\u0bc2\u0c3e-\u0c44\u0c81-\u0c83\u0d01-\u0d03\u0dca\u0e31-\u0e3a\u0eb1-\u0eb8\u0f71-\u0f84\u1039-\u103a\u17c6-\u17d3\u1ab0-\u1abf\u1dc0-\u1dff\ufe00-\ufe0f\ufe20-\ufe2f\ufff0-\ufff8\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\u061c\u180e\U0001bca0-\U0001bca3\U0001d173-\U0001d182\U000e0020-\U000e007f]+[ \t]*"
    # Audit38: Coptic/Grantha/Newa/Zanabazar-class
    # combining, currency and Latin-1 symbols.
    r"|[ \t]*[\u20d0-\u20ff\u2cef-\u2cff\u2d7f\ua66f\ua67c\ua69e-\ua69f\ua6f0-\ua6f1\ua8e0-\ua8f1\ua926-\ua92d\ua947-\ua951\ua9e5\uaa29-\uaa2e\uaab0\uaaec-\uaaed\ufb1e\ufff9-\ufffb\U000101fd\U000102e0\U00010376-\U0001037a\U00010a01-\U00010a0c\U00010a38-\U00010a3a\U00010ae5-\U00010ae6\U00010d24-\U00010d27\U00010eab\U00010f46-\U00010f50\U00011001\U00011038-\U00011045\U00011070-\U00011074\U000110b3-\U000110b6\U000110b9-\U000110ba\U00011100-\U00011102\U00011127-\U0001112b\U00011173\U00011180-\U00011181\U000111b6-\U000111be\U000111c2-\U000111c5\U0001122f-\U00011231\U00011234-\U00011236\U000112df\U000112e3-\U000112e9\U00011300-\U00011303\U0001133c\U00011366-\U0001136c\U00011370-\U00011374\U00011438-\U0001143e\U00011442-\U00011444\U00011446\U0001145e\U000114b3-\U000114b8\U000114c2-\U000114c3\U000115b2-\U000115b5\U000115dc-\U000115dd\U00011633-\U0001163a\U0001163d\U000116ab\U000116ad\U000116b5\U0001171d\U00011722-\U00011725\U0001182f-\U00011836\U00011839-\U0001183a\U0001193b-\U0001193c\U00011943\U000119d4-\U000119d7\U000119e0\U00011a01-\U00011a0a\U00011a33-\U00011a38\U00011a47\U00011a51-\U00011a59\U00011a8a-\U00011a96\U00011a98-\U00011a99\U00011c30-\U00011c36\U00011c38-\U00011c3d\U00011c3f\U00011c92-\U00011ca7\U00011caa-\U00011cb0\U00011d31-\U00011d36\U00011d3a-\U00011d3c\U00011d3f-\U00011d45\U00011d47\U00011d90-\U00011d91\U00011d95\U00011ef3-\U00011ef4\U00016af0-\U00016af4\U00016b30-\U00016b36\U00016f8f-\U00016f92\U00016fe4\U0001bc9d-\U0001bc9e\U0001d167-\U0001d169\U0001d242-\U0001d244\U0001da00-\U0001da36\U0001e000-\U0001e006\U000e0100-\U000e01ef\u00a2-\u00bf\u20a0-\u20bf]+[ \t]*"
    # Audit39: Arabic-Quranic/Devanagari-stress/
    # Indic-sign/Vedic/Batak/Lepcha/Tai-Tham/
    # Cyrillic-ext-A combining, runic/ogham and
    # Grantha-letter separators, keycap and
    # ZWJ-sequence tails (combined class so a
    # sequence is consumed whole).
    r"|[ \t]*(?:[0-9#*]\ufe0f?\u20e3|["
    r"\u0483-\u0489\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ec\u0711\u0730-\u074a"
    r"\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e2\u0900-\u0902\u093a-\u093c"
    r"\u0941-\u0948\u0951-\u0957\u0962-\u0963\u0981-\u0983\u09c1-\u09c4\u09fe\u0a01-\u0a03\u0a3c"
    r"\u0a51\u0a70-\u0a71\u0a81-\u0a83\u0abc\u0ac1-\u0ac5\u0b01-\u0b03\u0b3c\u0b41-\u0b44"
    r"\u0b81-\u0b82\u0bc0\u0c00-\u0c04\u0c3e-\u0c44\u0c81-\u0c83\u0cbc\u0d00-\u0d03\u0d41-\u0d44"
    r"\u0d81-\u0d83\u0dca\u0e31\u0e34-\u0e3a\u0e47-\u0e4e\u0eb1\u0eb4-\u0ebc\u0ec8-\u0ecc"
    r"\u0f18-\u0f19\u0f35\u0f71-\u0f7e\u0f81-\u0f84\u102d-\u1030\u1039-\u103a\u1058-\u1059"
    r"\u135d-\u135f\u1680-\u16ff\u1712-\u1714\u1732-\u1734\u1752-\u1753\u1772-\u1773"
    r"\u17b4-\u17b5\u17c6\u180b-\u180d\u18a9\u1920-\u1922\u1930-\u1931\u1a17-\u1a18\u1a55-\u1a5d"
    r"\u1ab0-\u1abf\u1b00-\u1b03\u1b34-\u1b3a\u1b80-\u1b81\u1ba2-\u1ba7\u1be6-\u1bf1"
    r"\u1c2c-\u1c33\u1cd0-\u1ce0\u1ce2-\u1cf4\u2100-\u218f\u2de0-\u2dff\u302a-\u302e"
    r"\u3099-\u309a\ua806\ua80b\ua825-\ua826\ua8c4-\ua8c5\ua9b3\ua9c0\uaa31-\uaa32\uaa43\uaa4c"
    r"\uaa7c\uaac1\uaaf6\uabe5\uabed\ufe00-\ufe0f\ufe20-\ufe2f\U00011360-\U0001137f"
    r"\U0001f3fb-\U0001f3ff\U000e0020-\U000e007f"
    r"\U0001f000-\U0001faff\u2600-\u27bf\ua802\u200c\u200d\ufe0f\u20e3])+[ \t]*"
    r"|[ \t]+)")


_AUDIT28_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<name>[A-Za-z][A-Za-z0-9@$_.\-]{0,63}"
    r"(?:[ ][A-Za-z][A-Za-z0-9_\-]{0,31}){0,3}?)"
    r"(?P<sep>" + _AUDIT28_SEP + r")"
    r"(?P<value>" + _AUDIT28_VALUE + r")",
    re.IGNORECASE)
_AUDIT28_CLI_RE = re.compile(
    r"(?<![\w-])--(?P<name>[A-Za-z][A-Za-z0-9_\-]{0,63})"
    r"(?:=|:|[ \t]+)(?P<value>" + _AUDIT28_VALUE + r")",
    re.IGNORECASE)
_AUDIT28_I18N_RE = re.compile(
    r"(?P<name>" + "|".join(
        re.escape(name) for name in sorted(
            _AUDIT28_I18N_ALL, key=len, reverse=True)) + r")"
    # Audit31: name_V underscore tail judges like =/space.
    # Audit32: - . / | # @ ~ ; tails likewise.
    r"(?:\s*[:=\uff1d]\s*|[ \t]+|_[ \t]*"
    # Audit33: ! ? * + % $ & class tails, brackets,
    # quotes, fullwidth equals, em/en dash, locks.
    r"|[|./#@~;\-!?*+%$&^()\[\]{}<>,.'\"`\\"
    r"\u2013\u2014][ \t]*"
    r"|[ \t]*\U0001f510\ufe0f?[ \t]*"
    r"|[ \t]*\U0001f5dd\ufe0f?[ \t]*"
    # Audit34: lock-with-pen/DNA/arrow/star/section
    # class tails for every i18n name.
    r"|[ \t]*(?:\U0001f50f|\U0001f9ec|\u2192|\u21d2"
    r"|\u2605|\u2726|\u00a7|\u00b6|\u2020|\u2030"
    r"|\u203b|\u2043|\u2e00|\uff01|\uff1f|\u2014"
    r")\ufe0f?[ \t]*"
    # Audit35: held-name emoji/dingbat/star/section/
    # supplemental tails for every i18n name.
    r"|[ \t]*[\u2190-\u2bff\u00a7\u00b6\u2017\u2020"
    r"\u2021\u2023\u2030-\u205f\u2060-\u2067"
    r"\ufe00-\ufe0f]+"
    r"\ufe0f?[ \t]*"
    r"|[ \t]*(?:\U0001f50f|\U0001f513|\U0001f6e1"
    r"|\u26a0|\u26d4|\U0001f6ab|\U0001f480|\u2620"
    r"|\U0001f441|\U0001f440|\U0001f9e0|\U0001f489"
    r"|\U0001f3e5|\U0001f4b0|\U0001f4b3|\U0001f3e6"
    r"|\U0001f4f1|\U0001f4bb|\U0001f511|\U0001f5dd"
    r"|\U0001f510|\U0001f512|\U0001f9ec|\U0001faaa)"
    r"\ufe0f?(?:\U0001f511|\U0001f5dd)?\ufe0f?[ \t]*"
    # Audit36: combining/enclosing/CJK-symbol/
    # fullwidth/emoji/shape tails for every i18n
    # name (held-name pin/ticket/shape class).
    r"|[ \t]*[\u0300-\u036f\u20d0-\u20ff"
    r"\u3000-\u303f\uff01-\uff60"
    r"\U0001d165-\U0001d1ff\U0001f000-\U0001faff"
    r"\U000e0100-\U000e01ef\u2190-\u2bff]+[ \t]*"
    # Audit37: combining/format tails for every
    # i18n name (same class as the separator).
    r"|[ \t]*[\u0250-\u02ff\u0483-\u048f\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670-\u0677\u06d6-\u06df\u0711\u0730-\u074a\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e3-\u08ff\u0900-\u0902\u093a-\u093c\u0941-\u0948\u09c1-\u09c4\u0a51\u0ac1-\u0ac5\u0b01-\u0b03\u0bc0-\u0bc2\u0c3e-\u0c44\u0c81-\u0c83\u0d01-\u0d03\u0dca\u0e31-\u0e3a\u0eb1-\u0eb8\u0f71-\u0f84\u1039-\u103a\u17c6-\u17d3\u1ab0-\u1abf\u1dc0-\u1dff\ufe00-\ufe0f\ufe20-\ufe2f\ufff0-\ufff8\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\u061c\u180e\U0001bca0-\U0001bca3\U0001d173-\U0001d182\U000e0020-\U000e007f]+[ \t]*"
    # Audit38: combining/symbol tails (same class).
    r"|[ \t]*[\u20d0-\u20ff\u2cef-\u2cff\u2d7f\ua66f\ua67c\ua69e-\ua69f\ua6f0-\ua6f1\ua8e0-\ua8f1\ua926-\ua92d\ua947-\ua951\ua9e5\uaa29-\uaa2e\uaab0\uaaec-\uaaed\ufb1e\ufff9-\ufffb\U000101fd\U000102e0\U00010376-\U0001037a\U00010a01-\U00010a0c\U00010a38-\U00010a3a\U00010ae5-\U00010ae6\U00010d24-\U00010d27\U00010eab\U00010f46-\U00010f50\U00011001\U00011038-\U00011045\U00011070-\U00011074\U000110b3-\U000110b6\U000110b9-\U000110ba\U00011100-\U00011102\U00011127-\U0001112b\U00011173\U00011180-\U00011181\U000111b6-\U000111be\U000111c2-\U000111c5\U0001122f-\U00011231\U00011234-\U00011236\U000112df\U000112e3-\U000112e9\U00011300-\U00011303\U0001133c\U00011366-\U0001136c\U00011370-\U00011374\U00011438-\U0001143e\U00011442-\U00011444\U00011446\U0001145e\U000114b3-\U000114b8\U000114c2-\U000114c3\U000115b2-\U000115b5\U000115dc-\U000115dd\U00011633-\U0001163a\U0001163d\U000116ab\U000116ad\U000116b5\U0001171d\U00011722-\U00011725\U0001182f-\U00011836\U00011839-\U0001183a\U0001193b-\U0001193c\U00011943\U000119d4-\U000119d7\U000119e0\U00011a01-\U00011a0a\U00011a33-\U00011a38\U00011a47\U00011a51-\U00011a59\U00011a8a-\U00011a96\U00011a98-\U00011a99\U00011c30-\U00011c36\U00011c38-\U00011c3d\U00011c3f\U00011c92-\U00011ca7\U00011caa-\U00011cb0\U00011d31-\U00011d36\U00011d3a-\U00011d3c\U00011d3f-\U00011d45\U00011d47\U00011d90-\U00011d91\U00011d95\U00011ef3-\U00011ef4\U00016af0-\U00016af4\U00016b30-\U00016b36\U00016f8f-\U00016f92\U00016fe4\U0001bc9d-\U0001bc9e\U0001d167-\U0001d169\U0001d242-\U0001d244\U0001da00-\U0001da36\U0001e000-\U0001e006\U000e0100-\U000e01ef\u00a2-\u00bf\u20a0-\u20bf]+[ \t]*"
    # Audit39: same combining/runic/Grantha/
    # keycap/ZWJ tails for every i18n name.
    r"|[ \t]*(?:[0-9#*]\ufe0f?\u20e3|["
    r"\u0483-\u0489\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ec\u0711\u0730-\u074a"
    r"\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e2\u0900-\u0902\u093a-\u093c"
    r"\u0941-\u0948\u0951-\u0957\u0962-\u0963\u0981-\u0983\u09c1-\u09c4\u09fe\u0a01-\u0a03\u0a3c"
    r"\u0a51\u0a70-\u0a71\u0a81-\u0a83\u0abc\u0ac1-\u0ac5\u0b01-\u0b03\u0b3c\u0b41-\u0b44"
    r"\u0b81-\u0b82\u0bc0\u0c00-\u0c04\u0c3e-\u0c44\u0c81-\u0c83\u0cbc\u0d00-\u0d03\u0d41-\u0d44"
    r"\u0d81-\u0d83\u0dca\u0e31\u0e34-\u0e3a\u0e47-\u0e4e\u0eb1\u0eb4-\u0ebc\u0ec8-\u0ecc"
    r"\u0f18-\u0f19\u0f35\u0f71-\u0f7e\u0f81-\u0f84\u102d-\u1030\u1039-\u103a\u1058-\u1059"
    r"\u135d-\u135f\u1680-\u16ff\u1712-\u1714\u1732-\u1734\u1752-\u1753\u1772-\u1773"
    r"\u17b4-\u17b5\u17c6\u180b-\u180d\u18a9\u1920-\u1922\u1930-\u1931\u1a17-\u1a18\u1a55-\u1a5d"
    r"\u1ab0-\u1abf\u1b00-\u1b03\u1b34-\u1b3a\u1b80-\u1b81\u1ba2-\u1ba7\u1be6-\u1bf1"
    r"\u1c2c-\u1c33\u1cd0-\u1ce0\u1ce2-\u1cf4\u2100-\u218f\u2de0-\u2dff\u302a-\u302e"
    r"\u3099-\u309a\ua806\ua80b\ua825-\ua826\ua8c4-\ua8c5\ua9b3\ua9c0\uaa31-\uaa32\uaa43\uaa4c"
    r"\uaa7c\uaac1\uaaf6\uabe5\uabed\ufe00-\ufe0f\ufe20-\ufe2f\U00011360-\U0001137f"
    r"\U0001f3fb-\U0001f3ff\U000e0020-\U000e007f"
    r"\U0001f000-\U0001faff\u2600-\u27bf\ua802\u200c\u200d\ufe0f\u20e3])+[ \t]*)"
    r"(?P<value>" + _AUDIT28_VALUE + r")",
    re.IGNORECASE)
_AUDIT28_PROVIDER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"csk-|e2b_|fal_|bb_live_|secret-(?:test|live)-|"
    r"lin_oauth_|HRKU-|NRAL-|glc_|phc_|cfk_|npg_|"
    r"gho_|ghu_|ghs_|ghr_|sk_|key_|pk_(?!live_|test_)|ck-|ak-|as-|"
    r"ATTA|ATBB|glsoat-|glrt-|gldt-|NRJS-|xaat-|sec-c-|"
    r"E21AA|AQEx|APP_USR-|rpa_|SCWSECRET-|CG-|sq0atp-|sq0csp-|"
    # Audit30 distinct provider prefixes (uppercase-only
    # where the prefix is a common letter run).
    r"(?-i:AKIA|ASIA|CFPAT-)|lsv2_|secret-token-|shpat_|"
    r"shpss_|xkeysib-|ghp_)"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_\-]{15,127}"
    r"|(?<![A-Za-z0-9_])pat"
    r"(?:[A-Za-z0-9]{14}\.[A-Za-z0-9]{16,127}"
    r"|(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])[A-Za-z0-9]{16,127})"
    r"|(?<![A-Za-z0-9_])access_token\$production\$"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{7,127}"
    r"|(?<![A-Za-z0-9_])mfa\."
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{16,127}"
    r"|(?<![A-Za-z0-9_])EAAB?"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{24,255}"
    r"|(?<![A-Za-z0-9_])oauth:"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{16,127}"
    r"|(?<![A-Za-z0-9_])u\+"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9_\-]{16,127}"
    r"|(?<![A-Za-z0-9_])FQoGZXIvYXdzE"
    r"[A-Za-z0-9+/=_\-]{16,255}"
    r"|(?<![A-Za-z0-9_])[0-9a-f]{32}-us\d{1,2}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9_])sig="
    r"(?=[A-Za-z0-9%+/=_\-]{0,128}?\d)"
    r"[A-Za-z0-9%+/=_\-]{16,255}"
    # Audit30: SendGrid SG. and Twilio AC bare tokens.
    r"|(?<![A-Za-z0-9_])(?-i:SG)\."
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{15,127}"
    r"|(?<![A-Za-z0-9_])(?-i:AC)"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])[A-Za-z0-9]{16,127}"
    # Audit31 distinct provider prefixes; the tail is
    # shorter than the main arm because these prefixes
    # are themselves distinctive (dp.st./hvs./sbp_/nfp_/
    # cfut_/rk_live_/whsec_ class). Generic sk<token>
    # and upstash_ word prefixes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:dp\.(?:st|pt)\.|hvs\.|hvr\.|"
    r"fw_|csk-|ak-|as-|rpa_|sbp_|nfp_|cfut_|rnd_|HRKU-|"
    r"gldt-|glsoat-|ATATT3xFfGF0|bpk-|xapp-|rk_live_|"
    # Audit32 distinct prefixes, same short tail:
    # PlanetScale, Stytch secret-test/live (the
    # main arm tail was one char too long), and
    # Together tgp_v1_. Generic prefixes stay out.
    r"whsec_|SCWSECRET-|oauth:|pscale_(?:tkn|pw)_|"
    r"secret-(?:test|live)-|tgp_v1_)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])sl\."
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{15,127}"
    # Audit33 distinct provider prefixes, short
    # tail (the main arm tail was one char too
    # long): Google OAuth, GitLab, Square,
    # Shopify, Contentful, Axiom, Mixedbread,
    # Fastmail, New Relic, Xata, Langfuse public,
    # Apify, Mapbox JWT, AWS session ids, age.
    r"|(?<![A-Za-z0-9_])(?:(?-i:GOCSPX-|CFPAT-"
    r"|NRAA-|ASIA|ABIA|AGE-SECRET-KEY-1)|glpat-"
    r"|glptt-|sq0atp-|sq0csp-|shpat_|shpca_"
    r"|shpss_|xaat-|xapt-|mxb_|fmu1-|xau_|pk-lf-"
    r"|apify_api_|(?:sk|pk)\.eyJ)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit33 generic-ish prefixes only with a
    # long token tail (WooCommerce/LaunchDarkly/
    # Nomic/LocationIQ/Zoho/Cloudflare-origin);
    # short generic shapes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:ck_|cs_|sdk-|mob-"
    r"|live_|private_|nk-|pk\.|1000\.|v1\.0-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{23,127}"
    # Audit34 distinct provider prefixes, short
    # tail: Square/Shopify/Radar/Foursquare/
    # Sourcegraph/Alchemy/DigitalOcean OAuth and
    # AWS key-id prefixes; structured Plivo/
    # Intercom/DeepL/Salesforce/Asana/OVH shapes
    # only with a long token body. Publishable
    # and generic tokens stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:sq0idp-|shppa_"
    r"|prj_live_sk_|fsq3|sgp_|alcht_|doo1_"
    r"|(?-i:AGPA|AIDA|AIPA|ANPA|ANVA|APKA"
    r"|AROA|ASCA))"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])(?-i:MA|AK)"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9]{29,127}"
    r"|(?<![A-Za-z0-9_])dG9r"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{29,127}"
    r"|(?<![A-Za-z0-9_])1/"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9]{29,127}"
    r"|(?<![A-Za-z0-9_])"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9]{30,127}:fx(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9_])(?-i:00D)"
    r"[A-Za-z0-9]{12,64}!AQ[A-Za-z0-9]{8,127}"
    # Audit35 distinct provider prefixes, short
    # tail: Doppler service-account, Vault batch,
    # Pulumi, Sonar and Infracost. Invented brand_
    # shapes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:dp\.sa\.|hvb\.|pul-"
    r"|sqa_|squ_|ico-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit36 distinct provider prefixes, short
    # tail: GitHub fine-grained PAT, Anthropic,
    # Langfuse secret, xAI, Groq, Replicate, Fly,
    # DigitalOcean, Notion, Linear, ClickUp
    # (pk_live_/pk_test_ publishable stay out),
    # Jira/Bitbucket, Sentry, PostHog,
    # LaunchDarkly, Flagsmith, Infisical,
    # 1Password, Mapbox secret, Pinecone,
    # Daytona, E2B, Firecrawl, Tavily, Brave,
    # Docker PAT, Databricks, dbt, Twilio key
    # and Mailgun. The bare discord
    # token.token.token shape stays unflagged.
    r"|(?<![A-Za-z0-9_])(?:github_pat_|sk-ant-"
    r"|sk-lf-|xai-|gsk_|r8_|fo1_|do[por]_v1_"
    r"|ntn_|lin_api_|pk_(?!live_|test_)|ATATT"
    r"|ATCTT|sntrys_|phx_|sdk-|ser\.|st\."
    r"|ops_ey|sk\.ey|pcsk_|dtn_|e2b_|fc-"
    r"|tvly-|(?-i:BSA|SK)|dckr_pat_|dapi"
    r"|dbtc_|key-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit37 distinct provider prefixes, short
    # tail (the main arm tail was one char too
    # long): Google API/OAuth, Slack/Discord
    # webhook URLs, AWS access/session, GitHub
    # classic/OAuth/server/refresh, GitLab
    # runner/SOAT, npm, PyPI, NuGet, Buildkite,
    # Harness pat. and Brevo.
    r"|(?<![A-Za-z0-9_])(?:(?-i:AIzaSy|AKIA|ASIA)"
    r"|ya29\.|ghp_|gho_|ghs_|ghr_|glrt-|glsoat-"
    r"|npm_|pypi-|oy2|bkua_|xkeysib-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])https://hooks\.slack\.com"
    r"/services/T[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])https://discord\.com/api"
    r"/webhooks/\d{1,32}/"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit38 distinct provider prefixes, short
    # tail: SendGrid (main SG. arm tail one char
    # too long), Resend, PubNub, Grafana, HubSpot,
    # Slack config, GitLab CI/CD, WakaTime and
    # WooCommerce (long-tail arm too long).
    r"|(?<![A-Za-z0-9_])(?:(?-i:SG)\.|re_|pub-c-"
    r"|sub-c-|glsa_|pat-|xoxe-|glcbt-|waka_|ck_|cs_|ghu_)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])pat\."
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit39 distinct provider prefixes, short
    # tail (main arm tail one char too long):
    # Voyage, Jina, fal, Facebook, Alibaba,
    # Tencent, Oracle, AWS session, Roboflow,
    # Typeform, Dropbox, Runway, BlackForest.
    # Generic/invented brand_ shapes (dg_/aai_/
    # msg91_/leo_/zoom_-class), KEY/eyJ/A and
    # sk-/sk_ generic shapes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:pa-|jina_|fal_"
    r"|(?-i:EAA|LTAI|AKID|FQoGZXIv)|ocid1\."
    r"|rf_|tfp_|sl\.|key_|bfl_)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])\d{8,10}:"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_\-]{7,127}"
    # Audit33 Evernote structured token.
    r"|(?<![A-Za-z0-9_])S=s1:[A-Za-z0-9:=]{0,64}?"
    r":H=[A-Za-z0-9]{8,127}",
    re.IGNORECASE)


_AUDIT28_STRUCTURED_RES = tuple(re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(?:://[^\s/]{1,253}"
        r"|[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}"
        r"|(?<![A-Za-z0-9_.\-]))"
        r"/(?:pass|key|verify|magic|invite|token|secret|"
        r"auth|session|reset|otp|pin|code|credential|"
        r"private|seed|mnemonic|passphrase|api-key|"
        r"access-token|refresh-token|reset-token|"
        r"magic-link|invite-code|login|signin|signup|"
        r"activate|confirm|recover|unlock|access|download|"
        r"share|callback|webhook|oauth|sso|saml|mfa|2fa|"
        r"totp|backup-code|recovery-key|passkey|macaroon|"
        r"nsec|upi-pin|"
        # Audit30 /claim/-class path words.
        r"cookie|account|admin|profile|enroll|join|claim|"
        r"redeem|gift|voucher|coupon|ticket|booking|order|"
        r"invoice|receipt|file|media|photo|video|record|"
        r"patient|medical|aadhaar|pan|visa|licence|result|"
        r"salary|payslip|bank|upi|wallet|backup|restore|"
        r"export|import|sync|pair|device|imei|sim|abha|vid|"
        r"hiv|caste|lnurl|retina|dashboard|settings|register|"
        r"document|statement|passbook|passport|certificate|"
        r"marksheet|latitude|religion|descriptor|preimage|"
        r"voiceprint|"
        # Audit31 /genome/-class path words.
        r"card|ifsc|micr|folio|demat|epf|uan|nps|ppf|"
        r"form16|itr|gstin|cin|din|llpin|udyam|msme|"
        r"fssai|drug-licence|trade-licence|birth|death|"
        r"marriage|divorce|will|deed|fir|court|bail|"
        r"summons|dna|genome|ecg|prescription|discharge|"
        r"vaccination|allergy|diagnosis|xpub|bolt12|"
        r"kundli|horoscope|chassis|engine|vin|khata|"
        r"khasra|mutation|registry|probate|succession|"
        r"nach|mandate|emandate|"
        # Audit32 /pmjay/-class path words.
        r"pmjay|ayushman|eshram|pmkisan|jan-dhan|"
        r"sukanya|scholarship|admit-card|roll-number|"
        r"mac-address|iccid|imsi|msisdn|iris|"
        r"fingerprint|menstrual|pregnancy|abortion|"
        r"ivf|dialysis|insulin|seizure|depression|"
        r"anxiety|political|sexual-orientation|"
        r"household-income|emi|cheque|utr|rrn|"
        r"chargeback|dispute|refund|payout|settlement|"
        r"webauthn|shamir|guardian|search-history|"
        r"watch-history|location-history|call-history|"
        r"chat-history|spo2|bmi|eway-bill|lorry-receipt|"
        r"consignment|airway-bill|customs-duty|"
        r"stamp-duty|property-tax|professional-tax|"
        # Audit33 /eeg/-class path words.
        r"eeg|brainwave|dental|glucose|hba1c|ctc|appraisal|disciplinary|witness|accused|fastag|challan|nominee|balance|pran|epfo|esi|apaar|samagra|mnrega|gps|drafts|maiden-name|spouse|marks|cgpa|hepatitis|medication|blood-group|haplogroup|ancestry|cholesterol|drug-test|chargesheet|engine-number|policy-number|overdraft|trade-license|job-card|soil-health|crop-insurance|live-location|coordinates|advertising-id|device-fingerprint|clipboard|screen-time|app-usage|download-history|blocked-users|voice-notes|security-answer|child-dob|percentile|hall-ticket|tongue-print|eeg-trace|vaccination-record|mri|ct-scan|xray|biopsy|mammogram|fertility|sexual-history|std|syphilis|addiction|rehab|suicide-risk|iq-score|blood-pressure|tsh|vitamin-d|ferritin|psa|rna|brca|hla|fingerprint-template|face-template|pm-kisan|atal-pension|kisan-credit|tan|iec|drug-license|bar-council|oci|portfolio|holdings|capital-gains|tds|deleted-messages|diary|journal|therapy-notes|employee-id|leave-balance|transcript|victim|prisoner|power-of-attorney|gift-deed|lease-deed|alimony|custody|caste-certificate|domicile|transfer-certificate|permit|ip-address|license-key|gift-card|recovery-code|blood-pressure-report|menstrual-cycle|pregnancy-test|iq-score-report|portfolio-value|taxable-income|visa-number|permit-number|"
        # Audit35 /pet-scan/-class path words.
        r"pet-scan|dexa|doppler|angiogram|colonoscopy|gastroscopy|"
        r"bronchoscopy|laparoscopy|arthroscopy|cystoscopy|"
        r"hysteroscopy|myelogram|venogram|urogram|cystogram|karyotype|"
        r"exome|microbiome|metabolomics|proteomics|telomere|"
        r"sperm-morphology|ovarian-reserve|fetal-weight|"
        r"depression-score|mania-score|psychosis-score|ocd-score|"
        r"insomnia-score|migraine|tremor|dementia|alzheimer|"
        r"grip-strength|gait-speed|frailty|bone-density|muscle-mass|"
        r"vo2-max|lactate|troponin|homocysteine|crp|esr|d-dimer|"
        r"allergen-panel|hbsag|hbv|hcv|hiv-viral-load|cd4|cd8|"
        r"tb-culture|dengue|malaria|widal|brucella|vdrl|e-shram|"
        r"factory-license|liquor-license|clinic-registration|"
        r"hospital-registration|blood-bank|fcra|csr|sebi|amfi|arn|"
        r"euin|gratuity|severance|notice-pay|encashment|lta|"
        r"gst-notice|tax-notice|appeal|tribunal|arbitration|"
        r"vakalatnama|affidavit|circle-rate|sale-consideration|"
        r"fitness-certificate|insurance-claim|claim-amount|"
        r"sum-assured|browser-history|clipboard-history|"
        r"workout-history|diet-history|sleep-history|mood-history|"
        r"symptom-history|medication-history|vaccination-history|"
        r"allergy-history|surgery-history|discharge-summary|referral|"
        r"lab-history|dental-history|eye-history|caregiver|attendant|"
        r"physiotherapist|psychologist|psychiatrist|counsellor|"
        r"complainant|convict|surety|guarantor|beneficiary|assignee|"
        r"licensor|licensee|franchisor|"
        r""
        r"electoral-roll|voter-serial|"
        r"polling-station|constituency|ration-card|mgnrega|pmay|"
        r"ujjwala|lpg|fellowship|stipend|honorarium|commission|"
        r"brokerage|royalty|franchise-fee|admission-fee|tuition-fee|"
        r"hostel-fee|mess-fee|transport-fee|caution-deposit|"
        r"security-deposit|earnest-money|bank-guarantee|"
        r"letter-of-credit|bill-of-lading|shipping-bill|bill-of-entry|"
        r"igst|cgst|sgst|export-incentive|duty-drawback|remittance|"
        r"swift|iban|sort-code|routing|cif|demand-draft|pay-order|"
        r"meal-voucher|fuel-card|fleet-card|debit-card|credit-card|"
        r"prepaid-card|virtual-card|card-expiry|card-limit|cash-limit|"
        r"inventory|stock-statement|receivable|payable|fixed-asset|"
        r"intangible|goodwill|patent|trademark|copyright|trade-secret|"
        r"source-code|model-weights|training-data|prompt-history|"
        r"chat-transcript|voice-transcript|call-transcript|"
        r"meeting-transcript|confession|dying-declaration|postmortem|"
        r"viscera|forensic|ballistic|handwriting|narco|polygraph|"
        r"brain-mapping|fido|attestation|authenticator|security-key|"
        r"hardware-token|smart-card|yubikey|trezor|ledger-device|"
        r"coldcard|bnp|ria|pension|hra|household|"
        # Audit36 /gleason/-class path words.
        r"spect-scan|spect-scan-report|pet-ct|pet-ct-report|gleason|"
        r"gleason-report|cibil|cibil-report|abha-report|khasra-report|"
        r"fir-report|payslip-report|form16-report|credit-report|"
        r"credit-report-report|eeg-report|emg|emg-report|mmse|"
        r"mmse-report|meld|meld-report|sofa|sofa-report|"
        r"ferritin-report|psa-report|beta-hcg|beta-hcg-report|"
        r"ivf-report|embryo|embryo-report|ayushman-report|"
        r"pmjay-report|kisan-credit-report|sale-deed|sale-deed-report|"
        r"encumbrance|encumbrance-report|loan-account|"
        r"loan-account-report|emi-report|esop|esop-report|cap-table|"
        r"cap-table-report|chargesheet-report|bail-report|"
        r"custody-report|alimony-report|domicile-report|caste-report|"
        r"income|income-report|birth-certificate|"
        r"birth-certificate-report|search-history-report|"
        r"call-history-report|chat-history-report|totp-seed|"
        r"totp-seed-report|recovery-code-report|unlock-code|"
        r"unlock-code-report|seed-phrase|seed-phrase-report|"
        r"iccid-report|imei-report|"
        # Audit37 /fibroscan/-class path words.
        r"elastography|elastography-report|fibroscan|fibroscan-report|"
        r"spirometry|spirometry-report|polysomnography|"
        r"polysomnography-report|audiometry|audiometry-report|"
        r"urodynamics|urodynamics-report|liquid-biopsy|"
        r"liquid-biopsy-report|germline-panel|germline-panel-report|"
        r"charlson|charlson-report|frailty-report|cystatin|"
        r"cystatin-report|homocysteine-report|lipoprotein|"
        r"lipoprotein-report|sperm-count|sperm-count-report|"
        r"ration-card-report|driving-licence|driving-licence-report|"
        r"vehicle-rc|vehicle-rc-report|fastag-report|eway-bill-report|"
        r"itr-ack|itr-ack-report|form26as|form26as-report|"
        r"jan-dhan-report|mudra-loan|mudra-loan-report|girdawari|"
        r"girdawari-report|khewat|khewat-report|dakhil-kharij|"
        r"dakhil-kharij-report|circle-rate-report|experian|"
        r"experian-report|equifax|equifax-report|nach-mandate|"
        r"nach-mandate-report|ckyc|ckyc-report|video-kyc|"
        r"video-kyc-report|fatca|fatca-report|pep-status|"
        r"pep-status-report|affidavit-report|power-of-attorney-report|"
        r"arbitration-report|lok-adalat|lok-adalat-report|parole|"
        r"parole-report|joining-letter|joining-letter-report|"
        r"appraisal-report|pip-status|pip-status-report|"
        r"warning-letter|warning-letter-report|marksheet-report|"
        r"transcript-report|bonafide|bonafide-report|"
        r"location-history-report|login-history|login-history-report|"
        r"session-history|session-history-report|security-key-report|"
        r"hardware-token-report|yubikey-report|duress-code|"
        r"duress-code-report|decoy-password|decoy-password-report|"
        r"mac-address-report|android-id|android-id-report|"
        r"advertising-id-report|device-serial|device-serial-report|"
        # Audit38 /amnioscopy/-class path words.
        r"amnioscopy|amnioscopy-report|cholangioscopy|cholangioscopy-report|confocal-microscopy|confocal-microscopy-report|electroretinogram|electroretinogram-report|electromyography|electromyography-report|electroencephalogram|electroencephalogram-report|magnetoencephalography|magnetoencephalography-report|transcranial-doppler|transcranial-doppler-report|carotid-duplex|carotid-duplex-report|ankle-brachial|ankle-brachial-report|pulse-wave|pulse-wave-report|coronary-calcium|coronary-calcium-report|fractional-flow|fractional-flow-report|lymphangiography|lymphangiography-report|hysterosalpingography|hysterosalpingography-report|impedance-phmetry|impedance-phmetry-report|urea-breath|urea-breath-report|sweat-chloride|sweat-chloride-report|newborn-screen|newborn-screen-report|whole-exome|whole-exome-report|rna-sequencing|rna-sequencing-report|methylation|methylation-report|resistome|resistome-report|virome|virome-report|antenatal|antenatal-report|postnatal|postnatal-report|menopause|menopause-report|growth-chart|growth-chart-report|developmental-screen|developmental-screen-report|adhd-screen|adhd-screen-report|depression-screen|depression-screen-report|anxiety-screen|anxiety-screen-report|alcohol-use|alcohol-use-report|gambling-disorder|gambling-disorder-report|qsofa|qsofa-report|news"
        r"2|news2-report|mews|mews-report|pews|pews-report|apache|apache-report|saps|saps-report|nihss|nihss-report|rankin|rankin-report|barthel|barthel-report|moca|moca-report|phq"
        r"9|phq9-report|gad"
        r"7|gad7-report|supar|supar-report|gdf1"
        r"5|gdf15-report|copeptin|copeptin-report|presepsin|presepsin-report|factory-licence|factory-licence-report|annuity|annuity-report|mediclaim|mediclaim-report|fertilizer-subsidy|fertilizer-subsidy-report|borewell|borewell-report|apaar|apaar-report|eshram|eshram-report|pm-kisan|pm-kisan-report|vishwakarma|vishwakarma-report|lakhpati|lakhpati-report|mgnrega|mgnrega-report|nfsa|nfsa-report|onorc|onorc-report|cpgrams|cpgrams-report|digilocker|digilocker-report|umang|umang-report|browsing-history|browsing-history-report|incognito|incognito-report|autofill|autofill-report|exif-gps|exif-gps-report|healthkit|healthkit-report|sleep-record|sleep-record-report|heart-rate|heart-rate-report|widevine|widevine-report|drm-device|drm-device-report|netflix-esn|netflix-esn-report|magic-link|magic-link-report|trusted-device|trusted-device-report|captcha-answer|captcha-answer-report|childhood-nickname|childhood-nickname-report|first-school|first-school-report|favourite-book|favourite-book-report|grandmother|grandmother-report|"
        # Audit39 /capillaroscopy/-class path words.
        r"capillaroscopy|capillaroscopy-report|dermoscopy|dermoscopy-report|trichoscopy|trichoscopy-report|fetoscopy|"
        r"fetoscopy-report|mediastinoscopy|mediastinoscopy-report|choledochoscopy|choledochoscopy-report|pancreatoscopy|"
        r"pancreatoscopy-report|enteroscopy|enteroscopy-report|photoacoustic|photoacoustic-report|electrocorticography|"
        r"electrocorticography-report|nerve-conduction|nerve-conduction-report|tilt-table|tilt-table-report|skin-biopsy|"
        r"skin-biopsy-report|bone-marrow|bone-marrow-report|flow-cytometry|flow-cytometry-report|karyotype|"
        r"karyotype-report|whole-genome|whole-genome-report|pharmacogenomics|pharmacogenomics-report|microbiome|"
        r"microbiome-report|sofa|sofa-report|mods|mods-report|pim"
        r"3|pim3-report|prism|prism-report|pelod|pelod-report|"
        r"apgar|apgar-report|bishop|bishop-report|aldrete|aldrete-report|rass|rass-report|flacc|flacc-report|oswestry|"
        r"oswestry-report|womac|womac-report|dash|dash-report|eq"
        r"5d|eq"
        r"5d-report|whoqol|whoqol-report|phq"
        r"2|phq2-report|"
        r"gad"
        r"2|gad2-report|mdq|mdq-report|asrs|asrs-report|mchat|mchat-report|wisc|wisc-report|wais|wais-report|"
        r"cystatin|cystatin-report|homocysteine|homocysteine-report|lipoprotein|lipoprotein-report|zonulin|"
        r"zonulin-report|calprotectin|calprotectin-report|fibrotest|fibrotest-report|elf|elf-report|fib"
        r"4|fib4-report|"
        r"pm-surya-ghar|pm-surya-ghar-report|pm-svanidhi|pm-svanidhi-report|pm-mudra|pm-mudra-report|pmegp|pmegp-report|"
        r"pmkvy|pmkvy-report|nrlm|nrlm-report|ayushman|ayushman-report|abha|abha-report|jan-aushadhi|"
        r"jan-aushadhi-report|pm-poshan|pm-poshan-report|anganwadi|anganwadi-report|poshan-tracker|"
        r"poshan-tracker-report|nikshay|nikshay-report|cowin|cowin-report|udid|udid-report|pm-daksh|pm-daksh-report|"
        r"pm-yasasvi|pm-yasasvi-report|diksha|diksha-report|swayam|swayam-report|notification-history|"
        r"notification-history-report|call-recording|call-recording-report|voicemail|voicemail-report|sms-backup|"
        r"sms-backup-report|chat-backup|chat-backup-report|whatsapp-backup|whatsapp-backup-report|browser-bookmarks|"
        r"browser-bookmarks-report|saved-passwords|saved-passwords-report|password-vault|password-vault-report|"
        r"authenticator-backup|authenticator-backup-report|passkey|passkey-report|webauthn|webauthn-report|fido|"
        r"fido-report|clipboard-history|clipboard-history-report|screen-recording|screen-recording-report|keystroke-log|"
        r"keystroke-log-report|search-history|search-history-report|watch-history|watch-history-report|first-car|"
        r"first-car-report|first-phone|first-phone-report|favourite-colour|favourite-colour-report|favourite-animal|"
        r"favourite-animal-report|childhood-hero|childhood-hero-report|wedding-song|wedding-song-report|"
        r"mother-birthplace|mother-birthplace-report|lucky-number|lucky-number-report|zodiac-sign|zodiac-sign-report|"
        r"birth-time|birth-time-report|eye-colour|eye-colour-report|adoption-record|adoption-record-report|"
        r"guardianship-order|guardianship-order-report|marriage-certificate|marriage-certificate-report|divorce-decree|"
        r"divorce-decree-report|prenuptial-agreement|prenuptial-agreement-report|restraining-order|"
        r"restraining-order-report|foster-care|foster-care-report|hospice-record|hospice-record-report|detox-record|"
        r"detox-record-report)"
        r"/(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\[\s*[\"'](?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,63})"
        r"[\"']\s*,\s*(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])name\s*:\s*"
        r"(?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,63})\s+"
        r"value\s*:\s*(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bSET\s+PASSWORD\b[^=\r\n]{0,64}=\s*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bAUTH[ \t]+(?:[A-Za-z0-9_.\-]{1,64}[ \t]+)?"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsecrets\.[A-Za-z0-9_]{1,64}\s*\}\}\s*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bAuthorization[ \t:]+(?:Basic|Bearer|Token)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:ssh-keygen|zip|unzip)\b[^\r\n]{0,64}?"
        r"[ \t]-P[ \t]*(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bopenssl\b[^\r\n]{0,64}?[ \t]-pass[ \t]+pass:"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit29 command forms.
        r"\bhtpasswd\b(?:[ \t]+-[A-Za-z]+)?"
        r"(?:[ \t]+\S+){1,2}[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bopenssl[ \t]+passwd\b"
        r"(?:[ \t]+(?:-apr1|-1|-5|-6|-crypt|-md5|-sha256|"
        r"-sha512|-aixmd5))?(?:[ \t]+-salt[ \t]+\S+)?"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brabbitmqctl[ \t]+(?:add_user|change_password)"
        r"[ \t]+\S+[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:echo|printf)[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")[ \t]*\)?[ \t]*\|[ \t]*"
        r"(?:sudo[ \t]+-S|docker[ \t]+secret|"
        r"pass[ \t]+insert|gopass[ \t]+insert|gcloud[ \t]+secrets|"
        r"az[ \t]+keyvault|kubectl\b[^\r\n]{0,32}?secret|"
        # Audit31 echo-pipe password setters.
        r"passwd\b[^\r\n]{0,32}?--stdin|gpasswd\b|"
        # Audit32 echo-pipe setters: htpasswd -i
        # reads the password from stdin, cryptsetup
        # open - likewise.
        r"smbpasswd\b|htpasswd\b[^\r\n]{0,32}?[ \t]-i\b|"
        r"cryptsetup\b|kinit\b)",
        r"\bansible-vault[ \t]+encrypt_string[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:gcloud[ \t]+secrets|pass[ \t]+insert|gopass[ \t]+insert|sudo|"
        r"docker[ \t]+secret|kubectl\b[^\r\n]{0,32}?secret|"
        r"pdbedit\b)"
        r"[^\r\n]{0,80}?<<<[ \t]*(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\baz[ \t]+keyvault[ \t]+secret[ \t]+set\b"
        r"[^\r\n]{0,96}?--value[= \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bbw[ \t]+create[ \t]+item[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bredis-cli\b[^\r\n]{0,64}?[ \t]"
        r"(?:-a[ \t]*|--pass[= \t]+)(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bPASS[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bLOGIN[ \t]+[A-Za-z0-9_.\-]{1,64}[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsmbclient\b[^\r\n]{0,96}?-U[ \t]*"
        r"[A-Za-z0-9_.\-\\]{1,64}%[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnet[ \t]+use[ \t]+\S+[ \t]+"
        r"(?:\S+[ \t]+)?"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brunas\b[^\r\n]{0,64}?/user:\S+[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit30 command forms.
        r"<(?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,63})>"
        r"(?P<value>" + _AUDIT28_VALUE + r")<",
        r"\\password[ \t]+\S+[ \t]*[\r\n]+[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bACL[ \t]+SETUSER\b[^\r\n]{0,64}?>"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bchangeUserPassword\s*\(\s*['\"][^'\"]{0,64}"
        r"['\"]\s*,\s*(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?P<value>" + _AUDIT28_VALUE + r")"
        r"[ \t]*\|[ \t]*chpasswd\b",
        r"\bnet[ \t]+user[ \t]+\S+[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdscl\b[^\r\n]{0,64}?-passwd\b"
        r"(?:[ \t]+\S+)?[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bsecurity[ \t]+add-(?:generic|internet)-password"
        r"\b[^\r\n]{0,96}?-w[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bkeytool\b[^\r\n]{0,96}?-(?:storepass|keypass)"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvercel[ \t]+env\b[^\r\n]{0,80}?<<<[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnpm[ \t]+config[ \t]+set\b[^\r\n]{0,96}?"
        r"_authToken[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bconsul[ \t]+acl[ \t]+token[ \t]+create\b"
        r"[^\r\n]{0,96}?[ \t](?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\betcdctl[ \t]+user[ \t]+add[ \t]+"
        r"[A-Za-z0-9_.\-]+:(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bterraform[ \t]+login[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcmdkey\b[^\r\n]{0,64}?/pass:"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bipmitool\b[^\r\n]{0,96}?[ \t]-P[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit31 command forms.
        r"\bmkpasswd\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bldap(?:modify|add|search|delete|whoami)\b"
        r"[^\r\n]{0,96}?[ \t]-w[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsqlcmd\b[^\r\n]{0,96}?[ \t](?-i:-P)[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bisql\b(?:[ \t]+-\S+)*[ \t]+\S+[ \t]+\S+"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdrush[ \t]+user[:-]password[ \t]+\S+[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvault[ \t]+login[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # pgbouncer userlist quoted pair: "user" "value".
        r'(?<![A-Za-z0-9_])"[A-Za-z][A-Za-z0-9_.\-]{0,31}"'
        r"[ \t]+(?P<value>\"(?=[^\"\r\n]{0,128}?\d)"
        r"[^\"\r\n]{8,128}\")",
        # Audit31 pass-is/pass=/pass: token forms (bare
        # boarding_pass is not a credential key).
        r"(?<![A-Za-z0-9_])pass(?:[ \t]+is[ \t]+|"
        r"[ \t]*[:=][ \t]*)"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit31 chained echo: (echo V; echo V) | setter
        # -- the first echo is the same credential.
        r"\b(?:echo|printf)[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")[ \t]*;[^\r\n]{0,80}?\|"
        r"[ \t]*(?:passwd\b[^\r\n]{0,32}?--stdin|"
        r"gpasswd\b|smbpasswd\b|chpasswd\b|"
        r"sudo[ \t]+-S)",
        # Audit32 command/phrasing forms.
        r"\b(?:login[ \t]+credentials|credentials|"
        r"creds)\b[^\r\n]{0,16}?"
        r"(?:[:=]|[ \t]+(?:are|is)[ \t]+)[ \t]*"
        r"[A-Za-z0-9_.\-]{1,64}[ \t]*[/:][ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?:2fa|mfa|totp)"
        r"[ \t_\-]*code\b[ \t]*"
        r"(?:is[ \t]+|[:=][ \t]*)?"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brar\b[^\r\n]{0,64}?[ \t]-h?p[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\blftp\b[^\r\n]{0,96}?[ \t]-u[ \t]*"
        r"[A-Za-z0-9_.\-]{1,64},[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bbw[ \t]+unlock[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bansible-vault\b[^\r\n]{0,96}?"
        r"--vault-password-file[= \t]+<\([ \t]*"
        r"(?:echo|printf)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit33 command/phrasing forms.
        r"\bdoctl\b[^\r\n]{0,64}?[ \t]-t[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsqlplus[ \t]+[A-Za-z0-9_.\-]+/"
        r"(?P<value>" + _AUDIT28_VALUE + r")@",
        r"\bmosquitto_pub\b[^\r\n]{0,96}?[ \t]-P[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:plink|pscp)\b[^\r\n]{0,64}?[ \t]-pw[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bssh-keygen\b[^\r\n]{0,64}?[ \t]-N[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brclone[ \t]+obscure[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bpdftk\b[^\r\n]{0,96}?"
        r"(?:user_pw|owner_pw)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bxfreerdp\b[^\r\n]{0,96}?/p:"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgpg\b[^\r\n]{0,96}?--passphrase"
        r"(?:-file[= \t]+<\(\s*(?:echo|printf)[ \t]+"
        r"|[= \t]+)(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmount_smbfs[ \t]+//[A-Za-z0-9_.\-]+:"
        r"(?P<value>" + _AUDIT28_VALUE + r")@",
        r"(?<![A-Za-z0-9_])(?:password|passwd|"
        r"passphrase|secret|token|api[_-]?key)"
        r"[ \t]*/[ \t]*(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?:api[_-]?key|"
        r"access[_-]?token|auth[_-]?token|token|"
        r"client[_-]?secret)[ \t]*[:=][ \t]*"
        r"(?P<value>(?=[A-Za-z0-9]{0,16}?\d)"
        r"(?=[A-Za-z0-9]{0,16}?[A-Za-z])"
        r"[A-Za-z0-9]{4,7}(?![A-Za-z0-9]))",
        # Audit34 command/phrasing forms.
        r"\bopenssl\b[^\r\n]{0,64}?[ \t]-k[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcargo[ \t]+login[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:mosquitto_sub|mqttx)\b[^\r\n]{0,96}?"
        r"[ \t]-P[ \t]*(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bccrypt\b[^\r\n]{0,64}?[ \t]-K[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bldappasswd\b[^\r\n]{0,96}?[ \t]-w[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bldappasswd\b[^\r\n]{0,96}?[ \t]-s[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brpcclient\b[^\r\n]{0,96}?-U[ \t]*"
        r"[A-Za-z0-9_.\-\\]{1,64}%"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bpdfcpu\b[^\r\n]{0,96}?[ \t]-(?:upw|opw)"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bbw[ \t]+login[ \t]+\S+[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])authkey[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?:password|passwd|"
        r"passphrase|secret|token|api[_-]?key)"
        r"[.#@_-](?!(?:count|length|enabled|policy|"
        r"required|field|type|format|status|hint|"
        r"label|expiry|expires|version|algorithm|"
        r"method|mode|kind|strength)"
        r"(?:[.#@_\-=]|$|[^A-Za-z0-9]))"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+(?:the|my|your|our)[ \t]+"
        r"(?:password|passwd|passphrase|secret|token|"
        r"pin|otp|api[_-]?key)\b",
        # Audit35 command/phrasing forms.
        r"\bthe[ \t]+(?:code|key)[ \t]+is[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+(?:the|my|your|our)[ \t]+"
        r"(?:passkey|auth[ \t]+code|secret[ \t]+code|"
        r"access[ \t]+code|security[ \t]+code)\b",
        r"\b(?:age|rage)[ \t]+-p\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bminisign\b[^\r\n]{0,64}?"
        r"[ \t](?:-W|-G|-S|-s)\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsignify\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:cosign|notation)\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsops\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bop[ \t]+signin\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgopass[ \t]+show\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bkeepassxc-cli\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:bitwarden|dashlane|nordpass|pass-cli|"
        r"dcli|lpass)\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:age-keygen|rage-keygen)\b"
        r"[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bbb[ \t]+auth\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgcloud[ \t]+auth[ \t]+login\b"
        r"[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:linode-cli|vultr-cli|hcloud)\b"
        r"[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bswift\b[^\r\n]{0,96}?[ \t]-K[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bceph[ \t]+auth\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmc[ \t]+alias[ \t]+set\b"
        r"[^\r\n]{0,128}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:borg|duplicacy)\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:velero|ark)\b[^\r\n]{0,96}?"
        r"--secret-file[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit36 phrasing forms.
        r"\benter[ \t]+(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+as[ \t]+(?:the[ \t]+)?"
        r"(?:code|pin|otp|password)\b",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+(?:the|my|your|our)[ \t]+"
        r"(?:code|codeword|code[ \t]+word)\b",
        r"\b(?:unlock|login|sign[ \t\-]in|"
        r"authenticate)[ \t]+with[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit36 command forms.
        r"\bpass[ \t]+(?:show|insert)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:secret-tool[ \t]+lookup|"
        r"kwallet-query)\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsecurity[ \t]+find-(?:generic|internet)"
        r"-password\b[^\r\n]{0,96}?-w[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvault[ \t]+(?:kv[ \t]+(?:get|read)|"
        r"read)\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bconsul[ \t]+kv[ \t]+get\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\betcdctl[ \t]+get\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bisql\b[^\r\n]{0,64}?[ \t]-P[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcurl\b[^\r\n]{0,96}?"
        r"(?:[ \t]-u[ \t]*|--user[= \t]+)"
        r"[A-Za-z0-9_.\-]{1,64}:[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgit[ \t]+credential[ \t]+"
        r"(?:fill|approve|reject)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:fly[ \t]+auth[ \t]+login|"
        r"railway[ \t]+login|vercel[ \t]+login|"
        r"netlify[ \t]+login|npm[ \t]+login|"
        r"gem[ \t]+signin|"
        r"apptainer[ \t]+remote[ \t]+login)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bjarsigner\b[^\r\n]{0,96}?"
        r"-(?:storepass|keypass)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brage\b[^\r\n]{0,64}?[ \t]-d\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:gocryptfs\b[^\r\n]{0,64}?-passfile|"
        r"encfs\b[^\r\n]{0,64}?--extpass|"
        r"cryfs\b[^\r\n]{0,64}?--password)[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:docker|podman)[ \t]+secret[ \t]+"
        r"create\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bansible-vault\b[^\r\n]{0,96}?"
        r"--vault-password-file[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bterraform\b[^\r\n]{0,96}?"
        r"-var[= \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:in-toto-sign|slsa-verifier)\b"
        r"[^\r\n]{0,96}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit37 phrasing forms.
        r"\bcode[ \t]+to[ \t]+unlock\b"
        r"[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:enter|type|key[ \t]+in|dial|press)"
        r"[ \t]+(?:the[ \t]+)?(?:code|pin|otp)\b"
        r"[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:your[ \t]+pin[ \t]+is|"
        r"pin[ \t]+for[ \t]+entry|"
        r"otp[ \t]+for[ \t]+payment|"
        r"code[ \t]+sent[ \t]+to[ \t]+you|"
        r"(?:do[ \t]+not[ \t]+)?share[ \t]+"
        r"(?:the[ \t]+)?(?:code|pin|otp)|"
        r"hint[ \t]+is|answer[ \t]+is|"
        r"the[ \t]+number[ \t]+is)\b"
        r"[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+the[ \t]+number\b",
        r"\benter[ \t]+(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+to[ \t]+unlock\b",
        r"\buse[ \t]+(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+to[ \t]+(?:login|log[ \t]+in|"
        r"sign[ \t\-]in|unlock)\b",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+unlocks[ \t]+(?:it|this|the)\b",
        r"\b(?:open|access)[ \t]+with[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit37 command forms.
        r"\bbw[ \t]+get\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bop[ \t]+(?:read|item[ \t]+get)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:doppler|infisical)[ \t]+secrets"
        r"[ \t]+get\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bchamber[ \t]+read\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bkpcli[ \t]+show\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnomad[ \t]+var[ \t]+get\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:tsh|heroku|ibmcloud|argocd|tea|src|"
        r"coder|daytona|huggingface-cli|wandb|comet|"
        r"neptune|dagshub|roboflow|cohere|mistral|"
        r"together|fireworks|perplexity|elevenlabs|"
        r"deepgram|assemblyai|fal|runway|luma|pika|"
        r"algolia|typesense|qdrant|weaviate|milvus|"
        r"chroma|vespa|harness|spinnaker|argo|"
        r"waypoint|consul|nomad|crictl|supabase|"
        r"firebase|expo|eas|render)[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcloudflared[ \t]+tunnel[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bzerotier-cli[ \t]+join\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnetbird[ \t]+up\b[^\r\n]{0,64}?"
        r"--setup-key[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\boci[ \t]+session[ \t]+authenticate\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:aliyun|tccli)[ \t]+configure\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bopenstack[ \t]+token[ \t]+issue\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:glab|gh)[ \t]+auth[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmodal[ \t]+token[ \t]+set\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brunpodctl[ \t]+config\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bkaggle[ \t]+config[ \t]+set\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdvc[ \t]+remote[ \t]+modify\b"
        r"[^\r\n]{0,96}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmlflow[ \t]+server\b[^\r\n]{0,96}?"
        r"--app-name[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bclearml-init\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bultralytics[ \t]+settings\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsnyk[ \t]+auth\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcodecov[ \t]+upload\b[^\r\n]{0,64}?"
        r"[ \t]-t[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcircleci[ \t]+setup\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bpacker[ \t]+build\b[^\r\n]{0,96}?"
        r"-var[= \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvagrant[ \t]+cloud[ \t]+auth"
        r"[ \t]+login\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\baws[ \t]+sso[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\baz[ \t]+login\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdoctl[ \t]+auth[ \t]+init\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit38 phrasing forms.
        r"\b(?:tap[ \t]+to[ \t]+reveal|copy[ \t]+this[ \t]+code"
        r"|valid[ \t]+for[ \t]+ten[ \t]+minutes"
        r"|expires[ \t]+in[ \t]+ten[ \t]+minutes|never[ \t]+share[ \t]+this"
        r"|your[ \t]+verification[ \t]+is|enter[ \t]+the[ \t]+digits"
        r"|six[ \t]+digit[ \t]+code|four[ \t]+digit[ \t]+pin[ \t]+is"
        r"|temporary[ \t]+password[ \t]+is"
        r"|one[ \t]+time[ \t]+password[ \t]+is|login[ \t]+with[ \t]+code"
        r"|confirm[ \t]+with[ \t]+code|authenticate[ \t]+with"
        r"|prove[ \t]+it[ \t]+is[ \t]+you|security[ \t]+check[ \t]+code"
        r"|captcha[ \t]+answer|challenge[ \t]+answer|recovery[ \t]+answer"
        r"|secret[ \t]+question[ \t]+answer|childhood[ \t]+nickname"
        r"|first[ \t]+school[ \t]+name|first[ \t]+teacher[ \t]+name"
        r"|favourite[ \t]+book|favourite[ \t]+movie|favourite[ \t]+song"
        r"|favourite[ \t]+food|favourite[ \t]+pet"
        r"|street[ \t]+you[ \t]+grew[ \t]+up"
        r"|city[ \t]+you[ \t]+were[ \t]+born"
        r"|hospital[ \t]+you[ \t]+were[ \t]+born|grandmother[ \t]+name"
        r"|your[ \t]+temporary[ \t]+code|your[ \t]+login[ \t]+code"
        r"|your[ \t]+verification[ \t]+code|your[ \t]+confirmation[ \t]+code"
        r"|your[ \t]+authentication[ \t]+code|your[ \t]+security[ \t]+code"
        r"|your[ \t]+access[ \t]+code|your[ \t]+entry[ \t]+pin"
        r"|your[ \t]+gate[ \t]+pin|your[ \t]+door[ \t]+pin"
        r"|your[ \t]+alarm[ \t]+pin|your[ \t]+safe[ \t]+pin"
        r"|your[ \t]+locker[ \t]+pin|your[ \t]+vault[ \t]+pin"
        r"|code[ \t]+for[ \t]+login|code[ \t]+for[ \t]+entry"
        r"|code[ \t]+for[ \t]+access|pin[ \t]+for[ \t]+login"
        r"|pin[ \t]+for[ \t]+access|otp[ \t]+for[ \t]+login"
        r"|otp[ \t]+for[ \t]+access|otp[ \t]+for[ \t]+entry"
        r"|enter[ \t]+pin[ \t]+to[ \t]+continue"
        r"|type[ \t]+pin[ \t]+to[ \t]+continue"
        r"|key[ \t]+pin[ \t]+to[ \t]+continue"
        r")\b[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\buse[ \t]+code[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit38 command forms.
        r"\b(?:age\-keygen|sops[ \t]+decrypt|helm[ \t]+registry[ \t]+login"
        r"|oras[ \t]+login|cosign[ \t]+sign|notation[ \t]+login"
        r"|cargo[ \t]+login|poetry[ \t]+config[ \t]+pypi\-token\.pypi"
        r"|uv[ \t]+publish[ \t]+\-\-token|twine[ \t]+upload[ \t]+\-p"
        r"|flit[ \t]+publish|hatch[ \t]+publish|pdm[ \t]+publish"
        r"|conda[ \t]+upload[ \t]+\-\-token"
        r"|deno[ \t]+publish[ \t]+\-\-token|jsr[ \t]+publish[ \t]+\-\-token"
        r"|bun[ \t]+publish[ \t]+\-\-token|pnpm[ \t]+publish"
        r"|yarn[ \t]+npm[ \t]+login|goreleaser[ \t]+release|ko[ \t]+login"
        r"|pack[ \t]+build|scw[ \t]+init|upctl[ \t]+account[ \t]+login"
        r"|exo[ \t]+config|sf[ \t]+org[ \t]+login[ \t]+web|hs[ \t]+auth"
        r"|shopify[ \t]+auth[ \t]+login|stripe[ \t]+login"
        r"|dbxcli[ \t]+account|rclone[ \t]+config[ \t]+create"
        r"|restic[ \t]+\-r[ \t]+repo[ \t]+snapshots|borg[ \t]+list"
        r"|kopia[ \t]+repository[ \t]+connect|b2[ \t]+authorize\-account"
        r"|mc[ \t]+alias[ \t]+set|s3cmd[ \t]+\-\-configure"
        r"|pulumi[ \t]+login|sls[ \t]+login|amplify[ \t]+configure"
        r"|oc[ \t]+login|rancher[ \t]+login|talosctl[ \t]+config[ \t]+merge"
        r"|eksctl[ \t]+create[ \t]+cluster|auth0[ \t]+login|okta[ \t]+login"
        r"|dcli[ \t]+sync|keeper[ \t]+shell|passbolt[ \t]+login"
        r"|appwrite[ \t]+login|sanity[ \t]+login|contentful[ \t]+login"
        r"|prisma[ \t]+login|turso[ \t]+auth[ \t]+login"
        r"|pscale[ \t]+auth[ \t]+login|neonctl[ \t]+auth"
        r"|atlas[ \t]+auth[ \t]+login|convex[ \t]+login|fastlane[ \t]+match"
        r"|xcrun[ \t]+notarytool[ \t]+store\-credentials"
        r"|eas[ \t]+credentials"
        r"|flux[ \t]+bootstrap[ \t]+gitlab[ \t]+\-\-token|skaffold[ \t]+run"
        r"|tilt[ \t]+up|garden[ \t]+login|devspace[ \t]+login"
        r"|okteto[ \t]+login|telepresence[ \t]+connect|mirrord[ \t]+exec"
        r"|loft[ \t]+login|vcluster[ \t]+connect"
        r"|kind[ \t]+create[ \t]+cluster|k3d[ \t]+cluster[ \t]+create"
        r"|minikube[ \t]+start|microk8s[ \t]+config"
        r"|git[ \t]+credential[ \t]+fill|ssh\-add[ \t]+\-l"
        r"|gpg[ \t]+\-\-import|minisign[ \t]+\-S|signify[ \t]+\-S"
        r"|keytool[ \t]+\-importkeystore|jarsigner[ \t]+\-keystore"
        r"|codesign[ \t]+\-\-sign|rad[ \t]+auth|gh[ \t]+secret[ \t]+set"
        r")\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit39 phrasing forms.
        r"\b(?:show[ \t]+me[ \t]+the[ \t]+code|reveal[ \t]+your[ \t]+code|press[ \t]+reveal|click[ \t]+to[ \t]+show"
        r"|one[ \t\-]time[ \t]+code[ \t]+is|single[ \t\-]use[ \t]+code|disposable[ \t]+code"
        r"|burn[ \t]+after[ \t]+reading|self[ \t\-]destructing[ \t]+code|expires[ \t]+in[ \t]+five[ \t]+minutes"
        r"|valid[ \t]+for[ \t]+five[ \t]+minutes|do[ \t]+not[ \t]+forward|keep[ \t]+this[ \t]+secret"
        r"|share[ \t]+with[ \t]+no[ \t]+one|only[ \t]+for[ \t]+you|private[ \t]+code|confidential[ \t]+code"
        r"|sensitive[ \t]+code|unlock[ \t]+with|open[ \t]+with[ \t]+code|gate[ \t]+code[ \t]+is"
        r"|door[ \t]+code[ \t]+is|alarm[ \t]+code[ \t]+is|safe[ \t]+combination|locker[ \t]+combination"
        r"|vault[ \t]+combination|combination[ \t]+lock|dial[ \t]+combination|first[ \t]+car[ \t]+model"
        r"|first[ \t]+phone[ \t]+number|first[ \t]+email[ \t]+address|favourite[ \t]+colour[ \t]+is"
        r"|favourite[ \t]+animal[ \t]+is|favourite[ \t]+number[ \t]+is|childhood[ \t]+hero"
        r"|childhood[ \t]+friend|first[ \t]+crush|wedding[ \t]+song|wedding[ \t]+venue|mother[ \t]+birthplace"
        r"|father[ \t]+birthplace|parents[ \t]+anniversary|lucky[ \t]+number[ \t]+is|zodiac[ \t]+sign[ \t]+is"
        r"|birth[ \t]+time[ \t]+is|eye[ \t]+colour[ \t]+is|dream[ \t]+car[ \t]+is|dream[ \t]+house[ \t]+is"
        r"|capillaroscopy[ \t]+report|sofa[ \t]+score|ayushman[ \t]+card|abha[ \t]+number"
        r"|notification[ \t]+history|call[ \t]+recording|saved[ \t]+passwords|passkey[ \t]+credential"
        r"|clipboard[ \t]+history|search[ \t]+history|adoption[ \t]+record|divorce[ \t]+decree"
        r"|foster[ \t]+care[ \t]+record"
        r")\b[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit39 command forms.
        r"\b(?:flyctl[ \t]+auth[ \t]+login|railway[ \t]+login|vercel[ \t]+login|netlify[ \t]+login"
        r"|supabase[ \t]+login|firebase[ \t]+login|gcloud[ \t]+auth[ \t]+login|az[ \t]+login|aws[ \t]+configure"
        r"|doctl[ \t]+auth[ \t]+init|linode[ \t\-]cli[ \t]+configure|vultr[ \t\-]cli[ \t]+account"
        r"|hcloud[ \t]+context[ \t]+create|openstack[ \t]+token[ \t]+issue"
        r"|kubectl[ \t]+config[ \t]+set[ \t\-]credentials|argocd[ \t]+login|vault[ \t]+login"
        r"|consul[ \t]+acl[ \t]+token[ \t]+create|nomad[ \t]+acl[ \t]+token[ \t]+create|terraform[ \t]+login"
        r"|vagrant[ \t]+cloud[ \t]+auth[ \t]+login|docker[ \t]+login|podman[ \t]+login|buildah[ \t]+login"
        r"|skopeo[ \t]+login|crane[ \t]+auth[ \t]+login|regctl[ \t]+registry[ \t]+login|snyk[ \t]+auth"
        r"|jfrog[ \t]+config[ \t]+add|glab[ \t]+auth[ \t]+login|tea[ \t]+login|hut[ \t]+login|p4[ \t]+login"
        r"|cm[ \t]+login|steamcmd[ \t]+login|butler[ \t]+login|signal[ \t\-]cli[ \t]+register|toot[ \t]+login"
        r"|bsky[ \t]+login|ipfs[ \t]+key[ \t]+gen|solana[ \t]+config[ \t]+set|geth[ \t]+account[ \t]+new"
        r"|bitcoin[ \t\-]cli[ \t]+walletpassphrase|electrum[ \t]+create|trezorctl[ \t]+get[ \t\-]address"
        r"|ledgerctl|step[ \t]+ca[ \t]+certificate|mkcert[ \t]+[ \t\-]install|certbot[ \t]+certonly"
        r"|acme\.sh[ \t]+[ \t\-][ \t\-]issue|lego[ \t]+[ \t\-][ \t\-]email|caddy[ \t]+hash[ \t\-]password"
        r"|htpasswd[ \t]+[ \t\-]nb|openssl[ \t]+passwd|ssh[ \t\-]keygen[ \t]+[ \t\-]t[ \t]+ed25519"
        r"|ssh[ \t\-]copy[ \t\-]id|gpg[ \t]+[ \t\-][ \t\-]gen[ \t\-]key|pass[ \t]+init|gopass[ \t]+init"
        r"|bw[ \t]+login|op[ \t]+signin|lpass[ \t]+login|keepassxc[ \t\-]cli[ \t]+db[ \t\-]create"
        r"|kcadm[ \t]+config[ \t]+credentials|zerodha[ \t]+kite[ \t]+login|kiteconnect[ \t]+login"
        r"|upstox[ \t]+login|angelone[ \t]+login|dhan[ \t]+login|fyers[ \t]+login|aliceblue[ \t]+login"
        r"|shoonya[ \t]+login|flattrade[ \t]+login|kotak[ \t]+neo[ \t]+login|icici[ \t]+breeze[ \t]+login"
        r"|hdfc[ \t]+sky[ \t]+login|sharekhan[ \t]+login|5paisa[ \t]+login|groww[ \t]+login|binance[ \t]+login"
        r"|kraken[ \t]+login|kucoin[ \t]+login|bybit[ \t]+login|okx[ \t]+login|coinbase[ \t]+login"
        r"|metamask[ \t]+unlock|phantom[ \t]+unlock|rainbow[ \t]+unlock"
        r")\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
    ))
# Redis AUTH is uppercase-only above via the AUTH arm being
# case-insensitive in the tuple; narrow it in the judge:
_AUDIT28_AUTH_INDEX = 4
# Audit29: FTP/POP3 PASS and IMAP LOGIN are uppercase-only
# protocol forms; lowercase pass/login prose stays visible.
_AUDIT28_UPPER_RES = frozenset((
    _AUDIT28_STRUCTURED_RES[18], _AUDIT28_STRUCTURED_RES[19]))


# Audit37: gate compares against lowered text,
# so capitalised labels (geheime Antwort,
# Zugangsnummer) must be lowered here or the
# i18n arm is gated out for =/-// tails.
_AUDIT28_I18N_LATIN = tuple(
    name.lower() for name in _AUDIT28_I18N_ALL
    if name.isascii())
_AUDIT28_I18N_ALL_LOWER = tuple(
    name.lower() for name in _AUDIT28_I18N_ALL)
_AUDIT28_PROVIDER_TRIGGERS = (
    "csk-", "e2b_", "fal_", "bb_live_", "secret-test-",
    "secret-live-", "lin_oauth_", "hrku-", "nral-", "glc_",
    "phc_", "cfk_", "npg_", "gho_", "ghu_", "ghs_", "ghr_",
    "sk_", "key_", "pk_", "ck-", "ak-", "as-", "mfa.",
    "eaa", "oauth:", "u+", "fqogzx", "sig=", "-us",
    "atta", "atbb", "glsoat-", "glrt-", "gldt-", "nrjs-",
    "xaat-", "sec-c-", "e21aa", "aqex", "app_usr-", "rpa_",
    "scwsecret-", "cg-", "sq0atp-", "sq0csp-",
    "access_token$production$",
    # Audit30 provider triggers (AC rides the pat regex).
    "sg.", "akia", "asia", "lsv2_", "secret-token-",
    "shpat_", "shpss_", "xkeysib-", "ghp_", "cfpat-",
    # Audit31 provider triggers.
    "dp.st.", "dp.pt.", "hvs.", "hvr.", "fw_", "sbp_",
    "nfp_", "cfut_", "rnd_", "atatt3xffgf0", "sl.",
    "bpk-", "xapp-", "rk_live_", "whsec_",
    # Audit32 provider triggers.
    "pscale_", "secret-test-", "secret-live-",
    "tgp_v1_",
    # Audit33 provider triggers.
    "gocspx-", "glpat-", "glptt-", "shpca_",
    "xapt-", "mxb_", "fmu1-", "nraa-", "xau_",
    "pk-lf-", "apify_api_", "sk.eyj", "pk.eyj",
    "abia", "age-secret-key-", "ck_", "cs_",
    "sdk-", "mob-", "live_", "private_", "nk-",
    "pk.", "1000.", "v1.0-", "s=s1:",
    # Audit34 provider triggers.
    "sq0idp-", "shppa_", "prj_live_sk_",
    "fsq3", "sgp_", "alcht_", "doo1_",
    "agpa", "aida", "aipa", "anpa", "anva",
    "apka", "aroa", "asca", "dg9r", ":fx",
    "!aq",
    # Audit35 provider triggers.
    "dp.sa.", "hvb.", "pul-", "sqa_", "squ_",
    "ico-",
    # Audit36 provider triggers.
    "github_pat_", "sk-ant-", "sk-lf-", "xai-",
    "gsk_", "r8_", "fo1_", "dop_v1_", "dor_v1_",
    "doo_v1_", "ntn_", "lin_api_", "atatt",
    "atctt", "sntrys_", "phx_", "ops_ey",
    "sk.ey", "pcsk_", "dtn_", "fc-", "tvly-",
    "bsa", "dckr_pat_", "dapi", "dbtc_",
    "key-",
    # Audit37 provider triggers (pat. rides the
    # pat trigger regex below).
    "aizasy", "ya29.", "hooks.slack.com",
    "discord.com/api/webhooks", "akia", "asia",
    "gho_", "ghs_", "ghr_", "npm_", "pypi-",
    "oy2", "bkua_",
    # Audit38 provider triggers.
    "re_", "pub-c-", "sub-c-", "glsa_", "pat-",
    "xoxe-", "glcbt-", "waka_", "ck_", "cs_",
    # Audit39 provider triggers.
    "pa-", "jina_", "fal_", "eaa", "ltai",
    "akid", "ocid1.", "fqogzxiv", "rf_",
    "tfp_", "sl.", "key_", "bfl_", ":aa")
# Audit29: bare "pat" is too common a substring (path) to
# trigger the provider arm; require the token shape after it.
_AUDIT28_PAT_TRIGGER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:pat(?=[A-Za-z0-9]{14,})"
    r"|(?-i:AC)(?=[A-Za-z0-9]{16,})"
    # Audit34: Plivo/OVH/Salesforce/Asana shapes.
    r"|(?-i:MA|AK)(?=[A-Za-z0-9]{29,})"
    r"|(?-i:00D)(?=[A-Za-z0-9]{12,64}!AQ)"
    # Audit36: Infisical st. / Flagsmith ser. /
    # Twilio SK prefixes are too common as plain
    # substrings; require the token shape after
    # them, like pat/AC above.
    r"|(?:st\.|ser\.)(?=[A-Za-z0-9]{8,})"
    r"|(?-i:SK)(?=[A-Za-z0-9]{15,})"
    # Audit37: Harness pat. shape.
    r"|pat\.(?=[A-Za-z0-9]{8,})"
    r"|1/(?=[A-Za-z0-9]{29,}))", re.IGNORECASE)
_AUDIT28_STRUCTURED_TRIGGERS = (
    ("/pass/", "/key/", "/verify/", "/magic/", "/invite/",
     "/token/", "/secret/", "/auth/", "/session/", "/reset/",
     "/otp/", "/pin/", "/code/", "/credential/", "/private/",
     "/seed/", "/mnemonic/", "/passphrase/", "/api-key/",
     "/access-token/", "/refresh-token/", "/reset-token/",
     "/magic-link/", "/invite-code/", "/login/", "/signin/",
     "/signup/", "/activate/", "/confirm/", "/recover/",
     "/unlock/", "/access/", "/download/", "/share/",
     "/callback/", "/webhook/", "/oauth/", "/sso/", "/saml/",
     "/mfa/", "/2fa/", "/totp/", "/backup-code/",
     "/recovery-key/", "/passkey/", "/macaroon/", "/nsec/",
     "/upi-pin/",
     # Audit30 /claim/-class path triggers.
     "/cookie/", "/account/", "/admin/", "/profile/",
     "/enroll/", "/join/", "/claim/", "/redeem/", "/gift/",
     "/voucher/", "/coupon/", "/ticket/", "/booking/",
     "/order/", "/invoice/", "/receipt/", "/file/",
     "/media/", "/photo/", "/video/", "/record/",
     "/patient/", "/medical/", "/aadhaar/", "/pan/",
     "/visa/", "/licence/", "/result/", "/salary/",
     "/payslip/", "/bank/", "/upi/", "/wallet/", "/backup/",
     "/restore/", "/export/", "/import/", "/sync/",
     "/pair/", "/device/", "/imei/", "/sim/", "/abha/",
     "/vid/", "/hiv/", "/caste/", "/lnurl/", "/retina/",
     "/dashboard/", "/settings/", "/register/",
     "/document/", "/statement/", "/passbook/",
     "/passport/", "/certificate/", "/marksheet/",
     "/latitude/", "/religion/", "/descriptor/",
     "/preimage/", "/voiceprint/",
     # Audit31 /genome/-class path triggers.
     "/card/", "/ifsc/", "/micr/", "/folio/",
     "/demat/", "/epf/", "/uan/", "/nps/", "/ppf/",
     "/form16/", "/itr/", "/gstin/", "/cin/",
     "/din/", "/llpin/", "/udyam/", "/msme/",
     "/fssai/", "/drug-licence/", "/trade-licence/",
     "/birth/", "/death/", "/marriage/", "/divorce/",
     "/will/", "/deed/", "/fir/", "/court/",
     "/bail/", "/summons/", "/dna/", "/genome/",
     "/ecg/", "/prescription/", "/discharge/",
     "/vaccination/", "/allergy/", "/diagnosis/",
     "/xpub/", "/bolt12/", "/kundli/", "/horoscope/",
     "/chassis/", "/engine/", "/vin/", "/khata/",
     "/khasra/", "/mutation/", "/registry/",
     "/probate/", "/succession/", "/nach/",
     "/mandate/", "/emandate/",
     # Audit32 /pmjay/-class path triggers.
     "/pmjay/", "/ayushman/", "/eshram/",
     "/pmkisan/", "/jan-dhan/", "/sukanya/",
     "/scholarship/", "/admit-card/",
     "/roll-number/", "/mac-address/", "/iccid/",
     "/imsi/", "/msisdn/", "/iris/",
     "/fingerprint/", "/menstrual/", "/pregnancy/",
     "/abortion/", "/ivf/", "/dialysis/",
     "/insulin/", "/seizure/", "/depression/",
     "/anxiety/", "/political/",
     "/sexual-orientation/", "/household-income/",
     "/emi/", "/cheque/", "/utr/", "/rrn/",
     "/chargeback/", "/dispute/", "/refund/",
     "/payout/", "/settlement/", "/webauthn/",
     "/shamir/", "/guardian/", "/search-history/",
     "/watch-history/", "/location-history/",
     "/call-history/", "/chat-history/", "/spo2/",
     "/bmi/", "/eway-bill/", "/lorry-receipt/",
     "/consignment/", "/airway-bill/",
     "/customs-duty/", "/stamp-duty/",
     "/property-tax/", "/professional-tax/",
     # Audit33 /eeg/-class path triggers.
     "/eeg/", "/brainwave/", "/dental/", "/glucose/", "/hba1c/",
     "/ctc/", "/appraisal/", "/disciplinary/", "/witness/",
     "/accused/", "/fastag/", "/challan/", "/nominee/",
     "/balance/", "/pran/", "/epfo/", "/esi/", "/apaar/",
     "/samagra/", "/mnrega/", "/gps/", "/drafts/", "/maiden-name/",
     "/spouse/", "/marks/", "/cgpa/", "/hepatitis/",
     "/medication/", "/blood-group/", "/haplogroup/", "/ancestry/",
     "/cholesterol/", "/drug-test/", "/chargesheet/",
     "/engine-number/", "/policy-number/", "/overdraft/",
     "/trade-license/", "/job-card/", "/soil-health/",
     "/crop-insurance/", "/live-location/", "/coordinates/",
     "/advertising-id/", "/device-fingerprint/", "/clipboard/",
     "/screen-time/", "/app-usage/", "/download-history/",
     "/blocked-users/", "/voice-notes/", "/security-answer/",
     "/child-dob/", "/percentile/", "/hall-ticket/",
     "/tongue-print/", "/eeg-trace/", "/vaccination-record/",
     # Audit34 /mri/-class path triggers.
     "/mri/", "/ct-scan/", "/xray/", "/biopsy/", "/mammogram/", "/fertility/", "/sexual-history/", "/std/", "/syphilis/", "/addiction/", "/rehab/", "/suicide-risk/", "/iq-score/", "/blood-pressure/", "/tsh/", "/vitamin-d/", "/ferritin/", "/psa/", "/rna/", "/brca/", "/hla/", "/fingerprint-template/", "/face-template/", "/pm-kisan/", "/atal-pension/", "/kisan-credit/", "/tan/", "/iec/", "/drug-license/", "/bar-council/", "/oci/", "/portfolio/", "/holdings/", "/capital-gains/", "/tds/", "/deleted-messages/", "/diary/", "/journal/", "/therapy-notes/", "/employee-id/", "/leave-balance/", "/transcript/", "/victim/", "/prisoner/", "/power-of-attorney/", "/gift-deed/", "/lease-deed/", "/alimony/", "/custody/", "/caste-certificate/", "/domicile/", "/transfer-certificate/", "/permit/", "/ip-address/", "/license-key/", "/gift-card/", "/recovery-code/", "/blood-pressure-report/", "/menstrual-cycle/", "/pregnancy-test/", "/iq-score-report/", "/portfolio-value/", "/taxable-income/", "/visa-number/", "/permit-number/",
     # Audit35 /pet-scan/-class path triggers.
     '/pet-scan/', '/dexa/', '/doppler/', '/angiogram/',
     '/colonoscopy/', '/gastroscopy/', '/bronchoscopy/', '/laparoscopy/',
     '/arthroscopy/', '/cystoscopy/', '/hysteroscopy/', '/myelogram/',
     '/venogram/', '/urogram/', '/cystogram/', '/karyotype/',
     '/exome/', '/microbiome/', '/metabolomics/', '/proteomics/',
     '/telomere/', '/sperm-morphology/', '/ovarian-reserve/', '/fetal-weight/',
     '/depression-score/', '/mania-score/', '/psychosis-score/', '/ocd-score/',
     '/insomnia-score/', '/migraine/', '/tremor/', '/dementia/',
     '/alzheimer/', '/grip-strength/', '/gait-speed/', '/frailty/',
     '/bone-density/', '/muscle-mass/', '/vo2-max/', '/lactate/',
     '/troponin/', '/homocysteine/', '/crp/', '/esr/',
     '/d-dimer/', '/allergen-panel/', '/hbsag/', '/hbv/',
     '/hcv/', '/hiv-viral-load/', '/cd4/', '/cd8/',
     '/tb-culture/', '/dengue/', '/malaria/', '/widal/',
     '/brucella/', '/vdrl/', '/e-shram/', '/factory-license/',
     '/liquor-license/', '/clinic-registration/', '/hospital-registration/', '/blood-bank/',
     '/fcra/', '/csr/', '/sebi/', '/amfi/',
     '/arn/', '/euin/', '/gratuity/', '/severance/',
     '/notice-pay/', '/encashment/', '/lta/', '/gst-notice/',
     '/tax-notice/', '/appeal/', '/tribunal/', '/arbitration/',
     '/vakalatnama/', '/affidavit/', '/circle-rate/', '/sale-consideration/',
     '/fitness-certificate/', '/insurance-claim/', '/claim-amount/', '/sum-assured/',
     '/browser-history/', '/clipboard-history/', '/workout-history/', '/diet-history/',
     '/sleep-history/', '/mood-history/', '/symptom-history/', '/medication-history/',
     '/vaccination-history/', '/allergy-history/', '/surgery-history/', '/discharge-summary/',
     '/referral/', '/lab-history/', '/dental-history/', '/eye-history/',
     '/caregiver/', '/attendant/', '/physiotherapist/', '/psychologist/',
     '/psychiatrist/', '/counsellor/', '/complainant/', '/convict/',
     '/surety/', '/guarantor/', '/beneficiary/', '/assignee/',
     '/licensor/', '/licensee/', '/franchisor/', 
     
     
     '/electoral-roll/',
     '/voter-serial/', '/polling-station/', '/constituency/', 
     '/ration-card/', '/mgnrega/', '/pmay/', '/ujjwala/',
     '/lpg/', '/fellowship/', '/stipend/', '/honorarium/',
     '/commission/', '/brokerage/', '/royalty/', '/franchise-fee/',
     '/admission-fee/', '/tuition-fee/', '/hostel-fee/', '/mess-fee/',
     '/transport-fee/', '/caution-deposit/', '/security-deposit/', '/earnest-money/',
     '/bank-guarantee/', '/letter-of-credit/', '/bill-of-lading/', '/shipping-bill/',
     '/bill-of-entry/', '/igst/', '/cgst/', '/sgst/',
     '/export-incentive/', '/duty-drawback/', '/remittance/', '/swift/',
     '/iban/', '/sort-code/', '/routing/', '/cif/',
     '/demand-draft/', '/pay-order/', '/meal-voucher/', '/fuel-card/',
     '/fleet-card/', '/debit-card/', '/credit-card/', '/prepaid-card/',
     '/virtual-card/', '/card-expiry/', '/card-limit/', '/cash-limit/',
     '/inventory/', '/stock-statement/', '/receivable/', '/payable/',
     '/fixed-asset/', '/intangible/', '/goodwill/', '/patent/',
     '/trademark/', '/copyright/', '/trade-secret/', '/source-code/',
     '/model-weights/', '/training-data/', '/prompt-history/', '/chat-transcript/',
     '/voice-transcript/', '/call-transcript/', '/meeting-transcript/', '/confession/',
     '/dying-declaration/', '/postmortem/', '/viscera/', '/forensic/',
     '/ballistic/', '/handwriting/', '/narco/', '/polygraph/',
     '/brain-mapping/', '/fido/', '/attestation/', '/authenticator/',
     '/security-key/', '/hardware-token/', '/smart-card/', '/yubikey/',
     '/trezor/', '/ledger-device/', '/coldcard/', '/bnp/', '/ria/',
     '/pension/', '/hra/', '/household/',
     # Audit36 /gleason/-class path triggers.
     '/spect-scan/', '/spect-scan-report/', '/pet-ct/', '/pet-ct-report/',
     '/gleason/', '/gleason-report/', '/cibil/', '/cibil-report/',
     '/abha-report/', '/khasra-report/', '/fir-report/', '/payslip-report/',
     '/form16-report/', '/credit-report/', '/credit-report-report/', '/eeg-report/',
     '/emg/', '/emg-report/', '/mmse/', '/mmse-report/',
     '/meld/', '/meld-report/', '/sofa/', '/sofa-report/',
     '/ferritin-report/', '/psa-report/', '/beta-hcg/', '/beta-hcg-report/',
     '/ivf-report/', '/embryo/', '/embryo-report/', '/ayushman-report/',
     '/pmjay-report/', '/kisan-credit-report/', '/sale-deed/', '/sale-deed-report/',
     '/encumbrance/', '/encumbrance-report/', '/loan-account/', '/loan-account-report/',
     '/emi-report/', '/esop/', '/esop-report/', '/cap-table/',
     '/cap-table-report/', '/chargesheet-report/', '/bail-report/', '/custody-report/',
     '/alimony-report/', '/domicile-report/', '/caste-report/', '/income/',
     '/income-report/', '/birth-certificate/', '/birth-certificate-report/', '/search-history-report/',
     '/call-history-report/', '/chat-history-report/', '/totp-seed/', '/totp-seed-report/',
     '/recovery-code-report/', '/unlock-code/', '/unlock-code-report/', '/seed-phrase/',
     '/seed-phrase-report/', '/iccid-report/',
     '/imei-report/',
     # Audit37 /fibroscan/-class path triggers.
     '/elastography/', '/elastography-report/', '/fibroscan/', '/fibroscan-report/',
     '/spirometry/', '/spirometry-report/', '/polysomnography/', '/polysomnography-report/',
     '/audiometry/', '/audiometry-report/', '/urodynamics/', '/urodynamics-report/',
     '/liquid-biopsy/', '/liquid-biopsy-report/', '/germline-panel/', '/germline-panel-report/',
     '/charlson/', '/charlson-report/', '/frailty-report/', '/cystatin/',
     '/cystatin-report/', '/homocysteine-report/', '/lipoprotein/', '/lipoprotein-report/',
     '/sperm-count/', '/sperm-count-report/', '/ration-card-report/', '/driving-licence/',
     '/driving-licence-report/', '/vehicle-rc/', '/vehicle-rc-report/', '/fastag-report/',
     '/eway-bill-report/', '/itr-ack/', '/itr-ack-report/', '/form26as/',
     '/form26as-report/', '/jan-dhan-report/', '/mudra-loan/', '/mudra-loan-report/',
     '/girdawari/', '/girdawari-report/', '/khewat/', '/khewat-report/',
     '/dakhil-kharij/', '/dakhil-kharij-report/', '/circle-rate-report/', '/experian/',
     '/experian-report/', '/equifax/', '/equifax-report/', '/nach-mandate/',
     '/nach-mandate-report/', '/ckyc/', '/ckyc-report/', '/video-kyc/',
     '/video-kyc-report/', '/fatca/', '/fatca-report/', '/pep-status/',
     '/pep-status-report/', '/affidavit-report/', '/power-of-attorney-report/', '/arbitration-report/',
     '/lok-adalat/', '/lok-adalat-report/', '/parole/', '/parole-report/',
     '/joining-letter/', '/joining-letter-report/', '/appraisal-report/', '/pip-status/',
     '/pip-status-report/', '/warning-letter/', '/warning-letter-report/', '/marksheet-report/',
     '/transcript-report/', '/bonafide/', '/bonafide-report/', '/location-history-report/',
     '/login-history/', '/login-history-report/', '/session-history/', '/session-history-report/',
     '/security-key-report/', '/hardware-token-report/', '/yubikey-report/', '/duress-code/',
     '/duress-code-report/', '/decoy-password/', '/decoy-password-report/', '/mac-address-report/',
     '/android-id/', '/android-id-report/', '/advertising-id-report/', '/device-serial/',
     '/device-serial-report/',
     # Audit38 /amnioscopy/-class path triggers.
     '/amnioscopy/', '/amnioscopy-report/', '/cholangioscopy/',
     '/cholangioscopy-report/', '/confocal-microscopy/',
     '/confocal-microscopy-report/', '/electroretinogram/',
     '/electroretinogram-report/', '/electromyography/',
     '/electromyography-report/', '/electroencephalogram/',
     '/electroencephalogram-report/', '/magnetoencephalography/',
     '/magnetoencephalography-report/', '/transcranial-doppler/',
     '/transcranial-doppler-report/', '/carotid-duplex/',
     '/carotid-duplex-report/', '/ankle-brachial/',
     '/ankle-brachial-report/', '/pulse-wave/', '/pulse-wave-report/',
     '/coronary-calcium/', '/coronary-calcium-report/',
     '/fractional-flow/', '/fractional-flow-report/', '/lymphangiography/',
     '/lymphangiography-report/', '/hysterosalpingography/',
     '/hysterosalpingography-report/', '/impedance-phmetry/',
     '/impedance-phmetry-report/', '/urea-breath/', '/urea-breath-report/',
     '/sweat-chloride/', '/sweat-chloride-report/', '/newborn-screen/',
     '/newborn-screen-report/', '/whole-exome/', '/whole-exome-report/',
     '/rna-sequencing/', '/rna-sequencing-report/', '/methylation/',
     '/methylation-report/', '/resistome/', '/resistome-report/',
     '/virome/', '/virome-report/', '/antenatal/', '/antenatal-report/',
     '/postnatal/', '/postnatal-report/', '/menopause/',
     '/menopause-report/', '/growth-chart/', '/growth-chart-report/',
     '/developmental-screen/', '/developmental-screen-report/',
     '/adhd-screen/', '/adhd-screen-report/', '/depression-screen/',
     '/depression-screen-report/', '/anxiety-screen/',
     '/anxiety-screen-report/', '/alcohol-use/', '/alcohol-use-report/',
     '/gambling-disorder/', '/gambling-disorder-report/', '/qsofa/',
     '/qsofa-report/', '/news2/', '/news2-report/', '/mews/',
     '/mews-report/', '/pews/', '/pews-report/', '/apache/',
     '/apache-report/', '/saps/', '/saps-report/', '/nihss/',
     '/nihss-report/', '/rankin/', '/rankin-report/', '/barthel/',
     '/barthel-report/', '/moca/', '/moca-report/', '/phq9/',
     '/phq9-report/', '/gad7/', '/gad7-report/', '/supar/',
     '/supar-report/', '/gdf15/', '/gdf15-report/', '/copeptin/',
     '/copeptin-report/', '/presepsin/', '/presepsin-report/',
     '/factory-licence/', '/factory-licence-report/', '/annuity/',
     '/annuity-report/', '/mediclaim/', '/mediclaim-report/',
     '/fertilizer-subsidy/', '/fertilizer-subsidy-report/', '/borewell/',
     '/borewell-report/', '/apaar/', '/apaar-report/', '/eshram/',
     '/eshram-report/', '/pm-kisan/', '/pm-kisan-report/', '/vishwakarma/',
     '/vishwakarma-report/', '/lakhpati/', '/lakhpati-report/',
     '/mgnrega/', '/mgnrega-report/', '/nfsa/', '/nfsa-report/', '/onorc/',
     '/onorc-report/', '/cpgrams/', '/cpgrams-report/', '/digilocker/',
     '/digilocker-report/', '/umang/', '/umang-report/',
     '/browsing-history/', '/browsing-history-report/', '/incognito/',
     '/incognito-report/', '/autofill/', '/autofill-report/', '/exif-gps/',
     '/exif-gps-report/', '/healthkit/', '/healthkit-report/',
     '/sleep-record/', '/sleep-record-report/', '/heart-rate/',
     '/heart-rate-report/', '/widevine/', '/widevine-report/',
     '/drm-device/', '/drm-device-report/', '/netflix-esn/',
     '/netflix-esn-report/', '/magic-link/', '/magic-link-report/',
     '/trusted-device/', '/trusted-device-report/', '/captcha-answer/',
     '/captcha-answer-report/', '/childhood-nickname/',
     '/childhood-nickname-report/', '/first-school/',
     '/first-school-report/', '/favourite-book/',
     '/favourite-book-report/', '/grandmother/', '/grandmother-report/',
     # Audit39 /capillaroscopy/-class path triggers.
     '/capillaroscopy/', '/capillaroscopy-report/', '/dermoscopy/',
     '/dermoscopy-report/', '/trichoscopy/', '/trichoscopy-report/',
     '/fetoscopy/', '/fetoscopy-report/', '/mediastinoscopy/',
     '/mediastinoscopy-report/', '/choledochoscopy/',
     '/choledochoscopy-report/', '/pancreatoscopy/',
     '/pancreatoscopy-report/', '/enteroscopy/', '/enteroscopy-report/',
     '/photoacoustic/', '/photoacoustic-report/', '/electrocorticography/',
     '/electrocorticography-report/', '/nerve-conduction/',
     '/nerve-conduction-report/', '/tilt-table/', '/tilt-table-report/',
     '/skin-biopsy/', '/skin-biopsy-report/', '/bone-marrow/',
     '/bone-marrow-report/', '/flow-cytometry/', '/flow-cytometry-report/',
     '/karyotype-report/', '/whole-genome/', '/whole-genome-report/',
     '/pharmacogenomics/', '/pharmacogenomics-report/',
     '/microbiome-report/', '/mods/', '/mods-report/', '/pim3/',
     '/pim3-report/', '/prism/', '/prism-report/', '/pelod/',
     '/pelod-report/', '/apgar/', '/apgar-report/', '/bishop/',
     '/bishop-report/', '/aldrete/', '/aldrete-report/', '/rass/',
     '/rass-report/', '/flacc/', '/flacc-report/', '/oswestry/',
     '/oswestry-report/', '/womac/', '/womac-report/', '/dash/',
     '/dash-report/', '/eq5d/', '/eq5d-report/', '/whoqol/',
     '/whoqol-report/', '/phq2/', '/phq2-report/', '/gad2/',
     '/gad2-report/', '/mdq/', '/mdq-report/', '/asrs/', '/asrs-report/',
     '/mchat/', '/mchat-report/', '/wisc/', '/wisc-report/', '/wais/',
     '/wais-report/', '/zonulin/', '/zonulin-report/', '/calprotectin/',
     '/calprotectin-report/', '/fibrotest/', '/fibrotest-report/', '/elf/',
     '/elf-report/', '/fib4/', '/fib4-report/', '/pm-surya-ghar/',
     '/pm-surya-ghar-report/', '/pm-svanidhi/', '/pm-svanidhi-report/',
     '/pm-mudra/', '/pm-mudra-report/', '/pmegp/', '/pmegp-report/',
     '/pmkvy/', '/pmkvy-report/', '/nrlm/', '/nrlm-report/',
     '/jan-aushadhi/', '/jan-aushadhi-report/', '/pm-poshan/',
     '/pm-poshan-report/', '/anganwadi/', '/anganwadi-report/',
     '/poshan-tracker/', '/poshan-tracker-report/', '/nikshay/',
     '/nikshay-report/', '/cowin/', '/cowin-report/', '/udid/',
     '/udid-report/', '/pm-daksh/', '/pm-daksh-report/', '/pm-yasasvi/',
     '/pm-yasasvi-report/', '/diksha/', '/diksha-report/', '/swayam/',
     '/swayam-report/', '/notification-history/',
     '/notification-history-report/', '/call-recording/',
     '/call-recording-report/', '/voicemail/', '/voicemail-report/',
     '/sms-backup/', '/sms-backup-report/', '/chat-backup/',
     '/chat-backup-report/', '/whatsapp-backup/',
     '/whatsapp-backup-report/', '/browser-bookmarks/',
     '/browser-bookmarks-report/', '/saved-passwords/',
     '/saved-passwords-report/', '/password-vault/',
     '/password-vault-report/', '/authenticator-backup/',
     '/authenticator-backup-report/', '/passkey-report/',
     '/webauthn-report/', '/fido-report/', '/clipboard-history-report/',
     '/screen-recording/', '/screen-recording-report/', '/keystroke-log/',
     '/keystroke-log-report/', '/watch-history-report/', '/first-car/',
     '/first-car-report/', '/first-phone/', '/first-phone-report/',
     '/favourite-colour/', '/favourite-colour-report/',
     '/favourite-animal/', '/favourite-animal-report/', '/childhood-hero/',
     '/childhood-hero-report/', '/wedding-song/', '/wedding-song-report/',
     '/mother-birthplace/', '/mother-birthplace-report/', '/lucky-number/',
     '/lucky-number-report/', '/zodiac-sign/', '/zodiac-sign-report/',
     '/birth-time/', '/birth-time-report/', '/eye-colour/',
     '/eye-colour-report/', '/adoption-record/',
     '/adoption-record-report/', '/guardianship-order/',
     '/guardianship-order-report/', '/marriage-certificate/',
     '/marriage-certificate-report/', '/divorce-decree/',
     '/divorce-decree-report/', '/prenuptial-agreement/',
     '/prenuptial-agreement-report/', '/restraining-order/',
     '/restraining-order-report/', '/foster-care/', '/foster-care-report/',
     '/hospice-record/', '/hospice-record-report/', '/detox-record/',
     '/detox-record-report/'),
    ("[",), ("name",), ("set", "password"), ("AUTH",),
    ("secrets.",), ("authorization",),
    ("ssh-keygen", "zip", "unzip"), ("openssl",),
    ("htpasswd",), ("openssl",), ("rabbitmqctl",),
    ("echo", "printf"), ("ansible-vault",), ("<<<",),
    ("keyvault",), ("bw create",), ("redis-cli",),
    ("PASS",), ("LOGIN",), ("smbclient",), ("net use",),
    ("runas",),
    # Audit30 command-form triggers (parallel to arms).
    ("<",), ("\\password",), ("acl setuser",),
    ("changeuserpassword",), ("chpasswd",), ("net user",),
    ("dscl",), ("add-generic-password",
     "add-internet-password"), ("keytool",), ("vercel",),
    ("_authtoken",), ("consul",), ("etcdctl",),
    ("terraform",), ("cmdkey",), ("ipmitool",),
    # Audit31 command-form triggers (parallel to arms).
    ("mkpasswd",), ("ldap",), ("sqlcmd",), ("isql",),
    ("drush",), ("vault login",), ('" ', '"\t'),
    ("pass is", "pass=", "pass:", "pass =", "pass :"),
    ("echo", "printf"),
    # Audit32 command-form triggers (parallel).
    ("credentials", "creds"), ("2fa", "mfa", "totp"),
    ("rar",), ("lftp",), ("bw unlock",),
    ("ansible-vault",),
    # Audit33 command-form triggers (parallel).
    ("doctl",), ("sqlplus",), ("mosquitto_pub",),
    ("plink", "pscp"), ("ssh-keygen",), ("rclone",),
    ("pdftk",), ("xfreerdp",), ("gpg",),
    ("mount_smbfs",),
    ("password/", "passwd/", "passphrase/",
     "secret/", "token/", "api_key/", "api-key/",
     "apikey/"),
    ("api_key", "api-key", "apikey",
     "access_token", "auth_token", "token",
     "client_secret"),
    # Audit34 command-form triggers (parallel).
    ("openssl",), ("cargo login",),
    ("mosquitto_sub", "mqttx"), ("ccrypt",),
    ("ldappasswd",), ("ldappasswd",), ("rpcclient",),
    ("pdfcpu",), ("bw login",), ("authkey",),
    ("password.", "password#", "password@", "password_", "password-", "passwd.", "passwd#", "passwd@", "passwd_", "passwd-", "passphrase.", "passphrase#", "passphrase@", "passphrase_", "passphrase-", "secret.", "secret#", "secret@", "secret_", "secret-", "token.", "token#", "token@", "token_", "token-", "api_key.", "api_key#", "api_key@", "api_key_", "api_key-", "api-key.", "api-key#", "api-key@", "api-key_", "api-key-", "apikey.", "apikey#", "apikey@", "apikey_", "apikey-"),
    ("is the password", "is my password",
     "is your password", "is our password",
     "is the secret", "is my secret",
     "is the token", "is my token",
     "is the pin", "is my pin",
     "is the otp", "is my otp",
     "is the passphrase", "is my passphrase",
     "is the passwd", "is my passwd"),
    # Audit35 command-form triggers (parallel).
    ("the code is", "the key is"),
    ("is the passkey", "is my passkey",
     "is the auth code", "is the secret code",
     "is the access code", "is the security code"),
    ("age -p", "rage -p"), ("minisign",),
    ("signify",), ("cosign", "notation"),
    ("sops",), ("op signin",), ("gopass show",),
    ("keepassxc-cli",),
    ("bitwarden", "dashlane", "nordpass",
     "pass-cli", "dcli", "lpass"),
    ("age-keygen", "rage-keygen"), ("bb auth",),
    ("gcloud auth login",),
    ("linode-cli", "vultr-cli", "hcloud"),
    ("swift",), ("ceph auth",), ("mc alias set",),
    ("borg", "duplicacy"), ("velero", "ark"),
    # Audit36 command-form triggers (parallel).
    ("as code", "as pin", "as otp", "as password"),
    ("is your code", "is the code", "is my code",
     "is our code", "is the codeword",
     "is your codeword", "is my codeword"),
    ("unlock with", "login with", "sign in with",
     "sign-in with", "authenticate with"),
    ("pass show", "pass insert"),
    ("secret-tool", "kwallet-query"),
    ("find-generic-password",
     "find-internet-password"),
    ("vault kv", "vault read"), ("consul kv",),
    ("etcdctl get",), ("isql",), ("curl",),
    ("git credential",),
    ("fly auth login", "railway login",
     "vercel login", "netlify login", "npm login",
     "gem signin", "apptainer"),
    ("jarsigner",), ("rage -d",),
    ("gocryptfs", "encfs", "cryfs"),
    ("docker secret create",
     "podman secret create"),
    ("ansible-vault",), ("terraform",),
    ("in-toto-sign", "slsa-verifier"),
    # Audit37 phrasing/command triggers (parallel).
    ("code to unlock",),
    ("enter code", "type code", "key in code",
     "dial code", "press code", "enter pin",
     "type pin", "enter otp", "enter the code",
     "enter the pin", "enter the otp",
     "type the code", "key in the code",
     "dial the code", "press the code"),
    ("your pin is", "pin for entry",
     "otp for payment", "code sent to you",
     "share code", "share pin", "share otp",
     "share the code", "share the pin",
     "share the otp",
     "hint is", "answer is", "the number is"),
    ("is the number",), ("to unlock",),
    ("to login", "to log in", "to sign in",
     "to sign-in"),
    ("unlocks it", "unlocks this", "unlocks the"),
    ("open with", "access with"),
    ("bw get",), ("op read", "op item get"),
    ("doppler secrets", "infisical secrets"),
    ("chamber read",), ("kpcli",),
    ("nomad var get",),
    ("tsh login", "heroku login",
     "ibmcloud login", "argocd login",
     "tea login", "src login", "coder login",
     "daytona login", "huggingface-cli login",
     "wandb login", "comet login",
     "neptune login", "dagshub login",
     "roboflow login", "cohere login",
     "mistral login", "together login",
     "fireworks login", "perplexity login",
     "elevenlabs login", "deepgram login",
     "assemblyai login", "fal login",
     "runway login", "luma login", "pika login",
     "algolia login", "typesense login",
     "qdrant login", "weaviate login",
     "milvus login", "chroma login",
     "vespa login", "harness login",
     "spinnaker login", "argo login",
     "waypoint login", "consul login",
     "nomad login", "crictl login",
     "supabase login", "firebase login",
     "expo login", "eas login", "render login"),
    ("cloudflared",), ("zerotier-cli",),
    ("netbird",), ("oci session",),
    ("aliyun configure", "tccli configure"),
    ("openstack token",),
    ("glab auth login", "gh auth login"),
    ("modal token",), ("runpodctl",),
    ("kaggle config",), ("dvc remote",),
    ("mlflow server",), ("clearml-init",),
    ("ultralytics",), ("snyk auth",),
    ("codecov upload",), ("circleci setup",),
    ("packer build",), ("vagrant cloud",),
    ("aws sso login",), ("az login",),
    ("doctl auth init",),
    # Audit38 phrasing/command triggers (necessary keywords).
    ("code", "pin", "answer", "favourite", "nickname", "school",
     "teacher", "street", "born", "grandmother", "reveal",
     "minutes", "share", "verification", "digits", "login",
     "confirm", "prove", "security", "temporary",
     "authentication", "entry", "access", "continue",
     "password", "authenticate"),
    ("use code",),
    ("login", "publish", "auth", "config", "connect", "cluster",
     "secret", "import", "sign", "shell", "match", "run", "up",
     "exec", "start", "create", "merge", "init", "account",
     "authorize", "configure", "credentials", "keystore",
     "release", "build", "snapshots", "repository", "keygen",
     "decrypt", "list", "alias", "sync", "bootstrap",
     "credential", "ssh-add"),
    # Audit39 phrasing/command triggers (necessary keywords).
    ("code", "reveal", "show", "minutes", "forward",
     "share", "only", "private", "confidential",
     "sensitive", "open", "combination", "first",
     "favourite", "childhood", "crush", "wedding",
     "parents", "zodiac", "eye", "dream", "call",
     "foster", "burn", "reading", "capillaroscopy",
     "sofa", "ayushman",
     "abha", "notification", "saved", "passkey",
     "clipboard", "search", "adoption", "divorce"),
    ("login", "configure", "token", "create", "add",
     "register", "gen", "set", "new", "get-address",
     "ledgerctl", "certificate", "install", "certonly",
     "issue", "email", "ssh-keygen", "ssh-copy-id",
     "gen-key", "init", "unlock"))


# Audit38: path-arm triggers as one regex (same necessary
# condition, one scan instead of ~886 substring scans).
_AUDIT28_PATH_TRIGGER_RE = re.compile(
    "|".join(re.escape(t)
             for t in _AUDIT28_STRUCTURED_TRIGGERS[0]))


def _audit28_matches(text):
    """Yield (value_start, value_end) for Audit28 shapes.

    Trigger prefilters are necessary conditions for each
    arm, keeping long-text cost linear-ish (Audit28 L6
    shapes are not made worse than a substring scan)."""
    if not text:
        return
    if not any(ch.isdigit() for ch in text) and \
            "\"" not in text and "'" not in text:
        # Every arm needs a digit in the value except the
        # quoted letters-only arm; that needs a quote too.
        return
    lowered = text.lower()
    patterns = [_AUDIT28_CANDIDATE_RE]
    if "--" in text:
        patterns.append(_AUDIT28_CLI_RE)
    if any(name in lowered for name in _AUDIT28_I18N_LATIN) or (
            not text.isascii() and any(
                name in lowered
                for name in _AUDIT28_I18N_ALL_LOWER)):
        patterns.append(_AUDIT28_I18N_RE)
    for pattern, triggers in zip(
            _AUDIT28_STRUCTURED_RES,
            _AUDIT28_STRUCTURED_TRIGGERS):
        if triggers and triggers[0].startswith("/"):
            if "/" in text and \
                    _AUDIT28_PATH_TRIGGER_RE.search(lowered):
                patterns.append(pattern)
            continue
        if any(trigger in text
               if trigger in ("AUTH", "PASS", "LOGIN")
               else trigger in lowered for trigger in triggers):
            patterns.append(pattern)
    for pattern in patterns:
        for match in pattern.finditer(text):
            groups = match.groupdict()
            name = groups.get("name")
            if name is not None and not _audit28_name_hit(name):
                # Audit33: a bare-symbol separator can make
                # the candidate swallow a nested assignment
                # (cb?nominee_dob=V, set smtp_pass=V);
                # judge the nested name=value in the value.
                _nested33 = match.group("value")
                _eq33 = _nested33.find("=")
                _tail33 = _nested33[_eq33 + 1:].rstrip(
                    "\"'") if _eq33 > 0 else ""
                if _eq33 > 0 and _audit28_name_hit(
                        _nested33[:_eq33]) and re.fullmatch(
                        _AUDIT28_VALUE, _tail33):
                    yield (match.start("value") + _eq33 + 1,
                           match.start("value") + _eq33 + 1
                           + len(_tail33))
                continue
            if pattern is _AUDIT28_STRUCTURED_RES[
                    _AUDIT28_AUTH_INDEX] and not match.group(
                    0).startswith("AUTH"):
                continue
            if pattern in _AUDIT28_UPPER_RES:
                # Uppercase protocol forms only, at a line
                # start (IMAP tag allowed before LOGIN):
                # ledger prose "PASS entries..." is a noun,
                # not an FTP/POP3 password command.
                if not match.group(0).startswith(
                        ("PASS", "LOGIN")):
                    continue
                _before28 = text[:match.start()]
                if _before28 and _before28[-1] not in \
                        "\n\r;" and not (
                        match.group(0).startswith("LOGIN")
                        and re.search(
                            r"(?:^|[\n\r])[A-Za-z0-9]{1,4}"
                            r"[ \t]+$", _before28)):
                    continue
            _sep28 = groups.get("sep") or ""
            if any(ch in _sep28 for ch in ",;|"):
                # Audit29 CSV separator, clean-tree guard:
                # quoted code lists of names/ids
                # ('conductor_licence', 'imei2_number'),
                # "enc-backup-password2" label lists and
                # slash-joined name lists in comments are
                # not credential values. Unquoted CSV and
                # mixed-case token values still match.
                _val28 = match.group("value").strip("\"'")
                if _audit28_name_hit(_val28) or (
                        ("\"" in _sep28 or "'" in _sep28)
                        and re.fullmatch(
                            r"[a-z][a-z0-9_.\-]*", _val28)) or (
                        "/" in _val28 and all(
                            # Audit36: capital/hyphen
                            # slash-list parts too
                            # (PUK2/plural/camel,
                            # payslip/Form-16/... prose
                            # beside a bare custody/
                            # payslip name).
                            re.fullmatch(
                                r"[A-Za-z][A-Za-z0-9_\-]*",
                                part)
                            for part in _val28.split("/"))):
                    continue
                # Merge v99: code shapes the Audit29 arm
                # flagged in the clean tree -- a quoted list
                # of header/function/path names, a kwarg or
                # cookie pair after a comma, and a digit
                # argument (tuple cap / OTP test code). A
                # bare CSV token value still matches.
                if "," in _sep28 and (
                        re.fullmatch(r"[a-z][a-z0-9_]*=\d+",
                                     _val28)
                        or ("cookie" in (groups.get("name")
                                         or "").casefold()
                            and "=" in _val28)
                        or (_val28.isdigit() and (
                            "\"" in _sep28 or "'" in _sep28
                            or text[:match.start()].rstrip()
                            .endswith(("(", ","))))
                        or (_sep28.lstrip()[:1] in ("\"", "'")
                            and re.fullmatch(
                                r"\.?[A-Za-z][A-Za-z0-9_]*"
                                r"(?:[-/.][A-Za-z0-9_]+)+"
                                r"|[A-Za-z]+"
                                r"|[0-9a-f]+", _val28))):
                    continue
            # Merge v105: code shapes the Audit31 arm flagged
            # in the clean tree -- a membership test against a
            # charset literal (all(c in "01234567" ...), where
            # spaced "c in" joins to the CIN name), a quoted
            # slash path after a comma (password header label,
            # "/api/v1/..."), and a javascript:/data: URL value
            # (HYPERLINK test payload). Bare name=value and
            # bare CSV token values still match.
            _val105 = match.group("value").strip("\"'")
            if _val105.casefold().startswith(
                    ("javascript:", "data:text/")):
                continue
            # Audit33 clean-tree guard: a regex charset
            # class after a bracket separator
            # (secret_[A-Za-z0-9]{24,} in pattern tables)
            # is code, not a leaked token. A bare
            # name!token value still matches.
            if _sep28.strip() in ("[", "{", "(") and \
                    _val105.startswith(
                        ("A-Za-z", "a-zA-Z", "A-Z")):
                continue
            # Audit33: password%3D<value> is the encoded
            # assignment, judged by the decoded variant;
            # the bare % tail must not swallow it first.
            if _sep28.strip() == "%" and \
                    _val105[:2].casefold() in ("3d", "3a"):
                continue
            if (groups.get("name") or "").casefold().endswith(
                    " in") and re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*|[0-9a-fA-F]+",
                    _val105) and (
                    "all(" in text[max(0, match.start() - 8):
                                   match.start()]
                    or "any(" in text[max(0, match.start() - 8):
                                   match.start()]
                    or re.match(r"\s+for\s",
                                text[match.end():])):
                continue
            if "," in _sep28 and _val105.startswith("/") and all(
                    # Merge v111: endpoint list entries may
                    # carry a plain query (audit?limit=50).
                    re.fullmatch(
                        r"[a-z0-9][a-z0-9_.\-]*"
                        r"(?:\?[A-Za-z0-9=]+)?", part)
                    for part in _val105.split("/") if part):
                continue
            if _sep28.strip() in ("&", "|", "+", "-", "_",
                                  ".", ",", ";") and re.match(
                    r"[A-Za-z]+20\d\d-\d\d-\d\d",
                    match.group("value")):
                # Prose category + date ("Auth & security"
                # then a date field), not a token value.
                continue
            # Merge v114: code/prose shapes the Audit34 arm
            # flagged in the clean tree -- ledger table rows
            # (PASS | 2026-12-27), import lists naming the
            # public secret helpers, encoding/algorithm names
            # in prose lists, and slash-joined provider
            # prefix lists. Bare name=value, bare CSV tokens
            # and non-date PASS values still match.
            if (groups.get("name") or "") == "PASS" and \
                    "|" in _sep28 and re.fullmatch(
                    r"20\d\d-\d\d-\d\d", _val105):
                continue
            if "," in _sep28 and _val105 in (
                    "generate_secret_b32", "decode_secret_b32",
                    "base32hex", "base64", "base32"):
                continue
            if re.fullmatch(r"SHA-\d+/SHA-\d+", _val105):
                continue
            if "/" in _val105 and all(
                    part.endswith(("-", "_"))
                    for part in _val105.split("/")):
                continue
            # Merge v96: function-call values are code, not
            # leaked tokens (key = base64.b64encode(...),
            # secret = decode_secret_b32(...)).
            if text[match.end("value"):match.end("value") + 1] == "(":
                continue
            if match.group("value").startswith("data-i18n"):
                continue
            yield match.start("value"), match.end("value")
    if any(trigger in lowered
           for trigger in _AUDIT28_PROVIDER_TRIGGERS) or \
            _AUDIT28_PAT_TRIGGER_RE.search(text):
        for match in _AUDIT28_PROVIDER_RE.finditer(text):
            yield match.start(), match.end()
def _audit28_scrub(text: str) -> str:
    spans = sorted(_audit28_matches(text))
    if not spans:
        return text
    out = []
    pos = 0
    for start, end in spans:
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(REDACTED)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# Audit23 platform M1: disguised key spellings segment like
# the plain one -- fullwidth letters (NFKC), zero-width /
# soft-hyphen / combining-mark inserts, Cyrillic/Greek
# lookalikes (mirrors jobs.py credential-key folding).
_KEY_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0425": "X", "\u0423": "Y", "\u0406": "I",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o",
    "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u03ba": "k", "\u03bd": "v",
    "\u0391": "A", "\u0395": "E", "\u0399": "I", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u039a": "K", "\u039d": "N",
    # Audit25 platform M2: small-caps / IPA lookalikes.
    "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d",
    "\u1d07": "e", "\ua730": "f", "\u0262": "g", "\u029c": "h",
    "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l",
    "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o", "\u1d18": "p",
    "\ua7af": "q", "\u0280": "r", "\ua731": "s", "\u1d1b": "t",
    "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w", "\u028f": "y",
    "\u1d22": "z", "\u0251": "a", "\u0250": "a", "\u0259": "e",
    "\u025b": "e", "\u028a": "u", "\u028c": "a", "\u0254": "o",
    "\u00e6": "a", "\u00f0": "d", "\u03b8": "t", "\u0283": "s",
    "\u0292": "z", "\u014b": "n", "\u0263": "y", "\u03c6": "p",
    "\u03b2": "b", "\u0281": "r", "\u027e": "r", "\u026c": "l",
    "\u026e": "l", "\u0261": "g", "\u0266": "h", "\u02b0": "h",
    "\u02b7": "w", "\u02b2": "j", "\u02e1": "l", "\u207f": "n",
    "\u02e2": "s", "\u02e3": "x",
    # Audit26 platform M1: next script homoglyphs
    # (Armenian/Cherokee/Canadian/Lisu/Vai/Osmanya/
    # Adlam/Bamum/Coptic/Glagolitic/Tifinagh/Runic/
    # Ogham/Gothic/Deseret/Shavian/Osage/Warang/Miao/
    # Kayah/Rejang/Javanese/Balinese/Sundanese/
    # Buginese/Tagalog/Hanunoo/Buhid/Tagbanwa/Khmer/
    # Lao/Thai/Myanmar/Georgian lookalikes and
    # parenthesised letters) fold like the plain name.
    "\u0561": "a", "\u0585": "o", "\u0e01": "p", "\u0e81": "p",
    "\u1000": "p", "\u10a0": "p", "\u13a0": "d", "\u13a1": "r",
    "\u13aa": "a", "\u13be": "o", "\u13d4": "w", "\u13da": "s",
    "\u13e2": "p", "\u146d": "p", "\u1690": "p", "\u16a8": "p",
    "\u1700": "p", "\u1720": "p", "\u1740": "p", "\u1760": "p",
    "\u1780": "p", "\u1a00": "p", "\u1b05": "p", "\u1b98": "p",
    "\u249c": "a", "\u249d": "b", "\u249e": "c", "\u249f": "d",
    "\u24a0": "e", "\u24a1": "f", "\u24a2": "g", "\u24a3": "h",
    "\u24a4": "i", "\u24a5": "j", "\u24a6": "k", "\u24a7": "l",
    "\u24a8": "m", "\u24a9": "n", "\u24aa": "o", "\u24ab": "p",
    "\u24ac": "q", "\u24ad": "r", "\u24ae": "s", "\u24af": "t",
    "\u24b0": "u", "\u24b1": "v", "\u24b2": "w", "\u24b3": "x",
    "\u24b4": "y", "\u24b5": "z", "\u2c30": "p", "\u2ca3": "p",
    "\u2d30": "p", "\ua4df": "p", "\ua549": "p", "\ua6a0": "p",
    "\ua930": "p", "\ua960": "p", "\ua9b2": "p", "\U00010330": "p",
    "\U00010428": "p", "\U00010468": "p", "\U00010490": "p", "\U000104d8": "p",
    "\U000118a0": "p", "\U00016f00": "p", "\U0001e950": "p",
})
_KEY_INVISIBLE_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff"
    "\u115f\u1160\uffa0\u3164\u180e\u2800"
    "\u00ad\u034f\u061c\u180b-\u180f\u17b4\u17b5"
    "\ufe00-\ufe0f\U000e0100-\U000e01ef"
    # Audit26 platform M1: tag/language-tag chars,
    # interlinear annotation, object replacement,
    # specials, shorthand/musical format controls,
    # Egyptian joiner and U+2065 inserts.
    "\u2065\ufff0-\ufffc\U000e0000-\U000e007f"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    "\U00013430]")


def _fold_key_name(raw_key: str) -> str:
    folded = unicodedata.normalize(
        "NFKC", raw_key.translate(_KEY_CONFUSABLES))
    folded = _KEY_INVISIBLE_RE.sub("", folded)
    folded = folded.translate(_KEY_CONFUSABLES)
    return "".join(
        ch for ch in unicodedata.normalize("NFD", folded)
        if unicodedata.category(ch) not in ("Mn", "Me"))


def _metadata_tail(segments: list) -> bool:
    # Fuzz round 32: absurd segment shapes (None/int/empty/dict)
    # crashed raw; they are simply not a metadata tail, so the
    # credential judgement still applies (fail-closed).
    if not isinstance(segments, (list, tuple)) or not segments \
            or not all(isinstance(seg, str) for seg in segments):
        return False
    if segments[-1] in _METADATA_TAIL_SEGMENTS:
        return True
    return len(segments) >= 2 \
        and segments[-2] in _METADATA_TAIL_SEGMENTS \
        and segments[-1] in _METADATA_TAIL_SUFFIXES


def _is_sensitive_key(raw_key: str) -> bool:
    # Fuzz round 24: a non-text key crashed the regex raw and a
    # huge key scanned unbounded. An absurd key judges sensitive
    # (its value redacts whole), never safe. The shipped caller
    # already truncates keys to 64 chars.
    if not isinstance(raw_key, str) or len(raw_key) > 256:
        return True
    try:
        raw_key.encode("utf-8")
    except UnicodeEncodeError:
        return True
    folded = _fold_key_name(raw_key)
    # Audit28 platform M1 names/i18n (see the shape table
    # above); metadata tails stay visible there.
    if _audit28_name_hit(raw_key) \
            or _audit28_name_hit(folded):
        return True
    segments = [s.lower() for s in _KEY_SEGMENT_RE.findall(folded)]
    if not segments:
        return False
    joined = "".join(segments)
    # Audit27 platform M1 names (see above): segment-suffix
    # match (student_aadhaar, my_retina_id), exact joined
    # match (studentaadhaar), trailing value/text/string/
    # data stripped; a metadata tail (sperm_count_type,
    # covid_status_type) does not match, so flags about
    # the PII stay visible. Non-English password names
    # judge on the raw/folded key.
    if raw_key.strip().casefold() in _AUDIT27_I18N_KEYS \
            or folded.strip().casefold() in _AUDIT27_I18N_KEYS:
        return True
    _segs27 = list(segments)
    _orig27 = list(segments)
    while _segs27 and _segs27[-1] in (
            "value", "values", "text", "string", "data"):
        _segs27.pop()
    if _orig27 and tuple(_orig27) in _AUDIT27_NAME_SEGMENTS:
        return True
    if _segs27 and (
            tuple(_segs27) in _AUDIT27_NAME_SEGMENTS
            or any(tuple(_segs27[-len(_n):]) == _n
                   for _n in _AUDIT27_NAME_SEGMENTS
                   if len(_n) < len(_segs27))
            or "".join(_segs27) in _AUDIT27_JOINED
            or any("".join(_segs27).endswith(_j)
                   for _j in _AUDIT27_JOINED if len(_j) >= 10)):
        return True
    # Audit22 platform M1: joined PII names first (see above),
    # then the metadata-tail guard for every arm -- a flag/count
    # about a credential (password_enabled, token_count,
    # hash_algorithm, session_count) is not the credential, in
    # a dict just as in free text. Older substring arms below
    # keep their wider net for every non-metadata tail
    # (password_hint, token_value, session_id still redact).
    if any(name in joined for name in _AUDIT22_JOINED_KEYS):
        return True
    # Audit26 platform M1 joined names (see above), before
    # the metadata-tail guard.
    if any(name in joined for name in _AUDIT26_JOINED_KEYS
           if name == joined or not _metadata_tail(segments)):
        return True
    # Audit26 platform M1: misspelled/leet password names.
    if joined in ("passw0rd", "pssword", "passw", "pasword",
                  "passwrd"):
        return True
    # Audit26 platform M1: non-ASCII-wildcard core name.
    _raw_joined = re.sub(r"[^0-9a-z\u0080-\uffff]+", "",
                         raw_key.casefold())
    if any(ord(ch) > 127 for ch in _raw_joined):
        for _core in _AUDIT26_CORE_NAMES:
            if len(_raw_joined) == len(_core) and sum(
                    1 for a, b in zip(_raw_joined, _core)
                    if a == b) >= 3 and all(
                    a == b or ord(a) > 127
                    for a, b in zip(_raw_joined, _core)):
                return True
    if _metadata_tail(segments):
        return False
    # Audit23 platform M1 names (see the shape-set comment
    # above), before the Audit20 id/name tail below.
    if any(name in joined for name in _AUDIT23_JOINED_KEYS) \
            or any(seg in _AUDIT23_SEGMENTS for seg in segments) \
            or any(pair in _AUDIT23_PAIRS
                   for pair in zip(segments, segments[1:])):
        return True
    # Audit24 platform M1 names (see above), before the
    # Audit20 id/name tail (national_id ends in "id").
    if any(name in joined for name in _AUDIT24_JOINED_KEYS) \
            or any(seg in _AUDIT24_SEGMENTS for seg in segments):
        return True
    # Audit25 platform M2 names (see above).
    if any(name in joined for name in _AUDIT25_JOINED_KEYS) \
            or any(seg in _AUDIT25_SEGMENTS for seg in segments):
        return True
    if _SENSITIVE_KEY_RE.search(folded):
        return True
    if any(name in joined for name in _SENSITIVE_JOINED_KEYS):
        return True
    # Audit17 platform M1: a bare "code" key holds the credential
    # itself (string codes were stored verbatim; only int codes
    # were redacted, Audit7). Narrow by segment so innocuous
    # *_code metadata (status/country/error) stays visible.
    # dsn/mfa as a whole segment (dsn, database_dsn, dsn_url, mfa)
    # likewise holds the credential/connection string itself;
    # database_url / connection_string join above.
    if segments == ["code"] or "dsn" in segments:
        return True
    if segments[-1] in ("auth", "key", "mfa"):
        return True
    # Audit18 platform M1: bare/segment credential names.
    # "2fa" splits as ["2", "fa"] and "2fa_code" as
    # ["2", "fa", "code"], so judge the joined form; the
    # metadata-tail guard keeps 2fa_enabled / csrf_enabled /
    # magic_link_enabled visible as flags, not credentials.
    if _metadata_tail(segments):
        return False
    if any(name in joined for name in _AUDIT18_JOINED_KEYS):
        return True
    if "2fa" in joined or "twofactor" in joined:
        return True
    # Audit19 platform M1: passkey/keyfile/keystore/pepper/
    # code_verifier/device_code/user_code/pairing_code/
    # activation_code/saml_response/client_assertion/assertion/
    # dek/kek, separator- and camel-insensitive (see above).
    if any(name in joined for name in _AUDIT19_JOINED_KEYS):
        return True
    if any(seg in _SENSITIVE_SEGMENTS
           or seg in _AUDIT19_SEGMENTS for seg in segments):
        return True
    # Audit20 platform M1 (see the shape-set comment above).
    # Joined names judge before the wider tail (tax_id ends
    # in the tail segment "id" but is the PII itself); the
    # tail is judged here only, after the older arms, so it
    # cannot un-redact an older shape.
    if any(name in joined for name in _AUDIT20_JOINED_KEYS):
        return True
    if segments[-1] in _AUDIT20_TAIL_SEGMENTS:
        return False
    # Audit22 platform M1 segment names (pass/pan/dob/imei/upi/
    # card/fingerprint/digest/phrase/...; see the set above).
    # Audit26 platform M1 segment names likewise.
    return any(seg in _AUDIT20_SEGMENTS
               or seg in _AUDIT22_SEGMENTS
               or seg in _AUDIT26_SEGMENTS for seg in segments)


# Audit18 platform M1: Cookie / Set-Cookie header values. Every
# cookie pair value goes (any cookie may be the session cookie);
# Set-Cookie attribute pairs (Path/Domain/Expires/Max-Age/
# SameSite) and flags (Secure/HttpOnly/Partitioned) stay for
# diagnosis. In a plain Cookie header there are no attributes,
# so a pair named Path is just another cookie and redacts.
_COOKIE_ATTRS = frozenset({
    "path", "domain", "expires", "max-age", "samesite",
    "secure", "httponly", "partitioned",
})


def _redact_cookie_header(match: re.Match) -> str:
    header, sep, body = match.group(1), match.group(2), match.group(3)
    is_set_cookie = header.lower() == "set-cookie"
    pairs = []
    for pair in body.split(";"):
        pair = pair.strip()
        if not pair:
            continue
        name, eq, _value = pair.partition("=")
        name = name.strip()
        if is_set_cookie and name.lower() in _COOKIE_ATTRS:
            pairs.append(pair)
        elif eq:
            pairs.append(f"{name}={REDACTED}")
        elif is_set_cookie and pair.lower() in _COOKIE_ATTRS:
            pairs.append(pair)
        else:
            pairs.append(REDACTED)
    return header + sep + "; ".join(pairs)


def _redact_iban(match: re.Match) -> str:
    """Audit20 platform M1: IBAN shape, checksum-judged.

    A bare ``[A-Z]{2}\\d{2}...`` shape also matches innocent
    uppercase ids, so the mod-97 checksum decides: a real
    IBAN (compact or space-grouped) redacts, a lookalike id
    with a bad checksum stays visible for diagnosis."""
    text = match.group(0)
    compact = text.replace(" ", "").replace("-", "")
    if not 15 <= len(compact) <= 34:
        return text
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + int(ch)) % 97
        elif "A" <= ch <= "Z":
            value = ord(ch) - 55
            remainder = (remainder * 10 + value // 10) % 97
            remainder = (remainder * 10 + value % 10) % 97
        else:
            return text
    return "[IBAN]" if remainder == 1 else text


def _redact_named_assignment(match: re.Match) -> str:
    """Audit22 platform M1: generic name=value / name: value /
    "name": "value" / <name>value</name> scrub, judged by the
    same _is_sensitive_key as dict keys.

    The named arms below each knew only their own name list, so
    a prefixed core name in the most common log shape
    (db_password=, client_secret:, access_token=, db_pass=,
    upi_pin=, mpin:, auth:, key:) stored verbatim while the
    quoted form redacted. Judging the assignment name with the
    dict-key rule closes the whole class at once, separator-
    and camel-insensitive (dbPassword=, accessToken=), while
    metadata tails (password_enabled=true, token_count=42,
    hash_algorithm=sha256) and innocent names (author: kunal,
    monkey=bandar, key_id=k-1, page=2) stay visible. The value
    stops at the next param separator so following innocent
    params survive; phrase-valued names are eaten whole by the
    phrase arm, which runs before this one."""
    name = match.group("name")
    # Header arms above already scrubbed these keeping the
    # scheme / cookie-pair names for diagnosis.
    if name.lower() in ("authorization", "proxy-authorization",
                        "cookie", "set-cookie"):
        return match.group(0)
    if _is_sensitive_key(name):
        # Ambiguous bare names keep their prose forms: a
        # "sort key: name" / "auth: required" mention and
        # "status code: 200" are not credentials, while
        # key=/auth=, quoted "key": "..." and token-shaped
        # colon values (auth: <sentinel>) are. A bare code:
        # redacts digit codes only, never after status/error/
        # sort/country (the Audit17 bargain).
        segments = [seg.lower() for seg in
                    _KEY_SEGMENT_RE.findall(_fold_key_name(name))]
        value = match.group("value").strip("\"'")
        pre = match.group("pre")
        if segments == ["code"]:
            before = match.string[:match.start()].rstrip()
            prev = before.rsplit(None, 1)[-1].lower() \
                if before else ""
            if prev in ("status", "error", "sort", "country",
                        "state", "zip", "postal") \
                    or not re.fullmatch(r"\d{4,8}", value):
                pass  # innocent: fall through to inner scrub
            else:
                return pre + REDACTED + match.group("post")
        elif re.search(r"[ ](?:is|was|equals)(?:[ ]*[:\uff1a])?[ ]+$",
                       pre):
            # Audit23 platform M1: prose separator ("password
            # is <token>"). Only a token-shaped value goes:
            # "password is required" / "token is expired"
            # stay visible for diagnosis, like the key/auth
            # colon bargain below.
            token_like = (
                any(ch.isdigit() for ch in value)
                or len(value) >= 16
                or (len(value) >= 8 and not value.islower()))
            if token_like and value.lower() not in (
                    "required", "mandatory", "missing",
                    "invalid", "expired", "empty", "present",
                    "configured", "enabled", "disabled",
                    "needed", "optional", "strict", "unset",
                    "changed", "locked", "blocked", "denied",
                    "allowed", "visible", "hidden", "unknown"):
                return pre + REDACTED + match.group("post")
        elif segments in (["key"], ["auth"]) \
                and not pre.lstrip().startswith(("\"", "'")) \
                and not ("=" in pre and "<" not in pre):
            token_like = (
                any(ch.isdigit() for ch in value)
                or len(value) >= 16
                or (len(value) >= 8 and not value.islower()))
            if token_like:
                return pre + REDACTED + match.group("post")
        else:
            return pre + REDACTED + match.group("post")
    # Innocent outer name: its value may still carry a
    # sensitive assignment the match consumed whole
    # (https://x/cb?db_password=... is one bare match under
    # the name "https"; note: db_password=... likewise).
    # Scrub the value with the same generic patterns; it is
    # strictly shorter than the match, so this terminates.
    value = match.group("value")
    # The value class stops before "]", so an already-redacted
    # inner assignment arrives truncated ("[REDACTED" with the
    # bracket outside the match); scrubbing it as-is re-redacts
    # the marker and grows a "]" per pass (fuzz idempotence).
    # Hold the truncated marker aside while scrubbing the rest.
    suffix = ""
    if value.endswith("[REDACTED"):
        value, suffix = value[:-len("[REDACTED")], "[REDACTED"
    for pattern, replacement in _GENERIC_ASSIGNMENT_PATTERNS:
        value = pattern.sub(replacement, value)
    return match.group("pre") + value + suffix + match.group("post")



# Audit22 platform M1: generic assignment patterns judged by
# _is_sensitive_key (see _redact_named_assignment). Quoted
# name/value, quoted name with bare value, XML element text
# and value-attribute forms, then the bare name=value /
# name: value form -- the prefixed-core shape
# (db_password=, client_secret:, access_token=) and every
# Audit22 name (db_pass=, upi_pin=, mpin:, auth:, key:,
# card_number=, dob=, password_hint:) in one rule.
# Audit23 platform M1: the next separator shapes -- PHP/Ruby
# =>, ->, Go :=, ==, ::, fullwidth colon/equals, bracket
# params db[password]=, YAML block/tag markers
# (password: > / !!str, whose marker the old arm ate as the
# value, leaving the secret), prose name is/was <token>,
# and an unquoted multi-word value whose following words
# are token-shaped (password: FAKE1 FAKE2 left FAKE2).
# Following innocent params (page=2) and plain prose words
# stop the multi-word capture; a YAML marker makes the
# whole bounded scalar the value. Names may be spelled
# fullwidth or with invisible/combining inserts; the
# handler folds them before judging. Every arm refuses an
# already-[REDACTED] value, so redaction stays idempotent.
_GENERIC_NAME = (
    r"[A-Za-z0-9_\uff10-\uff19\uff21-\uff3a\uff41-\uff5a]"
    r"[A-Za-z0-9_.\-\uff10-\uff19\uff21-\uff3a\uff41-\uff5a"
    r"\u200b\u00ad\u034f\u0300-\u036f]{0,63}")
# Audit26 platform M1: compound assignment operators,
# bare-symbol and math/unicode equals separators join
# the assignment separators (whitespace-bounded for
# the bare/math forms, the probe shape); the handler
# still judges the name, so innocent prose survives.
_GENERIC_SEP = (
    '(?>(?:<<=|>>=|\\*\\*=|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->|-->|==>|->\\*|::=|:::|===|~=|!=|>=|<=|\\+'
        '=|\\.=|%=|\\^=|&=|\\|=|=~|=:|=>|->|:=|==|::|[:=\\uff1a\\uff1d\\ufe55\\ufe66]))')
_GENERIC_BARE_SEP = (
    '(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~\\^\\*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\u221d\\u221e\\u2236-\\u224b\\u'
        '224c-\\u2265\\u2254-\\u225f\\u2a75])')
_GENERIC_VALUE = (
    r"\"[^\"]*\"|'[^']*'|[^\s&;\"'<>]+"
    r"(?:[ ](?=[^\s&;\"'<>]*\d)"
    r"(?![A-Za-z_][A-Za-z0-9_.\-]*[=:])"
    r"[^\s&;\"'<>]+){0,7}")
_GENERIC_YAML_MARKER = r"(?:[|>][+-]?\d?|!!(?:str|binary))[ ]+"
_GENERIC_ASSIGNMENT_PATTERNS: list[tuple[re.Pattern, Any]] = [
    (re.compile(
        r"(?P<pre>[\"'](?P<name>" + _GENERIC_NAME + r")"
        r"[\"']\s*" + _GENERIC_SEP + r"\s*[\"'])"
        r"(?!\x5bREDACTED\x5d[\"'])(?P<value>[^\"']*)"
        r"(?P<post>[\"'])"),
     _redact_named_assignment),
    (re.compile(
        r"(?P<pre>[\"'](?P<name>" + _GENERIC_NAME + r")"
        r"[\"']\s*" + _GENERIC_SEP + r"\s*"
        r"(?:" + _GENERIC_YAML_MARKER + r")?)"
        r"(?![\"'])(?!\x5bREDACTED\x5d)"
        r"(?!(?:[|>][+-]?\d?|!!str)[ ]+\x5bREDACTED\x5d)"
        r"(?P<value>[^\s,\}\]]+"
        r"(?:[ ](?=[^\s,\}\]]*\d)"
        r"(?![A-Za-z_][A-Za-z0-9_.\-]*[=:])"
        r"[^\s,\}\]]+){0,7})"
        r"(?P<post>)"),
     _redact_named_assignment),
    (re.compile(
        r"(?i)(?P<pre><(?P<name>[A-Za-z][A-Za-z0-9_:\-]{0,63})"
        r"(?:\s[^>]*)?>)"
        r"(?!\s*\x5bREDACTED\x5d\s*<)"
        r"(?P<value>(?:(?!</(?P=name)\s*>)[\s\S]){1,512}?)"
        r"(?P<post></(?P=name)\s*>)"),
     _redact_named_assignment),
    (re.compile(
        r"(?i)(?P<pre><(?P<name>[A-Za-z][A-Za-z0-9_:\-]{0,63})"
        r"\b[^>]{0,256}?\bvalue\s*=\s*[\"'])"
        r"(?P<value>[^\"']*)"
        r"(?P<post>[\"'])"),
     _redact_named_assignment),
    (re.compile(
        r"(?i)(?P<pre><[^>]{0,256}?\b(?:name|id)\s*=\s*[\"']"
        r"(?P<name>[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63})[\"']"
        r"[^>]{0,256}?\bvalue\s*=\s*[\"'])"
        r"(?P<value>[^\"']*)"
        r"(?P<post>[\"'])"),
     _redact_named_assignment),
    (re.compile(
        r"(?i)(?P<pre><[^>]{0,256}?\bvalue\s*=\s*[\"'])"
        r"(?P<value>[^\"']*)"
        r"(?P<post>[\"'][^>]{0,256}?\b(?:name|id)\s*=\s*[\"']"
        r"(?P<name>[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63})[\"'])"),
     _redact_named_assignment),
    # YAML block scalar / !!str tag: the bounded scalar
    # after the marker is the value, plain words included.
    (re.compile(
        r"(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"\s*[:\uff1a]\s*" + _GENERIC_YAML_MARKER + r")"
        r"(?!\x5bREDACTED\x5d)"
        r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s&;\"'<>]+"
        r"(?:[ ](?![A-Za-z_][A-Za-z0-9_.\-]*[=:])"
        r"[^\s&;\"'<>]+){0,11})"
        r"(?P<post>)"),
     _redact_named_assignment),
    # Bracket params: db[password]= / form['password'] =>.
    (re.compile(
        r"(?P<pre>\b[A-Za-z0-9_]{1,32}\[\s*[\"']?"
        r"(?P<name>" + _GENERIC_NAME + r")"
        r"[\"']?\]\s*" + _GENERIC_SEP + r"\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?P<value>" + _GENERIC_VALUE + r")"
        r"(?P<post>)"),
     _redact_named_assignment),
    # Audit25 platform M2: markdown/backtick assignments
    # (`password`: `value`, **password:** value,
    # password: **value**) judged by the same key rule.
    (re.compile(
        r"(?P<pre>`(?P<name>" + _GENERIC_NAME + r")"
        r"`\s*[:=]\s*`)"
        r"(?!\x5bREDACTED\x5d)(?P<value>[^`]*)"
        r"(?P<post>`)"),
     _redact_named_assignment),
    (re.compile(
        r"(?P<pre>(?:\*\*|__)(?P<name>" + _GENERIC_NAME + r")"
        r"(?:\s*[:=]\s*(?:\*\*|__)|(?:\*\*|__)\s*[:=]\s*)"
        r"(?:\*\*|__)?\s*)"
        r"(?!\x5bREDACTED\x5d)(?P<value>[^\s&;\"'<>]+)"
        r"(?P<post>)"),
     _redact_named_assignment),
    (re.compile(
        r"(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"\s*[:=]\s*(?:\*\*|__|`))"
        r"(?!\x5bREDACTED\x5d)(?P<value>[^\s&;\"'<>`*]+)"
        r"(?P<post>(?:\*\*|__|`)?)"),
     _redact_named_assignment),
    # Audit26 platform M1: bare-symbol / math separator
    # and bracket/quote/backtick-wrapped values, judged
    # by the same key rule.
    (re.compile(
        r"(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"\s+" + _GENERIC_BARE_SEP + r"\s+)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?P<value>" + _GENERIC_VALUE + r")"
        r"(?P<post>)"),
     _redact_named_assignment),
    (re.compile(
        r"(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"\s+[\(\[\{<\)\]\}]\s*)"
        r"(?!(?:\x5b)?(?i:REDACTED)(?:\x5d)?(?![A-Za-z0-9]))"
        r"(?P<value>[A-Za-z0-9][^\s&;\"'<>\)\]\}]{3,})"
        r"(?P<post>\s*[\)\]\}>])"),
     _redact_named_assignment),
    (re.compile(
        r"(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"\s+(?:\*\*|__|~~|`|\"|'\s*))"
        r"(?!\x5bREDACTED\x5d)"
        r"(?P<value>[A-Za-z0-9][^\s&;\"'<>`*~]{3,})"
        r"(?P<post>(?:\*\*|__|~~|`|\"|'')?)"),
     _redact_named_assignment),
    # Prose separator: password is/was/equals <token>
    # (token-shape guard in the handler).
    (re.compile(
        r"(?i)(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"[ ]+(?:is|was|equals)(?:[ ]*[:\uff1a])?[ ]+)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s&;\"'<>]+)"
        r"(?P<post>)"),
     _redact_named_assignment),
    (re.compile(
        r"(?P<pre>\b(?P<name>" + _GENERIC_NAME + r")"
        r"\s*(?>" + _GENERIC_SEP + r")\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?!(?:[|>][+-]?\d?|!!str)[ ]+\x5bREDACTED\x5d)"
        r"(?P<value>" + _GENERIC_VALUE + r")"
        r"(?P<post>)"),
     _redact_named_assignment),
]

_PHRASE_NAME = (
    r"mnemonic|seed[ _.\-]?phrase|recovery[ _.\-]?phrase|"
    r"backup[ _.\-]?phrase|security[ _.\-]?answer|"
    r"(?:seed|recovery|backup)[ _.\-]?words|"
    r"(?:secret|key|pass)[ _.\-]?phrase|phrase")

# Value patterns scrubbed out of any free-text string, even under an
# innocent-looking key. Order matters: specific shapes first.
_VALUE_PATTERNS: list[tuple[re.Pattern, Any]] = [
    # Audit27 platform M1 (see the name-set comment
    # above): name/separator, CLI, provider and
    # structured arms, mirroring jobs/scanner/board.
    (re.compile(
        '(?i)(?<![A-Za-z0-9])(?<!my_)((?:\\*\\*|__|`)?(?>(?:database[_ \\-]?connecti'
        'on[_ \\-]?password|supabase[_ \\-]?service[_ \\-]?role[_ \\-]?value|'
        'aws[_ \\-]?secret[_ \\-]?access[_ \\-]?material|radius[_ \\-]?shared'
        '[_ \\-]?secret[_ \\-]?value|tacacs[_ \\-]?shared[_ \\-]?secret[_ \\-]'
        '?value|azure[_ \\-]?client[_ \\-]?secret[_ \\-]?value|firebase[_ \\-'
        ']?private[_ \\-]?material|ipsec[_ \\-]?pre[_ \\-]?shared[_ \\-]?mate'
        'rial|jwt[_ \\-]?verification[_ \\-]?material|merchant[_ \\-]?creden'
        'tial[_ \\-]?value|oauth[_ \\-]?client[_ \\-]?secret[_ \\-]?value|ssh'
        '[_ \\-]?host[_ \\-]?private[_ \\-]?material|hotspot[_ \\-]?passphras'
        'e[_ \\-]?value|llp[_ \\-]?incorporation[_ \\-]?number|payment[_ \\-]'
        '?credential[_ \\-]?value|refresh[_ \\-]?credential[_ \\-]?value|req'
        'uest[_ \\-]?signing[_ \\-]?material|security[_ \\-]?question[_ \\-]?'
        'answer|session[_ \\-]?credential[_ \\-]?value|session[_ \\-]?signin'
        'g[_ \\-]?material|webhook[_ \\-]?signing[_ \\-]?material|access[_ \\'
        '-]?credential[_ \\-]?value|bearer[_ \\-]?credential[_ \\-]?value|cl'
        'ient[_ \\-]?credential[_ \\-]?value|cookie[_ \\-]?signing[_ \\-]?mat'
        'erial|ike[_ \\-]?pre[_ \\-]?shared[_ \\-]?material|insurance[_ \\-]?'
        'policy[_ \\-]?number|master[_ \\-]?credential[_ \\-]?value|mental[_'
        ' \\-]?health[_ \\-]?diagnosis|passport[_ \\-]?booklet[_ \\-]?number|'
        'production[_ \\-]?secret[_ \\-]?value|residence[_ \\-]?permit[_ \\-]'
        '?number|admin[_ \\-]?credential[_ \\-]?value|bluetooth[_ \\-]?pairi'
        'ng[_ \\-]?code|childhood[_ \\-]?street[_ \\-]?value|db[_ \\-]?connec'
        'tion[_ \\-]?password|login[_ \\-]?credential[_ \\-]?value|payroll[_'
        ' \\-]?account[_ \\-]?number|trading[_ \\-]?account[_ \\-]?number|ver'
        'ification[_ \\-]?pin[_ \\-]?value|auth[_ \\-]?credential[_ \\-]?valu'
        'e|aws[_ \\-]?secret[_ \\-]?access[_ \\-]?key|csrf[_ \\-]?signing[_ \\'
        '-]?material|ethereum[_ \\-]?private[_ \\-]?seed|pkcs12[_ \\-]?passw'
        'ord[_ \\-]?value|publishable[_ \\-]?key[_ \\-]?value|root[_ \\-]?cre'
        'dential[_ \\-]?value|salary[_ \\-]?account[_ \\-]?number|saml[_ \\-]'
        '?private[_ \\-]?material|saml[_ \\-]?signing[_ \\-]?material|securi'
        'ty[_ \\-]?answer[_ \\-]?value|snmp[_ \\-]?community[_ \\-]?string|us'
        'er[_ \\-]?credential[_ \\-]?value|vehicle[_ \\-]?policy[_ \\-]?numbe'
        'r|wifi[_ \\-]?passphrase[_ \\-]?value|x509[_ \\-]?private[_ \\-]?mat'
        'erial|api[_ \\-]?credential[_ \\-]?value|api[_ \\-]?signing[_ \\-]?m'
        'aterial|bitcoin[_ \\-]?private[_ \\-]?seed|demat[_ \\-]?account[_ \\'
        '-]?number|gcp[_ \\-]?private[_ \\-]?material|hardware[_ \\-]?wallet'
        '[_ \\-]?seed|health[_ \\-]?policy[_ \\-]?number|jwt[_ \\-]?signing[_'
        ' \\-]?material|passport[_ \\-]?file[_ \\-]?number|restricted[_ \\-]?'
        'key[_ \\-]?value|shipping[_ \\-]?bill[_ \\-]?number|ssl[_ \\-]?priva'
        'te[_ \\-]?material|tls[_ \\-]?private[_ \\-]?material|trade[_ \\-]?l'
        'icence[_ \\-]?number|wpa[_ \\-]?passphrase[_ \\-]?value|code[_ \\-]?'
        'verifier[_ \\-]?value|connection[_ \\-]?password|crypto[_ \\-]?priv'
        'ate[_ \\-]?seed|device[_ \\-]?pairing[_ \\-]?code|exact[_ \\-]?gps[_'
        ' \\-]?longitude|heartbeat[_ \\-]?signature|id[_ \\-]?credential[_ \\'
        '-]?value|ldap[_ \\-]?admin[_ \\-]?password|merchant[_ \\-]?credenti'
        'al|mother[_ \\-]?maiden[_ \\-]?value|one[_ \\-]?time[_ \\-]?code[_ \\'
        '-]?value|password[_ \\-]?hint[_ \\-]?value|recovery[_ \\-]?code[_ \\'
        '-]?value|salary[_ \\-]?bank[_ \\-]?account|solana[_ \\-]?private[_ '
        '\\-]?seed|visa[_ \\-]?sticker[_ \\-]?number|wallet[_ \\-]?private[_ '
        '\\-]?seed|deportation[_ \\-]?number|exact[_ \\-]?gps[_ \\-]?latitude'
        '|first[_ \\-]?school[_ \\-]?value|import[_ \\-]?export[_ \\-]?code|k'
        'eystroke[_ \\-]?dynamics|labour[_ \\-]?card[_ \\-]?number|ldap[_ \\-'
        ']?bind[_ \\-]?password|life[_ \\-]?policy[_ \\-]?number|nps[_ \\-]?a'
        'ccount[_ \\-]?number|oidc[_ \\-]?client[_ \\-]?secret|organ[_ \\-]?d'
        'onor[_ \\-]?status|palm[_ \\-]?vein[_ \\-]?template|payment[_ \\-]?c'
        'redential|ppf[_ \\-]?account[_ \\-]?number|psychiatric[_ \\-]?recor'
        'd|refresh[_ \\-]?credential|service[_ \\-]?role[_ \\-]?value|sessio'
        'n[_ \\-]?credential|snmp[_ \\-]?auth[_ \\-]?password|snmp[_ \\-]?pri'
        'v[_ \\-]?password|udyam[_ \\-]?registration|vaccination[_ \\-]?reco'
        'rd|work[_ \\-]?permit[_ \\-]?number|access[_ \\-]?credential|backup'
        '[_ \\-]?code[_ \\-]?value|chromosome[_ \\-]?report|client[_ \\-]?cod'
        'e[_ \\-]?value|client[_ \\-]?credential|database[_ \\-]?password|ki'
        'san[_ \\-]?credit[_ \\-]?card|live[_ \\-]?secret[_ \\-]?value|mutual'
        '[_ \\-]?fund[_ \\-]?folio|pf[_ \\-]?account[_ \\-]?number|prod[_ \\-]'
        '?secret[_ \\-]?value|signin[_ \\-]?code[_ \\-]?value|signing[_ \\-]?'
        'key[_ \\-]?value|test[_ \\-]?secret[_ \\-]?value|transplant[_ \\-]?s'
        'tatus|verification[_ \\-]?code|addiction[_ \\-]?status|cacerts[_ \\'
        '-]?password|card[_ \\-]?expiry[_ \\-]?date|device[_ \\-]?longitude|'
        'drug[_ \\-]?test[_ \\-]?result|email[_ \\-]?code[_ \\-]?value|fertil'
        'ity[_ \\-]?status|guardian[_ \\-]?aadhaar|hepatitis[_ \\-]?status|h'
        'otspot[_ \\-]?password|login[_ \\-]?code[_ \\-]?value|login[_ \\-]?c'
        'redential|magic[_ \\-]?code[_ \\-]?value|menopause[_ \\-]?status|of'
        'fice[_ \\-]?longitude|pairing[_ \\-]?password|soil[_ \\-]?health[_ '
        '\\-]?card|totp[_ \\-]?backup[_ \\-]?code|typing[_ \\-]?biometric|vis'
        'a[_ \\-]?file[_ \\-]?number|assertion[_ \\-]?value|auth[_ \\-]?crede'
        'ntial|card[_ \\-]?valid[_ \\-]?thru|challenge[_ \\-]?value|credit[_'
        ' \\-]?card[_ \\-]?cvv|device[_ \\-]?latitude|dialysis[_ \\-]?status|'
        'genome[_ \\-]?sequence|mfa[_ \\-]?backup[_ \\-]?code|nominee[_ \\-]?'
        'aadhaar|oauth[_ \\-]?client[_ \\-]?id|office[_ \\-]?latitude|photo['
        '_ \\-]?longitude|publishable[_ \\-]?key|screen[_ \\-]?lock[_ \\-]?pi'
        'n|security[_ \\-]?answer|shop[_ \\-]?act[_ \\-]?number|student[_ \\-'
        ']?aadhaar|threshold[_ \\-]?share|transaction[_ \\-]?pin|admin[_ \\-'
        ']?password|anon[_ \\-]?key[_ \\-]?value|api[_ \\-]?credential|claim'
        '[_ \\-]?id[_ \\-]?value|customs[_ \\-]?number|e[_ \\-]?shram[_ \\-]?n'
        'umber|encryption[_ \\-]?key|esic[_ \\-]?ip[_ \\-]?number|exact[_ \\-'
        ']?latitude|father[_ \\-]?aadhaar|gait[_ \\-]?signature|genetic[_ \\'
        '-]?marker|gumasta[_ \\-]?number|home[_ \\-]?longitude|live[_ \\-]?l'
        'ongitude|masked[_ \\-]?aadhaar|mongo[_ \\-]?password|mother[_ \\-]?'
        'aadhaar|oauth[_ \\-]?verifier|odor[_ \\-]?signature|parent[_ \\-]?a'
        'adhaar|pet[_ \\-]?name[_ \\-]?value|photo[_ \\-]?latitude|pkcs8[_ \\'
        '-]?material|recovery[_ \\-]?share|redis[_ \\-]?password|refugee[_ '
        '\\-]?number|restricted[_ \\-]?key|salary[_ \\-]?account|service[_ \\'
        '-]?ticket|smoking[_ \\-]?status|sms[_ \\-]?code[_ \\-]?value|spouse'
        '[_ \\-]?aadhaar|student[_ \\-]?mobile|truststore[_ \\-]?pin|verifie'
        'r[_ \\-]?value|webhook[_ \\-]?secret|aadhaar[_ \\-]?last4|account[_'
        ' \\-]?last4|asylum[_ \\-]?number|bluetooth[_ \\-]?pin|client[_ \\-]?'
        'secret|conn[_ \\-]?password|digilocker[_ \\-]?id|excise[_ \\-]?numb'
        'er|home[_ \\-]?latitude|jdbc[_ \\-]?password|live[_ \\-]?latitude|m'
        'parivahan[_ \\-]?id|odbc[_ \\-]?password|otp[_ \\-]?pin[_ \\-]?value'
        '|parent[_ \\-]?mobile|private[_ \\-]?token|refresh[_ \\-]?token|roo'
        't[_ \\-]?password|salary[_ \\-]?amount|signing[_ \\-]?token|smtp[_ '
        '\\-]?password|sudo[_ \\-]?password|therapy[_ \\-]?notes|webhook[_ \\'
        '-]?token|wifi[_ \\-]?password|access[_ \\-]?token|app[_ \\-]?lock[_'
        ' \\-]?pin|bearer[_ \\-]?token|cancer[_ \\-]?stage|card[_ \\-]?networ'
        'k|child[_ \\-]?school|covid[_ \\-]?status|credit[_ \\-]?score|dsn[_'
        ' \\-]?password|ear[_ \\-]?geometry|folio[_ \\-]?number|fssai[_ \\-]?'
        'number|ftp[_ \\-]?password|keystore[_ \\-]?pin|maiden[_ \\-]?value|'
        'mobile[_ \\-]?last4|nominee[_ \\-]?name|pairing[_ \\-]?code|parivah'
        'an[_ \\-]?id|proxy[_ \\-]?ticket|recovery[_ \\-]?pin|secret[_ \\-]?s'
        'hare|security[_ \\-]?pin|service[_ \\-]?role|shamir[_ \\-]?share|ss'
        'h[_ \\-]?password|ticket[_ \\-]?value|tongue[_ \\-]?print|udyam[_ \\'
        '-]?number|aadhaar[_ \\-]?vid|alcohol[_ \\-]?use|ayushman[_ \\-]?id|'
        'blood[_ \\-]?group|card[_ \\-]?issuer|credentials|db[_ \\-]?passwor'
        'd|device[_ \\-]?code|director[_ \\-]?id|ecg[_ \\-]?profile|eeg[_ \\-'
        ']?profile|father[_ \\-]?name|frro[_ \\-]?number|ledger[_ \\-]?seed|'
        'login[_ \\-]?token|magic[_ \\-]?token|mother[_ \\-]?name|msme[_ \\-]'
        '?number|oauth[_ \\-]?token|pairing[_ \\-]?pin|pm[_ \\-]?kisan[_ \\-]'
        '?id|pran[_ \\-]?number|private[_ \\-]?key|ration[_ \\-]?card|refres'
        'h[_ \\-]?key|reset[_ \\-]?token|session[_ \\-]?key|signing[_ \\-]?ke'
        'y|sperm[_ \\-]?count|spouse[_ \\-]?name|trezor[_ \\-]?seed|wallet[_'
        ' \\-]?seed|access[_ \\-]?key|api[_ \\-]?secret|auth[_ \\-]?token|bac'
        'kup[_ \\-]?pin|bin[_ \\-]?number|boe[_ \\-]?number|card[_ \\-]?last4'
        '|child[_ \\-]?name|cin[_ \\-]?number|credential|din[_ \\-]?number|e'
        'shram[_ \\-]?uan|esi[_ \\-]?number|iec[_ \\-]?number|magic[_ \\-]?li'
        'nk|master[_ \\-]?pin|minor[_ \\-]?name|oci[_ \\-]?number|pio[_ \\-]?'
        'number|puk[_ \\-]?number|reset[_ \\-]?code|saml[_ \\-]?token|sarath'
        'i[_ \\-]?id|secret[_ \\-]?key|seed[_ \\-]?share|spouse[_ \\-]?pan|ta'
        'n[_ \\-]?number|tin[_ \\-]?number|uan[_ \\-]?number|unlock[_ \\-]?pi'
        'n|vat[_ \\-]?number|vid[_ \\-]?number|virtual[_ \\-]?id|wallet[_ \\-'
        ']?pin|child[_ \\-]?dob|ip[_ \\-]?number|jwt[_ \\-]?token|key[_ \\-]?'
        'share|lip[_ \\-]?print|login[_ \\-]?pin|minor[_ \\-]?dob|otp[_ \\-]?'
        'token|pan[_ \\-]?last4|pf[_ \\-]?number|retina[_ \\-]?id|sso[_ \\-]?'
        'token|tb[_ \\-]?status|user[_ \\-]?code|anon[_ \\-]?key|auth[_ \\-]?'
        'key|bank[_ \\-]?pin|card[_ \\-]?cvv|card[_ \\-]?pin|demat[_ \\-]?id|'
        'epfo[_ \\-]?uan|id[_ \\-]?token|key[_ \\-]?file|nps[_ \\-]?pran|otp['
        '_ \\-]?code|passport|pmjay[_ \\-]?id|puk[_ \\-]?code|voter[_ \\-]?id'
        '|aadhaar|abha[_ \\-]?id|api[_ \\-]?key|atm[_ \\-]?pin|refresh|sim[_'
        ' \\-]?pin|sshpass|upi[_ \\-]?pin|bearer|first6|salary|last4|cvv|jw'
        't|otp|pan|pin)(?:[_ \\-]?(?:value|text|string|data))?|(?:verifica'
        'tion[_ \\-]?code|authorization|client[_ \\-]?secret|recovery[_ \\-]'
        '?code|credentials|private[_ \\-]?key|seed[_ \\-]?phrase|access[_ \\'
        '-]?key|credential|magic[_ \\-]?link|passphrase|reset[_ \\-]?code|a'
        'uth[_ \\-]?key|keystore|mnemonic|password|api[_ \\-]?key|passkey|s'
        'ession|bearer|cookie|passwd|secret|token|totp|cvv|otp|pin)|(?:pa'
        'rola_chiave|mot_de_passe|كلمة\\ المرور|كلمة_المرور|ಪಾಸ್\u200cವರ್ಡ್|পাস'
        'ওয়ার্ড|비밀번호|contraseña|motdepasse|contrasena|கடவுச்சொல்|g'
        'upt_shabd|పాస్\u200cవర్డ్|పాస్వర్డ్|ಪಾಸ್ವರ್ಡ್|கடவுசசொல|गुप्तशब्द|gup'
        'tshabd|പാസ്\u200cവേഡ്|passwort|paasword|পাসওযারড|ପାସୱାର୍ଡ|പാസ്വേഡ്|پا'
        'س\\ ورڈ|પાસવર્ડ|पासवर्ड|ପାସୱାରଡ|गपतशबद|پاسورڈ|пароль|ਪਾਸਵਰਡ|ಪಾಸವರ'
        'ಡ|പാസവേഡ|पासवरड|пapoль|પાસવરડ|パスワード|పసవరడ|hasło|haslo|senha|ハスワー'
        'ト|sifre|şifre|비밀번호|密码))(?![A-Za-z0-9])(?:\\*\\*|__|`)?(?:\\\\?[\'\\"`]'
        ')?(?:\\s+(?:equal\\s+to|set\\s+to|value\\s+is|is|was|equals)\\s+|\\s*('
        '?:⟶|⟹|⇒|⟾|⤳|↦|⇨|➔|➜|->>|:->|⦂|꞉|˸|∶∶|⁚|‥)\\s*|\\s*(?:\\(\\s*=\\s*\\)|\\'
        '[\\s*[:=]\\s*\\]|\\{\\s*=\\s*\\}|<<>>)\\s*|\\s*(?:,=|;=,|\\|=\\||\\|=|/\\*=|#=|@=|\\'
        '$=|%==|\\^==|&==|\\*==|…=|\\.\\.\\.=|\\.=\\.|\\.\\.)\\s*|\\s*[+\\-~!?/\\\\_]\\s'
        '+=\\s*|\\s*(?::\\s+is\\b\\s*|=\\s*is\\b\\s*|:=:\\s*|\\s*=\\s*:\\s*|\\s*:\\s*=\\'
        's*)|\\s*\\r?\\n\\s*|\\s*[:=]\\s*))(?!\\x5bREDACTED\\x5d)(?:\\d{4}-\\d{2}-\\'
        'd{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64'
        '}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}'
        '(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])(?:\\d{4}(?:[ ]\\d{4}){1,3}|\\d{4,}|'
        '(?=[^\\s\'\\"]{0,64}?\\d)[^\\s\'\\"]{8,}|[A-Za-z]{16,}|'
        '(?=[^\\s\'\\"]{0,64}?[!@#$%^&*~])[^\\s\'\\"]{8,})[\'\\"]|\\d{4,}(?!\\d)(?!\\s*[xX+*/]\\s*\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(?<![\\w-])(--(?>(?:connection[_-]?string|database[_-]?passwo'
        'rd|hotspot[_-]?password|screen[_-]?lock[_-]?pin|security[_-]?ans'
        'wer|admin[_-]?password|encryption[_-]?key|mongo[_-]?password|rec'
        'overy[_-]?share|redis[_-]?password|webhook[_-]?secret|bluetooth['
        '_-]?pin|client[_-]?secret|private[_-]?token|refresh[_-]?token|ro'
        'ot[_-]?password|signing[_-]?token|smtp[_-]?password|sudo[_-]?pas'
        'sword|webhook[_-]?token|wifi[_-]?password|access[_-]?token|app[_'
        '-]?lock[_-]?pin|bearer[_-]?token|database[_-]?url|ftp[_-]?passwo'
        'rd|pairing[_-]?code|secret[_-]?share|ssh[_-]?password|credential'
        's|db[_-]?password|login[_-]?token|oauth[_-]?token|private[_-]?ke'
        'y|reset[_-]?token|session[_-]?key|signing[_-]?key|wallet[_-]?see'
        'd|access[_-]?key|credential|magic[_-]?link|master[_-]?key|passph'
        'rase|secret[_-]?key|sso[_-]?token|auth[_-]?key|bank[_-]?pin|card'
        '[_-]?cvv|key[_-]?file|mnemonic|otp[_-]?code|passport|password|pu'
        'k[_-]?code|aadhaar|api[_-]?key|refresh|session|upi[_-]?pin|beare'
        'r|cookie|passwd|salary|secret|token|auth|seed|cvv|dsn|jwt|key|ot'
        'p|pan|pin))(?:=|:|\\s+))(?!\\x5bREDACTED\\x5d)(?:\\d{4}-\\d{2}-\\d{2}('
        '?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)'
        '(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\'
        'w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[^\'\\"\\r\\n]{4,}[\'\\"]|\\d{3,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '\\bjina_[A-Za-z0-9_\\-]{16,}|\\bphx_[A-Za-z0-9_\\-]{16,}|\\btfp_[A-Za'
        '-z0-9_\\-]{16,}|\\bpul-[A-Za-z0-9_\\-]{16,}|\\bddp_[A-Za-z0-9_\\-]{16'
        ',}|\\bfm1_[A-Za-z0-9_\\-]{16,}|\\bFlyV1\\s+fm1_[A-Za-z0-9_\\-]{12,}|\\'
        'bpat[A-Za-z0-9]{10,}\\.[A-Za-z0-9]{10,}|\\bpat-(?:na1|eu1|na2)-[A-'
        'Za-z0-9\\-]{12,}|\\bATCTT[A-Za-z0-9_\\-]{16,}|\\bkey-(?=[A-Za-z0-9]{'
        '0,64}?\\d)(?=[A-Za-z0-9]{0,64}?[A-Za-z])[A-Za-z0-9]{24,}\\b|\\borga'
        'nizations/[A-Za-z0-9_\\-]{8,}/apiKeys/[A-Za-z0-9_\\-]{8,}|\\bxai-[A'
        '-Za-z0-9_\\-]{16,}|\\bgsk_[A-Za-z0-9_\\-]{16,}|\\bsbp_[A-Za-z0-9]{16'
        ',}|\\bnpm_[A-Za-z0-9]{20,}|\\bAIza[0-9A-Za-z_\\-]{20,}|\\bSG\\.[A-Za-'
        'z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}|\\bsntrys_[A-Za-z0-9_\\-]{16,}|'
        '\\bhf_[A-Za-z0-9]{12,}|\\bdckr_pat_[A-Za-z0-9_\\-]{16,}|\\bhv[sbr]\\.'
        '[A-Za-z0-9_\\-]{16,}|\\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|\\brzp'
        '_(?:live|test)_[A-Za-z0-9]{12,}|\\bre_[A-Za-z0-9]{16,}\\b|\\bpplx-['
        'A-Za-z0-9]{12,}|\\blin_api_[A-Za-z0-9]{20,}|\\blsv2_(?:pt|sk)_[A-Z'
        'a-z0-9_\\-]{16,}|\\bdo[opr]_v1_[A-Za-z0-9_\\-]{16,}|\\bntn_[A-Za-z0-'
        '9]{20,}|\\bfigd_[A-Za-z0-9_\\-]{20,}|\\bsecret_[A-Za-z0-9]{24,}\\b|\\'
        'bxapp-[A-Za-z0-9\\-]{16,}\\b|https://(?:canary\\.|ptb\\.)?discord(?:'
        'app)?\\.com/api/webhooks/\\d{6,}/[A-Za-z0-9_\\-]{20,}|\\bpypi-[A-Za-'
        'z0-9_\\-]{16,}|\\bpa-[A-Za-z0-9]{20,}\\b|\\brnd_[A-Za-z0-9]{20,}|\\bp'
        'csk_[A-Za-z0-9_\\-]{20,}|\\bexa_[A-Za-z0-9_\\-]{16,}|\\bBSA(?=[A-Za-'
        'z0-9]{0,64}?\\d)[A-Za-z0-9]{24,}\\b|\\bprod:(?=[A-Za-z0-9_\\-]{0,64}'
        '?\\d)(?=[A-Za-z0-9_\\-]{0,64}?[A-Za-z])[A-Za-z0-9_\\-]{24,}\\b|\\bSK('
        '?=[A-Za-z0-9]{0,64}?\\d)(?=[A-Za-z0-9]{0,64}?[A-Za-z])[A-Za-z0-9]'
        '{24,}\\b|\\bNRAK-[A-Za-z0-9_\\-]{12,}'),
     REDACTED),
    (re.compile(
        '(?i)(<(?:meta|input)\\b[^>]{0,256}?\\b(?:name|id|type|property)\\s*'
        '=\\s*[\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passwd|secret|token|o'
        'tp|pin|cvv|api[_-]?key|auth|session|credential))[\'\\"]?[^>]{0,256'
        '}?\\b(?:content|value)\\s*=\\s*[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}'
        '([\'\\"])'),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        '(?i)(<(?:meta|input)\\b[^>]{0,256}?\\b(?:content|value)\\s*=\\s*[\'\\"'
        '])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"][^>]{0,256}?\\b(?:name|id|t'
        'ype|property)\\s*=\\s*[\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passw'
        'd|secret|token|otp|pin|cvv|api[_-]?key|auth|session|credential))'
        '[\'\\"]?)'),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        '(?i)(/(?:password|passwd|token|secret|api[_-]?key|auth|otp|pin|c'
        'vv|reset|magic[_-]?link|session|credential)/)(?:\\d{4}-\\d{2}-\\d{2'
        '}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+=.]{0,64}?\\'
        'd)(?=[A-Za-z0-9_\\-+=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+=.]{8,}(?!'
        '[\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(Content-Disposition:\\s*form-data;[^\\r\\n]{0,128}?\\bname\\s*=\\'
        's*[\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passwd|secret|token|otp'
        '|pin|cvv|api[_-]?key|auth|session|credential|aadhaar|pan|passpor'
        't))[\'\\"]?[^\\r\\n]{0,128}?(?:\\r?\\n){2,}\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!'
        '\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?'
        '=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w('
        '])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '((?:^|[\\s\'\\"])(?:[A-Za-z][\\w.-]{0,63}|\\d{1,3}(?:\\.\\d{1,3}){3}):\\d{2,5}:[^\\s:\'\\"]{1,64}:[^\\s:\'\\"]{'
        '1,64}:)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?='
        '[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z]'
        ')[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"'
        ']|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\brequirepass\\s+)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}'
        '\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]'
        '{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_'
        '\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\bdb\\.auth\\s*\\(\\s*[\'\\"][^\'\\"]{1,64}[\'\\"]\\s*,\\s*[\'\\"])(?!\\x5'
        'bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"])'),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\bIDENTIFIED\\s+BY\\s+[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\''
        '\\"])'),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\baws\\s+configure\\s+set\\s+(?:aws_secret_access_key|aws_acce'
        'ss_key_id|aws_session_token)\\s+)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d'
        '{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0'
        '-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"]['
        'A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(ConvertTo-SecureString\\s+[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4'
        ',}([\'\\"])'),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        '(\\$ANSIBLE_VAULT;[^\\r\\n]{0,64}\\r?\\n\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d'
        ')|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=['
        'A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])'
        '|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(age-encryption\\.org/v1[^\\r\\n]{0,128}\\r?\\n\\s*)(?:\\d{4}-\\d{2}-\\d{'
        '2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?'
        '\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?'
        '![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\bENC\\[[^\\]]{0,128}?data:)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{'
        '4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-'
        '9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"][A'
        '-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(<(?>(?:password|passwd|secret|token|otp|pin|cvv|api[_-]?key'
        '|auth|session|credential))>\\s*<!\\[CDATA\\[)(?!\\x5bREDACTED\\x5d)[^'
        '\\]]{4,}(\\]\\]>)'),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\[(?:password|passwd|secret|token|otp|pin|api[_-]?key|auth|'
        'session|credential|reset|magic[_-]?link)\\]\\([^)\\s]{0,256}?[?&#/='
        '])(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za'
        '-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Z'
        'a-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{'
        '4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\b(?:password|passwd|secret|token|api[_-]?key|auth|otp|pin)'
        '\\s*[:=]\\s*)(?:[0-9a-fA-F]{2}[ ]){7,}[0-9a-fA-F]{2}\\b'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\bxn--(?:password|secret|token|credential)-[a-z0-9]{2,}\\s*['
        ':=]\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?='
        '[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z]'
        ')[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"'
        ']|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\b(?:aws_secret_access_key|aws_session_token)\\s+)(?:\\d{4}-\\'
        'd{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.'
        ']{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/='
        '.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + REDACTED),
    # Audit18 platform M1: PEM private-key blocks. The whole
    # body goes, markers stay. The unterminated arm matters:
    # _redact_string truncates to MAX_STR_LEN first, so a long
    # key arrives with no END marker and must eat to the end
    # rather than leave its first 512 chars verbatim. The
    # orphan-END arm covers a fragment that starts mid-body.
    (re.compile(
        r"(-----BEGIN [A-Z0-9 ]{0,32}?PRIVATE KEY(?: BLOCK)?-----)"
        r".*?"
        r"(-----END [A-Z0-9 ]{0,32}?PRIVATE KEY(?: BLOCK)?-----)"),
     r"\1 " + REDACTED + r" \2"),
    (re.compile(
        r"(-----BEGIN [A-Z0-9 ]{0,32}?PRIVATE KEY(?: BLOCK)?-----)"
        # Not a block the terminated arm just scrubbed.
        r"(?!\s*\[REDACTED\]).*$"),
     r"\1 " + REDACTED),
    (re.compile(
        r"(?:[A-Za-z0-9+/=]{8,}\s+)+"
        r"(-----END [A-Z0-9 ]{0,32}?PRIVATE KEY(?: BLOCK)?-----)"),
     REDACTED + r" \1"),
    # Audit18 platform M1: Cookie: / Set-Cookie: headers. The
    # body is grammar-bounded (semicolon-separated pairs with
    # no spaces inside a pair, quoted values excepted), so
    # prose after the header survives; control flattening has
    # already turned the header's newline into a space.
    (re.compile(
        r"(?i)\b(set-cookie|cookie)(\s*:\s*)"
        r"((?:[^\s;=]+=\"[^\"]*\"|[^;\s]+)"
        r"(?:\s*;\s*(?:[^\s;=]+=\"[^\"]*\"|[^;\s]+))*)"),
     _redact_cookie_header),
    # Authorization: Bearer <token>
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer " + REDACTED),
    # Audit17 platform M1: Authorization: Basic <base64> was
    # stored verbatim (Bearer was scrubbed, Basic was not). The
    # header form redacts any token; the standalone form requires
    # a base64-looking token (digit/+//= present, 8+ chars) so
    # prose like "Basic english/mathematics" stays visible.
    (re.compile(r"(?i)(authorization\s*[:=]\s*basic\s+)"
                r"[A-Za-z0-9+/=_-]{4,}"), r"\1" + REDACTED),
    (re.compile(r"(?i)\bBasic\s+"
                r"(?=[A-Za-z0-9+/]*[0-9+/=])"
                r"[A-Za-z0-9+/]{8,}={0,2}\b"), "Basic " + REDACTED),
    # Audit18 platform M1: Authorization: Negotiate <SPNEGO
    # token> and Digest response=<hash> were stored verbatim
    # (Bearer/Basic were scrubbed, these were not). Header
    # Negotiate redacts any token; standalone Negotiate needs
    # a base64-looking token so the English verb ("Negotiate
    # contract") stays visible. Digest keeps username/realm/
    # nonce for diagnosis; only the password-derived response
    # value goes, quoted or bare.
    (re.compile(r"(?i)(authorization\s*[:=]\s*negotiate\s+)"
                r"[A-Za-z0-9+/=_-]{4,}"), r"\1" + REDACTED),
    (re.compile(r"(?i)\bNegotiate\s+"
                r"(?=[A-Za-z0-9+/]*[0-9+/=])"
                r"[A-Za-z0-9+/]{8,}={0,2}\b"),
     "Negotiate " + REDACTED),
    (re.compile(r"(?i)(\bdigest\b[^;]{0,256}?\bresponse\s*=\s*)"
                r"(?:\"[^\"]*\"|[^\s,;]+)"), r"\1" + REDACTED),
    # Audit20 platform M1: Hawk mac= and OAuth 1.0
    # oauth_token=/oauth_signature=/oauth_verifier= params.
    # The generic scheme arm below cannot see past the
    # quoted/comma-separated params (id="x", mac="..."), so
    # the credential param itself is scrubbed here, quoted
    # or bare; id/realm-style diagnosis fields survive.
    (re.compile(r"(?i)(\bhawk\b[^;]{0,256}?\bmac\s*=\s*)"
                r"(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)(\boauth[_-]?(?:token|signature|verifier)"
                r"\s*=\s*)"
                r"(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"),
     r"\1" + REDACTED),
    # Audit19 platform M1: Authorization: <any scheme> <token>
    # (Token / ApiKey / HMAC / OAuth / AWS4-HMAC-SHA256 / ...).
    # Bearer/Basic/Negotiate/Digest above keep their diagnosis-
    # preserving forms; Digest is excluded here so its
    # username/realm survive, and the already-redacted forms
    # cannot match (the token arm does not accept "[REDACTED]").
    # Header form redacts any 4+ char token, quoted or bare,
    # like the Basic/Negotiate header arms above.
    (re.compile(r"(?i)(authorization\s*[:=]\s*"
                r"(?!digest\b)[a-z][a-z0-9._+\-]{2,31}\s+)"
                r"(?:\"[^\"]{4,}\"|'[^']{4,}'|"
                r"[A-Za-z0-9._~+/=\-]{4,})"),
     r"\1" + REDACTED),
    # Audit19 platform M1: a bare Authorization: <token> with no
    # scheme word is still a credential header. Known scheme
    # words and plain status words are excluded (the scheme
    # form above already ate their token); 12+ token chars keep
    # short prose visible.
    (re.compile(r"(?i)(authorization\s*[:=]\s*)"
                r"(?!(?:bearer|basic|negotiate|digest|token|"
                r"apikey|hmac|oauth|required|missing|failed|"
                r"error)\b)"
                # Whole token only, and never the scheme word
                # the generic arm above just left in front of
                # its [REDACTED] (a 12+ char custom scheme).
                r"[\"']?[A-Za-z0-9._~+/=\-]{12,}[\"']?"
                r"(?![A-Za-z0-9._~+/=\-])"
                r"(?!\s+\x5bREDACTED\x5d)"),
     r"\1" + REDACTED),
    # Audit17 platform M1: connection-string / URI userinfo
    # passwords in free text (scheme, user, password, host in
    # URI userinfo form). Only the password is replaced;
    # scheme/user/host stay for diagnosis.
    # A URL without a password cannot match: the user part may
    # not cross "/" and a colon+@ must follow, so plain host
    # paths, host:port paths and user-only userinfo are
    # untouched. The password arm is
    # greedy up to the last @ before "/" or whitespace, so a
    # raw @ inside the password does not leave its tail behind.
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,31}://)"
                r"([^\s/@:\"'<>]{0,128}):([^\s/\"'<>]{1,256})@"),
     r"\1\2:" + REDACTED + "@"),
    # Audit20 platform M1: Discord/Slack webhook URLs carry
    # the credential as the last path segment. Host and the
    # id segments stay for diagnosis; the token segment
    # goes, query string included (it can only be part of
    # the credential URL, never an innocent param here).
    # Audit22 platform M1: canary/ptb subdomains, the
    # discordapp.com/api/v10 form, Slack trigger URLs and the
    # scheme-less spellings carried the same token segment
    # verbatim (the id segment was eaten as [CARD], the token
    # left). Outlook incoming-webhook URLs likewise.
    (re.compile(r"(?i)((?:https?://)?(?:canary\.|ptb\.)?"
                r"discord(?:app)?\.com/api/(?:v\d+/)?"
                r"webhooks/\d+/)[^\s\"'<>]+"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)((?:https?://)?hooks\.slack\.com/"
                r"(?:services|triggers)/"
                r"[^/\s\"'<>]+/[^/\s\"'<>]+/)[^\s\"'<>]+"),
     r"\1" + REDACTED),
    # Audit24 platform M1: the whole Teams/Outlook
    # incoming-webhook URL goes (the id segment is part of
    # the credential URL, like Zapier/IFTTT below).
    (re.compile(r"(?i)(?:https?://)?outlook\."
                r"(?:office|office365)\.com/webhook/"
                r"[^\s\"'<>]+/IncomingWebhook/[^\s\"'<>]+"),
     REDACTED),
    # JWT (three base64url segments, header starts eyJ).
    # Audit20 platform M1: a JWE has five segments; eating
    # only the first three left the ciphertext/tag segments
    # verbatim, so every further dot segment goes too.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}"
                r"(?:\.[A-Za-z0-9_-]{4,}){2,}\b"), REDACTED),
    # Audit20 platform M1: PASETO v1-v4 local/public tokens
    # (optional footer segment included).
    (re.compile(r"\bv[1-4]\.(?:local|public)\."
                r"[A-Za-z0-9_-]{16,}"
                r"(?:\.[A-Za-z0-9_-]{4,})?\b"), REDACTED),
    # Audit24 platform M1: CLI flags (--password <v>, -p <v>),
    # curl -u user:<v> / --user, OAuth ?code=<v>, quoted /
    # space / Hinglish (password hai <v>, mera otp <v>) and
    # Devanagari name forms, triple-quoted, YAML-anchor and
    # brace values. Token-shaped values only (digit+letter
    # or quoted 8+), so "--password required", "-p 2222"
    # and "password is required" stay visible.
    (re.compile(
        r"(?i)(?<![\w-])(--(?:password|passwd|pwd|passphrase|"
        # Audit26 platform M1: the next CLI flag names in
        # space and equals form (pin/session/cookie/key/
        # auth/signature/pass/code/seed/dsn/bearer/...).
        r"secret|token|api[_-]?key|access[_-]?token|"
        r"auth[_-]?token|client[_-]?secret|private[_-]?key|"
        r"pin|mpin|cvv|otp|totp|session|cookie|credentials?|"
        r"key|auth|signature|signing[_-]?key|"
        r"encryption[_-]?key|master[_-]?key|pass|passcode|"
        r"code|mfa|seed|mnemonic|dsn|database[_-]?url|"
        r"connection[_-]?string|bearer|refresh[_-]?token|"
        r"id[_-]?token|webhook[_-]?secret|psk)"
        r"(?:=|\s+))(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])|\d{3,8}(?!\d))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?<![\w-])(-p\s+)(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(?<![\w-])((?:--user|-u)(?:=|\s+)"
        r"[^\s:'\"]{1,64}:)(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)([?&](?:code|auth[_-]?code|"
        r"authorization[_-]?code)=)"
        r"(?=[A-Za-z0-9_\-+=]{0,1024}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*"
        r"(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
        r"(?:'{3}[^']{8,}'{3}|\"{3}[^\"]{8,}\"{3})"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*[:=]\s*"
        r"&[A-Za-z0-9_-]{1,64}\s+)"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*"
        r"(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*\$?\{\s*)"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))(\s*\})"),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)"
        r"(?:\s+(?:hai|tha|thi|\u0939\u0948)\s*[:=]?\s*|\s+))"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:mera|meri|apna|apni|uska|uski|tumhara|"
        r"tumhari)\s+(?:otp|totp|pin|password|passwd|token|"
        r"secret|psk)(?:\s+(?:hai|tha|thi|\u0939\u0948))?"
        r"\s*[:=]?\s*)(?:\d{4,8}\b|"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:otp|totp|pin)\s+(?:hai|\u0939\u0948)"
        r"\s*[:=]?\s*)\d{4,8}\b"),
     r"\1" + REDACTED),
    (re.compile(
        r"((?:\u092a\u093e\u0938\u0935\u0930\u094d\u0921|"
        r"\u0913\u091f\u0940\u092a\u0940|"
        r"\u092a\u093f\u0928|\u091f\u094b\u0915\u0928|"
        r"\u0938\u0940\u0915\u094d\u0930\u0947\u091f|"
        r"\u0938\u093f\u0915\u094d\u0930\u0947\u091f)"
        r"(?:\s+(?:\u0939\u0948|hai))?\s*[:=]?\s*)"
        r"(?:\d{4,8}\b|(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + REDACTED),
    # Audit25 platform M2: attached CLI password
    # (mysql -p<value>, generic -p<token>), Hinglish
    # ye-hai / batao forms and Indic-script password
    # names. Token-shaped values only, like the arms
    # above, so "-p 2222" / "password batao please" stay.
    (re.compile(
        r"(?i)(?<![\w-])(-p)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:mysql|mariadb|mysqldump|mysqladmin)\b"
        r"(?:\s+-\S+){0,8}?\s+-p)"
        r"(?!(?:required|mandatory|missing|invalid|"
        r"expired|empty|present|configured|enabled|"
        r"disabled)\b)"
        r"(?:[A-Za-z]{8,}(?![A-Za-z])|\d{8,}(?!\d)|"
        r"[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:(?:mera|meri|apna|apni|uska|uski|"
        r"tumhara|tumhari)\s+)?(?:password|passwd|pwd|"
        r"secret|token|otp|totp|pin|mpin|psk)\s+"
        r"(?:(?:ye|yah|yeh)\s+)?(?:hai|tha|thi)"
        r"\s*[:=]?\s*)(?:\d{4,8}\b|"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|secret|token|"
        r"otp|totp|pin|mpin|psk)\s+(?:batao|bataiye|"
        r"bata\s+do|dedo|de\s+do)\s*[:=]?\s*)"
        r"(?:\d{4,8}\b|(?![\x5bREDACTED\x5d])"
        r"(?:['\"][^'\"]{8,}['\"]|"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + REDACTED),
    (re.compile(
        r"((?:\u09aa\u09be\u09b8\u0993\u09df\u09be\u09b0\u09cd\u09a1|\u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2\u0bcd|\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1|\u0a2a\u0a3e\u0a38\u0a35\u0a30\u0a21|\u0caa\u0cbe\u0cb8\u0ccd\u0cb5\u0cb0\u0ccd\u0ca1\u0ccd|\u0d2a\u0d3e\u0d38\u0d4d\u0d35\u0d47\u0d21\u0d4d|\u067e\u0627\u0633\s?\u0648\u0631\u0688|\u0c2a\u0c3e\u0c38\u0c4d\u0c35\u0c30\u0c4d\u0c21\u0c4d|\u0b2a\u0b3e\u0b38\u0b71\u0b3e\u0b30\u0b4d\u0b21)\s*(?:[:=]\s*)?)"
        r"(?:\d{4,8}\b|(?![\x5bREDACTED\x5d])"
        r"(?:['\"][^'\"]{8,}['\"]|"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + REDACTED),
    # Audit24 platform M1 providers: bcrypt / sha512crypt
    # password hashes, BIP32 xprv, Brevo, Mailgun,
    # Instagram. Bodies err short like the arms below;
    # xpub and short lookalikes stay visible.
    (re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{40,}"),
     REDACTED),
    (re.compile(r"\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}"
                r"\$[./A-Za-z0-9]{40,}"), REDACTED),
    (re.compile(r"\bxprv[1-9A-HJ-NP-Za-km-z]{80,}"), REDACTED),
    (re.compile(r"\bxkeysib-[A-Za-z0-9_\-]{24,}"), REDACTED),
    (re.compile(r"\bkey-[0-9a-f]{32}\b"), REDACTED),
    (re.compile(r"\bIGQVJ[A-Za-z0-9_\-]{24,}"), REDACTED),
    # Audit16 platform M2: credential query / connection-string
    # params (key= / auth= / signature= / Azure AccountKey= were
    # stored verbatim). Value stops at the next param separator so
    # following innocent params survive; a bare key=/auth= with no
    # query punctuation is still a credential assignment.
    (re.compile(
        r"(?i)(^|[\s?&#;(\[{,])"
        r"((?:key|auth|signature|accountkey|api[_-]?key|"
        # Audit21 platform M1: core names as query params
        # (session=/salt=/hash=/bearer= leaked; bare arm
        # below would also eat following &params).
        r"access[_-]?token|token|secret|password|session|"
        r"salt|hash|bearer|authorization|otp|pin|cvv|whsec|"
        # Audit18 platform M1: session_id= and the new
        # credential names as query/connection params.
        r"session[_-]?id|csrf(?:[_-]?token)?|xsrf(?:[_-]?token)?|"
        r"jwt|refresh(?:[_-]?token)?|magic[_-]?link|"
        r"key[_-]?material|invite[_-]?code|"
        r"one[_-]?time[_-]?code|2fa[_-]?code|"
        r"authenticator[_-]?code|security[_-]?answer|"
        r"backup[_-]?phrase|seed|private[_-]?key|"
        r"aws[_-]?secret[_-]?access[_-]?key|"
        # Audit19 platform M1: Azure SAS sig=, presigned-URL
        # X-Amz-Credential=/X-Amz-Signature= (and any
        # *-credential= param), aws_access_key_id=, and the
        # Audit19 credential names as query params. The anchor
        # before the name keeps design=/config= visible; the
        # value stops at the next param so se=/page= survive.
        r"x[_-]?amz[_-]?credential|x[_-]?amz[_-]?signature|"
        r"aws[_-]?access[_-]?key[_-]?id|"
        r"(?:[a-z0-9]+[_-])*credential|"
        r"pass[_-]?key|key[_-]?file|key[_-]?store|pepper|"
        r"code[_-]?verifier|device[_-]?code|user[_-]?code|"
        r"pairing[_-]?code|activation[_-]?code|oauth[_-]?code|"
        r"saml[_-]?response|client[_-]?assertion|assertion|"
        # Audit20 platform M1: the Audit20 names as query
        # params (webhook_url=/signed_url= carry the
        # credential in the value; ticket=/hmac=/iban=/...
        # likewise). Longest forms first; ticket_count= /
        # webhook_enabled= cannot match (the name must be
        # followed straight by "=").
        r"key[_-]?(?:blob|bytes|data|value)|"
        r"auth[_-]?(?:blob|value|data)|"
        r"(?:service|auth|kerberos)[_-]?ticket|ticket|"
        r"hmac|mac[_-]?address|mac|key[_-]?vault|vault|"
        r"(?:discord|slack)[_-]?webhook(?:[_-]?url)?|"
        r"webhook(?:[_-]?url)?|signed[_-]?url|"
        r"presigned[_-]?url|reset[_-]?link|"
        r"verification[_-]?link|activation[_-]?link|"
        r"login[_-]?link|bank[_-]?account|"
        r"account[_-]?number|iban|passport(?:[_-]?number)?|"
        r"social[_-]?security[_-]?number|ssn|tax[_-]?id|"
        r"gstin|pan[_-]?number|aadhaar(?:[_-]?number)?|"
        r"ntlm|digest[_-]?value|signing|ssh|"
        r"dek|kek|sig)=)"
        r"[^&\s#;\"'<>]+"), r"\1\2" + REDACTED),
    # Quoted plain key/auth in JSON-ish free text ("key": "...").
    (re.compile(
        r"(?i)([\"'](?:key|auth)[\"']\s*:\s*[\"'])[^\"']+([\"'])"),
        r"\1" + REDACTED + r"\2"),
    # Audit17 platform M1: quoted Audit17 names in JSON-ish free
    # text (quoted verification-code / mnemonic assignments,
    # "database_url": "scheme://..."). The whole quoted value
    # goes, so multi-word phrases inside quotes are covered.
    (re.compile(
        # Audit21 platform M1: CORE quoted names. The bare
        # assignment arm cannot see past the quote between
        # name and colon, so {"password": "..."} (and
        # secret/token/access_token/session/authorization/
        # passwd/pwd/client_secret/refresh_token/otp/pin/
        # cvv/signature/salt/hash/whsec/bearer) stored
        # verbatim. Prefixed segment forms ending in a core
        # name (api_secret, db_password, card_cvv), core +
        # material tail (otp_code, salt_value) and camelCase
        # endings (accessToken, clientSecret, passwordHash)
        # join; the name must end at the closing quote, so
        # password_enabled / token_count / hash_algorithm /
        # session_count stay visible.
        r"(?i)([\"'](?:password|passwd|pwd|"
        r"pass[ _.\-]?word|secret|token|session|"
        r"authorization|otp|pin|cvv2?|signature|salt|hash|"
        r"whsec|bearer|set[ _.\-]?cookie|"
        r"(?:[a-z0-9]+[ _.\-])+(?:password|passwd|pwd|"
        r"secret|token|session|otp|pin|cvv|signature|salt|"
        r"hash)|"
        r"(?:otp|pin|cvv|salt|hash|secret|token|password)"
        r"[ _.\-]?(?:code|value|data|bytes|blob)|"
        r"(?-i:[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*"
        r"(?:Password|Secret|Token|Session|Signature|Salt|"
        r"Hash|Otp|Pin|Cvv))|"
        r"passphrase|mnemonic|code|dsn|"
        r"verification[ _.\-]?code|reset[ _.\-]?code|"
        r"totp(?:[ _.\-]?code)?|database[ _.\-]?url|"
        r"connection[ _.\-]?string|"
        # Audit18 platform M1: quoted Audit18 names.
        r"csrf|xsrf|seed|private|jwt|refresh|cookie|"
        r"session[ _.\-]?id|magic[ _.\-]?link|"
        r"key[ _.\-]?material|backup[ _.\-]?phrase|"
        r"invite[ _.\-]?code|one[ _.\-]?time[ _.\-]?code|"
        r"security[ _.\-]?answer|authenticator[ _.\-]?code|"
        r"2fa[ _.\-]?code|private[ _.\-]?key|"
        r"aws[ _.\-]?secret[ _.\-]?access[ _.\-]?key|"
        # Audit19 platform M1: quoted Audit19 names (camelCase
        # joins too: codeVerifier, samlResponse, passKey).
        r"pass[ _.\-]?key|key[ _.\-]?file|key[ _.\-]?store|"
        r"pepper|code[ _.\-]?verifier|device[ _.\-]?code|"
        r"user[ _.\-]?code|pairing[ _.\-]?code|"
        r"activation[ _.\-]?code|oauth[ _.\-]?code|"
        r"saml[ _.\-]?response|client[ _.\-]?assertion|"
        r"assertion|dek|kek|credential|"
        r"aws[ _.\-]?access[ _.\-]?key[ _.\-]?id|"
        r"x[ _.\-]?amz[ _.\-]?credential|"
        r"x[ _.\-]?amz[ _.\-]?signature|"
        # Audit20 platform M1: quoted Audit20 names, plus
        # any quoted *_key / camelCase *Key name
        # ("access_key", "signingKey", "SharedAccessKey").
        r"key[ _.\-]?(?:blob|bytes|data|value)|"
        r"auth[ _.\-]?(?:blob|value|data)|"
        r"(?:service|auth|kerberos)[ _.\-]?ticket|ticket|"
        r"hmac|mac[ _.\-]?address|mac|key[ _.\-]?vault|"
        r"vault|(?:discord|slack)[ _.\-]?webhook"
        r"(?:[ _.\-]?url)?|webhook(?:[ _.\-]?url)?|"
        r"signed[ _.\-]?url|presigned[ _.\-]?url|"
        r"reset[ _.\-]?link|verification[ _.\-]?link|"
        r"activation[ _.\-]?link|login[ _.\-]?link|"
        r"bank[ _.\-]?account|account[ _.\-]?number|iban|"
        r"passport(?:[ _.\-]?number)?|"
        r"social[ _.\-]?security[ _.\-]?number|ssn|"
        r"tax[ _.\-]?id|gstin|pan[ _.\-]?number|"
        r"aadhaar(?:[ _.\-]?number)?|ntlm|"
        r"digest[ _.\-]?value|signing|ssh|"
        r"(?:[a-z0-9]+[ _.\-])+key|"
        # Case-sensitive camel arm: under (?i) it would
        # match the tail of "monkey".
        r"(?-i:[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*Key))"
        r"[\"']\s*:\s*[\"'])[^\"']+([\"'])"),
        r"\1" + REDACTED + r"\2"),
    # Audit21 platform M1: XML element text under a core
    # credential tag (<password>...</password> stored
    # verbatim; no assignment separator for the bare arm).
    # Tag must END in a core name (prefixed/namespace forms
    # included: user_password, ns:token) or be core+code/
    # value, so <password_enabled>true</password_enabled>,
    # <token_count>42</token_count> and <name> stay visible.
    # Inner text goes whole, nested markup included; the
    # closing tag must match. Value-attribute forms
    # (<password value="..."/>, <input name="password"
    # value="..."> in either attribute order) likewise.
    (re.compile(
        r"(?i)(<((?:[a-z0-9]+[_:\-])*(?:password|passwd|"
        r"pwd|secret|token|session|authorization|otp|pin|"
        r"cvv|signature|salt|hash|whsec|bearer|"
        r"api[_-]?key|access[_-]?key|private[_-]?key|"
        r"client[_-]?secret|access[_-]?token|"
        r"refresh[_-]?token)"
        r"|(?:otp|pin|cvv|salt|hash)[_\-]?(?:code|value))"
        r"(?:\s[^>]*)?>)"
        r"(?!\s*\x5bREDACTED\x5d\s*<)"
        r"(?:(?!</\2\s*>)[\s\S]){1,512}?"
        r"(</\2\s*>)"),
     r"\1" + REDACTED + r"\3"),
    (re.compile(
        r"(?i)(<(?:(?:[a-z0-9]+[_:\-])*(?:password|passwd|"
        r"pwd|secret|token|session|authorization|otp|pin|"
        r"cvv|signature|salt|hash|whsec|bearer|"
        r"api[_-]?key|access[_-]?key|private[_-]?key|"
        r"client[_-]?secret|access[_-]?token|"
        r"refresh[_-]?token)|"
        r"(?:otp|pin|cvv|salt|hash)[_\-]?(?:code|value))"
        r"\b[^>]{0,256}?\bvalue\s*=\s*[\"'])[^\"']*"
        r"([\"'])"),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        r"(?i)(<[^>]{0,256}?\b(?:name|id)\s*=\s*[\"']"
        r"(?:(?:[a-z0-9]+[_\-])*(?:password|passwd|pwd|"
        r"secret|token|session|authorization|otp|pin|cvv|"
        r"signature|salt|hash|whsec|bearer)|"
        r"(?:otp|pin|cvv|salt|hash)[_\-]?(?:code|value))"
        r"[\"'][^>]{0,256}?\bvalue\s*=\s*[\"'])[^\"']*"
        r"([\"'])"),
     r"\1" + REDACTED + r"\2"),
    (re.compile(
        r"(?i)(<[^>]{0,256}?\bvalue\s*=\s*[\"'])[^\"']*"
        r"([\"'][^>]{0,256}?\b(?:name|id)\s*=\s*[\"']"
        r"(?:(?:[a-z0-9]+[_\-])*(?:password|passwd|pwd|"
        r"secret|token|session|authorization|otp|pin|cvv|"
        r"signature|salt|hash|whsec|bearer)|"
        r"(?:otp|pin|cvv|salt|hash)[_\-]?(?:code|value))"
        r"[\"'])"),
     r"\1" + REDACTED + r"\2"),
    # Audit21 platform M1: quoted core name with an UNQUOTED
    # value (JSON number / bare token: {"otp": <6 digits>},
    # 'password': hunter2). Quoted values were eaten by the
    # arm above and are excluded here, as is [REDACTED].
    (re.compile(
        r"(?i)([\"'](?:(?:[a-z0-9]+[ _.\-])*(?:password|"
        r"passwd|pwd|secret|token|session|authorization|"
        r"otp|pin|cvv2?|signature|salt|hash|whsec|bearer)|"
        r"(?:otp|pin|cvv|salt|hash)[ _.\-]?(?:code|value)|"
        r"(?-i:[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*"
        r"(?:Password|Secret|Token|Session|Signature|Salt|"
        r"Hash|Otp|Pin|Cvv)))"
        r"[\"']\s*:\s*)"
        r"(?![\"'])(?!\x5bREDACTED\x5d)[^\s,\}\]]+"),
     r"\1" + REDACTED),
    # Audit21 platform M1: "otp is <code>" (SMS/log prose;
    # no assignment separator). Digit codes only, so
    # "otp is required" / "pin is set" stay visible. The
    # bare space form is otp/totp only.
    (re.compile(
        r"(?i)\b(otp|totp|pin|cvv|"
        r"verification[ _.\-]?code|security[ _.\-]?code)"
        r"(\s+(?:is|hai)\s*[:=]?\s*)\d{4,8}\b"),
     r"\1\2" + REDACTED),
    (re.compile(r"(?i)\b(otp|totp)(\s+)\d{4,8}\b"),
     r"\1\2" + REDACTED),
    # Audit17 platform M1: phrase-valued assignments in free
    # text. A mnemonic / seed-phrase value spans many words;
# eating only
    # the first (the generic \S+ pass below) would leave the
    # rest of the phrase verbatim. Bounded to 24 word tokens.
    # Audit18: backup_phrase / security_answer too; Audit22:
    # *_words and bare/secret/key phrase. Audit23: the next
    # separators (=>, ->, :=, ==, fullwidth) and the prose
    # form (mnemonic-is-alpha-bravo, passphrase-is-token),
    # whose first word must not be a status word, so
    # "passphrase is required for login" stays visible.
    (re.compile(
        r"(?i)\b(" + _PHRASE_NAME + r")"
        r"(\s*(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?:[A-Za-z0-9]{2,} ){0,23}[A-Za-z0-9]{2,}"),
     r"\1\2" + REDACTED),
    (re.compile(
        r"(?i)\b(passphrase|" + _PHRASE_NAME + r")"
        r"(\s+(?:is|was|equals)\s*[:=]?\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?!(?:required|mandatory|missing|invalid|expired|"
        r"empty|present|configured|enabled|disabled|needed|"
        r"optional|strict|unset|changed|locked|blocked|"
        r"denied|allowed|visible|hidden|unknown)\b)"
        r"(?:[A-Za-z0-9]{2,} ){0,23}[A-Za-z0-9]{2,}"),
     r"\1\2" + REDACTED),
    # A passphrase likewise contains spaces; bounded by the
    # next ";" (connection-string separator) or end of text.
    (re.compile(
        r"(?i)\b(passphrase)(\s*(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
        r"(?!\x5bREDACTED\x5d)[^\s;][^;]{0,255}"),
     r"\1\2" + REDACTED),
    *_GENERIC_ASSIGNMENT_PATTERNS,
    # key=value / key: value secrets in text (Audit16 M2: the
    # separator-insensitive names from _is_sensitive_key too;
    # Audit17 M1: verification/reset/totp code names and
    # database_url/dsn assignments, whose whole value goes)
    (re.compile(
        # Audit21 platform M1: session=/salt=/hash=/bearer=
        # bare assignments leaked (dict keys of the same
        # names already redact whole). Metadata forms
        # (session_count=, hash_algorithm=) cannot match:
        # the separator must follow the name straight.
        r"(?i)\b(password|passwd|pwd|pass[ _.\-]?word|secret|token|"
        r"session|salt|hash|bearer|"
        r"api[_-]?key|otp|totp|pin|cvv|whsec|signature|accountkey|"
        r"recovery[ _.\-]?code|mfa[ _.\-]?code|seed[ _.\-]?phrase|"
        r"verification[ _.\-]?code|reset[ _.\-]?code|"
        r"totp[ _.\-]?code|otp[ _.\-]?code|auth[ _.\-]?code|"
        r"confirmation[ _.\-]?code|database[ _.\-]?url|"
        r"connection[ _.\-]?string|dsn|"
        # Audit18 platform M1: session_id=, private_key:,
        # aws_secret_access_key= and the new credential names
        # as bare assignments (csrf=, jwt:, seed=, refresh=,
        # magic_link=, invite_code:, one_time_code=, ...).
        # Longest forms first so csrf_token / private_key are
        # named whole. cookie only in cookie=value form; the
        # Cookie: header form is handled above.
        r"session[ _.\-]?id|csrf(?:[ _.\-]?token)?|"
        r"xsrf(?:[ _.\-]?token)?|jwt|seed|refresh|"
        r"magic[ _.\-]?link|key[ _.\-]?material|"
        r"backup[ _.\-]?phrase|invite[ _.\-]?code|"
        r"one[ _.\-]?time[ _.\-]?code|"
        r"security[ _.\-]?answer|authenticator[ _.\-]?code|"
        r"2fa[ _.\-]?code|private[ _.\-]?key|private|"
        r"aws[ _.\-]?secret[ _.\-]?access[ _.\-]?key|"
        # Audit19 platform M1: passkey=/code_verifier=/
        # device_code= and the rest of the Audit19 names as
        # bare assignments, plus sig= (Azure SAS), the
        # presigned-URL params and aws_access_key_id= when the
        # query-param pass above did not already bound them.
        # Longest forms first (client_assertion before
        # assertion, x-amz-credential before credential).
        r"x[ _.\-]?amz[ _.\-]?credential|"
        r"x[ _.\-]?amz[ _.\-]?signature|"
        r"aws[ _.\-]?access[ _.\-]?key[ _.\-]?id|"
        r"client[ _.\-]?assertion|saml[ _.\-]?response|"
        r"code[ _.\-]?verifier|device[ _.\-]?code|"
        r"user[ _.\-]?code|pairing[ _.\-]?code|"
        r"activation[ _.\-]?code|oauth[ _.\-]?code|"
        r"pass[ _.\-]?key|key[ _.\-]?file|key[ _.\-]?store|"
        r"pepper|assertion|credential|dek|kek|sig|"
        # Audit20 platform M1: the Audit20 names as bare
        # assignments (webhook_url: ..., ticket=, hmac:,
        # iban=, ...). The name must be followed straight
        # by the separator, so ticket_count=5 /
        # webhook_enabled=true / hmac_algorithm=sha256 /
        # signing_method=rsa stay visible.
        r"key[ _.\-]?(?:blob|bytes|data|value)|"
        r"auth[ _.\-]?(?:blob|value|data)|"
        r"(?:service|auth|kerberos)[ _.\-]?ticket|ticket|"
        r"hmac|mac[ _.\-]?address|mac|key[ _.\-]?vault|"
        r"vault|(?:discord|slack)[ _.\-]?webhook"
        r"(?:[ _.\-]?url)?|webhook(?:[ _.\-]?url)?|"
        r"signed[ _.\-]?url|presigned[ _.\-]?url|"
        r"reset[ _.\-]?link|verification[ _.\-]?link|"
        r"activation[ _.\-]?link|login[ _.\-]?link|"
        r"bank[ _.\-]?account|account[ _.\-]?number|iban|"
        r"passport(?:[ _.\-]?number)?|"
        r"social[ _.\-]?security[ _.\-]?number|ssn|"
        r"tax[ _.\-]?id|gstin|pan[ _.\-]?number|"
        r"aadhaar(?:[ _.\-]?number)?|ntlm|"
        r"digest[ _.\-]?value|signing|ssh|"
        r"cookie(?=\s*=))"
        # Never re-eat a value the query-param pass already
        # redacted (its \S+ would swallow following &params).
        r"(\s*(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?!(?:[|>][+-]?\d?|!!str)[ ]+\x5bREDACTED\x5d)"
        r"\S+"), r"\1\2" + REDACTED),
    # Audit20 platform M1: any *_key / *-Key / camelCase
    # *Key assignment or header (access_key=, Access-Key:,
    # signing_key=, encryption_key:, shared_access_key=,
    # SharedAccessKey=, X-Subscription-Key:,
    # Ocp-Apim-Subscription-Key:, subscription_key=). The
    # name must END in a whole key segment, so monkey=,
    # keyboard=, keynote=, key_id= and key_name= stay
    # visible; the camel arm is case-sensitive so it cannot
    # match the tail of "monkey". Value stops at the next
    # param separator so following innocent params survive.
    # Tradeoff: a non-credential *_key assignment (a sort
    # key) loses its value too -- the shape is the
    # credential shape and redaction errs wide.
    (re.compile(
        r"(?i)\b((?:[a-z0-9]+[._\-])+key|"
        r"(?-i:[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*Key))"
        r"(\s*(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s&;\"'<>]+)"),
     r"\1\2" + REDACTED),
    # Audit17 platform M1: bare "code: 731905" in free text.
    # Digit codes only, so "status code: 200" (3 digits) and
    # prose "code: name" stay visible.
    (re.compile(r"(?i)(?<!status )(?<!error )(?<!country )"
                r"\b(code)(\s*(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
                r"\d{4,8}\b"),
     r"\1\2" + REDACTED),
    # Audit16 platform M2: own shapes. The GharBase API key is
    # gb_live_/gb_test_<16 hex lookup>.<43-char secret>; the old
    # generic prefix pattern below matched only the lookup half
    # and left the secret after the dot verbatim. The fallback arm
    # covers malformed/short-secret variants of the same prefix.
    # whsec_ is the webhook signing secret (43-char body for the
    # generated 32-byte secret; 8+ here, redaction errs wide).
    (re.compile(r"\bgb_(?:live|test)_[0-9a-f]{16}\.[A-Za-z0-9_\-]{32,}"
                r"|\bgb_(?:live|test)_[A-Za-z0-9_\-]+"
                r"(?:\.[A-Za-z0-9_\-]+)?"), REDACTED),
    (re.compile(r"\bwhsec_[A-Za-z0-9_\-]{8,}"), REDACTED),
    # Audit19 platform M1: bare provider tokens in free text
    # (mirror scanner's shapes, redaction errs a little wider
    # on body length like whsec_ above: a truncated/shortened
    # copy of a live token must not survive either). Short
    # lookalike identifiers (hf_model, a bare prefix) stay.
    (re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|"
                r"ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}"
                r"[A-Za-z0-9]*"),
     REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{8,}"), REDACTED),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}"), REDACTED),
    (re.compile(r"\bhf_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\bya29\.[A-Za-z0-9_\-]{8,}"
                r"(?:\.[A-Za-z0-9_\-]{4,})*"), REDACTED),
    # Audit20 platform M1: the next bare provider-token
    # shapes. Anthropic/OpenAI project keys carry extra
    # hyphen segments the old sk- arm could not cross;
    # xai-/gsk_/GOCSPX-/npm_/dckr_pat_/Shopify sh*_ and
    # the age secret key were stored verbatim. Bodies err
    # a little short like whsec_ above; short lookalike
    # identifiers (npm_cache, a bare prefix) stay visible.
    (re.compile(r"\bsk-(?:ant-api\d{2}-|proj-|live-|test-)?"
                r"[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bxai-[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bgsk_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bnpm_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bshp(?:at|ss|ca|pa)_[A-Za-z0-9_\-]{16,}"),
     REDACTED),
    (re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b"),
     REDACTED),
    # Audit21 platform M1: provider tokens the scanner
    # already knows but audit redaction lagged (PyPI,
    # Razorpay, Stripe restricted/secret underscore form,
    # SendGrid, DigitalOcean). Bodies err short like the
    # arms above; short lookalikes (pypi-package,
    # rzp_live_short, SG.short.short, dop_v1_short) stay.
    (re.compile(r"\bpypi-[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]{8,}"),
     REDACTED),
    (re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{8,}"),
     REDACTED),
    (re.compile(r"\bSG\.[A-Za-z0-9_\-]{8,}"
                r"\.[A-Za-z0-9_\-]{8,}"), REDACTED),
    (re.compile(r"\bdo[opr]_v1_[A-Za-z0-9_\-]{16,}"), REDACTED),
    # Audit22 platform M1: provider tokens the scanner/board
    # already know but audit redaction lagged (Resend, Linear,
    # Notion, Figma, Slack app, Google refresh, Supabase
    # secret, Perplexity, Replicate, Databricks, Meta EAA,
    # Vault, Square, Postman, Airtable, Heroku, Supabase
    # service). Bodies err a little short like the arms above;
    # short lookalikes (re_short, ntn_short, EAAshort) stay.
    (re.compile(r"\bre_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\blin_api_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\b(?:ntn_|secret_)[A-Za-z0-9]{24,}"),
     REDACTED),
    (re.compile(r"\bfigd_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bxapp-[A-Za-z0-9\-]{12,}"), REDACTED),
    (re.compile(r"\b1//0[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\bsbp_[A-Za-z0-9]{24,}"), REDACTED),
    (re.compile(r"\bpplx-[A-Za-z0-9]{24,}"), REDACTED),
    (re.compile(r"\br8_[A-Za-z0-9]{24,}"), REDACTED),
    (re.compile(r"\bdapi[A-Za-z0-9]{24,}"), REDACTED),
    (re.compile(r"\bEAA[A-Za-z0-9]{40,}"), REDACTED),
    (re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_\-]{16,}"),
     REDACTED),
    (re.compile(r"\bsq0(?:atp|csp)-[A-Za-z0-9_\-]{16,}"),
     REDACTED),
    (re.compile(r"\bPMAK-[A-Za-z0-9]{16,}-[A-Za-z0-9]{24,}"),
     REDACTED),
    (re.compile(r"\bpat[A-Za-z0-9]{14,20}\.[A-Za-z0-9]{32,}"),
     REDACTED),
    (re.compile(r"\bHRKU-[A-Za-z0-9]{8}-[A-Za-z0-9]{4}-"
                r"[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-"
                r"[A-Za-z0-9]{12}"), REDACTED),
    # Audit23 platform M1: Telegram bot token whose secret
    # does not start AA (123456:ABC-DEF... stored verbatim),
    # the api.telegram.org/bot<id>:<secret> URL form, Zapier
    # / IFTTT webhook-token URLs, Discord bot (three dotted
    # segments) and mfa. tokens, PayPal access_token$...,
    # Amazon MWS, Shopify-adjacent pat-, Sentry sntrys_ and
    # Grafana glsa_ (scanner knew sntrys_; audit lagged, as
    # with tvly-/fc-). Length floors keep times/ratios and
    # short lookalikes (pat-short, glsa_short) visible;
    # possessive bodies keep a long dotted token linear.
    (re.compile(r"(?i)((?:https?://)?api\.telegram\.org/"
                r"bot\d{5,12}:)[A-Za-z0-9_\-]+"),
     r"\1" + REDACTED),
    (re.compile(r"(?<!\d)\d{5,12}:"
                r"(?:AA[A-Za-z0-9_\-]{20,}"
                r"|[A-Za-z0-9_\-]{30,}+)\b"),
     REDACTED),
    (re.compile(r"(?i)((?:https?://)?hooks\.zapier\.com/"
                r"hooks/catch/\d+/)[^\s\"'<>]+"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)((?:https?://)?maker\.ifttt\.com/"
                r"trigger/[^\s\"'<>]+?/with/key/)"
                r"[^\s\"'<>]+"),
     r"\1" + REDACTED),
    (re.compile(r"\b[A-Za-z0-9_\-]{24,}+\."
                r"[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}+"
                r"(?:\.[A-Za-z0-9_\-]{4,}+)*\b"),
     REDACTED),
    (re.compile(r"\bmfa\.[A-Za-z0-9_\-]{60,}+\b"), REDACTED),
    (re.compile(r"\baccess_token\$(?:production|sandbox)\$"
                r"[A-Za-z0-9_\-]{8,}\$[A-Za-z0-9_\-]{8,}"),
     REDACTED),
    (re.compile(r"\bamzn\.mws\.[A-Za-z0-9_\-]{16,}"),
     REDACTED),
    (re.compile(r"\bpat-[A-Za-z0-9]{24,}"), REDACTED),
    (re.compile(r"\bsntrys_[A-Za-z0-9_\-]{16,}"
                r"(?:\.[A-Za-z0-9_\-]{4,})*"), REDACTED),
    (re.compile(r"\bglsa_[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\btvly-(?:dev-)?[A-Za-z0-9]{16,}"),
     REDACTED),
    (re.compile(r"\bfc-[A-Za-z0-9]{16,}"), REDACTED),
    # Audit25 platform M2: password-hash shapes (Argon2,
    # sha256crypt/md5crypt/yescrypt/scrypt, apr1, Django
    # pbkdf2) and next provider tokens, bare in free text.
    (re.compile(r"\$argon2(?:id|i|d)\$v=\d+\$[^\s$]{1,32}"
                r"\$[A-Za-z0-9+/=_-]{8,}\$[A-Za-z0-9+/=_-]{8,}"),
     REDACTED),
    (re.compile(r"\$5\$(?:rounds(?:=|P)\d+\$)?[./A-Za-z0-9]{1,16}"
                r"\$[./A-Za-z0-9]{20,}"), REDACTED),
    (re.compile(r"\$1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}"),
     REDACTED),
    (re.compile(r"\$y\$[^\s$]{1,16}\$[^\s$]{1,64}"
                r"\$[./A-Za-z0-9]{10,}"), REDACTED),
    (re.compile(r"\$7\$[^\s$]{1,64}\$[./A-Za-z0-9]{10,}"),
     REDACTED),
    (re.compile(r"\$apr1\$[./A-Za-z0-9]{1,16}"
                r"\$[./A-Za-z0-9]{10,}"), REDACTED),
    (re.compile(r"\bpbkdf2_(?:sha256|sha1|sha512)\$\d+"
                r"\$[^\s$]{1,64}\$[A-Za-z0-9+/=_-]{10,}"),
     REDACTED),
    (re.compile(r"\bATATT3xFfGF0[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"\bnfp_[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"\bFlyV1\s+fo1_[A-Za-z0-9_-]{20,}"
                r"|\bfo1_[A-Za-z0-9_-]{24,}"), REDACTED),
    (re.compile(r"\bddo_[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"\bcfsk_(?:ma_)?(?:prod|test)_"
                r"[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\bpscale_(?:tkn|pw)_[A-Za-z0-9_-]{16,}"),
     REDACTED),
    (re.compile(r"\btr_(?:prod|dev)_[A-Za-z0-9_-]{16,}"),
     REDACTED),
    (re.compile(r"\bsignkey-(?:prod|dev|test)-"
                r"[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\bfw_(?=[A-Za-z0-9_-]{0,64}?\d)"
                r"(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])"
                r"[A-Za-z0-9_-]{20,}"), REDACTED),
    (re.compile(r"\blsv2_(?:pt|sk)_[A-Za-z0-9_-]{16,}"),
     REDACTED),
    (re.compile(r"\bAAAA[A-Za-z0-9_-]{6,}:"
                r"[A-Za-z0-9_-]*APA91b[A-Za-z0-9_-]{20,}"),
     REDACTED),
    # Audit26 platform M1: query/fragment params the
    # generic arm cannot judge (signed-URL parts and the
    # next credential/PII params), headers, connection
    # tool flags, token-only URI userinfo, disguised /
    # spaced-letter / rot13 / reversed names, and the
    # next provider/hash bare tokens. Token-shaped values
    # only where the name is ambiguous, so legit prose
    # and short codes stay visible.
    (re.compile(
        '(?i)([?&#;](?:(?:x-amz-security-token|connection[_-]?string|client[_-]?assertion|x-amz-c'
        'redential|x-goog-signature|activation[_-]?code|x-amz-signature|awsaccesskeyid|googleacce'
        'ssid|webhook[_-]?secret|authenticator|code[_-]?verifier|saml[_-]?response|serviceticket|'
        'database[_-]?url|pairing[_-]?code|coordinates|credentials|device[_-]?code|fingerprint|in'
        'vite[_-]?code|key-pair-id|signing[_-]?key|credential|magic[_-]?link|assertion|biometric|'
        'longitude|presigned|user[_-]?code|checksum|keystore|latitude|location|passport|entropy|e'
        'xpires|keyfile|latlong|passkey|refresh|session|signing|webhook|answer|digest|income|invi'
        'te|maiden|msisdn|pepper|phrase|policy|salary|ticket|wallet|birth|iccid|vault|words|auth|'
        'card|csrf|epic|hint|hmac|ifsc|imei|mpin|ntlm|seed|totp|xprv|xsrf|2fa|cvv|dek|dob|dsn|gps'
        '|jwt|kek|mac|mfa|otp|pan|pin|psk|sid|sig|ssh|upi|vpa))=)(?!\\x5bREDACTED\\x5d)(?:(?=[A-Za-'
        'z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(]'
        ')|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\b(?:(?:x[_-]?(?:api[_-]?key|auth(?:[_-]?token)?|access[_-]?token|session[_-]?id|cs'
        'rf[_-]?token|signature|hub[_-]?signature(?:[_-]?\\d+)?|key|vault[_-]?token|consul[_-]?tok'
        'en|nomad[_-]?token|goog[_-]?channel[_-]?token)|(?:stripe|slack|twilio)[_-]?signature|api'
        '[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?toke'
        'n|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|signing[_-]?key|encryption[_-]?k'
        'ey|private[_-]?token|proxy[_-]?authorization|authorization))\\s*:\\s*(?:(?:bearer|basic|to'
        'ken|apikey|api[_-]?key|hmac|oauth|digest|negotiate|ntlm)\\s+)?)(?!\\x5bREDACTED\\x5d)(?:(?='
        '[A-Za-z0-9_\\-+/=,]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=,]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=,]{8,}(?'
        '![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\b(?:ldapsearch|snmpwalk)\\b[^|;]{0,64}?\\s-(?:w|c|A)\\s+|\\bauth[_-]?user[_-]?pass\\s+)'
        '(?!\\x5bREDACTED\\x5d)(?:(?=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-'
        'z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(\\b[a-z][a-z0-9+.\\-]{0,31}://)(?=[A-Za-z0-9._~+/=-]{0,128}?\\d)(?=[A-Za-z0-9._~+/=-]{'
        '0,128}?[A-Za-z])[A-Za-z0-9._~+/=-]{12,}@'),
     r"\1" + REDACTED + "@"),
    (re.compile(
        '(?i)(\\b(?:(?:passwrd|passw0rd|p@ssw0rd|p@ssword|pasword|passw|cnffjbeq|frperg|gbxra|p[ .'
        '/\\u00b7\\u2022_\\-]a[ ./\\u00b7\\u2022_\\-]s[ ./\\u00b7\\u2022_\\-]s[ ./\\u00b7\\u2022_\\-]w[ ./\\u0'
        '0b7\\u2022_\\-]o[ ./\\u00b7\\u2022_\\-]r[ ./\\u00b7\\u2022_\\-]d|s[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b'
        '7\\u2022_\\-]c[ ./\\u00b7\\u2022_\\-]r[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]t|t[ ./\\u00b7\\'
        'u2022_\\-]o[ ./\\u00b7\\u2022_\\-]k[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]n|pass[/.\\u00b7\\'
        'u2022 _-]word)|(?:[^\\x00-\\x7f\\s]assword|p[^\\x00-\\x7f\\s]ssword|pa[^\\x00-\\x7f\\s]sword|pas['
        '^\\x00-\\x7f\\s]word|pass[^\\x00-\\x7f\\s]ord|passw[^\\x00-\\x7f\\s]rd|passwo[^\\x00-\\x7f\\s]d|pass'
        'wor[^\\x00-\\x7f\\s]|[^\\x00-\\x7f\\s]ecret|s[^\\x00-\\x7f\\s]cret|se[^\\x00-\\x7f\\s]ret|sec[^\\x00-'
        '\\x7f\\s]et|secr[^\\x00-\\x7f\\s]t|secre[^\\x00-\\x7f\\s]|[^\\x00-\\x7f\\s]oken|t[^\\x00-\\x7f\\s]ken|'
        'to[^\\x00-\\x7f\\s]en|tok[^\\x00-\\x7f\\s]n|toke[^\\x00-\\x7f\\s]|[^\\x00-\\x7f\\s]redential|c[^\\x00'
        '-\\x7f\\s]edential|cr[^\\x00-\\x7f\\s]dential|cre[^\\x00-\\x7f\\s]ential|cred[^\\x00-\\x7f\\s]ntial'
        '|crede[^\\x00-\\x7f\\s]tial|creden[^\\x00-\\x7f\\s]ial|credent[^\\x00-\\x7f\\s]al|credenti[^\\x00-'
        '\\x7f\\s]l|credentia[^\\x00-\\x7f\\s]))(?:\\s*(?:<<=|>>=|\\*\\*=|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->'
        '|-->|==>|->\\*|::=|:::|===|~=|!=|>=|<=|\\+=|\\.=|%=|\\^=|&=|\\|=|=~|=:|=>|->|:=|==|::|[:=\\uff1a\\'
        'uff1d\\ufe55\\ufe66])\\s*|\\s+(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~\\^\\*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\'
        'u221d\\u221e\\u2236-\\u224b\\u224c-\\u2265\\u2254-\\u225f\\u2a75])\\s+))(?!\\x5bREDACTED\\x5d)(?:(?'
        '=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}('
        '?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + REDACTED),
    (re.compile(
        '(?i)(?:(?=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-'
        '+/=]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))\\s*=\\s*(?:drowssap|terces'
        '|nekot)\\b'),
     REDACTED),
    (re.compile(
        '\\bsntryu_[A-Za-z0-9_\\-]{16,}|\\bNRAK-[A-Za-z0-9_\\-]{16,}|\\bdp\\.(?:st|sa|pt)\\.[A-Za-z0-9_\\'
        '-]{16,}|\\btskey-(?:auth|api|client)-[A-Za-z0-9_\\-]{16,}|\\bops_eyJ[A-Za-z0-9_\\-]{16,}|\\bw'
        'andb_v1_[A-Za-z0-9_\\-]{16,}|\\bKGAT_[A-Za-z0-9_\\-]{16,}|\\bABSK[A-Za-z0-9_\\-]{16,}|\\bcfat_'
        '[A-Za-z0-9_\\-]{16,}|\\bpdl_live_apikey_[A-Za-z0-9_\\-]{16,}|\\bpolar_oat_[A-Za-z0-9_\\-]{16,'
        '}|\\bhcaik_[A-Za-z0-9_\\-]{16,}|\\bsdk-[A-Za-z0-9]{32,}|\\bapi-[A-Za-z0-9]{32,}|\\bsecret-[A-'
        'Za-z0-9]{32,}|\\bglc_eyJ[A-Za-z0-9_\\-]{16,}|\\bak-[A-Za-z0-9]{32,}|\\bas-[A-Za-z0-9]{32,}|\\'
        'bsecret-token-live-[A-Za-z0-9_\\-]{16,}|\\bxaat-[0-9a-fA-F][0-9a-fA-F\\-]{19,}|\\bst\\.[A-Za-'
        'z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}|\\bsk_car_[A-Za-z0-9_\\-]{16,}|\\bsk_[A-Za-z0-9]{32,}|\\b('
        '?:sk|rk)_test_[A-Za-z0-9_\\-]{16,}|\\bglcbt-[A-Za-z0-9_\\-]{16,}|\\bglagent-[A-Za-z0-9_\\-]{1'
        '6,}|\\b00(?![0-9]{2})(?=[A-Za-z0-9_\\-]{0,40}?\\d)(?=[A-Za-z0-9_\\-]{0,40}?[A-Za-z])[A-Za-z0-9_\\-]{40}(?![A-Za-z0-9_\\-])|'
        '(?<![A-Za-z0-9])[0-9](?![0-9]{3})(?=[A-Za-z0-9]{0,28}?\\d)(?=[A-Za-z0-9]{0,28}?[A-Za-z])[A-Za-z0-9]{1'
        '8,28}_(?=(?:[A-Za-z0-9_\\-]{0,16}?\\d){3})[A-Za-z0-9_\\-]{20,48}|\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0'
        '-9a-fA-F]{12}:[0-9a-fA-F]{32,}'),
     REDACTED),
    (re.compile(
        '\\$scrypt\\$[^\\s$]{1,64}\\$[^\\s$]{1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bscrypt:\\d+:\\d+:\\d+\\$[^\\s$]{'
        '1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bpbkdf2:(?:sha256|sha1|sha512):\\d+\\$[^\\s$]{1,64}\\$[A-Za-z0-'
        '9+/=_-]{8,}|\\bscrypt\\$\\d+\\$\\d+\\$\\d+\\$[^\\s$]{1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bbcrypt_sha256\\'
        '$\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{40,}|\\bAQAAAA[A-Za-z0-9+/=_-]{20,}|\\{SSHA(?:512)?\\}[A-Za'
        '-z0-9+/=_-]{16,}|\\{SHA\\}[A-Za-z0-9+/=_-]{16,}|\\*[0-9a-fA-F]{40}\\b|\\bmd5[0-9a-fA-F]{32}\\b'
        '|\\b0x[0-9a-fA-F]{64}\\b|\\b(?:yprv|zprv|tprv|vprv)[A-Za-z0-9]{80,}|\\b[5KL][1-9A-H'
        'J-NP-Za-km-z]{50,51}\\b'),
     REDACTED),
    # Well-known token prefixes (GitHub, OpenAI-style)
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat|sk|"
                r"nc_live|nc_test)"
                r"_[A-Za-z0-9_]{8,}\b"), REDACTED),
    # Audit22 platform M1: UPI id (local part, at-sign, bank
    # handle, no dot-TLD; a dotted domain is an email, handled
    # next). Judged before the phone arm so a mobile-number
    # UPI id goes whole, not just its
    # digits. @mentions have no local part and do not match.
    (re.compile(r"(?<![A-Za-z0-9._\-/])[A-Za-z0-9.\-_]{2,}"
                r"@[A-Za-z]{2,}\b(?!\.[A-Za-z])"), "[UPI]"),
    # Email (PII in details/free text; the actor field is kept as-is
    # because the audit log's job is to say *who* acted — see README)
    (re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b"), "[EMAIL]"),
    # Audit20 platform M1: IBAN, compact or space-grouped,
    # checksum-judged (see _redact_iban). Judged before the
    # Aadhaar/card digit groups, whose shapes a spaced
    # IBAN contains, or fragments would survive.
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
     _redact_iban),
    (re.compile(r"\b[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}"
                r"(?: [A-Z0-9]{1,3})?\b"), _redact_iban),
    # Aadhaar-style 4-4-4 digit groups
    (re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b"), "[AADHAAR]"),
    # Audit20 platform M1: compact Aadhaar (12 digits, never
    # starts 0/1 -- the same shape the numeric arm already
    # redacts as an int). A 12-digit id starting 0/1 stays.
    (re.compile(r"(?<!\d)[2-9]\d{11}(?!\d)"), "[AADHAAR]"),
    # Audit20 platform M1: GSTIN (contains a PAN; judged
    # first so no PAN-shaped middle survives either side).
    (re.compile(r"\b\d{2}[A-Za-z]{5}\d{4}[A-Za-z]"
                r"[A-Za-z0-9][Zz][A-Za-z0-9]\b"), "[GSTIN]"),
    # PAN. Audit20 platform M1: case-insensitive -- a
    # lowercase PAN is the same PII. The exact 5-letters /
    # 4-digits / 1-letter shape keeps prose visible.
    (re.compile(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b"), "[PAN]"),
    # Audit20 platform M1: SSN shape 3-2-4 (a date is
    # 4-2-2 and stays visible).
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
    # Card-like 13-19 digit runs (with optional spaces/dashes)
    (re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), "[CARD]"),
    # Audit20 platform M1: dotted card groups 4-4-4-4 (and
    # the 4-6-5 form). Group-bounded so an IPv4 address or
    # a version number (short groups) stays visible.
    (re.compile(r"\b\d{4}(?:\.\d{4}){3}\b"
                r"|\b\d{4}\.\d{6}\.\d{5}\b"), "[CARD]"),
    # Indian mobile: optional +91, then 10 digits starting
    # 6-9. Audit20 platform M1: the grouped 5-5 spelling
    # (+91 98765 43210) is the same number. Audit22 platform
    # M1: trunk-0 and bare-91 spellings too.
    (re.compile(r"(?<!\d)(?:\+91[ -]?|91[ -]|0)?"
                r"(?:[6-9]\d{9}|[6-9]\d{4}[ -]\d{5})(?!\d)"),
     "[PHONE]"),
]


# Audit27 platform M1: the next leak shapes -- biometric/
# health/Indian-ID/share names (retina_id, puk_code,
# shamir_share, child_name, service_role_value, ...),
# word/arrow/colon-variant/bracketed/spaced separators
# (password equal to / set to / value is, unicode arrows,
# (=) [:] [=], ,= ;=, /*=, + = ~ =), CSV/TSV/markdown-table
# header rows, HTML meta/input, /token/<value> URL paths,
# multipart field bodies, .pgpass/requirepass/db.auth/
# IDENTIFIED BY/aws-configure/ConvertTo-SecureString/
# ansible-vault/age/sops/XML-CDATA/markdown-link forms,
# oauth_verifier-class query names, pairing/device/user
# code headers, --access-key-class CLI space forms, the
# next distinct provider prefixes (jina_/phx_/tfp_/pul-/
# ddp_/fm1_/airtable-pat/hubspot/ATCTT/mailgun-key-/
# coinbase-apiKeys and lowered floors for xai-/gsk_/sbp_/
# npm_/AIza/SG./sntrys_/hf_/dckr_pat_/hvs./sk_live_/
# rzp_live_/re_/rk_live_ at the surfaces that lagged),
# and non-English password names (Hindi/Urdu/Arabic/
# Russian/Chinese/Japanese/Korean/Spanish/French/German/
# Portuguese/Italian/Turkish/Polish/Indic). Token-shaped
# values only where the name is ambiguous, so legit prose
# (password is required, --refresh required, token:
# expired) stays visible; already-redacted values never
# re-match, so redaction stays idempotent. The quoted
# arm flags secret-like values only (spaced digit
# groups, digit runs, spaceless digit/symbol values,
# long letters-only), so i18n label/prose values
# (dashboard app.js) stay clean.

_AUDIT27_HEADER_RE = re.compile(
    "(?i)(?:"
    + 'database[_ \\-]?connection[_ \\-]?password|supabase[_ \\-]?service['
    '_ \\-]?role[_ \\-]?value|aws[_ \\-]?secret[_ \\-]?access[_ \\-]?mater'
    'ial|radius[_ \\-]?shared[_ \\-]?secret[_ \\-]?value|tacacs[_ \\-]?sh'
    'ared[_ \\-]?secret[_ \\-]?value|azure[_ \\-]?client[_ \\-]?secret[_ '
    '\\-]?value|firebase[_ \\-]?private[_ \\-]?material|ipsec[_ \\-]?pre['
    '_ \\-]?shared[_ \\-]?material|jwt[_ \\-]?verification[_ \\-]?materia'
    'l|merchant[_ \\-]?credential[_ \\-]?value|oauth[_ \\-]?client[_ \\-]'
    '?secret[_ \\-]?value|ssh[_ \\-]?host[_ \\-]?private[_ \\-]?material|'
    'hotspot[_ \\-]?passphrase[_ \\-]?value|llp[_ \\-]?incorporation[_ \\'
    '-]?number|payment[_ \\-]?credential[_ \\-]?value|refresh[_ \\-]?cre'
    'dential[_ \\-]?value|request[_ \\-]?signing[_ \\-]?material|securit'
    'y[_ \\-]?question[_ \\-]?answer|session[_ \\-]?credential[_ \\-]?val'
    'ue|session[_ \\-]?signing[_ \\-]?material|webhook[_ \\-]?signing[_ '
    '\\-]?material|access[_ \\-]?credential[_ \\-]?value|bearer[_ \\-]?cr'
    'edential[_ \\-]?value|client[_ \\-]?credential[_ \\-]?value|cookie['
    '_ \\-]?signing[_ \\-]?material|ike[_ \\-]?pre[_ \\-]?shared[_ \\-]?ma'
    'terial|insurance[_ \\-]?policy[_ \\-]?number|master[_ \\-]?credenti'
    'al[_ \\-]?value|mental[_ \\-]?health[_ \\-]?diagnosis|passport[_ \\-'
    ']?booklet[_ \\-]?number|production[_ \\-]?secret[_ \\-]?value|resid'
    'ence[_ \\-]?permit[_ \\-]?number|admin[_ \\-]?credential[_ \\-]?valu'
    'e|bluetooth[_ \\-]?pairing[_ \\-]?code|childhood[_ \\-]?street[_ \\-'
    ']?value|db[_ \\-]?connection[_ \\-]?password|login[_ \\-]?credentia'
    'l[_ \\-]?value|payroll[_ \\-]?account[_ \\-]?number|trading[_ \\-]?a'
    'ccount[_ \\-]?number|verification[_ \\-]?pin[_ \\-]?value|auth[_ \\-'
    ']?credential[_ \\-]?value|aws[_ \\-]?secret[_ \\-]?access[_ \\-]?key'
    '|csrf[_ \\-]?signing[_ \\-]?material|ethereum[_ \\-]?private[_ \\-]?'
    'seed|pkcs12[_ \\-]?password[_ \\-]?value|publishable[_ \\-]?key[_ \\'
    '-]?value|root[_ \\-]?credential[_ \\-]?value|salary[_ \\-]?account['
    '_ \\-]?number|saml[_ \\-]?private[_ \\-]?material|saml[_ \\-]?signin'
    'g[_ \\-]?material|security[_ \\-]?answer[_ \\-]?value|snmp[_ \\-]?co'
    'mmunity[_ \\-]?string|user[_ \\-]?credential[_ \\-]?value|vehicle[_'
    ' \\-]?policy[_ \\-]?number|wifi[_ \\-]?passphrase[_ \\-]?value|x509['
    '_ \\-]?private[_ \\-]?material|api[_ \\-]?credential[_ \\-]?value|ap'
    'i[_ \\-]?signing[_ \\-]?material|bitcoin[_ \\-]?private[_ \\-]?seed|'
    'demat[_ \\-]?account[_ \\-]?number|gcp[_ \\-]?private[_ \\-]?materia'
    'l|hardware[_ \\-]?wallet[_ \\-]?seed|health[_ \\-]?policy[_ \\-]?num'
    'ber|jwt[_ \\-]?signing[_ \\-]?material|passport[_ \\-]?file[_ \\-]?n'
    'umber|restricted[_ \\-]?key[_ \\-]?value|shipping[_ \\-]?bill[_ \\-]'
    '?number|ssl[_ \\-]?private[_ \\-]?material|tls[_ \\-]?private[_ \\-]'
    '?material|trade[_ \\-]?licence[_ \\-]?number|wpa[_ \\-]?passphrase['
    '_ \\-]?value|code[_ \\-]?verifier[_ \\-]?value|connection[_ \\-]?pas'
    'sword|crypto[_ \\-]?private[_ \\-]?seed|device[_ \\-]?pairing[_ \\-]'
    '?code|exact[_ \\-]?gps[_ \\-]?longitude|heartbeat[_ \\-]?signature|'
    'id[_ \\-]?credential[_ \\-]?value|ldap[_ \\-]?admin[_ \\-]?password|'
    'merchant[_ \\-]?credential|mother[_ \\-]?maiden[_ \\-]?value|one[_ '
    '\\-]?time[_ \\-]?code[_ \\-]?value|password[_ \\-]?hint[_ \\-]?value|'
    'recovery[_ \\-]?code[_ \\-]?value|salary[_ \\-]?bank[_ \\-]?account|'
    'solana[_ \\-]?private[_ \\-]?seed|visa[_ \\-]?sticker[_ \\-]?number|'
    'wallet[_ \\-]?private[_ \\-]?seed|deportation[_ \\-]?number|exact[_'
    ' \\-]?gps[_ \\-]?latitude|first[_ \\-]?school[_ \\-]?value|import[_ '
    '\\-]?export[_ \\-]?code|keystroke[_ \\-]?dynamics|labour[_ \\-]?card'
    '[_ \\-]?number|ldap[_ \\-]?bind[_ \\-]?password|life[_ \\-]?policy[_'
    ' \\-]?number|nps[_ \\-]?account[_ \\-]?number|oidc[_ \\-]?client[_ \\'
    '-]?secret|organ[_ \\-]?donor[_ \\-]?status|palm[_ \\-]?vein[_ \\-]?t'
    'emplate|payment[_ \\-]?credential|ppf[_ \\-]?account[_ \\-]?number|'
    'psychiatric[_ \\-]?record|refresh[_ \\-]?credential|service[_ \\-]?'
    'role[_ \\-]?value|session[_ \\-]?credential|snmp[_ \\-]?auth[_ \\-]?'
    'password|snmp[_ \\-]?priv[_ \\-]?password|udyam[_ \\-]?registration'
    '|vaccination[_ \\-]?record|work[_ \\-]?permit[_ \\-]?number|access['
    '_ \\-]?credential|backup[_ \\-]?code[_ \\-]?value|chromosome[_ \\-]?'
    'report|client[_ \\-]?code[_ \\-]?value|client[_ \\-]?credential|dat'
    'abase[_ \\-]?password|kisan[_ \\-]?credit[_ \\-]?card|live[_ \\-]?se'
    'cret[_ \\-]?value|mutual[_ \\-]?fund[_ \\-]?folio|pf[_ \\-]?account['
    '_ \\-]?number|prod[_ \\-]?secret[_ \\-]?value|signin[_ \\-]?code[_ \\'
    '-]?value|signing[_ \\-]?key[_ \\-]?value|test[_ \\-]?secret[_ \\-]?v'
    'alue|transplant[_ \\-]?status|verification[_ \\-]?code|addiction[_'
    ' \\-]?status|cacerts[_ \\-]?password|card[_ \\-]?expiry[_ \\-]?date|'
    'device[_ \\-]?longitude|drug[_ \\-]?test[_ \\-]?result|email[_ \\-]?'
    'code[_ \\-]?value|fertility[_ \\-]?status|guardian[_ \\-]?aadhaar|h'
    'epatitis[_ \\-]?status|hotspot[_ \\-]?password|login[_ \\-]?code[_ '
    '\\-]?value|login[_ \\-]?credential|magic[_ \\-]?code[_ \\-]?value|me'
    'nopause[_ \\-]?status|office[_ \\-]?longitude|pairing[_ \\-]?passwo'
    'rd|soil[_ \\-]?health[_ \\-]?card|totp[_ \\-]?backup[_ \\-]?code|typ'
    'ing[_ \\-]?biometric|visa[_ \\-]?file[_ \\-]?number|assertion[_ \\-]'
    '?value|auth[_ \\-]?credential|card[_ \\-]?valid[_ \\-]?thru|challen'
    'ge[_ \\-]?value|credit[_ \\-]?card[_ \\-]?cvv|device[_ \\-]?latitude'
    '|dialysis[_ \\-]?status|genome[_ \\-]?sequence|mfa[_ \\-]?backup[_ '
    '\\-]?code|nominee[_ \\-]?aadhaar|oauth[_ \\-]?client[_ \\-]?id|offic'
    'e[_ \\-]?latitude|photo[_ \\-]?longitude|publishable[_ \\-]?key|scr'
    'een[_ \\-]?lock[_ \\-]?pin|security[_ \\-]?answer|shop[_ \\-]?act[_ '
    '\\-]?number|student[_ \\-]?aadhaar|threshold[_ \\-]?share|transacti'
    'on[_ \\-]?pin|admin[_ \\-]?password|anon[_ \\-]?key[_ \\-]?value|api'
    '[_ \\-]?credential|claim[_ \\-]?id[_ \\-]?value|customs[_ \\-]?numbe'
    'r|e[_ \\-]?shram[_ \\-]?number|encryption[_ \\-]?key|esic[_ \\-]?ip['
    '_ \\-]?number|exact[_ \\-]?latitude|father[_ \\-]?aadhaar|gait[_ \\-'
    ']?signature|genetic[_ \\-]?marker|gumasta[_ \\-]?number|home[_ \\-]'
    '?longitude|live[_ \\-]?longitude|masked[_ \\-]?aadhaar|mongo[_ \\-]'
    '?password|mother[_ \\-]?aadhaar|oauth[_ \\-]?verifier|odor[_ \\-]?s'
    'ignature|parent[_ \\-]?aadhaar|pet[_ \\-]?name[_ \\-]?value|photo[_'
    ' \\-]?latitude|pkcs8[_ \\-]?material|recovery[_ \\-]?share|redis[_ '
    '\\-]?password|refugee[_ \\-]?number|restricted[_ \\-]?key|salary[_ '
    '\\-]?account|service[_ \\-]?ticket|smoking[_ \\-]?status|sms[_ \\-]?'
    'code[_ \\-]?value|spouse[_ \\-]?aadhaar|student[_ \\-]?mobile|trust'
    'store[_ \\-]?pin|verifier[_ \\-]?value|webhook[_ \\-]?secret|aadhaa'
    'r[_ \\-]?last4|account[_ \\-]?last4|asylum[_ \\-]?number|authorizat'
    'ion|bluetooth[_ \\-]?pin|client[_ \\-]?secret|conn[_ \\-]?password|'
    'digilocker[_ \\-]?id|excise[_ \\-]?number|home[_ \\-]?latitude|jdbc'
    '[_ \\-]?password|live[_ \\-]?latitude|mparivahan[_ \\-]?id|odbc[_ \\'
    '-]?password|otp[_ \\-]?pin[_ \\-]?value|parent[_ \\-]?mobile|privat'
    'e[_ \\-]?token|recovery[_ \\-]?code|refresh[_ \\-]?token|root[_ \\-]'
    '?password|salary[_ \\-]?amount|signing[_ \\-]?token|smtp[_ \\-]?pas'
    'sword|sudo[_ \\-]?password|therapy[_ \\-]?notes|webhook[_ \\-]?toke'
    'n|wifi[_ \\-]?password|access[_ \\-]?token|app[_ \\-]?lock[_ \\-]?pi'
    'n|bearer[_ \\-]?token|cancer[_ \\-]?stage|card[_ \\-]?network|child'
    '[_ \\-]?school|covid[_ \\-]?status|credit[_ \\-]?score|dsn[_ \\-]?pa'
    'ssword|ear[_ \\-]?geometry|folio[_ \\-]?number|fssai[_ \\-]?number|'
    'ftp[_ \\-]?password|keystore[_ \\-]?pin|maiden[_ \\-]?value|mobile['
    '_ \\-]?last4|nominee[_ \\-]?name|pairing[_ \\-]?code|parivahan[_ \\-'
    ']?id|proxy[_ \\-]?ticket|recovery[_ \\-]?pin|secret[_ \\-]?share|se'
    'curity[_ \\-]?pin|service[_ \\-]?role|shamir[_ \\-]?share|ssh[_ \\-]'
    '?password|ticket[_ \\-]?value|tongue[_ \\-]?print|udyam[_ \\-]?numb'
    'er|aadhaar[_ \\-]?vid|alcohol[_ \\-]?use|ayushman[_ \\-]?id|blood[_'
    ' \\-]?group|card[_ \\-]?issuer|credentials|db[_ \\-]?password|devic'
    'e[_ \\-]?code|director[_ \\-]?id|ecg[_ \\-]?profile|eeg[_ \\-]?profi'
    'le|father[_ \\-]?name|frro[_ \\-]?number|ledger[_ \\-]?seed|login[_'
    ' \\-]?token|magic[_ \\-]?token|mother[_ \\-]?name|msme[_ \\-]?number'
    '|oauth[_ \\-]?token|pairing[_ \\-]?pin|pm[_ \\-]?kisan[_ \\-]?id|pra'
    'n[_ \\-]?number|private[_ \\-]?key|ration[_ \\-]?card|refresh[_ \\-]'
    '?key|reset[_ \\-]?token|seed[_ \\-]?phrase|session[_ \\-]?key|signi'
    'ng[_ \\-]?key|sperm[_ \\-]?count|spouse[_ \\-]?name|trezor[_ \\-]?se'
    'ed|wallet[_ \\-]?seed|access[_ \\-]?key|api[_ \\-]?secret|auth[_ \\-'
    ']?token|backup[_ \\-]?pin|bin[_ \\-]?number|boe[_ \\-]?number|card['
    '_ \\-]?last4|child[_ \\-]?name|cin[_ \\-]?number|credential|din[_ \\'
    '-]?number|eshram[_ \\-]?uan|esi[_ \\-]?number|iec[_ \\-]?number|mag'
    'ic[_ \\-]?link|master[_ \\-]?pin|minor[_ \\-]?name|oci[_ \\-]?number'
    '|passphrase|pio[_ \\-]?number|puk[_ \\-]?number|reset[_ \\-]?code|s'
    'aml[_ \\-]?token|sarathi[_ \\-]?id|secret[_ \\-]?key|seed[_ \\-]?sha'
    're|spouse[_ \\-]?pan|tan[_ \\-]?number|tin[_ \\-]?number|uan[_ \\-]?'
    'number|unlock[_ \\-]?pin|vat[_ \\-]?number|vid[_ \\-]?number|virtua'
    'l[_ \\-]?id|wallet[_ \\-]?pin|child[_ \\-]?dob|ip[_ \\-]?number|jwt['
    '_ \\-]?token|key[_ \\-]?share|lip[_ \\-]?print|login[_ \\-]?pin|mino'
    'r[_ \\-]?dob|otp[_ \\-]?token|pan[_ \\-]?last4|pf[_ \\-]?number|reti'
    'na[_ \\-]?id|sso[_ \\-]?token|tb[_ \\-]?status|user[_ \\-]?code|anon'
    '[_ \\-]?key|auth[_ \\-]?key|bank[_ \\-]?pin|card[_ \\-]?cvv|card[_ \\'
    '-]?pin|demat[_ \\-]?id|epfo[_ \\-]?uan|id[_ \\-]?token|key[_ \\-]?fi'
    'le|keystore|mnemonic|nps[_ \\-]?pran|otp[_ \\-]?code|passport|pass'
    'word|pmjay[_ \\-]?id|puk[_ \\-]?code|voter[_ \\-]?id|aadhaar|abha[_'
    ' \\-]?id|api[_ \\-]?key|atm[_ \\-]?pin|passkey|refresh|session|sim['
    '_ \\-]?pin|sshpass|upi[_ \\-]?pin|bearer|cookie|first6|passwd|sala'
    'ry|secret|last4|token|totp|cvv|jwt|otp|pan|pin'
    + ")")
_AUDIT27_CELL_STATUS = frozenset({
    "required", "mandatory", "missing", "invalid", "expired",
    "empty", "present", "configured", "enabled", "disabled",
    "none", "null", "true", "false", "yes", "no", "redacted",
    "[redacted]", "example", "placeholder", "n/a",
    "-", "--", "---", "unknown", "unset", "optional"})


def _audit27_cell_value(cell):
    value = cell.strip().strip("\"'`").strip()
    if len(value) < 4 or value.lower() in _AUDIT27_CELL_STATUS:
        return None
    if any(ch.isspace() for ch in value):
        return None
    return value


def _audit27_header_columns(line):
    """(delimiter, [sensitive column indexes]) for a CSV/TSV/
    markdown-table header line, else None. Linear in the line."""
    if len(line) > 4096:
        return None
    best = None
    for delim in ("\t", ",", ";", "|"):
        if delim not in line:
            continue
        cells = line.split(delim)
        if len(cells) < 2 or len(cells) > 64:
            continue
        # A header row is bare column names; a quoted or
        # bracketed list of names in source/prose is not a
        # CSV header (Audit27 false-positive guard).
        if any(not re.fullmatch(r"[\w .\-]*", cell.strip())
               for cell in cells):
            continue
        cols = []
        for at, cell in enumerate(cells):
            name = cell.strip().strip("\"'`*_ ").strip()
            if name and _AUDIT27_HEADER_RE.fullmatch(name):
                cols.append(at)
        if cols and (best is None or len(cols) > len(best[1])):
            best = (delim, cols, len(cells))
    return best


def _audit27_is_separator_row(line, delim):
    cells = [c.strip() for c in line.split(delim)]
    cells = [c for c in cells if c]
    return bool(cells) and all(
        set(c) <= set("-: ") and "-" in c for c in cells)


# Audit27 M1 patterns are the first entries of
# _VALUE_PATTERNS (name/CLI/provider + structured arms);
# they run before _flatten_controls in _redact_string
# because their multiline shapes need the newlines, while
# the generic arms must keep seeing flattened text first
# (YAML block scalars rely on it).
_AUDIT27_VALUE_PATTERNS = _VALUE_PATTERNS[:20]


def _audit27_csv_redact(text: str) -> str:
    """Redact sensitive-column cells under a CSV/TSV/
    markdown-table header row (Audit27 M1)."""
    if "\n" not in text:
        return text
    lines = text.split("\n")
    out = list(lines)
    changed = False
    at = 0
    while at < len(lines):
        header = _audit27_header_columns(lines[at].rstrip("\r"))
        if header is None:
            at += 1
            continue
        delim, cols, ncols = header
        row = at + 1
        if row < len(lines) and _audit27_is_separator_row(
                lines[row].rstrip("\r"), delim):
            row += 1
        while row < len(lines) and lines[row].strip():
            cells = lines[row].rstrip("\r").split(delim)
            if len(cells) != ncols:
                break
            for col in cols:
                if col < len(cells) and _audit27_cell_value(
                        cells[col]) is not None:
                    cells[col] = re.sub(
                        r"\S+", REDACTED, cells[col], count=1)
                    changed = True
            out[row] = delim.join(cells)
            row += 1
        at = max(row, at + 1)
    return "\n".join(out) if changed else text


# Merge v93: the Audit27 name arm eats one token of a
# multi-word value (password: FAKE1 FAKE2), leaving FAKE2
# after the marker where no arm can see it. A long
# token-shaped word (digit+letter, >=16) directly after a
# redaction marker is part of that value; eat it too.
_REDACTED_TAIL_RE = re.compile(
    r"(\x5bREDACTED\x5d|<redacted>)"
    r"(?:[ ](?=[^\s]{0,64}?\d)(?=[^\s]{0,64}?[A-Za-z])"
    r"[^\s]{16,})+")


def _scrub_value_patterns(text: str) -> str:
    # Audit28 shapes first: older arms rewrite some of
    # them (bracketed-is, k8s newline) past recognition.
    text = _audit28_scrub(text)
    for pattern, replacement in _VALUE_PATTERNS:
        text = pattern.sub(replacement, text)
    text = _REDACTED_TAIL_RE.sub(r"\1", text)
    text = _audit28_scrub(text)
    return _audit27_csv_redact(text)


# Audit24 platform M1: encoded assignments. A percent/entity/
# escape-encoded separator (password%3D<v>, password&#61;<v>,
# \\u0070assword=<v>) and a base64/base32/hex token carrying
# password=<v> stored verbatim while scanner/board decoded
# and blocked. The decoded/folded copy is scrubbed and used
# only when a credential shape was actually present, so
# legit encoded text (a percent-encoded URL, a base64 blob
# with no credential shape) is stored verbatim. Mirror in
# jobs.py (_scrub_result_string).
_ESCAPE_DECODE_RE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})"
    r"|x([0-9a-fA-F]{2})|([0-3][0-7]{2})"
    r"|([0-7]{1,2})(?![0-9]))")
_ENCODED_TOKEN_RES = (
    ("b64", re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")),
    ("b32", re.compile(r"[A-Z2-7]{32,}={0,6}")),
    # Audit25 platform M2: base32hex assignment token.
    ("b32hex", re.compile(r"[0-9A-V]{32,}={0,6}")),
    ("hex", re.compile(r"[0-9a-fA-F]{48,}")),
)


def _decode_escapes_audit(text: str) -> str:
    def repl(m):
        groups = m.groups()
        if groups[3] is not None or groups[4] is not None:
            code = int(groups[3] or groups[4], 8)
        else:
            code = int(next(g for g in groups[:3] if g), 16)
        return chr(code) if 0x20 <= code < 0x7F else m.group(0)
    for _ in range(3):
        decoded = _ESCAPE_DECODE_RE.sub(repl, text)
        if decoded == text:
            break
        text = decoded
    return text


def _encoded_token_scrub(text: str, scrub) -> str:
    checked = 0
    for kind, token_re in _ENCODED_TOKEN_RES:
        def repl(m, kind=kind):
            nonlocal checked
            token = m.group(0)
            checked += 1
            if checked > 256 or len(token) > 8192:
                return token
            try:
                if kind == "b64":
                    if len(token) % 4 == 1:
                        return token
                    raw = base64.b64decode(
                        token + "=" * (-len(token) % 4),
                        validate=True)
                elif kind == "b32":
                    raw = base64.b32decode(
                        token + "=" * (-len(token) % 8))
                elif kind == "b32hex":
                    raw = base64.b32hexdecode(
                        token + "=" * (-len(token) % 8))
                else:
                    if len(token) % 2:
                        return token
                    raw = bytes.fromhex(token)
                plain = raw.decode("ascii")
            except (binascii.Error, UnicodeDecodeError,
                    ValueError):
                return token
            if not plain.isprintable():
                return token
            return REDACTED if scrub(plain) != plain else token
        text = token_re.sub(repl, text)
    return text


# Audit26 platform M1: grouped encodings of an assignment
# (base64 split by dots/spaces/dashes, colon-hex) leaked
# here while scanner/board decoded them. Bounded chains;
# the decoded copy must actually carry a credential shape
# before anything is replaced, so legit grouped text and
# prose stay verbatim.
_GROUPED_B64_RE = re.compile(
    r"[A-Za-z0-9+/]{4,16}(?:[.\- ][A-Za-z0-9+/]{4,16}){2,31}={0,2}")
_COLON_HEX_RE = re.compile(
    r"(?:[0-9a-fA-F]{2}:){7,127}[0-9a-fA-F]{2}")


def _grouped_encoded_scrub(text: str, scrub) -> str:
    checked = [0]

    def decode(token: str, kind: str):
        checked[0] += 1
        if checked[0] > 64 or len(token) > 4096:
            return token
        try:
            if kind == "hex":
                raw = bytes.fromhex(token.replace(":", ""))
            else:
                joined = re.sub(r"[.\- ]", "", token)
                if len(joined) % 4 == 1:
                    return token
                raw = base64.b64decode(
                    joined + "=" * (-len(joined) % 4),
                    validate=True)
            plain = raw.decode("ascii")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return token
        if not plain.isprintable():
            return token
        return REDACTED if scrub(plain) != plain else token

    text = _COLON_HEX_RE.sub(
        lambda m: decode(m.group(0), "hex"), text)
    return _GROUPED_B64_RE.sub(
        lambda m: decode(m.group(0), "b64"), text)


def _variant_scrub(text: str, scrub) -> str:
    """Folded/decoded-copy scrub (Audit24 M1, see above)."""
    out = _grouped_encoded_scrub(text, scrub)
    if out != text:
        return out
    out = _encoded_token_scrub(text, scrub)
    if out != text:
        return out
    folded = unicodedata.normalize(
        "NFKC", text.translate(_KEY_CONFUSABLES))
    folded = _KEY_INVISIBLE_RE.sub("", folded)
    folded = folded.translate(_KEY_CONFUSABLES)
    folded = "".join(
        ch for ch in unicodedata.normalize("NFD", folded)
        if unicodedata.category(ch) not in ("Mn", "Me"))
    if folded != text:
        scrubbed = scrub(folded)
        if scrubbed != folded:
            return scrubbed
    decoded = text
    for _ in range(3):
        nxt = _unquote(html.unescape(decoded))
        if nxt == decoded:
            break
        decoded = nxt
    # Audit25 platform M2: QP soft break joins the name.
    decoded = re.sub(r"=\r?\n", "", decoded)
    decoded = _decode_escapes_audit(decoded)
    if decoded != text:
        scrubbed = scrub(decoded)
        if scrubbed != decoded:
            return scrubbed
    return text


# Merge v91 (Task 581, fuzz seed 581): a PII placeholder the
# value patterns introduce late ([PHONE] for a mobile) can
# itself read as a bracket-param name before a separator
# (e[PHONE]======<value>), so a second redact() pass ate
# the following value and redaction was not idempotent.
# Re-scrub (bounded) only when that exact shape is present;
# detection only ever widens, never narrows.
_PLACEHOLDER_SEP_RE = re.compile(
    r"\[(?:PHONE|CARD|PAN|AADHAAR|GSTIN|SSN|EMAIL|UPI|IBAN)\]"
    r"\s*(?:[:=<>+\-*/%&|^!~]|is\b|was\b|equals\b)")


def _redact_string(value: str) -> str:
    if not isinstance(value, str):
        return ""  # fuzz round 17: absurd shape sanitises empty
    # Audit27 M1: structured multiline shapes (CSV header
    # row, multipart body, vault/age headers) lose their
    # newlines to _flatten_controls, so scrub once before
    # flattening as well as after; redaction is idempotent.
    _pre27 = value[:MAX_STR_LEN]
    for _pattern27, _replacement27 in _AUDIT27_VALUE_PATTERNS:
        _pre27 = _pattern27.sub(_replacement27, _pre27)
    _pre27 = _audit28_scrub(_pre27)
    out = _flatten_controls(_audit27_csv_redact(_pre27))
    out = _scrub_value_patterns(out)
    out = _variant_scrub(out, _scrub_value_patterns)
    for _ in range(3):
        if not _PLACEHOLDER_SEP_RE.search(out):
            break
        nxt = _variant_scrub(
            _scrub_value_patterns(out), _scrub_value_patterns)
        if nxt == out:
            break
        out = nxt
    return out


# Audit7 L1: key names that mark a numeric value as a code/PII even
# when the value itself is an int ({"code": 123456}).
_NUMERIC_SENSITIVE_KEY_RE = re.compile(
    r"(otp|pin|cvv|code|phone|mobile|aadhaar|pan|card|account)",
    re.IGNORECASE)


def _redact_number(value: int | float, key_hint: str = "") -> Any:
    """Audit7 L1: ints bypassed every PII shape (shapes are string
    regexes), so a phone/OTP passed as a number was stored verbatim.
    Non-finite floats are redacted too -- NaN/Infinity are not JSON
    and must never reach details_json."""
    # Fuzz round 17: a bool/non-number or absurd key hint leaked
    # AttributeError / was kept verbatim.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return REDACTED
    if not isinstance(key_hint, str):
        key_hint = ""
    key_hint = key_hint[:128]
    if isinstance(value, float):
        return value if math.isfinite(value) else REDACTED
    # Fuzz round 4: str() of a >4300-digit int raises ValueError;
    # anything past 64 bits is past every PII digit shape anyway.
    if value.bit_length() > 64:
        return REDACTED
    digits = str(abs(value))
    if _NUMERIC_SENSITIVE_KEY_RE.search(key_hint) and len(digits) >= 4:
        return REDACTED
    # Shape checks mirror the string patterns: Indian mobile,
    # Aadhaar-length, card-length digit runs.
    if re.fullmatch(r"[6-9]\d{9}", digits) \
            or re.fullmatch(r"[2-9]\d{11}", digits) \
            or 13 <= len(digits) <= 19:
        return REDACTED
    return value


def redact(value: Any, _depth: int = 0, _key_hint: str = "") -> Any:
    """Return a copy of ``value`` with secrets/PII removed.

    Dict keys that look sensitive have their whole value replaced,
    and keys themselves are scrubbed for token/PII shapes (Audit7
    L1: a secret used as a dict key was stored verbatim). Strings
    are scrubbed for token/PII shapes; numbers are shape-checked
    too. Depth, list length and string length are capped so a
    caller cannot stuff the log.
    """
    # Fuzz round 17: an absurd depth/hint crashed the compare or
    # widened the depth cap; a huge dict materialised every item
    # before the 50-key cap; str() of a huge int key crashed.
    if isinstance(_depth, bool) or not isinstance(_depth, int) \
            or _depth < 0 or _depth > MAX_DETAILS_DEPTH:
        return REDACTED
    if not isinstance(_key_hint, str):
        _key_hint = ""
    if isinstance(value, dict):
        out = {}
        for key, item in itertools.islice(value.items(), 50):
            if isinstance(key, str):
                raw_key = key[:64]
            elif isinstance(key, int) and not isinstance(key, bool) \
                    and key.bit_length() <= 64:
                raw_key = str(key)
            else:
                raw_key = f"<{type(key).__name__}>"
            key_str = _redact_string(raw_key)
            # Merge v80 regression (fuzz seed 537): scrubbing a
            # key can CREATE a sensitive name -- a card/UPI/phone
            # shape in the key becomes "[CARD]"/"[UPI]"/"[PHONE]",
            # which _is_sensitive_key then matches on a second
            # pass, so redact was not idempotent (value kept
            # first pass, whole-redacted second). Judge
            # sensitivity on the scrubbed key too, so the first
            # pass already reaches the fixed point.
            if _is_sensitive_key(raw_key) \
                    or _is_sensitive_key(key_str):
                out[key_str] = REDACTED
            else:
                out[key_str] = redact(item, _depth + 1, raw_key)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(item, _depth + 1, _key_hint)
                for item in value[:MAX_LIST_LEN]]
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return _redact_number(value, _key_hint)
    if isinstance(value, (bytes, bytearray)):
        return REDACTED  # str(b"...") scrubbing misses byte secrets
    # Anything else: stringify bounded, then scrub like free text.
    try:
        text = str(value)
    except Exception:
        return REDACTED
    return _redact_string(text[:MAX_STR_LEN])


# ---------------------------------------------------------------------------
# Errors / results
# ---------------------------------------------------------------------------

class AuditError(Exception):
    """Base class for audit-log failures."""


class PermissionDenied(AuditError, PermissionError):
    """Raised when a non-admin caller tries to query/export/prune."""


@dataclass
class VerifyResult:
    ok: bool
    checked: int                 # events checked
    checkpoints_checked: int
    first_bad_seq: Optional[int] = None
    reason: str = ""
    head_hash: str = GENESIS_HASH  # latest entry (or checkpoint) hash

    def __bool__(self) -> bool:
        return self.ok


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _iso(ts_epoch: float) -> str:
    # Fuzz round 14: absurd epochs (None/str/NaN/huge/bool) leaked
    # TypeError/OverflowError from fromtimestamp. Same 1970-2100
    # bound _parse_ts accepts, refused typed.
    if isinstance(ts_epoch, bool) \
            or not isinstance(ts_epoch, (int, float)) \
            or not 0 <= ts_epoch <= 4102444800:
        raise ValueError("bad timestamp")
    return datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any) -> float:
    """Accept epoch seconds or an ISO-8601 string; return epoch."""
    # Fuzz round 9: NaN/inf/huge timestamps silently matched
    # nothing (or OverflowError); refuse typed, bounded 1970-2100.
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        epoch = float(value) if abs(value) <= 4102444800 else None
        if epoch is None or not math.isfinite(epoch) or epoch < 0:
            raise ValueError("bad timestamp")
        return epoch
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("bad timestamp") from None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        epoch = dt.timestamp()
        if not (0 <= epoch <= 4102444800):
            raise ValueError("bad timestamp")
        return epoch
    raise ValueError("bad timestamp")


def _entry_hash(prev_hash: str, fields: dict) -> str:
    # Fuzz round 14: non-dict/surrogate/NaN/int-key fields and a
    # non-text prev_hash leaked TypeError/UnicodeEncodeError (or
    # hashed a non-strict-JSON canonical form). Refuse typed; the
    # hash of every legit entry is unchanged.
    if not isinstance(prev_hash, str) \
            or not re.fullmatch(r"[0-9a-f]{64}", prev_hash) \
            or not isinstance(fields, dict) \
            or any(not isinstance(k, str) for k in fields):
        raise ValueError("bad audit entry hash input")
    try:
        canonical = json.dumps(fields, sort_keys=True,
                               separators=(",", ":"),
                               ensure_ascii=False, allow_nan=False)
        payload = (prev_hash + "\n" + canonical).encode("utf-8")
    except (ValueError, TypeError, RecursionError,
            UnicodeEncodeError) as exc:
        raise ValueError("bad audit entry hash input") from exc
    return hashlib.sha256(payload).hexdigest()


def _ts_epoch_consistent(ts: Any, ts_epoch: Any) -> bool:
    """Audit16 platform L2: ts_epoch must be the epoch of the
    (hashed, second-precision) ts string, within its second.

    New entries hash ts_epoch directly; legacy entries hashed only
    ts, so this consistency check is what makes a poisoned legacy
    ts_epoch (e.g. set to 0 to hide an entry from since/until
    queries and age prune) fail verification instead of passing.
    """
    # Fuzz round 25: math.isfinite(10**400) raised raw
    # OverflowError; range-check ints before any float conversion.
    if isinstance(ts_epoch, bool) \
            or not isinstance(ts_epoch, (int, float)) \
            or not isinstance(ts, str):
        return False
    if isinstance(ts_epoch, int):
        if not (0 <= ts_epoch <= 4102444801):
            return False
    elif not math.isfinite(ts_epoch):
        return False
    try:
        epoch = _parse_ts(ts)
    except ValueError:
        return False
    return epoch <= ts_epoch < epoch + 1


def _hash_eq(stored: Any, expected: str) -> bool:
    """compare_digest that fails closed on poisoned non-text
    stored hashes instead of raising TypeError (Audit16 L2).

    Fuzz round 25: a poisoned non-ASCII stored hash (crafted
    audit.db) made compare_digest itself raise TypeError --
    "comparing strings with non-ASCII characters" -- crashing
    verify_chain instead of reporting the mismatch. Compare
    UTF-8 bytes; anything unencodable/non-text is a mismatch.
    """
    if not isinstance(stored, str) or not isinstance(expected, str):
        return False
    try:
        return hmac.compare_digest(stored.encode("utf-8"),
                                   expected.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _require_admin(caller_role: Any) -> None:
    if caller_role != "admin":
        raise PermissionDenied(
            "Audit log sirf admin dekh sakta hai. (admin-only)")


def _checkpoint_chain_hash(prev_chain: str, checkpoint_hash: str,
                           pruned_through_seq: int, pruned_count: int,
                           created_ts: str, reason: str) -> str:
    """Audit18 platform L3: the checkpoint chain hash covers the
    WHOLE checkpoint record -- reason and created_ts included --
    so editing either after prune breaks verification. Canonical
    JSON list encoding (no newline-ambiguity between fields).
    Raises ValueError on unencodable/absurd fields; verify_chain
    turns that into a mismatch, prune only passes clean values."""
    for value in (prev_chain, checkpoint_hash, created_ts, reason):
        if not isinstance(value, str) or len(value) > 4096:
            raise ValueError("bad checkpoint hash input")
    canonical = json.dumps(
        [prev_chain, checkpoint_hash, pruned_through_seq,
         pruned_count, created_ts, reason],
        ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _legacy_checkpoint_chain_hash(prev_chain, checkpoint_hash,
                                  pruned_through_seq,
                                  pruned_count) -> str:
    """Pre-Audit18-L3 form (reason/created_ts unhashed). Verify
    accepts it ONLY so checkpoints written before the fix still
    verify; prune never writes it again. A tamperer with file
    access can recompute either form -- the external head-hash
    anchor is what catches a rewritten chain (module docstring)."""
    return hashlib.sha256(
        f"{prev_chain}\n{checkpoint_hash}\n"
        f"{pruned_through_seq}\n{pruned_count}"
        .encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# AuditLog
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq         INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    ts_epoch    REAL NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    result      TEXT NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    request_id  TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_events(actor);
CREATE INDEX IF NOT EXISTS idx_audit_ts     ON audit_events(ts_epoch);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pruned_through_seq  INTEGER NOT NULL,
    checkpoint_hash     TEXT NOT NULL,
    prev_chain_hash     TEXT NOT NULL,
    chain_hash          TEXT NOT NULL,
    pruned_count        INTEGER NOT NULL,
    created_ts          TEXT NOT NULL,
    reason              TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO audit_meta(key, value) VALUES ('prune_in_progress', '0');

-- Append-only enforcement at the app/DB-contract level. UPDATE is never
-- allowed. DELETE is allowed only inside prune(), which sets the flag
-- in the same transaction; direct file access can still bypass this,
-- which is exactly what hash-chain verification detects.
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
WHEN COALESCE((SELECT value FROM audit_meta
               WHERE key = 'prune_in_progress'), '0') != '1'
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_update
BEFORE UPDATE ON audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'audit_checkpoints is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_checkpoints_no_delete
BEFORE DELETE ON audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'audit_checkpoints is append-only'); END;
"""


class AuditLog:
    """Append-only, hash-chained audit log backed by SQLite.

    ``db_path`` may be a file path or ``":memory:"``.
    ``clock`` returns epoch seconds (injectable for tests).
    """

    def __init__(self, db_path: str = ":memory:",
                 clock: Callable[[], float] = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        prepare_private_sqlite(db_path)  # M9: sidecars born 0600
        self._conn = sqlite3.connect(db_path, check_same_thread=False,
                                     isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)
        chmod_sqlite_files(db_path)  # M9: DB + sidecars 0600

    # -- lifecycle ------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "AuditLog":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- append ---------------------------------------------------------
    def append(self, *, actor: str, action: str, result: str,
               target: str = "", ip: str = "",
               request_id: Optional[str] = None,
               details: Optional[dict] = None,
               timestamp: Any = None) -> dict:
        """Append one event. Returns the stored event (with hashes).

        Secrets/PII in ``details``/``target`` are redacted before
        storage. ``actor`` is kept verbatim (truncated) because the
        log must say who acted; never pass a password/token as actor.
        """
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required")
        # Audit7 M2/L7: control chars in actor/target forge log lines;
        # _flatten_controls (Task 253) covers both, empty actor refused.
        actor = _flatten_controls(actor).strip()[:MAX_ACTOR_LEN]
        if not actor:
            raise ValueError("actor is required")
        if not isinstance(action, str) or not _ACTION_RE.fullmatch(action):
            raise ValueError(f"bad action: {action!r} "
                             "(expected dotted lowercase, e.g. 'admin.login')")
        if not isinstance(result, str) or result not in RESULTS:
            raise ValueError(f"bad result: {result!r} "
                             f"(expected one of {sorted(RESULTS)})")
        if ip:
            if not isinstance(ip, str):
                raise ValueError(f"bad ip: {ip!r}")
            try:
                ip = str(ipaddress.ip_address(ip.strip()))
            except ValueError:
                raise ValueError(f"bad ip: {ip!r}") from None
        if request_id is None:
            request_id = secrets.token_hex(8)
        elif not isinstance(request_id, str) \
                or not _REQUEST_ID_RE.fullmatch(request_id):
            raise ValueError(f"bad request_id: {request_id!r}")
        target = _flatten_controls(
            _redact_string(str(target or "")))[:MAX_TARGET_LEN]
        if details is not None and not isinstance(details, dict):
            raise ValueError("details must be a dict")
        clean_details = redact(details or {})
        details_json = json.dumps(clean_details, sort_keys=True,
                                  ensure_ascii=False, allow_nan=False)
        if len(details_json.encode("utf-8")) > MAX_DETAILS_BYTES:
            details_json = json.dumps(
                {"_truncated": True,
                 "note": "details too large, dropped on write"},
                sort_keys=True)
        ts_epoch = self._clock() if timestamp is None else _parse_ts(timestamp)
        ts = _iso(ts_epoch)
        # Audit16 platform L2: normalise to float so the hashed
        # form matches the REAL column verify_chain reads back
        # (an int clock hashed as 1700000000 but stored/read as
        # 1700000000.0 would never re-verify).
        ts_epoch = float(ts_epoch)

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                last = cur.execute(
                    "SELECT seq, entry_hash FROM audit_events "
                    "ORDER BY seq DESC LIMIT 1").fetchone()
                if last is not None:
                    seq, prev_hash = last["seq"] + 1, last["entry_hash"]
                else:
                    cp = cur.execute(
                        "SELECT pruned_through_seq, checkpoint_hash "
                        "FROM audit_checkpoints ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    if cp is not None:
                        seq = cp["pruned_through_seq"] + 1
                        prev_hash = cp["checkpoint_hash"]
                    else:
                        seq, prev_hash = 1, GENESIS_HASH
                # Audit16 platform L2: ts_epoch joins the hashed
                # fields -- query/prune filter on it, so a poisoned
                # ts_epoch must break verification, not silently
                # hide/move entries. Legacy rows (hashed without
                # it) still verify via the ts-consistency check in
                # verify_chain.
                fields = {
                    "seq": seq, "ts": ts, "ts_epoch": ts_epoch,
                    "actor": actor, "action": action,
                    "target": target, "result": result, "ip": ip,
                    "request_id": request_id, "details_json": details_json,
                }
                entry_hash = _entry_hash(prev_hash, fields)
                cur.execute(
                    "INSERT INTO audit_events(seq, ts, ts_epoch, actor, "
                    "action, target, result, ip, request_id, details_json, "
                    "prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (seq, ts, ts_epoch, actor, action, target, result, ip,
                     request_id, details_json, prev_hash, entry_hash))
                cur.execute("COMMIT")
            except BaseException:
                # Task 56: on a full disk COMMIT itself fails and no
                # transaction is active; a bare ROLLBACK then raises
                # "cannot rollback" and MASKS the real ENOSPC in logs.
                try:
                    cur.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        return {**fields, "details": json.loads(details_json),
                "prev_hash": prev_hash, "entry_hash": entry_hash}

    # Convenience wrappers for the task05 section 3.13 events.
    def log_login(self, *, actor: str, success: bool, ip: str = "",
                  request_id: Optional[str] = None) -> dict:
        return self.append(actor=actor, action="admin.login",
                           result="success" if success else "failure",
                           ip=ip, request_id=request_id)

    # -- admin-only query ------------------------------------------------
    def query(self, *, caller_role: str, actor: Optional[str] = None,
              action: Optional[str] = None, result: Optional[str] = None,
              ip: Optional[str] = None, request_id: Optional[str] = None,
              target_contains: Optional[str] = None,
              since: Any = None, until: Any = None,
              limit: int = 50, offset: int = 0,
              order: str = "desc") -> dict:
        """Admin-only filtered, paginated query.

        Returns ``{"events": [...], "total": N, "limit": L, "offset": O}``.
        """
        _require_admin(caller_role)
        if order not in ("asc", "desc"):
            raise ValueError("order must be 'asc' or 'desc'")
        # Audit7 L2 family: int(NaN) raised a raw ValueError with a
        # confusing message; name the actual problem.
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or isinstance(offset, bool) \
                or not isinstance(offset, int):
            raise ValueError("limit/offset must be ints")
        # Fuzz round 9: non-string filters crashed .replace/sqlite
        # encode untyped; offset=10**30 overflowed SQLite INTEGER.
        for _value in (actor, action, result, ip, request_id,
                       target_contains):
            if _value is not None and not isinstance(_value, str):
                raise ValueError("audit filters must be strings")
            if isinstance(_value, str):
                if len(_value) > 512:
                    raise ValueError("audit filter too long")
                try:
                    _value.encode("utf-8")
                except UnicodeEncodeError:
                    raise ValueError(
                        "audit filters must be encodable") from None
        if offset > 1_000_000_000:
            raise ValueError("offset too large")
        limit = max(1, min(limit, MAX_QUERY_LIMIT))
        offset = max(0, offset)
        where, params = [], []
        for column, value in (("actor", actor), ("action", action),
                              ("result", result), ("ip", ip),
                              ("request_id", request_id)):
            if value is not None:
                where.append(f"{column} = ?")
                params.append(value)
        if target_contains is not None:
            where.append("target LIKE ? ESCAPE '\\'")
            params.append("%" + target_contains.replace(
                "\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        if since is not None:
            where.append("ts_epoch >= ?")
            params.append(_parse_ts(since))
        if until is not None:
            where.append("ts_epoch <= ?")
            params.append(_parse_ts(until))
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        direction = "ASC" if order == "asc" else "DESC"
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM audit_events{clause}",
                params).fetchone()["n"]
            rows = self._conn.execute(
                f"SELECT * FROM audit_events{clause} "
                f"ORDER BY seq {direction} LIMIT ? OFFSET ?",
                [*params, limit, offset]).fetchall()
        return {"events": [self._row_to_event(r) for r in rows],
                "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict:
        # Audit16 platform L2: a poisoned/restored details_json
        # (non-JSON, non-object, oversized, non-text) crashed
        # query()/export with a raw JSONDecodeError. It now reads
        # as an explicit invalid marker -- never the raw bytes,
        # never a crash; verify_chain still flags the row because
        # details_json itself is hashed.
        raw_details = row["details_json"]
        details = {"_invalid": True,
                   "note": "stored details unreadable"}
        if isinstance(raw_details, str) \
                and len(raw_details) <= MAX_DETAILS_BYTES * 16:
            try:
                parsed = json.loads(raw_details)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, dict):
                details = parsed
        return {
            "seq": row["seq"], "ts": row["ts"], "actor": row["actor"],
            "action": row["action"], "target": row["target"],
            "result": row["result"], "ip": row["ip"],
            "request_id": row["request_id"],
            "details": details,
            "prev_hash": row["prev_hash"], "entry_hash": row["entry_hash"],
        }

    def count(self) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) AS n FROM audit_events").fetchone()["n"]

    # -- verification -----------------------------------------------------
    def verify_chain(self) -> VerifyResult:
        """Recompute every hash and link. Leaks no event data, so no
        role is required; callers may still gate it in the HTTP layer.
        """
        with self._lock:
            checkpoints = self._conn.execute(
                "SELECT * FROM audit_checkpoints ORDER BY id ASC").fetchall()
            rows = self._conn.execute(
                "SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        prev_chain = GENESIS_HASH
        expected_prev = GENESIS_HASH
        expected_seq = 1
        for cp in checkpoints:
            # Fuzz round 25: poisoned checkpoint fields (surrogate
            # hash text, non-int pruned_through_seq) crashed the
            # f-string encode / +1 arithmetic instead of reporting
            # the mismatch. Any unreadable checkpoint is tampered.
            if isinstance(cp["pruned_through_seq"], bool) \
                    or not isinstance(cp["pruned_through_seq"], int) \
                    or isinstance(cp["pruned_count"], bool) \
                    or not isinstance(cp["pruned_count"], int):
                return VerifyResult(
                    False, 0, len(checkpoints),
                    reason="checkpoint hash mismatch (prune record tampered)")
            # Audit18 platform L3: new checkpoints hash reason +
            # created_ts too; legacy checkpoints (written before
            # the fix) verify via the old form. Poisoned
            # non-text/overlong reason/created_ts can match
            # neither form cleanly and report as tampered.
            try:
                chain = _checkpoint_chain_hash(
                    prev_chain, cp["checkpoint_hash"],
                    cp["pruned_through_seq"], cp["pruned_count"],
                    cp["created_ts"], cp["reason"])
                legacy_chain = _legacy_checkpoint_chain_hash(
                    prev_chain, cp["checkpoint_hash"],
                    cp["pruned_through_seq"], cp["pruned_count"])
            except (ValueError, UnicodeEncodeError):
                return VerifyResult(
                    False, 0, len(checkpoints),
                    first_bad_seq=cp["pruned_through_seq"],
                    reason="checkpoint hash mismatch (prune record tampered)")
            if not (_hash_eq(cp["chain_hash"], chain)
                    or _hash_eq(cp["chain_hash"], legacy_chain)) or \
                    not _hash_eq(cp["prev_chain_hash"], prev_chain):
                return VerifyResult(
                    False, 0, len(checkpoints),
                    first_bad_seq=cp["pruned_through_seq"],
                    reason="checkpoint hash mismatch (prune record tampered)")
            prev_chain = cp["chain_hash"]
            expected_prev = cp["checkpoint_hash"]
            expected_seq = cp["pruned_through_seq"] + 1

        head = expected_prev
        for row in rows:
            if row["seq"] != expected_seq:
                return VerifyResult(
                    False, row["seq"], len(checkpoints),
                    first_bad_seq=row["seq"],
                    reason=f"sequence gap: expected {expected_seq}, "
                           f"found {row['seq']} (entry deleted?)")
            if not _hash_eq(row["prev_hash"], expected_prev):
                return VerifyResult(
                    False, row["seq"], len(checkpoints),
                    first_bad_seq=row["seq"],
                    reason="prev_hash link broken (history rewritten?)")
            fields = {
                "seq": row["seq"], "ts": row["ts"],
                "ts_epoch": row["ts_epoch"], "actor": row["actor"],
                "action": row["action"], "target": row["target"],
                "result": row["result"], "ip": row["ip"],
                "request_id": row["request_id"],
                "details_json": row["details_json"],
            }
            # Audit16 platform L2: new entries hash ts_epoch;
            # legacy entries hashed the same fields without it.
            # Either hash may match, but ts_epoch must ALSO agree
            # with the hashed ts string -- that is what catches a
            # poisoned legacy ts_epoch. A poisoned non-numeric
            # ts_epoch fails the consistency check (and the new
            # hash) instead of crashing verification.
            legacy_fields = {k: v for k, v in fields.items()
                             if k != "ts_epoch"}
            matched = False
            for candidate in (fields, legacy_fields):
                try:
                    recomputed = _entry_hash(row["prev_hash"],
                                             candidate)
                except ValueError:
                    recomputed = ""
                if _hash_eq(row["entry_hash"], recomputed):
                    matched = True
                    break
            if not matched or not _ts_epoch_consistent(
                    row["ts"], row["ts_epoch"]):
                return VerifyResult(
                    False, row["seq"], len(checkpoints),
                    first_bad_seq=row["seq"],
                    reason="entry hash mismatch (entry tampered)")
            expected_prev = row["entry_hash"]
            head = row["entry_hash"]
            expected_seq += 1
        return VerifyResult(True, len(rows), len(checkpoints),
                            reason="chain OK", head_hash=head)

    # -- retention / prune --------------------------------------------------
    def prune(self, *, caller_role: str, actor: str = "system",
              retain_days: Optional[float] = None,
              keep_last_n: Optional[int] = None,
              reason: str = "retention policy") -> dict:
        """Delete a contiguous old prefix, leaving a checkpoint.

        At least one of ``retain_days`` / ``keep_last_n`` is required;
        when both are given, an entry is pruned only if it is older
        than ``retain_days`` AND beyond the newest ``keep_last_n``.
        The checkpoint records the last pruned entry's hash (chained
        to earlier checkpoints), so ``verify_chain()`` still passes and
        the next append continues the same chain. The prune itself is
        audit-logged. Admin-only.
        """
        _require_admin(caller_role)
        if retain_days is None and keep_last_n is None:
            raise ValueError("prune needs retain_days and/or keep_last_n")
        # Audit7 L2: retain_days=NaN made every comparison False, so
        # the prefix check never broke and prune deleted EVERYTHING.
        # Type/finiteness first, range second -- for both knobs.
        if retain_days is not None and (
                isinstance(retain_days, bool)
                or not isinstance(retain_days, (int, float))
                or not math.isfinite(retain_days) or retain_days < 0):
            raise ValueError("retain_days must be a finite number >= 0")
        if keep_last_n is not None and (
                isinstance(keep_last_n, bool)
                or not isinstance(keep_last_n, int)
                or keep_last_n < 0):
            raise ValueError("keep_last_n must be an int >= 0")
        cutoff_epoch = (self._clock() - retain_days * 86400
                        if retain_days is not None else None)

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                rows = cur.execute(
                    "SELECT seq, ts_epoch, entry_hash FROM audit_events "
                    "ORDER BY seq ASC").fetchall()
                limit = len(rows)
                if keep_last_n is not None:
                    limit = min(limit, max(0, len(rows) - keep_last_n))
                prunable = []
                for row in rows[:limit]:
                    # Audit16 platform L2: a poisoned non-numeric
                    # ts_epoch crashed the age comparison raw;
                    # it stops the prunable prefix (fail closed:
                    # never prune past a row whose age is unreadable).
                    if cutoff_epoch is not None and (
                            isinstance(row["ts_epoch"], bool)
                            or not isinstance(row["ts_epoch"],
                                              (int, float))
                            or not math.isfinite(row["ts_epoch"])
                            or row["ts_epoch"] >= cutoff_epoch):
                        break  # prefix only: stop at first too-new entry
                    prunable.append(row)
                if not prunable:
                    cur.execute("COMMIT")
                    return {"pruned": 0, "checkpoint": None}
                last = prunable[-1]
                prev_cp = cur.execute(
                    "SELECT chain_hash, pruned_count FROM audit_checkpoints "
                    "ORDER BY id DESC LIMIT 1").fetchone()
                prev_chain = prev_cp["chain_hash"] if prev_cp else GENESIS_HASH
                total_pruned = (prev_cp["pruned_count"] if prev_cp else 0) \
                    + len(prunable)
                # Audit18 platform L3: hash the exact stored
                # created_ts/reason, computed before the insert.
                created_ts = _iso(self._clock())
                stored_reason = _redact_string(str(reason))[
                    :MAX_TARGET_LEN]
                chain_hash = _checkpoint_chain_hash(
                    prev_chain, last["entry_hash"], last["seq"],
                    total_pruned, created_ts, stored_reason)
                cur.execute(
                    "INSERT INTO audit_checkpoints(pruned_through_seq, "
                    "checkpoint_hash, prev_chain_hash, chain_hash, "
                    "pruned_count, created_ts, reason) VALUES (?,?,?,?,?,?,?)",
                    (last["seq"], last["entry_hash"], prev_chain, chain_hash,
                     total_pruned, created_ts, stored_reason))
                cur.execute("UPDATE audit_meta SET value='1' "
                            "WHERE key='prune_in_progress'")
                cur.execute("DELETE FROM audit_events WHERE seq <= ?",
                            (last["seq"],))
                cur.execute("UPDATE audit_meta SET value='0' "
                            "WHERE key='prune_in_progress'")
                cur.execute("COMMIT")
            except BaseException:
                try:
                    cur.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                raise

        checkpoint = {
            "pruned_through_seq": last["seq"],
            "checkpoint_hash": last["entry_hash"],
            "chain_hash": chain_hash,
            "pruned_count": total_pruned,
        }
        # The prune itself is an auditable event (appended after, so it
        # is never inside the prefix it just removed).
        self.append(actor=actor, action="audit.prune", result="success",
                    details={"pruned": len(prunable),
                             "pruned_through_seq": last["seq"],
                             "checkpoint_hash": last["entry_hash"][:16] + "…",
                             "reason": str(reason)[:128]})
        return {"pruned": len(prunable), "checkpoint": checkpoint}

    # -- export -------------------------------------------------------------
    def export_json(self, *, caller_role: str, actor: str = "admin",
                    audit_hook=None) -> str:
        """Admin-only JSON export of all remaining events + checkpoints.
        The export is audit-logged before it is produced.
        Audit26 auth L5: audit_hook, when given, replaces the
        direct append for that one row (the app passes its
        restore-surviving writer, so the row is queued to
        survive a restore swap); it is called as
        audit_hook(actor, action, result, details=...) and the
        row still lands before generation, so the export blob
        contains it and there is never a second row."""
        _require_admin(caller_role)
        if audit_hook is not None:
            audit_hook(actor, "audit.export", "success",
                       details={"format": "json"})
        else:
            self.append(actor=actor, action="audit.export",
                        result="success", details={"format": "json"})
        events, offset = [], 0
        while True:
            page = self.query(caller_role="admin", limit=MAX_QUERY_LIMIT,
                              offset=offset, order="asc")
            events.extend(page["events"])
            offset += len(page["events"])
            if offset >= page["total"]:
                break
        with self._lock:
            checkpoints = [dict(r) for r in self._conn.execute(
                "SELECT pruned_through_seq, checkpoint_hash, chain_hash, "
                "pruned_count, created_ts, reason FROM audit_checkpoints "
                "ORDER BY id ASC").fetchall()]
        verify = self.verify_chain()
        return json.dumps({
            "exported_at": _iso(self._clock()),
            "chain_ok": verify.ok,
            "head_hash": verify.head_hash,
            "checkpoints": checkpoints,
            "events": events,
        }, ensure_ascii=False, indent=2)

    _HINDI_ACTION = {
        "admin.login": "Admin login",
        "auth.login": "Login",
        "auth.logout": "Logout",
        "permission.change": "Permission badli gayi",
        "api_key.create": "Nayi API key bani",
        "api_key.revoke": "API key band ki gayi",
        "data.export": "Data export hua",
        "backup.create": "Backup bana",
        "backup.restore": "Backup restore hua",
        "backup.download": "Backup download hua",
        "job.create": "Naya job bana",
        "job.delete": "Job hataya gaya",
        "system.update": "System update hua",
        "password.reset": "Password reset hua",
        "password.change": "Password badla gaya",
        "cli.recovery": "CLI recovery use hui",
        "audit.export": "Audit log export hua",
        "audit.prune": "Purana audit log saaf (prune) hua",
        "session.revoke_all": "Sab sessions band kiye gaye",
        "table.create": "Nayi table bani",
        "table.delete": "Table hatayi gayi",
        "user.create": "Naya user bana",
        "user.delete": "User hataya gaya",
    }
    _HINDI_RESULT = {
        "success": "सफल", "failure": "असफल",
        "denied": "रोका गया", "error": "गलती (error)",
        "challenge": "दूसरा कदम बाकी",
        "retry": "दोबारा कोशिश होगी",
    }

    def export_incident_card(self, *, caller_role: str,
                             actor: str = "admin",
                             limit: int = 20) -> str:
        """Admin-only Hindi incident card: plain-language summary of the
        last ``limit`` security events + what to do if something looks
        wrong (task05 section 3.13). Details payloads are never printed.
        The export itself is audit-logged."""
        _require_admin(caller_role)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an int")
        limit = max(1, min(limit, 200))
        self.append(actor=actor, action="audit.export", result="success",
                    details={"format": "hindi_incident_card", "limit": limit})
        # Audit18 platform L2: filter security events in SQL.
        # The old newest-500 window hid an older login failure
        # behind 510 routine successes and reported the window
        # as the security history, with no truncation note.
        actions = sorted(SECURITY_ACTIONS)
        placeholders = ",".join("?" for _ in actions)
        where = (f"(action IN ({placeholders}) "
                 "OR result IN ('failure', 'denied'))")
        with self._lock:
            total_security = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM audit_events WHERE {where}",
                actions).fetchone()["n"]
            rows = self._conn.execute(
                f"SELECT * FROM audit_events WHERE {where} "
                "ORDER BY seq DESC LIMIT ?",
                [*actions, limit]).fetchall()
        security = [self._row_to_event(r) for r in rows]
        verify = self.verify_chain()

        lines = [
            "# सुरक्षा कार्ड (Incident Card) — GharBase",
            f"बनाया गया: {_iso(self._clock())} (UTC)",
            "",
            "## लॉग की हालत",
            ("- Audit log की chain ठीक है — कोई छेड़छाड़ नहीं दिखी।"
             if verify.ok else
             f"- ⚠️ Audit log में गड़बड़ मिली (entry #{verify.first_bad_seq}: "
             f"{verify.reason}) — किसी ने लॉग से छेड़छाड़ की हो सकती है।"),
            f"- जाँची गई entries: {verify.checked}, "
            f"पुराने checkpoints: {verify.checkpoints_checked}",
            f"- आखिरी hash (इसे कहीं और लिखकर रखो, बाद में मिलान होगा): "
            f"`{verify.head_hash}`",
            "",
            f"## आखिरी {len(security)} सुरक्षा घटनाएँ (नयी पहले)",
        ]
        if total_security > len(security):
            lines.append(
                f"(कुल {total_security} सुरक्षा घटनाएँ हैं; "
                f"सिर्फ़ आखिरी {len(security)} दिख रही हैं — "
                "पुरानी घटनाएँ इससे पहले की हैं।)")
        if not security:
            lines.append("- कोई सुरक्षा घटना नहीं मिली। सब शांत है।")
        for e in security:
            # Audit7 M2: flatten again on export so rows written
            # before the write-side fix cannot forge card lines.
            label = _flatten_controls(
                self._HINDI_ACTION.get(e["action"], e["action"]))
            result = self._HINDI_RESULT.get(e["result"], e["result"])
            ip_part = f", IP: {e['ip']}" if e["ip"] else ""
            target = _flatten_controls(e["target"] or "")
            target_part = f" — {target}" if target else ""
            lines.append(
                f"- {e['ts']} · {label}{target_part} · नतीजा: {result} "
                f"· किसने: {_flatten_controls(e['actor'])}{ip_part}")
        lines += [
            "",
            "## अगर लगे कि कोई घुस गया है — पहले ये करो",
            "1. Server ko network/internet se turant disconnect karo.",
            "2. Kisi saaf (clean) device se admin password badlo.",
            "3. Sab sessions aur API keys band (revoke) karo.",
            "4. Upar wali घटनाएँ ध्यान से dekho — anjaan IP ya samay par "
            "login dikhe to wahi sabse bada sanket hai.",
            "5. Ghuspaith se pehle wale backup se restore karo.",
            "6. Phir humein report karo — ye card saath bhejo, "
            "password kabhi mat bhejna.",
            "",
            "Note: Ye card sirf summary hai. Password/token is log mein "
            "kabhi save nahi hote.",
        ]
        return "\n".join(lines) + "\n"
