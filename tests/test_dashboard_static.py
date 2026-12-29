#!/usr/bin/env python3
"""Static checks for the GharBase dashboard (Task 18). Stdlib only, offline.

Checks (no server needed):
1. No external URLs / CDN / framework references in index.html, app.css, app.js
   (only same-origin relative paths like /static/... and /api/...).
2. No HTML-string rendering: the token for assigning markup strings must not
   appear at all in app.js (stronger than "not with variables"), and neither
   may eval / document.write / insertAdjacentHTML.
3. All three languages (hi, hinglish, en) define exactly the same key set,
   every data-i18n key used in index.html exists in all three, and key
   strings are non-empty in every language.
4. Accessibility basics: every static <input>/<select>/<textarea> has an id
   with a matching <label for=...> (or aria-label); lang switcher present;
   Hindi is the default (html lang="hi", Hindi button active).
5. API contract markers: envelope handling, X-CSRF-Token header, and the
   expected endpoint paths are present in app.js.
6. Dark mode + mobile: prefers-color-scheme and viewport meta present.

Run: python3 tests/test_dashboard_static.py   (exit 0 = all pass)
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "gharbase" / "dashboard"
HTML = (HERE / "index.html").read_text(encoding="utf-8")
CSS = (HERE / "app.css").read_text(encoding="utf-8")
JS = (HERE / "app.js").read_text(encoding="utf-8")

failures = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ((" — " + detail) if detail and not ok else ""))
    if not ok:
        failures.append(name)


# 1. No external URLs -------------------------------------------------------
for label, text in (("index.html", HTML), ("app.css", CSS), ("app.js", JS)):
    ext = re.findall(r"https?://[^\s\"')]+|//[a-z0-9.-]+\.[a-z]{2,}/", text, re.I)
    check(f"no external URLs in {label}", not ext, str(ext[:3]))
    check(f"no @import/url() remote in {label}",
          "@import" not in text and not re.search(r"url\(\s*['\"]?https?:", text))
check("no CDN/framework names",
      not re.search(r"\b(cdn|unpkg|jsdelivr|jquery|react|vue|angular|tailwind|bootstrap)\b",
                    HTML + CSS + JS, re.I))

# 2. No HTML-string rendering ----------------------------------------------
for token in ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML",
              "document.write", "eval(", "new Function"):
    check(f"app.js has no {token}", token not in JS)
check("app.js renders via textContent", JS.count("textContent") >= 10,
      f"count={JS.count('textContent')}")

# 3. Three languages, same keys ---------------------------------------------
def lang_block(lang):
    m = re.search(r'"' + lang + r'":\s*\{(.*?)\n  \}', JS, re.S)
    return m.group(1) if m else ""

blocks = {lang: lang_block(lang) for lang in ("hi", "hinglish", "en")}
for lang, block in blocks.items():
    check(f"language block present: {lang}", bool(block))

def keys_of(block):
    return re.findall(r'"([a-z_]+)":\s*"', block)

key_sets = {lang: set(keys_of(b)) for lang, b in blocks.items()}
check("hi/hinglish/en define identical key sets",
      key_sets["hi"] == key_sets["hinglish"] == key_sets["en"],
      str({k: sorted(v) for k, v in key_sets.items()}))
check("at least 50 strings per language", len(key_sets["hi"]) >= 50,
      f"count={len(key_sets['hi'])}")

# every value non-empty, per language
for lang, block in blocks.items():
    pairs = re.findall(r'"([a-z_]+)":\s*"([^"]*)"', block)
    empty = [k for k, v in pairs if not v.strip()]
    check(f"no empty strings in {lang}", not empty, str(empty))

# key strings explicitly required by the brief
KEY_STRINGS = ["login_title", "setup_title", "tables_title", "create_table_title",
               "add_row_title", "edit_row_title", "files_title", "upload_btn",
               "backup_title", "backup_create", "board_title", "logout",
               "delete", "edit", "save_row", "need_login", "search_btn", "search_clear",
               "prev_page", "next_page", "page_size", "page_info",
               "rows_no_results", "invalid_name"]
for key in KEY_STRINGS:
    check(f"key string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))

# every data-i18n key in HTML exists in all languages
html_keys = set(re.findall(r'data-i18n="([a-z_]+)"', HTML))
missing = html_keys - key_sets["hi"]
check("all data-i18n keys exist in STRINGS", not missing, str(sorted(missing)))

# 4. Accessibility / defaults ----------------------------------------------
check('html lang="hi" (Hindi default)', '<html lang="hi">' in HTML)
check("Hindi switcher button active by default",
      re.search(r'data-lang="hi" class="active"', HTML) is not None)
for lang in ("hi", "hinglish", "en"):
    check(f"language button: {lang}", f'data-lang="{lang}"' in HTML)
check("viewport meta (mobile)", 'name="viewport"' in HTML)
check("dark mode CSS", "prefers-color-scheme: dark" in CSS)
check("skip link", 'class="skip"' in HTML)
check("aria-live regions", HTML.count("aria-live") >= 2)

label_fors = set(re.findall(r'<label[^>]+for="([^"]+)"', HTML))
unlabelled = []
for tag in re.findall(r"<(?:input|select|textarea)\b[^>]*>", HTML):
    idm = re.search(r'id="([^"]+)"', tag)
    if "aria-label=" in tag:
        continue
    if not idm or idm.group(1) not in label_fors:
        unlabelled.append(tag)
check("every static form field has a <label for>", not unlabelled, str(unlabelled))
check("dynamic fields get labels (htmlFor in JS)", "htmlFor" in JS)

# pages present
for view in ("board", "login", "setup", "tables", "rows", "files", "backup"):
    check(f"page/view present: {view}", f'id="view-{view}"' in HTML)

# 5. API contract ------------------------------------------------------------
check("CSRF header sent", '"X-CSRF-Token"' in JS)
check("envelope ok check", "body.ok !== true" in JS)
check("trilingual error messages used",
      all(s in JS for s in ("message_hi", "message_hinglish", "message_en")))
check("same-origin credentials", 'credentials: "same-origin"' in JS)
for path in ("/health", "/api/v1/board", "/api/v1/auth/me", "/api/v1/auth/login",
             "/api/v1/setup", "/api/v1/auth/logout", "/api/v1/tables",
             "/rows", "/api/v1/files", "/api/v1/backup"):
    check(f"endpoint referenced: {path}", path in JS)
check("row create/edit/delete verbs",
      all(v in JS for v in ('"POST"', '"PATCH"', '"DELETE"')))
check("upload is raw body with filename query", "?filename=" in JS)
check("ids/names URL-encoded", JS.count("encodeURIComponent") >= 5)

# Task 37: pagination + search UI
for element_id in ("rows-search", "rows-search-column", "rows-search-btn",
                   "rows-search-clear", "rows-prev", "rows-next",
                   "rows-page-info", "rows-page-size"):
    check(f"pagination/search element: {element_id}", f'id="{element_id}"' in HTML)
check("rows request sends limit+offset",
      '"&offset="' in JS or "&offset=" in JS)
check("search filter built from mode with JSON value",
      '":" + op + ":"' in JS and "JSON.stringify(state.rowsSearchQuery)" in JS)
# Task 67: multi-term search UI, contains phrase mode kept
for element_id in ("rows-search-mode", "rows-search-hint"):
    check(f"search mode element: {element_id}", f'id="{element_id}"' in HTML)
check("search mode defaults to all-words (search operator)",
      'value="search" selected' in HTML and 'rowsSearchMode: "search"' in JS)
check("contains phrase mode still available",
      'value="contains"' in HTML and '"contains" ? "contains"' in JS)
# Task 111: Hindi-aware search mode
check("search_hi mode available + wired",
      'value="search_hi"' in HTML and '"search_hi" ? "search_hi" : "search"' in JS)
check("Hindi placeholder example in shell + strings",
      'placeholder="जैसे: किताब मोहल्ला"' in HTML
      and '"search_placeholder": "जैसे: किताब मोहल्ला"' in JS)
check("placeholder i18n wired", "data-i18n-placeholder" in HTML
      and "data-i18n-placeholder" in JS)
for key in ("search_mode", "search_mode_all", "search_mode_phrase", "search_mode_hi",
            "search_placeholder", "search_hint"):
    check(f"search string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("hint explains AND semantics + short-word fallback (hi)",
      "हर शब्द मिलना चाहिए" in JS and "3 अक्षर से कम" in JS)
check("hint explains AND semantics + short-word fallback (en)",
      "every word must match" in JS and "under 3 letters" in JS)
check("mode change re-runs active search",
      'el("rows-search-mode").addEventListener("change"' in JS)
check("page info from server total", "state.rowsTotal" in JS and "data.total" in JS)
check("file download link present", '"/api/v1/files/" + encodeURIComponent(file.id)' in JS)
check("flash survives hash change", "keepFlash" in JS)
check("table deep-link fetches fresh describe",
      'api("GET", "/api/v1/tables/" + encodeURIComponent(name))' in JS)
check("Hindi error-code fallback", "err_unauthenticated" in JS)
check("double-submit guard", "function busy(" in JS)

# Task 62: API keys + jobs UI
for view in ("keys", "jobs"):
    check(f"page/view present: {view}", f'id="view-{view}"' in HTML)
    check(f"nav link present: {view}", f'data-nav="{view}"' in HTML)
for element_id in ("key-name", "key-scope-action", "key-scope-table",
                   "key-scope-add", "key-scopes-chosen", "key-ttl",
                   "key-ttl-never-warning", "key-rate", "create-key-submit",
                   "key-reveal", "key-raw", "key-copy-btn", "key-hide-btn",
                   "keys-list", "keys-empty", "jobs-queued", "jobs-running",
                   "jobs-done", "jobs-dead", "jobs-zombie",
                   "jobs-zombie-warning", "jobs-body", "jobs-empty",
                   "schedules-list", "schedules-empty", "jobs-refresh-btn"):
    check(f"keys/jobs element: {element_id}", f'id="{element_id}"' in HTML)
for key in ("nav_keys", "nav_jobs", "keys_title", "key_reveal_warning",
            "key_scope_add", "key_ttl_never_warning", "key_rotate",
            "key_revoke", "confirm_revoke_key", "jobs_title",
            "jobs_zombie_warning", "schedules_title"):
    check(f"key string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("api-keys endpoint referenced", "/api/v1/api-keys" in JS)
check("jobs endpoint referenced", "/api/v1/jobs" in JS)
check("rotate path built with encoded id",
      '"/api/v1/api-keys/" + encodeURIComponent(key.id) + "/rotate"' in JS)
check("revoke uses DELETE on encoded id",
      'api("DELETE",\n            "/api/v1/api-keys/" + encodeURIComponent(key.id))' in JS
      or '"/api/v1/api-keys/" + encodeURIComponent(key.id)' in JS)
check("raw key reveal + clear on hide",
      'el("key-raw").value = raw' in JS and 'el("key-raw").value = "";' in JS)
check("raw key never kept in state", "state.rawKey" not in JS and "raw_key" in JS)
check("copy button uses clipboard with manual fallback",
      "navigator.clipboard.writeText" in JS and "key_copy_manual" in JS)
check("scope picker builds action:table scopes",
      'action + ":" + table' in JS and "chosenScopes" in JS)
check("never-expire sends ttl_seconds null", "ttl_seconds:" in JS and '"never"' in JS)
check("admin scope option gated for members",
      "key-scope-admin-option" in JS and "isAdmin()" in JS)
check("jobs nav admin-only", 'state.user.role === "admin"' in JS)
check("zombie warning rendered from count",
      "zombie_count" in JS and "jobs_zombie_warning" in JS)
check("schedules rendered", "schedules" in JS and "schedule_every" in JS)
check("key list shows prefix+scopes, not raw",
      "key.prefix" in JS and "key.scopes" in JS)

# Task 149: webhook admin UI
check("page/view present: webhooks", 'id="view-webhooks"' in HTML)
check("nav link present: webhooks", 'data-nav="webhooks"' in HTML)
for element_id in ("webhook-form", "webhook-name", "webhook-url",
                   "webhook-event-created", "webhook-event-updated",
                   "webhook-event-deleted", "webhook-tables",
                   "webhook-fields", "webhook-enabled", "webhook-submit",
                   "webhook-cancel-edit", "webhook-secret-reveal",
                   "webhook-secret-raw", "webhook-secret-copy-btn",
                   "webhook-secret-hide-btn", "webhooks-list",
                   "webhooks-empty", "webhooks-counts"):
    check(f"webhook element: {element_id}", f'id="{element_id}"' in HTML)
for key in ("nav_webhooks", "webhooks_title", "webhooks_note",
            "webhook_secret_warning", "webhook_create_btn",
            "webhook_save_btn", "webhook_test", "webhook_rotate",
            "webhook_delete", "webhooks_empty",
            "webhook_address_keep_note", "webhook_confirm_delete"):
    check(f"key string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("webhooks endpoint referenced", '"/api/v1/webhooks"' in JS)
check("webhook test/rotate paths built with encoded id",
      'base + "/test"' in JS and 'base + "/rotate-secret"' in JS
      and "encodeURIComponent(hook.id)" in JS)
check("secret reveal + clear on hide, never in state",
      'el("webhook-secret-raw").value = raw' in JS
      and 'el("webhook-secret-raw").value = "";' in JS
      and "state.webhookSecret" not in JS)
check("masked-query edit omits address",
      "if (url) payload.url = url;" in JS
      and "webhook_address_keep_note" in JS)
check("webhooks nav admin-only", "webhooksNav.hidden" in JS)
check("webhook Hindi SSRF note in shell", "private/local" in HTML)

# Task 66: encrypted backup UI
for element_id in ("enc-backup-password", "enc-backup-password2",
                   "enc-backup-create-btn", "enc-backup-unavailable",
                   "restore-password"):
    check(f"enc backup element: {element_id}", f'id="{element_id}"' in HTML)
for key in ("enc_backup_title", "enc_backup_note", "enc_backup_confirm",
            "enc_backup_unavailable", "restore_password"):
    check(f"enc backup string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("enc backup endpoint + password header in JS",
      "/api/v1/backup/encrypted" in JS and "X-Backup-Password" in JS)
check("restore accepts .gbenc", ".gbenc" in HTML)
check("password fields cleared after enc create",
      'el("enc-backup-password").value = ""' in JS)

# Task 87: backup schedule UI
for element_id in ("sched-enabled", "sched-cadence", "sched-weekday",
                   "sched-time", "sched-retention", "sched-save-btn",
                   "sched-run-btn", "sched-status", "sched-failures"):
    check(f"backup schedule element: {element_id}",
          f'id="{element_id}"' in HTML)
for key in ("sched_title", "sched_note", "sched_enabled", "sched_daily",
            "sched_weekly", "sched_retention_note", "sched_last",
            "sched_next", "sched_failures", "sched_no_failures",
            "weekday_mon", "weekday_sun"):
    check(f"schedule string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("schedule endpoints referenced",
      "/api/v1/backup/schedule" in JS
      and "/api/v1/backup/schedule/run" in JS)
check("schedule note says plain, not encrypted (hi)",
      "encrypted नहीं होगा" in JS and "password machine पर रखना पड़ेगा" in JS)
check("schedule note says plain, not encrypted (en)",
      "will NOT be password-encrypted" in JS)
check("retention note scoped: schedule deletes scheduled only, "
      "manual newest-20, encrypted/safety kept (hi)",
      "Schedule सिर्फ़ scheduled backup मिटाता है" in JS
      and "सबसे नए 20 रखे जाते हैं" in JS
      and "encrypted और safety backup नहीं मिटते" in JS)
check("failures rendered, not hidden",
      "recent_failures" in JS and "sched-failures" in JS)
check("last/next/count rendered from server status",
      all(s in JS for s in ("last_backup", "next_run", "scheduled_count")))
check("retention input bounded 1-100",
      'id="sched-retention"' in HTML and 'min="1"' in HTML
      and 'max="100"' in HTML)
check("weekday options Mon-Sun values 0-6",
      all(f'value="{d}"' in HTML for d in range(7)))
# Task 101: MFA dashboard UI
check("page/view present: account", 'id="view-account"' in HTML)
check("nav link present: account", 'data-nav="account"' in HTML)
for element_id in ("mfa-login-form", "mfa-login-code", "mfa-login-submit",
                   "mfa-login-cancel", "mfa-status", "mfa-status-detail",
                   "mfa-enrol-form", "mfa-enrol-password", "mfa-enrol-submit",
                   "mfa-secret-reveal", "mfa-secret", "mfa-otpauth-uri",
                   "mfa-secret-copy-btn", "mfa-secret-hide-btn",
                   "mfa-confirm-form", "mfa-confirm-code", "mfa-confirm-submit",
                   "mfa-recovery-reveal", "mfa-recovery-codes",
                   "mfa-recovery-copy-btn", "mfa-recovery-hide-btn",
                   "mfa-regen-form", "mfa-regen-password", "mfa-regen-code",
                   "mfa-disable-form", "mfa-disable-password",
                   "mfa-disable-code", "mfa-admin-card", "mfa-users-list",
                   "mfa-users-empty"):
    check(f"mfa element: {element_id}", f'id="{element_id}"' in HTML)
for key in ("nav_account", "account_title", "mfa_status_on",
            "mfa_enrol_note", "mfa_secret_warning", "mfa_recovery_warning",
            "mfa_disable_confirm", "mfa_regen_confirm", "mfa_login_title",
            "mfa_admin_note", "mfa_admin_confirm"):
    check(f"mfa string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
for path in ("/api/v1/auth/mfa/status", "/api/v1/auth/mfa/enrol",
             "/api/v1/auth/mfa/confirm", "/api/v1/auth/mfa/disable",
             "/api/v1/auth/mfa/recovery-codes", "/api/v1/auth/login/mfa",
             "/api/v1/auth/users"):
    check(f"mfa endpoint referenced: {path}", path in JS)
check("admin reset path built with encoded id",
      '"/api/v1/auth/users/" + encodeURIComponent(user.id) + "/reset-mfa"'
      in JS)
check("login second step from mfa_required + challenge",
      "data.mfa_required" in JS and "challenge_token: state.mfaChallenge" in JS)
check("challenge never persisted",
      "localStorage.setItem(\"gb_mfa" not in JS
      and "sessionStorage" not in JS)
check("secret reveal + clear on hide/confirm/logout",
      'el("mfa-secret").value = data.secret' in JS
      and JS.count('el("mfa-secret").value = ""') >= 2
      and "clearMfaSecrets" in JS)
check("recovery codes reveal + clear on hide",
      'codes.join("\\n")' in JS
      and JS.count('el("mfa-recovery-codes").value = ""') >= 2)
check("secret/codes never kept in state",
      "state.mfaSecret" not in JS and "state.recoveryCodes" not in JS)
check("no QR claim in enrol note (hi)",
      "QR code नहीं बनता" in JS)
check("account nav login-gated",
      'querySelector(\'[data-nav="account"]\')' in JS)
check("admin card admin-only", "mfa-admin-card" in JS and "isAdmin()" in JS)
check("hidden beats .form/.btn display (F1 class)",
      ".form[hidden]" in CSS and ".btn[hidden]" in CSS)
check("mfa code fields one-time-code autocomplete",
      HTML.count('autocomplete="one-time-code"') >= 3)

# Task 116: reference picker UI
for key in ("reference_pick", "reference_search", "reference_clear",
            "reference_loading", "reference_none", "reference_no_match",
            "reference_truncated", "reference_selected",
            "reference_load_failed"):
    check(f"reference picker string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("reference-options endpoint referenced with search",
      '"/reference-options/"' in JS and '"&q="' in JS
      and '"&selected="' in JS)
check("picker built for reference columns, not a number input",
      'col.type === "reference"' in JS
      and "buildReferencePicker(table, col)" in JS)
check("picker search + clear + status wired",
      "reference-search" in JS and "reference-clear" in JS
      and "reference-status" in JS and "aria-live" in JS)
check("picker labels via textContent option helper",
      "referenceOptionText(option)" in JS
      and 'make("option", null, referenceOptionText(option))' in JS)
check("picker keeps chosen value across search/edit/language",
      "ensureReferenceOption" in JS
      and JS.count("ensureReferenceOption") >= 4)
check("picker CSS present", ".reference-picker" in CSS
      and ".reference-status" in CSS)

# 7. Accessibility (Task 70) -------------------------------------------------
check("visible focus outline", ":focus-visible" in CSS and "outline: 3px" in CSS)
check("reduced-motion CSS incl. animation",
      "prefers-reduced-motion: reduce" in CSS and "animation: none" in CSS)
check("reduced-motion respected in JS scroll",
      'matchMedia("(prefers-reduced-motion: reduce)")' in JS)
check("forced-colors support", "forced-colors: active" in CSS)
check("44px touch targets (buttons/nav/inputs)",
      CSS.count("min-height: 2.75rem") >= 4)
check("checkbox target size", 'input[type="checkbox"]' in CSS
      and "width: 1.25rem" in CSS)
check("skip link does not break routing", 'hash === "#main"' in JS)
check("route change focuses view heading",
      "VIEW_HEADINGS" in JS and "heading.focus()" in JS)
check("page title follows view/language", "document.title" in JS)
check("headings focusable (tabindex=-1)",
      HTML.count('tabindex="-1"') >= 7)
check("table region keyboard-scrollable",
      'class="table-wrap" tabindex="0" role="region"' in HTML)
check("all header cells get scope=col", JS.count('scope = "col"') >= 3)
check("row id is a row header", 'scope = "row"' in JS)
check("validation marks + focuses field",
      "function markInvalid(" in JS and 'setAttribute("aria-invalid"' in JS)
check("busy() restores focus", "wasFocused" in JS)
check("hinglish lang tag hi-Latn", '"hi-Latn"' in JS)
check("status announced politely",
      'id="status-text" aria-live="polite"' in HTML)
check("lists are not live regions (no whole-list announcements)",
      'id="tables-list" class="grid" aria-live' not in HTML
      and 'id="files-list" class="file-list" aria-live' not in HTML)
check("live region unhidden before text set",
      "box.hidden = false; box.textContent" in JS)
check("numbered column labels/remove buttons",
      JS.count('t("remove_column") + " " +') >= 2)
for key in ("pagination_label", "yes", "no", "empty_option", "required_word"):
    check(f"a11y string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))

# Task 91: account security UI (Task 75 routes)
check("page/view present: account", 'id="view-account"' in HTML)
check("nav link present: account", 'data-nav="account"' in HTML)
for element_id in ("change-password-form", "change-password-warning",
                   "current-password", "new-password", "new-password-again",
                   "change-password-submit", "logout-all-btn",
                   "admin-users-card", "users-list", "users-empty"):
    check(f"account element: {element_id}", f'id="{element_id}"' in HTML)
for key in ("nav_account", "account_title", "change_password_warning",
            "confirm_change_password", "password_changed_done",
            "logout_all_note", "confirm_logout_all", "users_title",
            "users_note", "confirm_deactivate_user",
            "confirm_activate_user", "user_deactivated_done"):
    check(f"account string in all 3 languages: {key}",
          all(key in key_sets[lang] for lang in key_sets))
check("Hindi warning: sessions + keys revoked before fields",
      "सब पुराने session और तुम्हारी सारी API keys बंद" in HTML
      and HTML.index('id="change-password-warning"')
      < HTML.index('id="current-password"'))
check("change-password endpoint + payload fields",
      "/api/v1/auth/change-password" in JS
      and "current_password: current" in JS and "new_password: fresh" in JS)
check("logout-all endpoint", "/api/v1/auth/logout-all" in JS)
check("users list endpoint", 'api("GET", "/api/v1/auth/users")' in JS)
check("deactivate/activate paths built with encoded id",
      '"/api/v1/auth/users/" +' in JS
      and 'encodeURIComponent(user.id) + "/deactivate"' in JS
      and 'encodeURIComponent(user.id) + "/activate"' in JS)
check("confirm before change-password/logout-all/deactivate",
      all(x in JS for x in ('window.confirm(t("confirm_change_password"))',
                            'window.confirm(t("confirm_logout_all"))',
                            't("confirm_deactivate_user")',
                            't("confirm_activate_user")')))
check("password fields cleared after attempt",
      "function clearPasswordFields(" in JS
      and 'el("current-password").value = "";' in JS
      and 'el("new-password").value = "";' in JS)
check("passwords never kept in state",
      "state.password" not in JS and "state.currentPassword" not in JS)
check("account nav logged-in only",
      "[data-nav=" in JS and "accountNav" in JS
      and "accountNav.hidden = !state.user" in JS)
check("users card admin-only", 'el("admin-users-card").hidden = !isAdmin()' in JS)
check("self-deactivate button withheld",
      "user.is_active && !isSelf" in JS and "user_you" in JS)
check("revoked counts surfaced, not hidden",
      "api_keys_revoked" in JS and "sessions_revoked" in JS)
check("login_required handled after password change",
      "data.login_required" in JS)
check("account route wired",
      '"account"' in JS and 'page === "account"' in JS
      and "loadAccount()" in JS)


def _css_vars(block):
    return dict(re.findall(r"(--[a-z-]+):\s*(#[0-9a-f]{6})", block))


def _luminance(hexcolor):
    rgb = [int(hexcolor[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def _contrast(a, b):
    la, lb = _luminance(a), _luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


_light = _css_vars(CSS.split("@media (prefers-color-scheme: dark)")[0])
_dark = dict(_light)
_dark.update(_css_vars(CSS.split("@media (prefers-color-scheme: dark)")[1]))
for _theme, _v in (("light", _light), ("dark", _dark)):
    for _fg, _bg in (("--ink", "--bg"), ("--ink", "--card"),
                     ("--muted", "--bg"), ("--muted", "--card"),
                     ("--accent", "--bg"), ("--accent", "--card"),
                     ("--accent-ink", "--accent"),
                     ("--danger", "--danger-soft"),
                     ("--ink", "--accent-soft")):
        _r = _contrast(_v[_fg], _v[_bg])
        check(f"contrast {_theme} {_fg} on {_bg} >= 4.5 ({_r:.2f})", _r >= 4.5)
    for _bg in ("--bg", "--card", "--input-bg"):
        _r = _contrast(_v["--border-strong"], _v[_bg])
        check(f"contrast {_theme} --border-strong on {_bg} >= 3 ({_r:.2f})",
              _r >= 3.0)
    _r = _contrast(_v["--accent"], _v["--bg"])
    check(f"contrast {_theme} focus outline >= 3 ({_r:.2f})", _r >= 3.0)

print()
if failures:
    print(f"{len(failures)} FAILURE(S): {failures}")
    sys.exit(1)
print("ALL STATIC CHECKS PASSED")
