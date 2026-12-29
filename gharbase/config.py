"""Config handling for GharBase (Task 10).

Rules (Wave 1 security doc §3.8 / §3.11):
- Config lives in ``<data_dir>/config.json`` with mode 0600; the data
  directory is created 0700.
- A random secret is generated with :mod:`secrets` on first run. It is
  never logged, never printed, and redacted from ``repr``.
- Default bind is 127.0.0.1. A non-loopback (LAN/public) bind is refused
  unless the AUTH store has an admin whose password met the strong policy
  (Task 24 audit H2: ONE credential system -- there is no separate config
  admin password or self-asserted "strong" flag in this file any more).
  Debug mode on a non-loopback bind is always refused.
- Crypto is never hand-rolled: the server secret comes from secrets.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import tempfile
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_FILENAME = "config.json"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB skeleton cap; uploads raise this later
DEFAULT_REQUEST_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_HEADER_BYTES = 32 * 1024
# Audit7 L3: sane ranges for hand-edited limits. Generous ceilings --
# the point is refusing negative/NaN/inf/absurd values that silently
# disable a cap, not second-guessing a deliberate operator choice.
MAX_BODY_BYTES_LIMIT = 256 * 1024 * 1024
MAX_HEADER_BYTES_LIMIT = 1024 * 1024
MAX_REQUEST_TIMEOUT_SECONDS = 3600.0
# Audit10 platform L3: config.json is a handful of fields; refuse a
# larger file as corrupt instead of materialising it at startup.
MAX_CONFIG_BYTES = 64 * 1024

class ConfigError(Exception):
    """Config is missing/corrupt/invalid. Message never contains secrets."""


class PublicBindRefused(ConfigError):
    """Non-loopback bind attempted without the required safeguards."""


@dataclass
class Config:
    data_dir: Path
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    # Generated on first run; redacted from repr, never logged.
    secret: str = field(default="", repr=False)
    debug: bool = False
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES

    @property
    def config_path(self) -> Path:
        return self.data_dir / CONFIG_FILENAME

    def __repr__(self) -> str:  # belt-and-braces: secret/hash never shown
        # Fuzz round 23: a 100k-char host echoed whole into repr
        # (logs/errors). Bounded, encodable fields only.
        def _short(value) -> str:
            text = repr(value)
            return text.encode("utf-8", "backslashreplace").decode(
                "utf-8")[:80]
        return (
            f"Config(data_dir={_short(self.data_dir)}, "
            f"host={_short(self.host)}, "
            f"port={_short(self.port)}, secret=<redacted>, "
            f"debug={_short(self.debug)})"
        )

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "secret": self.secret,
            "debug": self.debug,
            "max_body_bytes": self.max_body_bytes,
            "request_timeout_seconds": self.request_timeout_seconds,
            "max_header_bytes": self.max_header_bytes,
        }


def normalise_loopback_host(host) -> str | None:
    """Canonical loopback spelling, or None if not loopback.

    Audit14 L4: the ONE loopback normaliser shared by the bind
    gate (is_loopback_host below), proxy.host_allowed and the
    app Host/Origin checks -- they used to disagree: "localhost."
    and expanded "[0:0:...:1]" were allowed as a Host but refused
    as a loopback bind. Accepts "localhost" with an optional
    trailing dot (any case), a bracketed or bare loopback IP
    literal in any spelling (expanded ::1, the whole 127/8), and
    returns the canonical form ("localhost" / compressed IP).
    Zone ids ("::1%lo") and IPv4-mapped forms are NOT loopback
    here (fail closed; the peer check folds mapped forms itself).
    A non-string is non-loopback, never an AttributeError
    (fuzz round 5, Task 317)."""
    # Fuzz round 33: exact str, bounded -- a hostile subclass
    # raised raw from strip() on the bind/Host gate.
    if type(host) is not str or len(host) > 253:
        return None
    text = host.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.lower().rstrip(".") == "localhost" \
            and text.count(".") <= 1:
        return "localhost"
    if "%" in text:
        return None
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None  # unknown hostname: non-loopback (safe side)
    # Task 507 (CI fix, uncounted): do not delegate this gate to
    # ipaddress.is_loopback -- its answer for IPv4-mapped forms
    # ("::ffff:127.0.0.1") changed between Python 3.12.3 (False,
    # local) and 3.12.16 (True, CI), turning HEAD CI red from v52
    # and silently widening the bind/Host gate past this
    # docstring's fail-closed promise. Explicit allowlist instead:
    # the whole IPv4 127/8 and exactly ::1. Every IPv4-embedding
    # IPv6 form (mapped, compatible, translated, NAT64, 6to4,
    # Teredo) is non-loopback here on every Python version; the
    # peer check folds mapped forms itself where that is wanted.
    if isinstance(parsed, ipaddress.IPv4Address):
        return str(parsed) if parsed.packed[0] == 127 else None
    return "::1" if parsed == ipaddress.IPv6Address("::1") else None


def is_loopback_host(host: str) -> bool:
    return normalise_loopback_host(host) is not None


def validate_bind(config: Config, *, has_strong_admin: bool = False) -> None:
    """Refuse (never warn-and-continue) unsafe binds. Security doc §3.11.

    ``has_strong_admin`` must come from the auth store
    (AuthService.has_strong_admin) -- never from this config file
    (Task 24 audit H2/M6: a hand-edited config cannot open the gate).
    """
    # Fuzz round 12 (Task 407): absurd config shapes (non-Config,
    # None/int/surrogate host, string/huge port, truthy-string debug)
    # passed the gate whenever a strong admin existed and crashed
    # later at bind time. Validate shape first, typed refusal.
    if not isinstance(config, Config) \
            or not isinstance(config.host, str) or not config.host \
            or len(config.host) > 253 or any(
                ord(c) <= 32 or 127 <= ord(c) <= 159
                or 0xD800 <= ord(c) <= 0xDFFF for c in config.host) \
            or isinstance(config.port, bool) \
            or not isinstance(config.port, int) \
            or not (0 <= config.port <= 65535) \
            or not isinstance(config.debug, bool):
        raise ConfigError(
            "Config host/port/debug sahi nahi hai — file theek karo. "
            "/ Invalid bind configuration.")
    if is_loopback_host(config.host):
        return
    if config.debug:
        raise PublicBindRefused(
            "Debug mode ke saath public/LAN bind mana hai. "
            "Refusing non-loopback bind while debug is on.")
    if not has_strong_admin:
        raise PublicBindRefused(
            f"Bind {config.host} loopback nahi hai — pehle 127.0.0.1 par "
            "strong password ke saath pehla admin banao (setup token flow), "
            "phir LAN/public bind milega. Refusing non-loopback bind: no "
            "auth admin with a strong password exists.")


def _validate_data_dir(value) -> Path:
    """Audit17 platform L9: empty data_dir silently meant the
    CWD (secret config written there, CWD chmodded 0700) and a
    symlinked data_dir was followed (target chmodded 0700) while
    a symlinked config FILE was refused. One validator for load
    and save: text/Path only, never empty/'.'-only, never a
    symlink final component. Parent components may be links
    (system temp dirs commonly are); the data dir itself may not."""
    if isinstance(value, str):
        if not value.strip() or value.strip() in (".", "./"):
            raise ConfigError(
                "Data dir khaali hai — asal folder ka raasta do. "
                "/ data_dir is empty; name a real folder.")
        value = Path(value)
    if not isinstance(value, Path) \
            or str(value) in ("", ".") \
            or len(str(value)) > 4096 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in str(value)):
        raise ConfigError("Data dir galat hai / invalid data_dir")
    if value.is_symlink():
        raise ConfigError(
            "Data dir ek link (symlink) hai — asli folder ka "
            "raasta do. / data_dir is a symlink; refusing.")
    return value


def save_config(config: Config) -> None:
    """Atomic write, mode 0600, data dir 0700."""
    # Fuzz round 23: save_config never validated shape -- a str/int
    # data_dir crashed AttributeError, a bytes secret crashed
    # TypeError after the dir was created, a surrogate secret /
    # 100k host was written verbatim. Shape-check (types, bounds,
    # encodable) BEFORE touching the filesystem; secret *strength*
    # stays load_or_create's regeneration concern, not save's.
    if not isinstance(config, Config):
        raise ConfigError("Config galat hai / invalid config")
    config.data_dir = _validate_data_dir(config.data_dir)
    if not isinstance(config.secret, str) \
            or len(config.secret) > 4096 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in config.secret):
        raise ConfigError("Config galat hai / invalid secret in config")
    if not isinstance(config.host, str) or not config.host.strip() \
            or len(config.host) > 253 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in config.host):
        raise ConfigError("Host galat hai / invalid host")
    try:
        config.data_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # Audit17 L9: data_dir naming an existing file (or under
        # one) raised raw OSError at startup.
        raise ConfigError(
            "Data dir nahi ban paya / cannot create data_dir: "
            f"{exc}") from exc
    if config.data_dir.is_symlink() or not config.data_dir.is_dir():
        raise ConfigError("Data dir galat hai / invalid data_dir")
    try:
        os.chmod(config.data_dir, 0o700)
    except OSError:
        pass
    # Audit7 L3: the temp name was predictable (config.json.tmp) and
    # opened O_TRUNC without O_NOFOLLOW, so a planted symlink there
    # made save_config overwrite the link target with config JSON.
    # mkstemp creates an unpredictable O_EXCL file in the data dir.
    tmp = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".config-", suffix=".tmp", dir=str(config.data_dir))
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(config.to_dict(), fh, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())  # Task 56: bijli-cut safe
        except BaseException:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, config.config_path)
    except OSError as exc:
        # Task 56: disk full at first start must be a clean Hindi
        # refusal, not a Python traceback.
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise ConfigError(
                "Disk bhar gayi hai — config save nahi ho paya. Kuch "
                "jagah khaali karke phir chalao. / Disk is full; free "
                "some space and start again.") from exc
        raise ConfigError(
            f"Config save nahi ho paya / cannot save config: {exc}"
        ) from exc
    os.chmod(config.config_path, 0o600)


def load_or_create_config(data_dir: str | Path, *, host: str | None = None,
                          port: int | None = None) -> Config:
    """Load config.json if present (tightening permissions), else create it
    with a freshly generated secret. Corrupt config is an error, never a
    silent overwrite. The secret is never returned in any message/log."""
    # Audit17 platform L9: empty/dot data_dir (CWD), a symlinked
    # data_dir, and non-path shapes refuse typed before anything
    # is read, written or chmodded.
    data_dir = _validate_data_dir(data_dir)
    # Audit18 platform L9: data_dir naming a regular file died
    # with a raw FileExistsError from mkdir on the create path.
    # Refuse typed up front (save_config wraps mkdir too).
    if data_dir.exists() and not data_dir.is_dir():
        raise ConfigError(
            "Data dir ek file hai, folder nahi / data_dir is a "
            "file, not a folder; name a real folder.")
    path = data_dir / CONFIG_FILENAME
    if path.is_symlink():
        # Audit7 L3: never read the server secret through a link a
        # local plant could point anywhere; the operator replaces it
        # with the real file deliberately.
        raise ConfigError(
            "Config file ek link (symlink) hai — asli file rakho. "
            "/ config.json is a symlink; refusing to read it.")
    if path.exists():
        try:
            # Audit10 platform L3: bounded read (64 KiB cap) and
            # duplicate keys refuse as corrupt -- last-wins silently
            # picked a duplicated host/secret instead of refusing.
            # Audit17 platform L9: O_NONBLOCK + fstat regular-file
            # check -- a FIFO planted as config.json blocked the
            # plain open() forever at startup; a device/directory
            # shape refuses typed instead of being read.
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK
                         | getattr(os, "O_NOFOLLOW", 0))
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(
                        "config file is not a regular file")
                with os.fdopen(fd, "rb") as fh:
                    fd = None
                    raw_bytes = fh.read(MAX_CONFIG_BYTES + 1)
            finally:
                if fd is not None:
                    os.close(fd)
            if len(raw_bytes) > MAX_CONFIG_BYTES:
                raise ValueError(
                    f"config file too large (> {MAX_CONFIG_BYTES} bytes)")

            def _no_duplicate_keys(pairs):
                obj = {}
                for key, value in pairs:
                    if key in obj:
                        raise ValueError(
                            "duplicate key in config file")
                    obj[key] = value
                return obj

            raw = json.loads(raw_bytes.decode("utf-8"),
                             object_pairs_hook=_no_duplicate_keys)
        # Fuzz round 5: invalid UTF-8 in config.json raised raw
        # UnicodeDecodeError instead of ConfigError.
        except (OSError, UnicodeDecodeError, ValueError,
                RecursionError) as exc:
            raise ConfigError(
                f"Config file padh nahi paya / cannot read {path}: {exc}. "
                "File ko haath se theek karo; secret dobara nahi banaya gaya."
            ) from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"Config file kharab hai / corrupt: {path}")
        # Tighten permissions if someone loosened them.
        # Audit18 platform L9: the data DIR too -- reload
        # tightened config.json to 0600 but left a 0755 data
        # dir world-readable, contra the module's 0700 promise.
        # Group/other bits are stripped; owner bits preserved.
        try:
            dir_mode = stat.S_IMODE(data_dir.stat().st_mode)
            if dir_mode & 0o077:
                os.chmod(data_dir, dir_mode & ~0o077)
            if stat.S_IMODE(path.stat().st_mode) & 0o077:
                os.chmod(path, 0o600)
        except OSError:
            pass
        # Strict types (audit M6): a hand-edited config with wrong types
        # is corrupt, never coerced into a more permissive value. Legacy
        # admin_password_* keys from Wave 2 are ignored and dropped on
        # the next save -- the auth store is the only credential system.
        for key in ("debug",):
            if key in raw and not isinstance(raw[key], bool):
                raise ConfigError(f"Config file kharab hai / corrupt: {key}")
        for key in ("port", "max_body_bytes", "max_header_bytes"):
            if key in raw and (not isinstance(raw[key], int)
                               or isinstance(raw[key], bool)):
                raise ConfigError(f"Config file kharab hai / corrupt: {key}")
        if "host" in raw and not isinstance(raw["host"], str):
            raise ConfigError("Config file kharab hai / corrupt: host")
        if "secret" in raw and not isinstance(raw["secret"], str):
            raise ConfigError("Config file kharab hai / corrupt: secret")
        # Audit7 L3: timeout was float()-coerced, so "inf" loaded as
        # infinity (cap disabled) and "abc" raised a raw ValueError
        # instead of ConfigError. Numbers only, finite only.
        if "request_timeout_seconds" in raw and (
                isinstance(raw["request_timeout_seconds"], bool)
                or not isinstance(raw["request_timeout_seconds"],
                                  (int, float))
                # Fuzz round 5: math.isfinite(10**400) raises
                # OverflowError; range-check ints before isfinite.
                or not (0 < raw["request_timeout_seconds"]
                        <= MAX_REQUEST_TIMEOUT_SECONDS)):
            raise ConfigError(
                "Config file kharab hai / corrupt: "
                "request_timeout_seconds")
        config = Config(
            data_dir=data_dir,
            host=raw.get("host", DEFAULT_HOST),
            port=raw.get("port", DEFAULT_PORT),
            secret=str(raw.get("secret", "")),
            debug=raw.get("debug", False),
            max_body_bytes=raw.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES),
            request_timeout_seconds=float(
                raw.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS)),
            max_header_bytes=raw.get("max_header_bytes", DEFAULT_MAX_HEADER_BYTES),
        )
        if _secret_is_weak(config.secret):
            # Missing/weak secret -> regenerate once (Audit7 L3:
            # length alone accepted "a"*32; a repeated-character or
            # whitespace secret is not a secret).
            config.secret = secrets.token_urlsafe(32)
            save_config(config)
    else:
        config = Config(data_dir=data_dir, secret=secrets.token_urlsafe(32))
        save_config(config)
    if host is not None:
        config.host = host
    if port is not None:
        config.port = port
    _validate_config_values(config)
    return config


_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl",
                  "zxcvbnm")


def _is_patterned_secret(text: str) -> bool:
    """Audit16 platform L5: patterned server secrets the
    length/distinct floor judged strong (a repeated unit such
    as "Ab3dEf6h" x6, a keyboard walk, a straight/constant-step
    run). Mirrors encrypted_backup._is_patterned_password
    (Audit13 L10) -- kept local so config, imported at startup
    by everything, does not pull the backup/ctypes stack in;
    keep the two in step. Checked on the casefolded,
    whitespace-free form so spacing/case cannot disguise it.
    A generated token_urlsafe secret does not trip any arm
    except with negligible probability."""
    if type(text) is not str:
        return True
    s = "".join(text[:4096].casefold().split())
    if len(s) < 12:
        return False
    # Periodic: the whole secret is a repeated unit, partial
    # final repeat included.
    for period in range(1, len(s) // 2 + 1):
        if s[period:] == s[:-period]:
            return True
    # Straight / constant-step runs within one character class.
    def _class(ch: str):
        if ch.isdigit():
            return "d"
        if "a" <= ch <= "z":
            return "a"
        return None
    run = 1
    step = None
    for prev, cur in zip(s, s[1:]):
        if _class(prev) is None or _class(prev) != _class(cur):
            run, step = 1, None
            continue
        delta = ord(cur) - ord(prev)
        if delta == 0:
            run, step = 1, None
        elif step is None or delta == step:
            run += 1
            step = delta
            if (abs(step) == 1 and run >= 6) or run >= 8:
                return True
        else:
            run, step = 2, delta
    for row in _KEYBOARD_ROWS:
        for i in range(len(s) - 5):
            window = s[i:i + 6]
            if window in row or window in row[::-1]:
                return True
    return False


def _secret_is_weak(secret: str) -> bool:
    """Audit7 L3: length-only accepted "a"*32 / 32 spaces.

    Fuzz round 18 (Task 432): a non-text / surrogate / absurdly
    long secret crashed len()/strip() raw or was judged strong;
    anything that is not a plausible generated secret is weak
    (the caller regenerates it), never a crash.
    Audit16 platform L5: patterned secrets (repeated unit,
    keyboard/straight runs) are weak too."""
    if type(secret) is not str or not (32 <= len(secret) <= 4096) \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in secret):
        return True
    return (not secret.strip() or len(set(secret)) < 8
            or _is_patterned_secret(secret))


def _validate_config_values(config: Config) -> None:
    """Audit7 L3: every field range/type-checked, ConfigError only.

    Applies to file values AND host/port overrides alike, so a bad
    override cannot smuggle what a bad file cannot."""
    # Fuzz round 18 (Task 432): absurd shapes (non-Config, missing
    # data_dir, surrogate/overlong host, truthy-string debug, weak
    # or non-text secret) validated clean and crashed later; the
    # host/port error echoes were also unbounded. Typed refusal,
    # no value echo.
    if not isinstance(config, Config):
        raise ConfigError("Config galat hai / invalid config")
    config.data_dir = _validate_data_dir(config.data_dir)
    if not isinstance(config.debug, bool) \
            or _secret_is_weak(config.secret):
        raise ConfigError(
            "Config galat hai / invalid debug or secret in config")
    if not isinstance(config.host, str) or not config.host.strip() \
            or len(config.host) > 253 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in config.host) \
            or any(c.isspace() or ord(c) < 32
                   # Fuzz round 5: DEL/C1 controls and zero-width /
                   # bidi spoofing chars are not a host either.
                   or 127 <= ord(c) <= 159
                   or c in "/\\\u200b\u200c\u200d\ufeff"
                           "\u202a\u202b\u202c\u202d\u202e"
                   for c in config.host):
        raise ConfigError("Host galat hai / invalid host")
    if isinstance(config.port, bool) or not isinstance(config.port, int) \
            or not (0 <= config.port <= 65535):
        raise ConfigError("Port galat hai / invalid port")
    if isinstance(config.max_body_bytes, bool) \
            or not isinstance(config.max_body_bytes, int) \
            or not (1 <= config.max_body_bytes <= MAX_BODY_BYTES_LIMIT):
        raise ConfigError(
            "Limits galat hain / invalid max_body_bytes in config")
    if isinstance(config.max_header_bytes, bool) \
            or not isinstance(config.max_header_bytes, int) \
            or not (1 <= config.max_header_bytes
                    <= MAX_HEADER_BYTES_LIMIT):
        raise ConfigError(
            "Limits galat hain / invalid max_header_bytes in config")
    timeout = config.request_timeout_seconds
    if isinstance(timeout, bool) \
            or not isinstance(timeout, (int, float)) \
            or not (0 < timeout <= MAX_REQUEST_TIMEOUT_SECONDS):
        raise ConfigError(
            "Limits galat hain / invalid request_timeout_seconds "
            "in config")
    config.request_timeout_seconds = float(timeout)
