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
import os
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
        return (
            f"Config(data_dir={self.data_dir!r}, host={self.host!r}, "
            f"port={self.port!r}, secret=<redacted>, "
            f"debug={self.debug!r})"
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


def is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # unknown hostname is treated as non-loopback (safe side)


def validate_bind(config: Config, *, has_strong_admin: bool = False) -> None:
    """Refuse (never warn-and-continue) unsafe binds. Security doc §3.11.

    ``has_strong_admin`` must come from the auth store
    (AuthService.has_strong_admin) -- never from this config file
    (Task 24 audit H2/M6: a hand-edited config cannot open the gate).
    """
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


def save_config(config: Config) -> None:
    """Atomic write, mode 0600, data dir 0700."""
    config.data_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config.data_dir, 0o700)
    except OSError:
        pass
    tmp = config.config_path.with_suffix(".json.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(config.to_dict(), fh, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())  # Task 56: bijli-cut safe
        except BaseException:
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
    data_dir = Path(data_dir)
    path = data_dir / CONFIG_FILENAME
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, RecursionError) as exc:
            raise ConfigError(
                f"Config file padh nahi paya / cannot read {path}: {exc}. "
                "File ko haath se theek karo; secret dobara nahi banaya gaya."
            ) from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"Config file kharab hai / corrupt: {path}")
        # Tighten permissions if someone loosened them.
        try:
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
        if len(config.secret) < 32:  # missing/weak secret -> regenerate once
            config.secret = secrets.token_urlsafe(32)
            save_config(config)
    else:
        config = Config(data_dir=data_dir, secret=secrets.token_urlsafe(32))
        save_config(config)
    if host is not None:
        config.host = host
    if port is not None:
        config.port = port
    if not (0 <= config.port <= 65535):
        raise ConfigError(f"Port galat hai / invalid port: {config.port}")
    if config.max_body_bytes <= 0 or config.request_timeout_seconds <= 0:
        raise ConfigError("Limits galat hain / invalid size/time limits in config")
    return config
