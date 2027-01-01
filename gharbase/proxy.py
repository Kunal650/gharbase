"""Trusted reverse-proxy mode — Wave 5, Task 34 of 10,000.

The problem (Task 31 live probe): behind Caddy/nginx the proxy forwards
the real domain in ``Host`` and the browser sends
``Origin: https://<domain>``. On a loopback bind the old Host check
(loopback names only, DNS-rebinding defence) refused that with
``403 host_not_allowed``, so the guide had to recommend a ``0.0.0.0``
bind plus a firewall. This module is the proper fix.

Design (fail closed, off by default):

- Trusted-proxy mode is explicit: ``--trusted-proxy`` plus at least one
  ``--allowed-host <domain>``. Either half alone refuses to start.
  Nothing is persisted in config.json and nothing is read from the
  environment: the operator states it on every start, so the mode can
  never switch itself on quietly.
- In the mode, ``Host`` must be an allowed host (exact match, no
  wildcards) or a loopback name (local admin/health checks keep
  working). Any other Host -- including a DNS-rebinding name that
  resolves to 127.0.0.1 -- still gets ``403 host_not_allowed``.
- ``X-Forwarded-For`` / ``X-Forwarded-Proto`` are honoured ONLY in this
  mode AND only when the socket peer is loopback (the proxy runs on
  the same machine). From any other peer they are ignored completely;
  the socket peer stays the client IP. ``X-Forwarded-Host`` is never
  trusted: the proxy must forward the real ``Host``.
- Duplicate X-Forwarded-For / X-Forwarded-Proto header instances
  are refused at the HTTP layer and distrusted here (Audit20 auth
  L3): only one instance, comma-joined by the proxy, counts.
- The client IP is the LAST X-Forwarded-For entry -- the address the
  trusted proxy itself saw and appended (Caddy appends; nginx with
  ``$proxy_add_x_forwarded_for`` appends). Earlier entries can be
  pre-seeded by the client, so they are never used for throttling or
  session records. A proxy that overwrites the header with a single
  value also works (last == only). Any malformed entry discards the
  whole header and falls back to the peer address.
- Secure cookies are forced on in this mode (the proxy terminates
  TLS, so the browser side is HTTPS even though this socket is plain
  HTTP on loopback). Combining the mode with direct ``--tls-cert`` is
  refused: pick one TLS terminator.
- CSRF is unchanged: the token check always applies, and the Origin
  check additionally requires ``https`` when the request arrived
  through the trusted proxy.

Honest limit: only a same-machine (loopback) proxy is trusted. A
proxy on another host/container network is NOT supported yet; its
forwarded headers are ignored and per-IP login throttling then sees
the proxy's address (per-account throttling still applies).

Audit5 L3 -- SHARED-MACHINE EXCLUSION: loopback trust cannot tell
the proxy process from any other local process/user. On a shared
machine, another local account can connect to the loopback port
directly, send its own X-Forwarded-For, and mint fresh per-IP
login/MFA buckets (per-account throttling still applies). Do NOT
enable trusted-proxy mode on a machine where untrusted local users
or apps run; use a dedicated machine/VM/container for GharBase +
proxy. There is no shared-secret header yet -- this exclusion is
the documented boundary, not a silent gap.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata

from .config import normalise_loopback_host
from .identity import canonical_ip

LOOPBACK_HOSTNAMES = ("127.0.0.1", "localhost", "::1")

# One DNS label: letters/digits, interior hyphens. Total hostname and
# label lengths are checked separately.
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ProxyConfigError(ValueError):
    """Trusted-proxy settings are unsafe/incomplete. Refuse to start."""


def _short_host(value) -> str:
    """Bounded encodable echo for refusal messages (fuzz round 29:
    a 100k-char or surrogate host made the refusal itself huge /
    unencodable, and an evil str subclass crashed repr())."""
    try:
        text = repr(value)
    except Exception:
        text = "<unprintable>"
    return text.encode("utf-8", "replace").decode("utf-8")[:80]


def _normalise_hostname(name: str) -> str | None:
    """Lowercase + IDNA-normalise a hostname, or None if invalid."""
    if not isinstance(name, str):  # fuzz round 12: never AttributeError
        return None
    # Fuzz round 22: a zone id (fe80::1%eth0) is interface-local
    # spelling, not a Host/allowlist name; ip_address() accepts it
    # and it used to normalise into an allowlist-matchable string.
    if "%" in name:
        return None
    # Audit20 platform M2: judge two spellings before lower()
    # erases them -- capital sigma lowercases to final sigma
    # at a word end (a deviation char, refused below) though
    # the uppercase spelling unambiguously means sigma, and
    # the Kelvin sign lowercases to plain ASCII "k", a
    # different domain the collapse check below cannot see.
    if "\u212a" in name:
        return None
    name = name.strip().replace("\u03a3", "\u03c3").lower()
    # Audit15 platform L6: one trailing dot is the FQDN root and
    # stays allowed; a double trailing dot (example.com..) is a
    # Host no browser/proxy sends for that origin and must not
    # be stripped wholesale into an allowlist match.
    if name.endswith(".."):
        return None
    name = name.removesuffix(".")
    if not name or len(name) > 253:
        return None
    # IP literal (v4 or v6 without brackets)?
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        pass
    # Audit22 platform L5: numeric-IP spellings ip_address()
    # rejects (2130706433, 127.1, 0x7f000001, 0177.0.0.1)
    # passed the label check and could be allowlisted /
    # matched as if they were names, while resolvers read
    # them as 127.0.0.1. Refuse all-numeric/hex label hosts,
    # mirroring webhooks; a canonical dotted-quad / IPv6
    # literal already returned above and stays allowed.
    if all(re.fullmatch(r"0x[0-9a-f]+|[0-9]+", label)
           for label in name.split(".")):
        return None
    # Audit20 platform M2: Python's built-in "idna" codec is
    # IDNA2003 with transitional mapping -- it rewrites the
    # deviation characters (sharp s to "ss", final sigma to
    # sigma, ZWJ/ZWNJ dropped) and NFKC-maps other labels
    # (ligatures, fullwidth) onto plain ASCII, so an allowlist
    # entry for one domain silently admitted a DIFFERENT ASCII
    # domain. Fail closed instead of guessing the modern
    # (IDNA2008/UTS46 non-transitional) spelling: deviation
    # characters are refused whole, and any non-ASCII label
    # that does not encode to punycode (xn--) is refused --
    # the operator writes the xn-- form (or the plain ASCII
    # domain, if that is really the one meant). Legit IDN
    # labels (umlauts, Devanagari, CJK) still encode to xn--.
    # Audit22 platform L2: nameprep-ignored chars (soft
    # hyphen U+00AD, CGJ U+034F, U+1806, U+200B, U+2060,
    # U+FEFF) drop out of a label that still encodes to
    # xn--, silently matching the collapsed domain;
    # refuse them with the deviation set.
    if any(ch in name for ch in "\u00df\u03c2\u200c\u200d\u00ad\u034f\u1806\u200b\u2060\ufeff"):
        return None
    # Audit34 platform L6: unassigned (Cn) tail
    # codepoints and RTL+LTR mixed labels encode
    # here but refuse in the JS SDK (UTS46); the
    # operator writes the xn-- form. Pure-RTL and
    # legit IDN labels stay legal.
    for _label34 in name.split("."):
        if any(ord(ch) > 0x7F
               and unicodedata.category(ch) == "Cn"
               for ch in _label34):
            return None
        if any(unicodedata.bidirectional(ch)
               in ("R", "AL") for ch in _label34) and any(
                unicodedata.bidirectional(ch) == "L"
                for ch in _label34):
            return None
    ascii_labels = []
    for label in name.split("."):
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None
        if not label.isascii() \
                and not ascii_label.startswith("xn--"):
            return None
        ascii_labels.append(ascii_label)
    ascii_name = ".".join(ascii_labels)
    labels = ascii_name.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return None
    return ascii_name


def normalise_allowed_hosts(hosts) -> tuple[str, ...]:
    """Validate operator-supplied allowed hosts. Exact names only.

    Each entry is ``hostname`` or ``hostname:port`` (``[ipv6]:port``
    for IPv6). Wildcards, schemes, paths and userinfo are refused --
    a typo must fail loudly at startup, never widen the allowlist.
    """
    if isinstance(hosts, str):
        hosts = [h for h in hosts.replace(",", " ").split() if h]
    elif hosts is None:
        hosts = []
    elif not isinstance(hosts, (list, tuple)):
        # Fuzz round 12: an int/dict allowlist crashed iteration or
        # silently coerced entries (None -> host "none"); refuse typed.
        raise ProxyConfigError(
            "Allowed hosts galat hai / invalid allowed hosts")
    if len(hosts) > 1000:
        # Fuzz round 29: an absurd allowlist (100k entries) made
        # startup validation crawl; no operator names 1000 hosts.
        raise ProxyConfigError(
            "Allowed hosts galat hai / invalid allowed hosts")
    result: list[str] = []
    for raw in hosts:
        if not isinstance(raw, str):
            raise ProxyConfigError(
                f"Allowed host galat hai / invalid allowed host: {_short_host(raw)}")
        entry = raw.strip()
        if not entry:
            continue
        if any(ch in entry for ch in "/*@?#\\ \t"):
            raise ProxyConfigError(
                f"Allowed host galat hai / invalid allowed host: {_short_host(raw)} "
                "(sirf domain naam do, jaise meri-dukaan.example.com; "
                "wildcard/scheme/path mana hai)")
        hostname, port = split_host_port(entry)
        normalised = _normalise_hostname(hostname) if hostname else None
        if normalised is None:
            raise ProxyConfigError(
                f"Allowed host galat hai / invalid allowed host: {_short_host(raw)}")
        if port is not None and not (0 < port <= 65535):
            raise ProxyConfigError(
                f"Allowed host ka port galat hai / invalid port: {_short_host(raw)}")
        # Audit5 L4: IPv6 entries stay bracketed even without a port,
        # else split_host_port refuses the stored entry as malformed
        # and the exact host never matches (fail-closed config trap).
        if ":" in normalised:
            canonical = (f"[{normalised}]:{port}" if port is not None
                         else f"[{normalised}]")
        elif port is not None:
            canonical = f"{normalised}:{port}"
        else:
            canonical = normalised
        if canonical not in result:
            result.append(canonical)
    return tuple(result)


def _parse_port(text: str) -> int | None:
    """ASCII-digit port or None (fuzz round 4, Task 294).

    str.isdigit() accepts Unicode digits: "²" passes isdigit()
    but crashes int() (a malformed Host header reached HTTP 500),
    Arabic/fullwidth digits parse as a port no proxy sent, and a
    5000-digit port crashes int() on the digit-conversion limit.
    Ports are ASCII, at most 10 chars (leading zeros tolerated);
    the 1..65535 range check stays with the caller.
    """
    # Fuzz round 22: non-text crashed len()/isascii() raw, and
    # bytes b"80" parsed as a port no header sent.
    if not isinstance(text, str) or not text or len(text) > 10 \
            or not text.isascii() or not text.isdigit():
        return None
    return int(text)


def split_host_port(host_header: str) -> tuple[str | None, int | None]:
    """Split a Host header / allowed-host entry into (hostname, port).

    Returns (None, None) for anything malformed. A bare IPv6 literal
    without brackets is malformed in a Host header and is refused.
    """
    if not isinstance(host_header, str):  # fuzz round 12
        return None, None
    value = host_header.strip()
    if not value or any(ch in value for ch in " \t/@?#\\"):
        return None, None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None, None
        hostname, rest = value[1:end], value[end + 1:]
        if rest == "":
            port = None
        elif rest.startswith(":"):
            port = _parse_port(rest[1:])
            if port is None:
                return None, None
        else:
            return None, None
    elif value.count(":") == 1:
        hostname, _, port_text = value.partition(":")
        port = _parse_port(port_text)
        if port is None:
            return None, None
    elif ":" in value:
        return None, None  # unbracketed IPv6 / garbage
    else:
        hostname, port = value, None
    if port is not None and not (0 < port <= 65535):
        return None, None
    hostname = _normalise_hostname(hostname)
    if hostname is None:
        return None, None
    return hostname, port


def host_allowed(host_header: str, allowed_hosts: tuple[str, ...]) -> bool:
    """True if Host matches the allowlist (or is a loopback name).

    An allowlist entry without a port matches that hostname on any
    port (proxies forward ``Host: domain`` or ``Host: domain:443``);
    an entry with a port matches only that exact host:port.
    """
    hostname, port = split_host_port(host_header)
    if hostname is None:
        return False
    # Audit14 L4: shared loopback normaliser (config.py) -- the
    # same judgement as the bind gate, incl. localhost. and
    # expanded ::1 spellings split_host_port canonicalises.
    if normalise_loopback_host(hostname) is not None:
        return True
    if isinstance(allowed_hosts, str):
        allowed_hosts = (allowed_hosts,)
    if not isinstance(allowed_hosts, (list, tuple)):
        return False  # fuzz round 12: absurd allowlist, fail closed
    for entry in allowed_hosts:
        entry_host, entry_port = split_host_port(entry)
        if entry_host == hostname and \
                (entry_port is None or entry_port == port):
            return True
    return False


def is_loopback_peer(peer_ip: str) -> bool:
    try:
        # Audit6 L11: ::ffff:127.0.0.1 is the loopback peer in
        # dual-stack spelling; fold before the loopback test.
        return ipaddress.ip_address(
            canonical_ip(peer_ip)).is_loopback
    except ValueError:
        return False


def _forwarded_values(headers, name: str) -> list[str]:
    """All values of a possibly repeated/comma-joined header."""
    # Fuzz round 22: absurd name / non-text or unbounded repeated
    # values were str()-ed into trusted forwarded entries (10,000
    # repeats, None -> "None", surrogates kept). Trust none.
    if not isinstance(name, str) or not name or len(name) > 128:
        return []
    raw_values = []
    get_all = getattr(headers, "get_all", None)
    if get_all is not None:
        try:
            raw_values = get_all(name) or []
        except Exception:
            return []  # fuzz round 15: absurd headers, trust none
    elif hasattr(headers, "get"):
        try:
            value = headers.get(name)
        except Exception:
            return []
        if value:
            raw_values = [value]
    # fuzz round 15: a non-mapping headers object (None/str/list)
    # used to crash .get; no headers means no forwarded values.
    # Fuzz round 22: get_all returning a bare string was wrapped
    # and trusted as forwarded entries; only a list/tuple of
    # header values (what email.message returns) counts.
    if not isinstance(raw_values, (list, tuple)):
        return []
    if len(raw_values) > 1:
        # Audit20 auth L3: duplicate header instances are a
        # proxy/app disagreement shape -- if the proxy appends the
        # real client to the FIRST instance, concatenating all
        # instances and taking the last entry lets a client-seeded
        # second instance win client-IP / proto identity. Trust
        # none of it (the HTTP layer also refuses duplicates
        # outright with 400; this is the library-level backstop).
        # A single comma-joined instance -- what coalescing
        # proxies send -- is unaffected.
        return []
    values: list[str] = []
    for raw in raw_values:
        if len(values) > 64 or not isinstance(raw, str) \
                or len(raw) > 4096:
            return []
        try:
            raw.encode("utf-8")
        except UnicodeEncodeError:
            return []
        values.extend(part.strip() for part in raw.split(","))
        if len(values) > 64:
            return []
    return values


def resolve_client_ip(peer_ip: str, headers, *,
                      trusted_proxy: bool) -> str:
    """Client IP for throttling/session records.

    Forwarded headers count only in trusted-proxy mode from a
    loopback peer; otherwise the socket peer is the client, always.
    """
    if not trusted_proxy or not is_loopback_peer(peer_ip):
        return canonical_ip(peer_ip)
    entries = _forwarded_values(headers, "X-Forwarded-For")
    if not entries:
        return canonical_ip(peer_ip)
    parsed = []
    for entry in entries:
        if "%" in entry:
            # Audit14 L4: a zone id (fe80::1%eth0) is interface
            # spelling, not client identity -- returned verbatim
            # it split throttle buckets per zone spelling.
            # Distrust the whole header, like any malformed entry.
            return canonical_ip(peer_ip)
        try:
            # Audit6 L11: fold IPv4-mapped forms so one client
            # cannot split throttle/rate buckets by spelling.
            parsed.append(canonical_ip(
                str(ipaddress.ip_address(entry))))
        except ValueError:
            return canonical_ip(peer_ip)  # malformed: trust none
    # Last entry = what the trusted proxy itself saw (see module doc).
    return parsed[-1]


def resolve_forwarded_proto(peer_ip: str, headers, *,
                            trusted_proxy: bool) -> str | None:
    """'https'/'http' the browser used, per the trusted proxy, or None."""
    if not trusted_proxy or not is_loopback_peer(peer_ip):
        return None
    entries = [e.lower() for e in
               _forwarded_values(headers, "X-Forwarded-Proto")]
    if not entries or any(e not in ("http", "https") for e in entries):
        return None
    return entries[-1]


def validate_proxy_settings(*, trusted_proxy: bool, allowed_hosts,
                            tls_cert: str | None,
                            host: str = "127.0.0.1",
                            allow_unsafe_proxy_bind: bool = False,
                            ) -> tuple[str, ...]:
    """Startup gate. Returns the normalised allowlist or refuses.

    Audit2 M4: trusted-proxy mode on a non-loopback bind lets anyone
    who can reach the port bypass the TLS proxy and talk plain HTTP
    directly (Host/Origin checks pass with the allowed domain). That
    combination refuses to start unless the operator explicitly passes
    ``allow_unsafe_proxy_bind`` (CLI ``--allow-unsafe-proxy-bind``),
    accepting the firewall responsibility in writing on every start.
    """
    # Fuzz round 15: absurd flag/host/cert shapes refuse typed at
    # startup instead of truthiness-accepting "yes"/1/None.
    if not isinstance(trusted_proxy, bool) \
            or not isinstance(allow_unsafe_proxy_bind, bool) \
            or not isinstance(host, str) or not host \
            or (tls_cert is not None
                and not isinstance(tls_cert, str)):
        raise ProxyConfigError(
            "Proxy settings sahi nahi hain. Refusing absurd "
            "proxy settings.")
    if trusted_proxy and normalise_loopback_host(host) is None \
            and not allow_unsafe_proxy_bind:
        raise ProxyConfigError(
            "Trusted-proxy mode ke saath bind sirf 127.0.0.1 (loopback) "
            f"hona chahiye, '{host}' nahi. Warna koi bhi proxy ko bypass "
            "karke seedha plain HTTP par aa sakta hai aur session chura "
            "sakta hai. Refusing trusted-proxy mode on a non-loopback "
            "bind. Agar firewall se port pakka band hai aur phir bhi "
            "chahiye, to --allow-unsafe-proxy-bind alag se do.")
    normalised = normalise_allowed_hosts(allowed_hosts)
    if trusted_proxy and not normalised:
        raise ProxyConfigError(
            "--trusted-proxy ke saath --allowed-host <domain> zaroori hai. "
            "Refusing trusted-proxy mode without an allowed host: bina "
            "domain naam ke Host check khul jayega.")
    if normalised and not trusted_proxy:
        raise ProxyConfigError(
            "--allowed-host diya hai par --trusted-proxy nahi. Dono saath "
            "do, ya dono hatao. Refusing allowed hosts without "
            "trusted-proxy mode.")
    if trusted_proxy and tls_cert:
        raise ProxyConfigError(
            "--trusted-proxy aur --tls-cert ek saath nahi: TLS ya proxy "
            "par khatm hoga ya seedha GharBase par, dono nahi. Refusing "
            "trusted-proxy mode with direct TLS.")
    return normalised
