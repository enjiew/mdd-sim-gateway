"""Optional free Linphone lock-screen push via Belledonne FlexiAPI (RFC 8599).

When an iOS or Android Linphone client registers to Asterisk over SIP-TLS, its Contact URI
carries RFC 8599 push parameters (`pn-provider`, `pn-param`, `pn-prid`). When iOS suspends
Linphone in the background, its TCP registration may drop; caching the last seen `pn-*`
parameters per external SIP username lets the gateway wake App Store Linphone via
Belledonne's official FlexiAPI (`https://subscribe.linphone.org/api/push_notification`) on
an incoming call so iOS presents the native CallKit incoming-call screen and Linphone
re-registers in time to receive the INVITE from Asterisk's pickup loop.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
from xml.sax.saxutils import escape as _xml_escape
from urllib3.util import connection as urllib3_conn

import requests

log = logging.getLogger("mdd.linphone_push")

DEFAULT_PUSH_URL = "https://subscribe.linphone.org/api/push_notification"
TIMEOUT = 10


def _cache_path(data_dir: str, iid: str) -> str:
    return os.path.join(data_dir, "instances", str(iid), "linphone-push.json")


def load_cached_contacts(data_dir: str, iid: str) -> dict[str, dict]:
    path = _cache_path(data_dir, iid)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_cached_contacts(data_dir: str, iid: str, contacts: dict[str, dict]) -> None:
    path = _cache_path(data_dir, iid)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(contacts, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def clean_push_param(param: str, *, for_remote: bool = False) -> str:
    value = str(param or "").strip().strip("\"'")
    if "&" in value:
        # e.g. "ABCD1234.org.linphone.phone.voip&remote" or "<id>:voip&<id>:remote"
        parts = [p.strip() for p in value.split("&") if p.strip()]
        if for_remote:
            rem = next((p for p in parts if p.endswith(":remote") or p.endswith(".remote")), "")
            if rem:
                value = rem
            else:
                base = next((p for p in parts if p.endswith(":voip") or ".voip" in p), parts[0])
                value = base[:-5] + ".remote" if base.endswith(".voip") else base
        else:
            chosen = next((p for p in parts if p.endswith(":voip") or ".voip" in p), parts[0])
            value = chosen
    elif for_remote and value.endswith(".voip"):
        value = value[:-5] + ".remote"
    if ":" in value:
        head, tail = value.rsplit(":", 1)
        if tail in ("voip", "remote"):
            value = head
    return value.strip().strip("\"'")


def pick_call_prid(prid: str) -> str:
    value = str(prid or "").strip().strip("\"'")
    parts = [p.strip() for p in value.split("&") if p.strip()]
    if not parts:
        return ""
    for part in parts:
        if part.endswith(":voip"):
            return part
    return parts[0]


def pick_remote_prid(prid: str) -> str:
    value = str(prid or "").strip().strip("\"'")
    parts = [p.strip() for p in value.split("&") if p.strip()]
    for part in parts:
        if part.endswith(":remote"):
            return part
    return ""


def parse_contact_push_params(uri: str) -> dict | None:
    """Extract RFC 8599 pn-provider / pn-param / pn-prid (or legacy pn-type/app-id/pn-tok)."""
    raw = urllib.parse.unquote(str(uri or ""))
    params: dict[str, str] = {}
    for seg in raw.split(";"):
        seg = seg.strip().rstrip(">")
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        params[k.strip().lower()] = v.strip().strip("\"'")
    provider = params.get("pn-provider", "")
    param = params.get("pn-param", "")
    prid = params.get("pn-prid", "")
    if provider and param and prid:
        out = {
            "pn_provider": provider,
            "pn_param": clean_push_param(param, for_remote=False),
            "pn_prid": pick_call_prid(prid),
        }
        rem_prid = pick_remote_prid(prid)
        if rem_prid:
            out["pn_prid_remote"] = rem_prid
            out["pn_param_remote"] = clean_push_param(param, for_remote=True)
        return out
    tok = params.get("pn-tok", "")
    ptype = params.get("pn-type", "").lower()
    app_id = params.get("app-id", "")
    if tok and app_id and ptype in ("apple", "apns", "fcm", "firebase"):
        out = {
            "pn_provider": "apns" if ptype in ("apple", "apns") else "fcm",
            "pn_param": clean_push_param(app_id, for_remote=False),
            "pn_prid": pick_call_prid(tok),
        }
        rem_prid = pick_remote_prid(tok)
        if rem_prid:
            out["pn_prid_remote"] = rem_prid
            out["pn_param_remote"] = clean_push_param(app_id, for_remote=True)
        return out
    return None


def parse_pjsip_contacts_output(cli_output: str, usernames: set[str]) -> dict[str, dict]:
    """Parse `pjsip show contacts` output for matching external SIP usernames."""
    found: dict[str, dict] = {}
    if not cli_output or not usernames:
        return found
    for line in cli_output.splitlines():
        m = re.search(r"Contact:\s*([A-Za-z0-9_-]+)/(\S+)", line)
        if not m:
            continue
        user, uri = m.group(1), m.group(2)
        if user not in usernames:
            continue
        parsed = parse_contact_push_params(uri)
        if parsed:
            found[user] = {**parsed, "updated_at": int(time.time())}
    return found


def cache_contact_from_uri(data_dir: str, iid: str, username: str, uri: str) -> dict | None:
    """Parse RFC 8599 push params from a raw SIP Contact URI and persist if new/changed."""
    user = str(username or "").strip()
    if not user or not data_dir or not iid:
        return None
    parsed = parse_contact_push_params(uri)
    if not parsed:
        return None
    info = {**parsed, "updated_at": int(time.time())}
    cached = load_cached_contacts(data_dir, iid)
    prev = cached.get(user) or {}
    if (prev.get("pn_provider") != info["pn_provider"]
            or prev.get("pn_param") != info["pn_param"]
            or prev.get("pn_prid") != info["pn_prid"]
            or prev.get("pn_prid_remote") != info.get("pn_prid_remote")
            or not os.path.exists(_cache_path(data_dir, iid))):
        cached[user] = info
        save_cached_contacts(data_dir, iid, cached)
        log.info("linphone-push token cached for line=%s user=%s provider=%s param=%s",
                 iid, user, info["pn_provider"], info["pn_param"])
    return info


def harvest_contacts_from_output(data_dir: str, iid: str, cli_output: str,
                                 usernames: set[str]) -> dict[str, dict]:
    cached = load_cached_contacts(data_dir, iid)
    fresh = parse_pjsip_contacts_output(cli_output, usernames)
    if fresh:
        changed = False
        for user, info in fresh.items():
            prev = cached.get(user) or {}
            if (prev.get("pn_provider") != info["pn_provider"]
                    or prev.get("pn_param") != info["pn_param"]
                    or prev.get("pn_prid") != info["pn_prid"]):
                changed = True
            cached[user] = info
        if changed or not os.path.exists(_cache_path(data_dir, iid)):
            save_cached_contacts(data_dir, iid, cached)
    return cached


def _post_flexiapi(url: str, headers: dict, body: dict, force_ipv4: bool = False) -> requests.Response:
    orig_family = urllib3_conn.allowed_gai_family
    session = requests.Session()
    session.trust_env = False
    try:
        if force_ipv4:
            urllib3_conn.allowed_gai_family = lambda: socket.AF_INET
        return session.post(url, json=body, headers=headers, timeout=TIMEOUT)
    finally:
        urllib3_conn.allowed_gai_family = orig_family
        session.close()


def send_push(push_cfg: dict, contact_params: dict, call_id: str,
              *, push_type: str = "call") -> dict:
    """Send one wake push through Belledonne FlexiAPI (IPv4-first with dual-stack retry)."""
    api_key = str(push_cfg.get("api_key") or "").strip()
    from_uri = str(push_cfg.get("from_uri") or "").strip()
    url = str(push_cfg.get("push_url") or DEFAULT_PUSH_URL).strip() or DEFAULT_PUSH_URL
    if not api_key:
        raise ValueError("Linphone FlexiAPI key is required")
    if not from_uri:
        raise ValueError("Linphone From SIP address is required (e.g. sip:user@sip.linphone.org)")
    if not from_uri.lower().startswith(("sip:", "sips:")):
        from_uri = "sip:" + from_uri
    if not (contact_params.get("pn_provider") and contact_params.get("pn_param")
            and contact_params.get("pn_prid")):
        raise ValueError("No cached Linphone push token yet; register Linphone once first")

    ptype = str(push_type or "call").strip().lower()
    if ptype == "message" and contact_params.get("pn_prid_remote"):
        pn_param = clean_push_param(contact_params.get("pn_param_remote") or contact_params["pn_param"], for_remote=True)
        pn_prid = str(contact_params["pn_prid_remote"])
        body: dict[str, str] = {
            "pn_provider": str(contact_params["pn_provider"]),
            "pn_param": pn_param,
            "pn_prid": pn_prid,
            "type": "message",
        }
    else:
        safe_call_id = re.sub(r"[^A-Za-z0-9~-]+", "-", str(call_id or "")).strip("-")[:64] or f"call-{int(time.time())}"
        body = {
            "pn_provider": str(contact_params["pn_provider"]),
            "pn_param": clean_push_param(contact_params["pn_param"]),
            "pn_prid": pick_call_prid(contact_params["pn_prid"]),
            "type": "call",
            "call_id": safe_call_id,
        }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Connection": "close",
        "x-api-key": api_key,
        "From": from_uri,
    }

    last_err = ""
    last_code = 0
    # Try IPv4 first (FlexiAPI keys are IP-bound and IPv4 is consistently fast/stable).
    for attempt in range(1, 5):
        force_v4 = (attempt % 2 == 1)
        try:
            resp = _post_flexiapi(url, headers, body, force_ipv4=force_v4)
            last_code = resp.status_code
            if 200 <= resp.status_code < 300:
                return {"ok": True, "status_code": resp.status_code,
                        "stack": "v4" if force_v4 else "default", "type": body["type"]}
            last_err = f"HTTP {resp.status_code}"
            if resp.status_code not in (401, 403, 502, 503):
                break
        except requests.RequestException as exc:
            last_err = type(exc).__name__
        if attempt < 4:
            time.sleep(0.35 * attempt)
    raise RuntimeError(f"Linphone FlexiAPI push failed ({last_err or last_code})")


def keepalive_check(push_cfg: dict) -> int:
    """Touch /api/accounts/me over IPv4 so Belledonne never expires an unused FlexiAPI key."""
    api_key = str(push_cfg.get("api_key") or "").strip()
    from_uri = str(push_cfg.get("from_uri") or "").strip()
    if not api_key or not from_uri:
        return 0
    if not from_uri.lower().startswith(("sip:", "sips:")):
        from_uri = "sip:" + from_uri
    orig_family = urllib3_conn.allowed_gai_family
    session = requests.Session()
    session.trust_env = False
    try:
        urllib3_conn.allowed_gai_family = lambda: socket.AF_INET
        r = session.get(
            "https://subscribe.linphone.org/api/accounts/me",
            headers={"x-api-key": api_key, "From": from_uri, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        return r.status_code
    finally:
        urllib3_conn.allowed_gai_family = orig_family
        session.close()


def refresh_flexiapi_key(username: str, password: str, from_uri: str) -> str:
    """Log into subscribe.linphone.org over IPv4 and generate a fresh verified FlexiAPI key."""
    u = str(username or "").strip()
    p = str(password or "").strip()
    furi = str(from_uri or "").strip()
    if not (u and p):
        raise ValueError("web_username and web_password are required for auto-rekey")
    if not furi:
        furi = f"sip:{u}@sip.linphone.org"
    elif not furi.lower().startswith(("sip:", "sips:")):
        furi = "sip:" + furi
    orig_family = urllib3_conn.allowed_gai_family
    session = requests.Session()
    session.trust_env = False
    try:
        urllib3_conn.allowed_gai_family = lambda: socket.AF_INET
        r0 = session.get("https://subscribe.linphone.org/login", timeout=15)
        m0 = re.search(r'name="_token"\s+value="([^"]+)"', r0.text)
        if not m0:
            raise RuntimeError("CSRF token not found on Linphone login page")
        r1 = session.post(
            "https://subscribe.linphone.org/authenticate",
            data={"_token": m0.group(1), "username": u, "password": p},
            timeout=15,
            allow_redirects=True,
        )
        if r1.status_code >= 400 or "/login" in r1.url:
            raise RuntimeError(f"Linphone web login failed ({r1.status_code})")
        r2 = session.get("https://subscribe.linphone.org/api_key", timeout=15)
        m2 = re.search(r'name="_token"\s+value="([^"]+)"', r2.text)
        if not m2:
            raise RuntimeError("CSRF token not found on Linphone api_key page")
        tok2 = m2.group(1)
        r3 = session.post(
            "https://subscribe.linphone.org/api_key",
            data={"_token": tok2},
            timeout=15,
            allow_redirects=True,
        )
        cleaned = re.sub(r"<script.*?</script>|<style.*?</style>", "", r3.text, flags=re.S)
        for cand in re.findall(r"\b([A-Za-z0-9]{36,64})\b", cleaned):
            if cand == tok2 or cand.isalpha() or cand.isdigit():
                continue
            chk = session.get(
                "https://subscribe.linphone.org/api/accounts/me",
                headers={"x-api-key": cand, "From": furi, "Accept": "application/json"},
                timeout=10,
            )
            if chk.status_code == 200:
                log.info("linphone-push auto-rekeyed FlexiAPI key for %s", furi)
                return cand
        raise RuntimeError("Could not extract verified FlexiAPI key from subscribe.linphone.org")
    finally:
        urllib3_conn.allowed_gai_family = orig_family
        session.close()


_SMS_QUEUE_LOCK = threading.Lock()
_SMS_QUEUE_MAX = 50
_SMS_QUEUE_TTL = 7 * 24 * 3600


def _sms_queue_path(data_dir: str, iid: str) -> str:
    return os.path.join(data_dir, "instances", str(iid), "linphone-sms-queue.json")


def enqueue_pending_sms(data_dir: str, iid: str, username: str, peer: str, body: str) -> None:
    """Queue an SMS for an external SIP account when the mobile app is asleep/unregistered."""
    path = _sms_queue_path(data_dir, iid)
    now = int(time.time())
    with _SMS_QUEUE_LOCK:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            if not isinstance(doc, dict):
                doc = {}
        except (OSError, ValueError):
            doc = {}
        items = [it for it in (doc.get(username) or []) if isinstance(it, dict) and now - int(it.get("ts") or 0) <= _SMS_QUEUE_TTL]
        items.append({"peer": str(peer), "body": str(body), "ts": now})
        doc[username] = items[-_SMS_QUEUE_MAX:]
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)


def pop_pending_sms(data_dir: str, iid: str, username: str) -> list[dict]:
    """Atomically pop all unexpired queued SMS for ``username`` on line ``iid``."""
    path = _sms_queue_path(data_dir, iid)
    now = int(time.time())
    with _SMS_QUEUE_LOCK:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            if not isinstance(doc, dict):
                return []
        except (OSError, ValueError):
            return []
        raw_items = doc.pop(username, None) or []
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    return [it for it in raw_items if isinstance(it, dict) and now - int(it.get("ts") or 0) <= _SMS_QUEUE_TTL]


_PROVISION_LOCK = threading.Lock()
_PROVISION_DIR = os.environ.get("MDD_PROVISION_DIR", "/tmp/mdd-linphone-provision")
_PROVISION_MAX_TOKENS = 32
_PROVISION_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")


def _provision_dir() -> str:
    d = os.environ.get("MDD_PROVISION_DIR", _PROVISION_DIR)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def render_linphone_provisioning_xml(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    srtp: str = "optional",
    turn_server: str = "",
    turn_username: str = "",
    turn_password: str = "",
    nat_ref: str = "mdd_turn_1",
    display_name: str = "",
) -> str:
    """Render a transient Liblinphone lpconfig XML provisioning profile.

    Configures the SIP-TLS account, SRTP media encryption, iOS/Android push flags,
    and (when relay mode is active) a concrete ``nat_policy_0`` + TURN ``auth_info_1``.
    This also works around Linphone iOS 6.2.5's AccountSettingsViewModel bug where
    third-party accounts start with ``natPolicy == nil`` and silently discard NAT edits.
    """
    h = _xml_escape(str(host).strip())
    u = _xml_escape(str(username).strip())
    p = _xml_escape(str(password))
    dn = str(display_name or "").strip().replace('"', "")
    identity = f'"{_xml_escape(dn)}" &lt;sip:{u}@{h}&gt;' if dn else f"sip:{u}@{h}"
    proxy_uri = f"&lt;sip:{h}:{int(port)};transport=tls&gt;"
    enc = "none" if srtp == "none" else "srtp"
    enc_mand = "1" if srtp == "sdes" else "0"

    sections: list[str] = []
    has_turn = bool(str(turn_server or "").strip())
    ref = _xml_escape(str(nat_ref or "mdd_turn_1").strip())
    if has_turn:
        ts = _xml_escape(str(turn_server).strip())
        tu = _xml_escape(str(turn_username or "").strip())
        tp = _xml_escape(str(turn_password or ""))
        sections.append(
            '  <section name="nat_policy_0">\n'
            f'    <entry name="ref" overwrite="true">{ref}</entry>\n'
            f'    <entry name="stun_server" overwrite="true">{ts}</entry>\n'
            f'    <entry name="stun_server_username" overwrite="true">{tu}</entry>\n'
            '    <entry name="protocols" overwrite="true">stun,turn,ice</entry>\n'
            '    <entry name="turn_enable_udp" overwrite="true">1</entry>\n'
            '    <entry name="turn_enable_tcp" overwrite="true">1</entry>\n'
            '  </section>'
        )

    sections.append(
        '  <section name="auth_info_0">\n'
        f'    <entry name="username" overwrite="true">{u}</entry>\n'
        f'    <entry name="userid" overwrite="true">{u}</entry>\n'
        f'    <entry name="passwd" overwrite="true">{p}</entry>\n'
        f'    <entry name="domain" overwrite="true">{h}</entry>\n'
        '  </section>'
    )
    if has_turn and str(turn_username or "").strip():
        tu = _xml_escape(str(turn_username).strip())
        tp = _xml_escape(str(turn_password or ""))
        sections.append(
            '  <section name="auth_info_1">\n'
            f'    <entry name="username" overwrite="true">{tu}</entry>\n'
            f'    <entry name="passwd" overwrite="true">{tp}</entry>\n'
            '  </section>'
        )

    nat_line = f'    <entry name="nat_policy_ref" overwrite="true">{ref}</entry>\n' if has_turn else ""
    sections.append(
        '  <section name="proxy_0">\n'
        f'    <entry name="reg_identity" overwrite="true">{identity}</entry>\n'
        f'    <entry name="reg_proxy" overwrite="true">{proxy_uri}</entry>\n'
        f'    <entry name="reg_route" overwrite="true">{proxy_uri}</entry>\n'
        '    <entry name="reg_sendregister" overwrite="true">1</entry>\n'
        '    <entry name="reg_expires" overwrite="true">3600</entry>\n'
        '    <entry name="publish" overwrite="true">0</entry>\n'
        '    <entry name="avpf" overwrite="true">0</entry>\n'
        '    <entry name="dial_escape_plus" overwrite="true">0</entry>\n'
        '    <entry name="push_notification_allowed" overwrite="true">1</entry>\n'
        '    <entry name="remote_push_notification_allowed" overwrite="true">1</entry>\n'
        '    <entry name="force_register_on_push" overwrite="true">1</entry>\n'
        '    <entry name="supported" overwrite="true">outbound</entry>\n'
        f'{nat_line}'
        '  </section>'
    )
    sections.append(
        '  <section name="sip">\n'
        '    <entry name="default_proxy" overwrite="true">0</entry>\n'
        f'    <entry name="media_encryption" overwrite="true">{enc}</entry>\n'
        f'    <entry name="media_encryption_mandatory" overwrite="true">{enc_mand}</entry>\n'
        '  </section>'
    )
    sections.append(
        '  <section name="misc">\n'
        '    <entry name="transient_provisioning" overwrite="true">1</entry>\n'
        '  </section>'
    )
    body = "\n".join(sections)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<config xmlns="http://www.linphone.org/xsds/lpconfig.xsd"\n'
        '        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"\n'
        '        xsi:schemaLocation="http://www.linphone.org/xsds/lpconfig.xsd lpconfig.xsd">\n'
        f'{body}\n'
        '</config>\n'
    )


def issue_provision_token(xml_body: str, ttl: int = 300) -> tuple[str, int]:
    """Store a single-use provisioning XML in tmpfs RAM only and return (token, expires_at)."""
    now = time.time()
    ttl_s = max(30, min(int(ttl or 300), 900))
    exp = now + ttl_s
    token = secrets.token_urlsafe(32)
    pdir = _provision_dir()
    with _PROVISION_LOCK:
        entries: list[tuple[float, str]] = []
        for fn in os.listdir(pdir):
            if not fn.endswith(".json"):
                continue
            fp = os.path.join(pdir, fn)
            try:
                with open(fp, encoding="utf-8") as fh:
                    meta = json.load(fh)
                if float(meta.get("exp") or 0) <= now:
                    os.unlink(fp)
                else:
                    entries.append((float(meta["exp"]), fp))
            except OSError:
                pass
            except ValueError:
                try:
                    os.unlink(fp)
                except OSError:
                    pass
        entries.sort(key=lambda it: it[0])
        while len(entries) >= _PROVISION_MAX_TOKENS:
            _, old_fp = entries.pop(0)
            try:
                os.unlink(old_fp)
            except OSError:
                pass
        dst = os.path.join(pdir, f"{token}.json")
        tmp = dst + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"exp": exp, "xml": xml_body}, fh)
        os.replace(tmp, dst)
    return token, int(exp)


def consume_provision_token(token: str) -> str | None:
    """Atomically claim and delete the provisioning XML if valid and unexpired."""
    key = str(token or "").strip()
    if not _PROVISION_TOKEN_RE.match(key):
        return None
    pdir = _provision_dir()
    src = os.path.join(pdir, f"{key}.json")
    claimed = os.path.join(pdir, f".claimed-{secrets.token_hex(8)}.json")
    with _PROVISION_LOCK:
        try:
            os.replace(src, claimed)
        except FileNotFoundError:
            return None
        except OSError:
            return None
    try:
        with open(claimed, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return None
    finally:
        try:
            os.unlink(claimed)
        except OSError:
            pass
    if float(meta.get("exp") or 0) < time.time():
        return None
    xml_body = meta.get("xml")
    return xml_body if isinstance(xml_body, str) and xml_body else None
