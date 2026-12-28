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
import socket
import time
import urllib.parse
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


def clean_push_param(param: str) -> str:
    value = str(param or "").strip().strip("\"'")
    if "&" in value:
        # e.g. "ABCD1234.org.linphone.phone.voip&remote" or "<id>:voip&<id>:remote"
        parts = [p.strip() for p in value.split("&") if p.strip()]
        chosen = next((p for p in parts if p.endswith(":voip") or ".voip" in p), parts[0])
        value = chosen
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
        return {
            "pn_provider": provider,
            "pn_param": clean_push_param(param),
            "pn_prid": pick_call_prid(prid),
        }
    tok = params.get("pn-tok", "")
    ptype = params.get("pn-type", "").lower()
    app_id = params.get("app-id", "")
    if tok and app_id and ptype in ("apple", "apns", "fcm", "firebase"):
        return {
            "pn_provider": "apns" if ptype in ("apple", "apns") else "fcm",
            "pn_param": clean_push_param(app_id),
            "pn_prid": pick_call_prid(tok),
        }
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


def send_push(push_cfg: dict, contact_params: dict, call_id: str) -> dict:
    """Send one CallKit VoIP wake push through Belledonne FlexiAPI with dual-stack retry."""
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
    for attempt in range(1, 5):
        force_v4 = (attempt % 2 == 0)
        try:
            resp = _post_flexiapi(url, headers, body, force_ipv4=force_v4)
            last_code = resp.status_code
            if 200 <= resp.status_code < 300:
                return {"ok": True, "status_code": resp.status_code, "stack": "v4" if force_v4 else "default"}
            last_err = f"HTTP {resp.status_code}"
            if resp.status_code not in (401, 403, 502, 503):
                break
        except requests.RequestException as exc:
            last_err = type(exc).__name__
        if attempt < 4:
            time.sleep(0.35 * attempt)
    raise RuntimeError(f"Linphone FlexiAPI push failed ({last_err or last_code})")
