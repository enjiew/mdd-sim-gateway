"""Carrier allowance query rules, automatic refresh defaults, conservative SMS parsing, and tariff reference cards."""
from __future__ import annotations

import re
import time
from datetime import date, datetime

from . import store

QUERY_WINDOW_SECONDS = 120
MAX_VALUE_LENGTH = 160
MAX_QUERY_BODY_LENGTH = 500
DEFAULT_AUTO_INTERVAL_HOURS = 24
AUTO_INTERVAL_MIN_HOURS = 1
AUTO_INTERVAL_MAX_HOURS = 720
AUTO_ATTEMPT_COOLDOWN_SECONDS = 3600

DEFAULT_RULES = {
    "ultramobile": {
        "carrier_label": "Ultra Mobile",
        "recipient": "6700",
        "body": "BAL",
        "free_query": True,
    },
    "ctexcel": {
        "carrier_label": "CTExcel UK",
        "recipient": "888",
        "body": "BAL",
        "free_query": True,
    },
    "cmlink": {
        "carrier_label": "CMLink UK",
        "recipient": "10086",
        "body": "CHECK",
        "free_query": True,
    },
    "redpocket_gsma": {
        "carrier_label": "Red Pocket US (GSMA)",
        "recipient": "3888",
        "body": "BAL",
        "free_query": True,
    },
}

CARRIER_TARIFF_ORDER = ("ctexcel", "cmlink", "redpocket_gsma", "ultramobile")

CARRIER_TARIFFS: dict[str, dict] = {
    "ctexcel": {
        "key": "ctexcel",
        "short_label": "CTExcel 英国",
        "title": "CTExcel UK（中国电信英国）",
        "network": "英国 EE 网络 · +44（VoWiFi 仅限英国 IP）",
        "my_plan": "中英通·超值套餐（30天，已开中英共享）｜有效至 2027-01-26 UTC（余 0 个月）｜30 GB 中英共享流量（剩 28.65 GB，含 5 GB 欧洲）+ 500 分英国语音（剩 499 分）+ 英国短信 8888 条（剩 8887 条）+ 15 国国际通话 0 分",
        "query_sms": "发 BAL 至 888 · 免费（£0.00，已实测）",
        "vowifi": {
            "label": "Wi-Fi Calling（英国本地计费 · 须英国 IP）",
            "call_out": "拨英国：扣套餐语音（套餐外 £0.08/分）；拨中国 +86：£0.02/分（2p/分，本卡已实测；£11.9+ 套餐常含国际分钟）",
            "call_in": "免费（£0.00，接听英国/中国来电均已实测免费）",
            "sms_out": "发英国：扣套餐短信（套餐外 £0.06/条）；发中国 +86 等国际短信：£0.10/条（10p/条，本卡已实测）",
            "sms_in": "免费（£0.00）",
            "data": "£0.00（不消耗蜂窝流量，仅走本地 Wi-Fi / 代理；若无套餐用英国本地蜂窝为 £0.003/MB）",
        },
        "roaming_cn": {
            "label": "中国大陆漫游（官网区域 2）",
            "call_out": "拨打任意区域（中国 / 英国等）：£0.20/分（20p/分）",
            "call_in": "£0.05/分（5p/分）",
            "sms_out": "发往任意区域：£0.10/条（10p/条）",
            "sms_in": "免费（£0.00）",
            "data": "优先扣套餐内 UK+China 共享流量；无共享流量或超额：£0.005/MB（约 £5.12/GB）",
        },
        "note": "实测铁证：英国 EE ePDG 严格校验英国 IP（用美国 IP 连接会直接返回 9003 AUTHORIZATION_REJECTED）。保号规则：180 天内产生 1 次计费消费或 £1/月保号服务；免费发 BAL 不算保号。",
    },
    "cmlink": {
        "key": "cmlink",
        "short_label": "CMLink 英国",
        "title": "CMLink UK（中国移动英国）",
        "network": "英国 EE 网络 · +44（VoWiFi 仅限英国 IP）",
        "my_plan": "保号月套餐（主套餐）｜余额 £3.61（自动充值 Apple Pay ••••5295）｜有效至 2027-01-15｜含 20 分英国本地语音（剩 18 分）+ 200 MB 英/中流量（剩 0 KB 已用完）｜未开一卡多号（可选 £3/月）",
        "query_sms": "发 CHECK（或 CXYE）至 10086 · 免费（£0.00）",
        "vowifi": {
            "label": "Wi-Fi Calling（英国本地计费 · 须英国 IP）",
            "call_out": "英国网内免费；英国其他号码扣套餐（套餐外 £0.08/分）；拨中国大陆扣套餐国际分钟（套餐外 £0.30/分）",
            "call_in": "免费（£0.00，视同英国本地接听）",
            "sms_out": "英国网内免费；英国其他号码扣套餐（套餐外 £0.06/条）；发中国大陆 £0.08/条（8p/条）",
            "sms_in": "免费（£0.00）",
            "data": "£0.00（不消耗蜂窝流量，仅走本地 Wi-Fi / 代理网络）",
        },
        "roaming_cn": {
            "label": "中国大陆漫游（官网标准资费）",
            "call_out": "拨中国内地 / 香港 / 英国：£0.30/分（30p/分）；拨欧盟及其他国家/地区：£1.50/分",
            "call_in": "接听中国内地 / 香港 / 英国来电：£0.30/分（接听欧盟来电 £0.60/分）",
            "sms_out": "发往英国 / 中国内地 / 香港 / 欧盟及其他地区：£0.35/条（35p/条）",
            "sms_in": "免费（£0.00）",
            "data": "仅限月套餐共享流量或中国内地流量包（£10/15GB/20天、£19/40GB/90天）；无包不支持按 MB 随用随付",
        },
        "note": "同为英国 EE 底网，VoWiFi 须走英国出口 IP。保号需定期产生计费消费或订购套餐/充值；免费发 CHECK 到 10086 不计入保号消费。",
    },
    "redpocket_gsma": {
        "key": "redpocket_gsma",
        "short_label": "Red Pocket 美国",
        "title": "Red Pocket Mobile（美国 GSMA · AT&T · $30/年卡）",
        "network": "美国 AT&T 网络 · +1（实测全球 27 地 + 7 LA 节点 + 北京直连均通 VoWiFi）",
        "my_plan": "Annual 360天 · Unlimited Talk, Text, 200MB（$30/年，续费 2027-12-28，月重置 01/29）｜本土无限通话/短信 + 200 MB｜60 国漫游池自带 100 分（剩 97）+ 100 短信（剩 93）+ 100 MB（剩 96 MB），Roaming/ILD Credit $0.00",
        "query_sms": "发 BAL 至 3888 · 免费服务短码（$0.00，已实测）",
        "vowifi": {
            "label": "Wi-Fi Calling（美国本土计费 · 拨中美均已实测免费）",
            "call_out": "拨美国：无限免费；拨中国 +86：本 $30/年卡已实测免费！（余额 $0.00 实通 13 秒，5 分钟复查 Abroad 仍为 97/100 零扣费；按官网防滥用规则每账期限 20 个不同国际号码）",
            "call_in": "免费（$0.00，GSMA 走 Wi-Fi Calling 不扣分钟余额）",
            "sms_out": "发美国及含中国在内支持国家/地区：全套餐含免费国际短信（本年卡无限短信，已实测发中国成功；仅支持 SMS，不支持 MMS 彩信）",
            "sms_in": "免费（$0.00）",
            "data": "$0.00（不消耗蜂窝流量，仅走本地 Wi-Fi / 代理；已实测日/韩/港/美/欧及北京联通家宽直连均可注册并实拨）",
        },
        "roaming_cn": {
            "label": "中国大陆漫游（60 国自带漫游池 + 官网 CHINA 超额价）",
            "call_out": "先扣每月自带 Abroad 漫游额度（本 $30 年卡含 100 分钟/月）；超额 $0.10/分（须预充 Roaming Credit，当期清零）",
            "call_in": "计入 100 分钟/月漫游额度（官网明文来去电均扣）；超额 $0.10/分",
            "sms_out": "先扣每月自带 100 条/月漫游短信额度；超额 $0.05/条",
            "sms_in": "计入 100 条/月漫游短信额度（官网明文收发均扣）；超额 $0.05/条（国内日常务必走 Wi-Fi Calling 免扣漫游条数）",
            "data": "先扣每月自带 100 MB/月漫游流量（Essentials/Plus 含 1 GB，Premium 含 10 GB）；超额 $5.00/GB（约 $0.005/MB）",
        },
        "note": "本卡套餐：360 天 $30/年（美国本土无限通话/短信 + 200MB/月；60 国含中国漫游自带 100分/100条/100MB/月，Roaming Credit 为 $0 时用完即停不透支）。已实测 VoWiFi 直拨 +86 中国手机免费且不扣 Abroad 额度。",
    },
    "ultramobile": {
        "key": "ultramobile",
        "short_label": "Ultra Mobile 美国",
        "title": "Ultra Mobile PayGo（美国 T-Mobile）",
        "network": "美国 T-Mobile 网络 · +1",
        "query_sms": "发 BAL 至 6700 · 免费（$0.00）",
        "vowifi": {
            "label": "Wi-Fi Calling（美国本土计费）",
            "call_out": "扣 $3/月套餐 100 分钟通话；超额 $0.03/分（拨中国等 90+ 国家/地区多含在套餐或按国际费率）",
            "call_in": "扣套餐 100 分钟通话；超额 $0.03/分",
            "sms_out": "扣 $3/月套餐 100 条短信；超额 $0.01/条",
            "sms_in": "扣 $3/月套餐 100 条短信；超额 $0.01/条",
            "data": "$0.00（不消耗蜂窝流量，仅走本地 Wi-Fi / 代理网络）",
        },
        "roaming_cn": {
            "label": "中国大陆漫游（需余额钱包）",
            "call_out": "$3.59/分（按 PayGo 国际漫游余额扣费）",
            "call_in": "$3.59/分",
            "sms_out": "$0.50/条",
            "sms_in": "$0.10/条",
            "data": "$0.20/MB（极贵，国内务必只用 Wi-Fi Calling 并关闭蜂窝漫游）",
        },
        "note": "保号规则：每月自动扣 $3 续订 100 分钟 + 100 短信 + 100 MB 套餐，钱包余额充足即可长期保号。",
    },
}


def tariff_for(key: str) -> dict | None:
    item = CARRIER_TARIFFS.get(str(key or "").strip())
    return dict(item) if item else None


def tariff_catalog() -> list[dict]:
    return [dict(CARRIER_TARIFFS[k]) for k in CARRIER_TARIFF_ORDER if k in CARRIER_TARIFFS]


def carrier_key(instance: dict | None, resolved: dict | None = None) -> str:
    instance = instance or {}
    resolved = resolved or {}
    # Line names are user-editable and therefore never participate in an automatic SMS action.
    # Ultra and Red Pocket are identified by AOSP's specific MCC/MNC+GID rule (with explicit
    # 310-280/410 + GID1=4201 fallback for Red Pocket GSMA). CTExcel and CMLink are UK EE MVNOs
    # identified unambiguously by SIM-provided SPN. Bare PLMNs are deliberately rejected.
    carrier_name = re.sub(r"[^a-z0-9]+", "", str(resolved.get("name") or "").casefold())
    if resolved.get("specific") and carrier_name in {"ultra", "ultramobile", "ultraunivision"}:
        return "ultramobile"
    if resolved.get("specific") and carrier_name in {"redpocket", "redpocketmobile"}:
        return "redpocket_gsma"
    if resolved.get("specific") and carrier_name.startswith("cmlink"):
        return "cmlink"

    identity = instance.get("carrier_identity") or {}
    spn = re.sub(r"[^a-z0-9]+", "", str(identity.get("spn") or "").casefold())
    gid1 = str(identity.get("gid1") or "").strip().upper()
    mcc = str(instance.get("mcc") or "").strip()
    mnc = str(instance.get("mnc") or "").strip().zfill(2) if str(instance.get("mnc") or "").strip() else ""

    if spn == "ctexcel" or spn.startswith("ctexcel"):
        return "ctexcel"
    if spn.startswith("cmlink") or (mcc == "234" and spn in {"cmi", "cmlinkuk", "chinamobile"}):
        return "cmlink"
    if spn.startswith("redpocket") or (mcc == "310" and mnc in {"280", "410"} and gid1.startswith("4201")):
        return "redpocket_gsma"
    return ""


def auto_config(instance: dict | None, resolved: dict | None = None) -> dict:
    iid = str((instance or {}).get("id") or "")
    key = carrier_key(instance, resolved)
    default = DEFAULT_RULES.get(key)
    saved = store.get_allowance_auto_config(iid) if iid else None
    if saved is not None:
        return {
            "enabled": bool(saved.get("enabled")),
            "interval_hours": int(saved.get("interval_hours") or DEFAULT_AUTO_INTERVAL_HOURS),
            "last_attempt_ts": int(saved.get("last_attempt_ts") or 0),
            "custom": True,
        }
    return {
        "enabled": bool(default and default.get("free_query")),
        "interval_hours": DEFAULT_AUTO_INTERVAL_HOURS,
        "last_attempt_ts": 0,
        "custom": False,
    }


def validate_auto_config(enabled: object, interval_hours: object) -> tuple[bool, int]:
    flag = bool(enabled)
    try:
        hours = DEFAULT_AUTO_INTERVAL_HOURS if interval_hours in (None, "") else int(interval_hours)
    except (TypeError, ValueError) as exc:
        raise ValueError("interval_hours must be an integer") from exc
    if not AUTO_INTERVAL_MIN_HOURS <= hours <= AUTO_INTERVAL_MAX_HOURS:
        raise ValueError(
            f"interval_hours must be between {AUTO_INTERVAL_MIN_HOURS} and {AUTO_INTERVAL_MAX_HOURS}")
    return flag, hours


def query_rule(instance: dict | None, resolved: dict | None = None) -> dict:
    iid = str((instance or {}).get("id") or "")
    key = carrier_key(instance, resolved)
    default = DEFAULT_RULES.get(key)
    custom = store.get_allowance_query_rule(iid) if iid else None
    effective = custom or default
    return {
        "carrier_key": key,
        "carrier_label": (default or {}).get("carrier_label") or str((resolved or {}).get("name") or ""),
        "known": bool(default),
        "custom": bool(custom),
        "free_query": bool((default or {}).get("free_query")) and not bool(custom),
        "effective": ({"recipient": effective["recipient"], "body": effective["body"]}
                      if effective else None),
        "default": ({"recipient": default["recipient"], "body": default["body"]}
                    if default else None),
        "auto": auto_config(instance, resolved),
        "tariff": tariff_for(key),
        "tariffs": tariff_catalog(),
    }


def validate_rule(recipient: object, body: object) -> tuple[str, str]:
    recipient = str(recipient or "").strip()
    body = str(body or "").strip()
    if not re.fullmatch(r"\+?\d{1,32}", recipient):
        raise ValueError("recipient must be a service short code or international number")
    if not body:
        raise ValueError("query message body is required")
    if len(body) > MAX_QUERY_BODY_LENGTH:
        raise ValueError(f"query message body must be at most {MAX_QUERY_BODY_LENGTH} characters")
    return recipient, body


def clean_allowance(values: dict) -> dict:
    result = {}
    for key in store.ALLOWANCE_FIELDS:
        value = str(values.get(key) or "").strip()
        if len(value) > MAX_VALUE_LENGTH:
            raise ValueError(f"{key} must be at most {MAX_VALUE_LENGTH} characters")
        result[key] = value
    if result["activated_at"]:
        try:
            date.fromisoformat(result["activated_at"])
        except ValueError as exc:
            raise ValueError("activated_at must use YYYY-MM-DD format") from exc
    return result


def _normalize_date(raw: str, *, day_first: bool = False) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    patterns = (
        ("%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y", "%d-%m-%Y", "%d/%m/%y", "%m/%d/%Y", "%m/%d/%y")
        if day_first else
        ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%m/%d/%y", "%d/%m/%Y")
    )
    for fmt in patterns:
        try:
            return datetime.strptime(text, fmt).date().isoformat()
        except ValueError:
            pass
    return text


def parse_expiry_date(value: object) -> date | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    # SMS replies keep carrier formatting; manual values normally use ISO.
    for pattern in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%m/%d/%y", "%d/%m/%Y"):
        try:
            return datetime.strptime(raw, pattern).date()
        except ValueError:
            pass
    return None


def _trim_val(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(cleaned) > MAX_VALUE_LENGTH:
        cleaned = cleaned[: MAX_VALUE_LENGTH - 1].rstrip() + "…"
    return cleaned


def parse_reply(key: str, messages: list[dict]) -> dict:
    text = "\n".join(str(item.get("body") or "") for item in messages)
    if not text:
        return {}
    parsed: dict[str, str] = {}
    if key == "ultramobile":
        patterns = {
            "voice_remaining": r"(?:(?:本月)?剩余通话时间|Remaining\s+(?:monthly\s+)?minutes)[：:]\s*([\d.]+\s*(?:分钟|min(?:ute)?s?)?)",
            "sms_remaining": r"(?:(?:本月)?剩余短信数|Remaining\s+(?:monthly\s+)?texts)[：:]\s*([\d.]+\s*(?:条|texts?|SMS)?)",
            "data_remaining": r"(?:(?:本月)?剩余流量|Remaining\s+(?:monthly\s+)?data)[：:]\s*([\d.]+\s*(?:KB|MB|GB|TB))",
            "valid_until": r"(?:计划到期日|到期日|有效期|Plan\s+Expires)[：:]\s*([^\s\r\n]+)",
            "balance": r"(?:PayGo\s*)?(?:钱包余额|余额|Wallet\s+Balance|Balance)[：:]\s*([^\s\r\n]+)",
        }
        for field, pattern in patterns.items():
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                parsed[field] = _trim_val(match.group(1))
    elif key == "ctexcel":
        # Supports both English ("Your current credit balance is £1.01.") and Chinese
        # multi-line CTExcel UK replies ("您当前余额为 £9.25\n套餐含UN99CN_2025 有效期至 26/01/2027 00:00, 你还有:\n - 499 分钟 英国语音\n - 无限 英国短信\n - 23.65 GB UK+China 流量...").
        bal_match = (
            re.search(r"(?:您当前|当前|账户)?余额[为是：:\s]*([£$€]\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:英镑|GBP|镑))", text, re.IGNORECASE)
            or re.search(r"(?:current\s+)?credit\s+balance\s+is\s+([^\s.]+(?:\.\d+)?)", text, re.IGNORECASE)
        )
        if bal_match:
            parsed["balance"] = re.sub(r"\s+", "", bal_match.group(1)).strip().rstrip(".")

        exp_match = re.search(
            r"(?:有效期至|到期日|valid\s+until|expires?)[：:\s]*(\d{1,2}/\d{1,2}/\d{4}|\d{4}[-/]\d{1,2}[-/]\d{1,2})",
            text, re.IGNORECASE)
        if exp_match:
            parsed["valid_until"] = _normalize_date(exp_match.group(1), day_first=True)

        voice_match = re.search(
            r"(?:^|\n)\s*[-•*]\s*([^\r\n]*(?:语音|通话|分钟|mins?|minutes?)[^\r\n]*)",
            text, re.IGNORECASE)
        if voice_match:
            parsed["voice_remaining"] = _trim_val(voice_match.group(1))

        sms_match = re.search(
            r"(?:^|\n)\s*[-•*]\s*([^\r\n]*(?:短信|texts?|sms)[^\r\n]*)",
            text, re.IGNORECASE)
        if sms_match:
            parsed["sms_remaining"] = _trim_val(sms_match.group(1))

        data_items = [
            _trim_val(m.group(1))
            for m in re.finditer(
                r"(?:^|\n)\s*[-•*]\s*([^\r\n]*(?:GB|MB|TB|流量)[^\r\n]*)",
                text, re.IGNORECASE)
        ]
        if data_items:
            parsed["data_remaining"] = _trim_val(" + ".join(data_items))
    elif key == "cmlink":
        bal_match = (
            re.search(r"(?:您当前|当前|账户)?余额[为是：:\s]*([£$€]\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:英镑|GBP|镑))", text, re.IGNORECASE)
            or re.search(r"(?:account\s+|credit\s+)?balance\s*(?:is|:)\s*([£$€]?\s*\d+(?:\.\d+)?)", text, re.IGNORECASE)
        )
        if bal_match:
            parsed["balance"] = re.sub(r"\s+", "", bal_match.group(1)).strip().rstrip(".")

        voice_match = re.search(
            r"(?:剩余)?(?:英国|本地|国际)?(?:语音|通话)[时长余量：:\s]*((?:无限|[\d.,]+\s*(?:分钟|min(?:ute)?s?)))"
            r"|(?:remaining\s+)?(?:voice|minutes?|calls?)\s*[:\-]\s*(unlimited|[\d.,]+\s*(?:min(?:ute)?s?)?)",
            text, re.IGNORECASE)
        if voice_match:
            parsed["voice_remaining"] = _trim_val(voice_match.group(1) or voice_match.group(2))

        sms_match = re.search(
            r"(?:剩余)?(?:英国|本地)?短信[条数余量：:\s]*((?:无限|[\d.,]+\s*(?:条|texts?|SMS)))"
            r"|(?:remaining\s+)?(?:texts?|sms)\s*[:\-]\s*(unlimited|[\d.,]+\s*(?:texts?|sms)?)",
            text, re.IGNORECASE)
        if sms_match:
            parsed["sms_remaining"] = _trim_val(sms_match.group(1) or sms_match.group(2))

        data_matches = [
            _trim_val(m.group(1) or m.group(2))
            for m in re.finditer(
                r"(?:剩余)?(?:(?:英国|中国|中英|欧盟|漫游|共享|本地)[^\r\n：:]{0,12})?流量[余量：:\s]*([\d.,]+\s*(?:GB|MB|TB))"
                r"|(?:remaining\s+)?(?:high[- ]speed\s+)?data\s*[:\-]\s*(unlimited|[\d.,]+\s*(?:GB|MB|TB))",
                text, re.IGNORECASE)
        ]
        if data_matches:
            parsed["data_remaining"] = _trim_val(" + ".join(dict.fromkeys(data_matches)))

        exp_match = re.search(
            r"(?:有效期至|到期时间|到期日|valid\s+until|expires?)[：:\s]*(\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}/\d{1,2}/\d{4})",
            text, re.IGNORECASE)
        if exp_match:
            parsed["valid_until"] = _normalize_date(exp_match.group(1), day_first=True)
    elif key == "redpocket_gsma":
        bal_match = re.search(
            r"(?:(?:wallet|account|paygo|ild|roaming|credit)\s+)?balance\s*(?:is|:)\s*(\$\s*[\d,]+(?:\.\d+)?)",
            text, re.IGNORECASE)
        if bal_match:
            parsed["balance"] = re.sub(r"\s+", "", bal_match.group(1)).rstrip(".")

        voice_match = re.search(
            r"(?:remaining\s+)?(?:talk|voice|min(?:ute)?s?)\s*(?:left|remaining)?\s*[:\-]\s*(unlimited|[\d,]+(?:\.\d+)?(?:\s*min(?:ute)?s?)?)",
            text, re.IGNORECASE)
        if voice_match:
            parsed["voice_remaining"] = _trim_val(voice_match.group(1))

        sms_match = re.search(
            r"(?:remaining\s+)?(?:texts?|sms|messages?)\s*(?:left|remaining)?\s*[:\-]\s*(unlimited|[\d,]+(?:\.\d+)?(?:\s*(?:texts?|sms))?)",
            text, re.IGNORECASE)
        if sms_match:
            parsed["sms_remaining"] = _trim_val(sms_match.group(1))

        data_match = re.search(
            r"(?:remaining\s+)?(?:high[- ]speed\s+|4g/5g\s+)?data\s*(?:left|remaining)?\s*[:\-]\s*(unlimited|[\d,]+(?:\.\d+)?\s*(?:KB|MB|GB|TB))",
            text, re.IGNORECASE)
        if data_match:
            parsed["data_remaining"] = _trim_val(data_match.group(1))

        exp_match = re.search(
            r"(?:plan\s+)?(?:expires?|expiry|renewal\s+date|renews?|valid\s+(?:until|thru|through)|ends?)\s*(?:on\s*)?[:\-]?\s*(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})",
            text, re.IGNORECASE)
        if exp_match:
            parsed["valid_until"] = _normalize_date(exp_match.group(1), day_first=False)
    return parsed


def reconcile(instance: str, now: int | None = None) -> dict:
    """Augment the cached snapshot from replies after the latest explicit query only.

    Re-reading during the two-minute window is intentional: multipart replies may initially
    populate only usage fields and add the wallet balance a few seconds later.
    """
    now = int(now or time.time())
    query = store.latest_allowance_query(instance)
    if not query or query.get("status") not in {"pending", "sent", "unknown", "parsed"}:
        return store.get_allowance(instance)
    end = int(query["started_ts"]) + QUERY_WINDOW_SECONDS
    replies = store.allowance_query_replies(instance, query["recipient"],
                                            query["started_ts"], min(now, end))
    parsed = parse_reply(str(query.get("carrier_key") or ""), replies)
    if parsed:
        current = store.get_allowance(instance)
        merged = {key: parsed.get(key, current.get(key, "")) for key in store.ALLOWANCE_FIELDS}
        snapshot = store.save_allowance(instance, merged, source="sms",
                                        updated_ts=max(item["ts"] for item in replies))
        store.set_allowance_query_status(query["id"], "parsed")
        return snapshot
    if now > end and query.get("status") != "parsed":
        store.set_allowance_query_status(query["id"], "expired")
    return store.get_allowance(instance)
