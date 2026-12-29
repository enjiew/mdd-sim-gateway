"""SIP-TLS proxy for per-line external SIP clients with passive RFC 8599 push harvesting.

Each VoWiFi engine container stays isolated on the internal Engine network (preserving
SOCKS5 ePDG egress isolation), while listening on its container-local port 5061 for
Asterisk's PJSIP TLS transport. This proxy binds each enabled line's host-mapped SIP-TLS
port inside Control and forwards TLS SIP traffic to that engine's port 5061.

When Control has a server certificate in ``$MDD_DATA/certs/sip.{crt,key}`` (or
``self-signed.{crt,key}``), the proxy terminates client TLS and re-encrypts to the engine
over the private Engine bridge so it can passively extract RFC 8599 ``pn-provider`` /
``pn-param`` / ``pn-prid`` parameters from incoming ``REGISTER`` Contact headers before
Asterisk's ``rewrite_contact=yes`` strips them. If no cert is available it falls back to
raw Layer-4 TCP passthrough.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import ssl

from . import linphone_push

log = logging.getLogger("mdd.sip_tls_proxy")

ENGINE_SIP_TLS_PORT = 5061
CONNECT_TIMEOUT = 5.0
IDLE_TIMEOUT = 1800.0
CHUNK_SIZE = 16384
_SNIFF_TAIL_BYTES = 4096

_CONTACT_RE = re.compile(
    r"(?im)^(?:Contact|m)\s*:[^\r\n]*<sips?:([A-Za-z0-9_-]+)@([^>\r\n]+)>"
)
_HTTP_PROVISION_REQ_RE = re.compile(
    r"^GET\s+/linphone-provision/([A-Za-z0-9_-]{20,128})\.xml\s+HTTP/1\.[01]\r?$"
)


def handle_provision_http_request(raw_head: bytes) -> bytes | None:
    """If ``raw_head`` is an HTTP GET request, build a complete HTTP/1.1 response.

    Returns ``None`` for non-HTTP traffic (normal SIP messages). For HTTP requests,
    serves a one-time Linphone provisioning XML only when both the random token and
    ``X-Linphone-Provisioning: 1`` header match; every other HTTP request gets 404.
    """
    if not raw_head.startswith((b"GET ", b"HEAD ", b"POST ", b"PUT ", b"DELETE ")):
        return None
    text = raw_head.decode("latin-1", errors="ignore")
    lines = text.split("\r\n")
    if not lines:
        return (
            b"HTTP/1.1 404 Not Found\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
    m = _HTTP_PROVISION_REQ_RE.match(lines[0].strip())
    has_linphone_hdr = False
    for line in lines[1:]:
        if not line:
            break
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        if k.strip().lower() == "x-linphone-provisioning" and v.strip() == "1":
            has_linphone_hdr = True
    if m and has_linphone_hdr:
        xml_body = linphone_push.consume_provision_token(m.group(1))
        if xml_body:
            payload = xml_body.encode("utf-8")
            log.info("sip-tls proxy served one-time Linphone provisioning XML (%d bytes)", len(payload))
            return (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/xml; charset=utf-8\r\n"
                b"Cache-Control: no-store\r\n"
                + f"Content-Length: {len(payload)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + payload
            )
    return (
        b"HTTP/1.1 404 Not Found\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n\r\n"
    )


def _bind_host() -> str:
    return os.environ.get("MDD_SIP_TLS_BIND", "0.0.0.0").strip() or "0.0.0.0"


def _cert_paths(data_dir: str | None) -> tuple[str, str] | None:
    if not data_dir:
        return None
    certs_dir = os.path.join(data_dir, "certs")
    for stem in ("sip", "self-signed"):
        crt = os.path.join(certs_dir, f"{stem}.crt")
        key = os.path.join(certs_dir, f"{stem}.key")
        if os.path.isfile(crt) and os.path.isfile(key):
            return crt, key
    return None


def _build_server_ssl(data_dir: str | None) -> ssl.SSLContext | None:
    pair = _cert_paths(data_dir)
    if not pair:
        return None
    crt, key = pair
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=crt, keyfile=key)
    return ctx


def _build_upstream_ssl() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def sniff_sip_push_contacts(data_dir: str | None, iid: str, text: str) -> list[str]:
    """Extract RFC 8599 push parameters from plaintext SIP Contact headers and cache them."""
    if not data_dir or not iid or not text:
        return []
    if "pn-provider=" not in text and "pn-prid=" not in text and "pn-tok=" not in text:
        return []
    captured: list[str] = []
    for match in _CONTACT_RE.finditer(text):
        user = match.group(1)
        uri_tail = match.group(2)
        if "pn-provider=" not in uri_tail and "pn-tok=" not in uri_tail:
            continue
        info = linphone_push.cache_contact_from_uri(data_dir, iid, user, f"sip:{user}@{uri_tail}")
        if info:
            captured.append(user)
    return captured


class SipTlsProxyManager:
    def __init__(self, resolve_engine_ip, data_dir: str | None = None, on_register=None):
        """resolve_engine_ip: async (iid: str) -> str | None"""
        self._resolve = resolve_engine_ip
        self._data_dir = data_dir
        self._on_register = on_register
        # port -> (candidates, asyncio.Server, tls_terminated)
        self._servers: dict[int, tuple[list[str], asyncio.AbstractServer, bool]] = {}
        self._lock = asyncio.Lock()

    async def reconcile(self, instances: list[dict]) -> None:
        """Start/stop per-line TLS listeners to match currently enabled external SIP lines.

        On a single-reader multi-eSIM setup (switching between UK/US profiles), multiple lines
        share external SIP credentials on the primary port (5061). The listener on 5061
        dynamically routes each connection to whichever candidate line's engine is currently
        running, so one Linphone account follows the active eSIM automatically.
        """
        desired: dict[int, list[str]] = {}
        all_external: list[str] = []
        for inst in instances:
            iid = str(inst.get("id") or "")
            if not iid:
                continue
            ext = ((inst.get("sip") or {}).get("external") or [])
            if not any(isinstance(a, dict) and a.get("enable") and a.get("username") for a in ext):
                continue
            all_external.append(iid)
            ports = inst.get("ports") or {}
            try:
                port = int(ports.get("sip_tls") or (5061 + int(inst.get("index", 0)) * 10))
            except (TypeError, ValueError):
                continue
            if 1024 <= port <= 65535:
                desired.setdefault(port, [])
                if iid not in desired[port]:
                    desired[port].append(iid)

        # Ensure primary port 5061 can transparently fall back to any other running external-SIP
        # line (e.g. Line 2 active while Line 1's eSIM is disabled).
        if ENGINE_SIP_TLS_PORT in desired:
            for iid in all_external:
                if iid not in desired[ENGINE_SIP_TLS_PORT]:
                    desired[ENGINE_SIP_TLS_PORT].append(iid)
        elif all_external:
            desired[ENGINE_SIP_TLS_PORT] = list(all_external)

        async with self._lock:
            for port in list(self._servers):
                if port not in desired:
                    cur_iids, server, _ = self._servers.pop(port)
                    server.close()
                    try:
                        await server.wait_closed()
                    except Exception:
                        pass
                    log.info("sip-tls proxy stopped on :%d (lines %s)", port, cur_iids)
                else:
                    # Update candidate list in place without dropping active sockets.
                    _old_iids, server, term = self._servers[port]
                    self._servers[port] = (list(desired[port]), server, term)

            host = _bind_host()
            server_ssl = None
            try:
                server_ssl = _build_server_ssl(self._data_dir)
            except Exception as exc:
                log.warning("sip-tls proxy cert load failed, falling back to L4 passthrough: %s", exc)
            tls_terminated = server_ssl is not None

            for port, iids in desired.items():
                if port in self._servers:
                    continue
                try:
                    server = await asyncio.start_server(
                        lambda r, w, p=port, term=tls_terminated: self._handle_client(p, r, w, term),
                        host=host,
                        port=port,
                        reuse_address=True,
                        ssl=server_ssl,
                    )
                    self._servers[port] = (list(iids), server, tls_terminated)
                    log.info("sip-tls proxy listening on %s:%d -> lines %s:%d (mode=%s)",
                             host, port, iids, ENGINE_SIP_TLS_PORT,
                             "tls-inspect" if tls_terminated else "l4-passthrough")
                except OSError as exc:
                    log.warning("sip-tls proxy failed to bind %s:%d for lines %s: %s",
                                host, port, iids, exc)

    async def close(self) -> None:
        async with self._lock:
            for port, (iids, server, _) in list(self._servers.items()):
                server.close()
                try:
                    await server.wait_closed()
                except Exception:
                    pass
                log.info("sip-tls proxy closed on :%d (lines %s)", port, iids)
            self._servers.clear()

    def active_ports(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for port, (iids, _srv, _term) in self._servers.items():
            for iid in iids:
                out.setdefault(iid, port)
        return out

    async def _resolve_active(self, port: int) -> tuple[str | None, str | None, list[str]]:
        entry = self._servers.get(port)
        candidates = list(entry[0]) if entry else []
        for iid in candidates:
            ip = await self._resolve(iid)
            if ip:
                return iid, ip, candidates
        return None, None, candidates

    def _sniff_to_lines(self, active_iid: str, target_iids: list[str], text: str) -> None:
        if not self._data_dir or not target_iids:
            return
        if "pn-provider=" in text or "pn-prid=" in text or "pn-tok=" in text:
            for line_id in target_iids:
                try:
                    sniff_sip_push_contacts(self._data_dir, line_id, text)
                except Exception:
                    pass
        if self._on_register and "REGISTER " in text:
            for match in _CONTACT_RE.finditer(text):
                user = match.group(1)
                if user:
                    try:
                        asyncio.create_task(self._on_register(active_iid, user))
                    except Exception:
                        pass
                    break

    async def _handle_client(self, port: int,
                             client_r: asyncio.StreamReader,
                             client_w: asyncio.StreamWriter,
                             tls_terminated: bool) -> None:
        upstream_w = None
        active_iid = None
        try:
            first = b""
            if tls_terminated:
                first = await asyncio.wait_for(client_r.read(CHUNK_SIZE), timeout=30.0)
                if not first:
                    return
                if first.startswith((b"GET ", b"HEAD ", b"POST ", b"PUT ", b"DELETE ")):
                    buf = first
                    while b"\r\n\r\n" not in buf and len(buf) < 8192:
                        more = await asyncio.wait_for(client_r.read(4096), timeout=3.0)
                        if not more:
                            break
                        buf += more
                    resp = handle_provision_http_request(buf)
                    if resp is not None:
                        client_w.write(resp)
                        await client_w.drain()
                        return

            active_iid, engine_ip, candidates = await self._resolve_active(port)
            if not engine_ip or not active_iid:
                return
            upstream_ssl = _build_upstream_ssl() if tls_terminated else None
            upstream_r, upstream_w = await asyncio.wait_for(
                asyncio.open_connection(engine_ip, ENGINE_SIP_TLS_PORT, ssl=upstream_ssl),
                timeout=CONNECT_TIMEOUT,
            )

            init_tail = ""
            if first:
                if tls_terminated and self._data_dir:
                    try:
                        chunk_txt = first.decode("latin-1", errors="ignore")
                        self._sniff_to_lines(active_iid, candidates, chunk_txt)
                        init_tail = chunk_txt[-_SNIFF_TAIL_BYTES:]
                    except Exception:
                        pass
                upstream_w.write(first)
                await upstream_w.drain()

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter,
                           sniff: bool, seed_tail: str = ""):
                tail = seed_tail
                try:
                    while True:
                        data = await asyncio.wait_for(src.read(CHUNK_SIZE), timeout=IDLE_TIMEOUT)
                        if not data:
                            break
                        if sniff and self._data_dir:
                            try:
                                chunk_txt = data.decode("latin-1", errors="ignore")
                                combined = (tail + chunk_txt)[-2 * _SNIFF_TAIL_BYTES:]
                                self._sniff_to_lines(active_iid, candidates, combined)
                                tail = combined[-_SNIFF_TAIL_BYTES:]
                            except Exception:
                                pass
                        dst.write(data)
                        await dst.drain()
                except (asyncio.TimeoutError, ConnectionError, OSError):
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            t1 = asyncio.create_task(pump(client_r, upstream_w, sniff=tls_terminated, seed_tail=init_tail))
            t2 = asyncio.create_task(pump(upstream_r, client_w, sniff=False))
            done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, *done, return_exceptions=True)
        except Exception as exc:
            log.debug("sip-tls proxy port=%s line=%s session ended: %r", port, active_iid, exc)
        finally:
            for writer in (upstream_w, client_w):
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass
