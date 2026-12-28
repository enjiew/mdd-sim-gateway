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
    def __init__(self, resolve_engine_ip, data_dir: str | None = None):
        """resolve_engine_ip: async (iid: str) -> str | None"""
        self._resolve = resolve_engine_ip
        self._data_dir = data_dir
        # port -> (iid, asyncio.Server, tls_terminated)
        self._servers: dict[int, tuple[str, asyncio.AbstractServer, bool]] = {}
        self._lock = asyncio.Lock()

    async def reconcile(self, instances: list[dict]) -> None:
        """Start/stop per-line TLS listeners to match currently enabled external SIP lines."""
        desired: dict[int, str] = {}
        for inst in instances:
            iid = str(inst.get("id") or "")
            if not iid:
                continue
            ext = ((inst.get("sip") or {}).get("external") or [])
            if not any(isinstance(a, dict) and a.get("enable") and a.get("username") for a in ext):
                continue
            ports = inst.get("ports") or {}
            try:
                port = int(ports.get("sip_tls") or (5061 + int(inst.get("index", 0)) * 10))
            except (TypeError, ValueError):
                continue
            if 1024 <= port <= 65535 and port not in desired:
                desired[port] = iid

        async with self._lock:
            for port in list(self._servers):
                cur_iid, server, _ = self._servers[port]
                if desired.get(port) != cur_iid:
                    server.close()
                    try:
                        await server.wait_closed()
                    except Exception:
                        pass
                    self._servers.pop(port, None)
                    log.info("sip-tls proxy stopped on :%d (line %s)", port, cur_iid)

            host = _bind_host()
            server_ssl = None
            try:
                server_ssl = _build_server_ssl(self._data_dir)
            except Exception as exc:
                log.warning("sip-tls proxy cert load failed, falling back to L4 passthrough: %s", exc)
            tls_terminated = server_ssl is not None

            for port, iid in desired.items():
                if port in self._servers:
                    continue
                try:
                    server = await asyncio.start_server(
                        lambda r, w, line_id=iid, term=tls_terminated: self._handle_client(line_id, r, w, term),
                        host=host,
                        port=port,
                        reuse_address=True,
                        ssl=server_ssl,
                    )
                    self._servers[port] = (iid, server, tls_terminated)
                    log.info("sip-tls proxy listening on %s:%d -> line %s:%d (mode=%s)",
                             host, port, iid, ENGINE_SIP_TLS_PORT,
                             "tls-inspect" if tls_terminated else "l4-passthrough")
                except OSError as exc:
                    log.warning("sip-tls proxy failed to bind %s:%d for line %s: %s",
                                host, port, iid, exc)

    async def close(self) -> None:
        async with self._lock:
            for port, (iid, server, _) in list(self._servers.items()):
                server.close()
                try:
                    await server.wait_closed()
                except Exception:
                    pass
                log.info("sip-tls proxy closed on :%d (line %s)", port, iid)
            self._servers.clear()

    def active_ports(self) -> dict[str, int]:
        return {iid: port for port, (iid, _srv, _term) in self._servers.items()}

    async def _handle_client(self, iid: str,
                             client_r: asyncio.StreamReader,
                             client_w: asyncio.StreamWriter,
                             tls_terminated: bool) -> None:
        upstream_w = None
        try:
            engine_ip = await self._resolve(iid)
            if not engine_ip:
                return
            upstream_ssl = _build_upstream_ssl() if tls_terminated else None
            upstream_r, upstream_w = await asyncio.wait_for(
                asyncio.open_connection(engine_ip, ENGINE_SIP_TLS_PORT, ssl=upstream_ssl),
                timeout=CONNECT_TIMEOUT,
            )

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, sniff: bool):
                tail = ""
                try:
                    while True:
                        data = await asyncio.wait_for(src.read(CHUNK_SIZE), timeout=IDLE_TIMEOUT)
                        if not data:
                            break
                        if sniff and self._data_dir:
                            try:
                                chunk_txt = data.decode("latin-1", errors="ignore")
                                combined = (tail + chunk_txt)[-2 * _SNIFF_TAIL_BYTES:]
                                if "pn-provider=" in combined or "pn-prid=" in combined or "pn-tok=" in combined:
                                    sniff_sip_push_contacts(self._data_dir, iid, combined)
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

            t1 = asyncio.create_task(pump(client_r, upstream_w, sniff=tls_terminated))
            t2 = asyncio.create_task(pump(upstream_r, client_w, sniff=False))
            done, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, *done, return_exceptions=True)
        except Exception as exc:
            log.debug("sip-tls proxy line=%s session ended: %r", iid, exc)
        finally:
            for writer in (upstream_w, client_w):
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass
