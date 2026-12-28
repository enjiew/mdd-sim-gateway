"""Transparent Layer-4 TCP passthrough for per-line external SIP-TLS endpoints.

Each VoWiFi engine container stays isolated on the internal Engine network (preserving
SOCKS5 ePDG egress isolation), while listening on its container-local port 5061 for
Asterisk's PJSIP TLS transport. This proxy binds each enabled line's host-mapped SIP-TLS
port inside Control and forwards raw TLS bytes directly to that engine's port 5061 with
zero TLS termination and zero SIP header rewriting.
"""
from __future__ import annotations

import asyncio
import logging
import os

log = logging.getLogger("mdd.sip_tls_proxy")

ENGINE_SIP_TLS_PORT = 5061
CONNECT_TIMEOUT = 5.0
IDLE_TIMEOUT = 1800.0
CHUNK_SIZE = 16384


def _bind_host() -> str:
    return os.environ.get("MDD_SIP_TLS_BIND", "0.0.0.0").strip() or "0.0.0.0"


class SipTlsProxyManager:
    def __init__(self, resolve_engine_ip):
        """resolve_engine_ip: async (iid: str) -> str | None"""
        self._resolve = resolve_engine_ip
        # port -> (iid, asyncio.Server)
        self._servers: dict[int, tuple[str, asyncio.AbstractServer]] = {}
        self._lock = asyncio.Lock()

    async def reconcile(self, instances: list[dict]) -> None:
        """Start/stop per-line TCP listeners to match currently enabled external SIP lines."""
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
                cur_iid, server = self._servers[port]
                if desired.get(port) != cur_iid:
                    server.close()
                    try:
                        await server.wait_closed()
                    except Exception:
                        pass
                    self._servers.pop(port, None)
                    log.info("sip-tls proxy stopped on :%d (line %s)", port, cur_iid)

            host = _bind_host()
            for port, iid in desired.items():
                if port in self._servers:
                    continue
                try:
                    server = await asyncio.start_server(
                        lambda r, w, line_id=iid: self._handle_client(line_id, r, w),
                        host=host,
                        port=port,
                        reuse_address=True,
                    )
                    self._servers[port] = (iid, server)
                    log.info("sip-tls proxy listening on %s:%d -> line %s:%d",
                             host, port, iid, ENGINE_SIP_TLS_PORT)
                except OSError as exc:
                    log.warning("sip-tls proxy failed to bind %s:%d for line %s: %s",
                                host, port, iid, exc)

    async def close(self) -> None:
        async with self._lock:
            for port, (iid, server) in list(self._servers.items()):
                server.close()
                try:
                    await server.wait_closed()
                except Exception:
                    pass
                log.info("sip-tls proxy closed on :%d (line %s)", port, iid)
            self._servers.clear()

    def active_ports(self) -> dict[str, int]:
        return {iid: port for port, (iid, _srv) in self._servers.items()}

    async def _handle_client(self, iid: str,
                             client_r: asyncio.StreamReader,
                             client_w: asyncio.StreamWriter) -> None:
        upstream_w = None
        try:
            engine_ip = await self._resolve(iid)
            if not engine_ip:
                return
            upstream_r, upstream_w = await asyncio.wait_for(
                asyncio.open_connection(engine_ip, ENGINE_SIP_TLS_PORT),
                timeout=CONNECT_TIMEOUT,
            )

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
                try:
                    while True:
                        data = await asyncio.wait_for(src.read(CHUNK_SIZE), timeout=IDLE_TIMEOUT)
                        if not data:
                            break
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

            t1 = asyncio.create_task(pump(client_r, upstream_w))
            t2 = asyncio.create_task(pump(upstream_r, client_w))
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
