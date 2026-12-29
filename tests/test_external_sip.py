"""Tests for F2 external SIP-TLS + SRTP + optional Linphone FlexiAPI push."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from jinja2 import Environment, FileSystemLoader

from control.app import config, linphone_push, sip_tls_proxy
from engine import render

ROOT = Path(__file__).resolve().parent.parent


class ExternalSipTests(unittest.TestCase):
    def test_normalize_external_sip_preserves_password_and_caps_at_3(self):
        existing = [{"username": "enjie", "password": "keep-password",
                     "linphone_push": {"enabled": True, "api_key": "k123"}}]
        items = [
            {"enable": True, "username": "enjie", "password": "", "srtp": "sdes",
             "linphone_push": {"enabled": True, "from_uri": "sip:u@sip.linphone.org"}},
            {"enable": True, "username": "webrtc", "password": "bad"},
            {"enable": True, "username": "u2", "password": "p2", "srtp": "optional"},
            {"enable": True, "username": "u3", "password": "p3", "srtp": "none"},
            {"enable": True, "username": "u4", "password": "p4"},
        ]
        out = config.normalize_external_sip(items, existing=existing)
        self.assertEqual([a["username"] for a in out], ["enjie", "u2", "u3"])
        self.assertEqual(out[0]["password"], "keep-password")
        self.assertEqual(out[0]["srtp"], "sdes")
        self.assertEqual(out[0]["linphone_push"]["api_key"], "k123")

    def test_pjsip_and_extensions_render_external_sip_tls_and_parallel_ring(self):
        env = Environment(
            loader=FileSystemLoader(str(ROOT / "engine" / "templates")),
            trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True,
        )
        cfg = {
            "id": "1", "imsi": "234330000000001", "mcc": "234", "mnc": "033",
            "msisdn": "+447000000001", "smsc": "+447000000002",
            "ami_secret": "ami-s", "domain": "sim.example.test",
            "media": {"mode": "relay", "subnet": "172.21.0.0/16"},
            "sip": {
                "webrtc": {"enable": True, "username": "webrtc", "password": "wpw"},
                "external": [{"username": "sim1", "password": "spw", "srtp": "optional"}],
            },
        }
        ctx = render.build_context(cfg)
        pjsip = env.get_template("pjsip.conf.j2").render(**ctx)
        self.assertIn("[transport-tls]", pjsip)
        self.assertIn("protocol=tls", pjsip)
        self.assertIn("[sim1](endpoint-local)", pjsip)
        self.assertIn("transport=transport-tls", pjsip)
        self.assertIn("media_encryption=sdes", pjsip)
        self.assertIn("media_encryption_optimistic=yes", pjsip)
        self.assertIn("ice_support=yes", pjsip)
        self.assertIn("remove_unavailable=yes", pjsip)

        ext = env.get_template("extensions.conf.j2").render(**ctx)
        self.assertIn("Dial(Local/webrtc@mdd-ring-webrtc&Local/sim1@mdd-ring-ext,60)", ext)
        self.assertIn("[mdd-ring-webrtc]", ext)
        self.assertIn("[mdd-ring-ext]", ext)
        self.assertIn("PJSIP_DIAL_CONTACTS(webrtc)", ext)
        self.assertIn("PJSIP_DIAL_CONTACTS(sim1)", ext)
        self.assertIn("Dial(PJSIP/sim1,${REM})", ext)
        # Never pass raw PJSIP_DIAL_CONTACTS(sim1) into Dial() (pn-prid/pn-param contain '&'),
        # never pass SIP URIs through Asterisk IF() or ExecIf(), and never introduce a 4s wake delay.
        self.assertNotIn("BROWSER_CONTACTS=${IF(", ext)
        self.assertNotIn("?MessageSend(pjsip:", ext)
        self.assertNotIn("EXT_WAKE_DEADLINE", ext)

    def test_linphone_push_parses_rfc8599_and_legacy_contacts(self):
        cli = (
            "Contact:  sim1/sips:sim1@1.2.3.4:5555;transport=tls;"
            "pn-provider=apns;pn-param=ABCD.org.linphone.phone.voip:voip&ABCD.org.linphone.phone:remote;"
            "pn-prid=tok1:voip&tok2:remote  abc123  Avail  12.3\n"
            "Contact:  webrtc/sip:webrtc@172.19.0.3:4444;transport=WS  def456  Avail  1.0\n"
        )
        found = linphone_push.parse_pjsip_contacts_output(cli, {"sim1"})
        self.assertIn("sim1", found)
        self.assertEqual(found["sim1"]["pn_provider"], "apns")
        self.assertEqual(found["sim1"]["pn_param"], "ABCD.org.linphone.phone.voip")
        self.assertEqual(found["sim1"]["pn_prid"], "tok1:voip")

        with tempfile.TemporaryDirectory() as tmp:
            cached = linphone_push.harvest_contacts_from_output(tmp, "1", cli, {"sim1"})
            self.assertEqual(cached["sim1"]["pn_prid"], "tok1:voip")
            reloaded = linphone_push.load_cached_contacts(tmp, "1")
            self.assertEqual(reloaded["sim1"]["pn_param"], "ABCD.org.linphone.phone.voip")

    @patch("control.app.linphone_push._post_flexiapi")
    def test_send_linphone_push_retries_ipv4_on_401(self, post_fn):
        r401 = MagicMock(status_code=401)
        r200 = MagicMock(status_code=200)
        post_fn.side_effect = [r401, r200]
        res = linphone_push.send_push(
            {"api_key": "key123", "from_uri": "alice@sip.linphone.org"},
            {"pn_provider": "apns", "pn_param": "TEAM.org.linphone.phone.voip", "pn_prid": "abc:voip"},
            "call-42",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["stack"], "default")
        self.assertEqual(post_fn.call_count, 2)
        sent_headers = post_fn.call_args_list[1].args[1]
        self.assertEqual(sent_headers["From"], "sip:alice@sip.linphone.org")
        self.assertEqual(sent_headers["x-api-key"], "key123")

    def test_clean_push_param_strips_bare_ampersand_remote_and_proxy_sniffs_register(self):
        self.assertEqual(
            linphone_push.clean_push_param("ABCD1234.org.linphone.phone.voip&remote"),
            "ABCD1234.org.linphone.phone.voip",
        )
        self.assertEqual(
            linphone_push.clean_push_param("ABCD1234.org.linphone.phone.voip&remote", for_remote=True),
            "ABCD1234.org.linphone.phone.remote",
        )
        raw_sip = (
            "REGISTER sip:sim.example.test SIP/2.0\r\n"
            'Contact: "sim1" <sip:sim1@172.19.0.3:44196;'
            "pn-prid=deadbeef1234:voip&cafebabe:remote;"
            "pn-provider=apns;pn-param=ABCD1234.org.linphone.phone.voip&remote;"
            'transport=tls>;+sip.instance="<urn:uuid:1111>"\r\n\r\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            got = sip_tls_proxy.sniff_sip_push_contacts(tmp, "1", raw_sip)
            self.assertEqual(got, ["sim1"])
            reloaded = linphone_push.load_cached_contacts(tmp, "1")
            self.assertEqual(reloaded["sim1"]["pn_provider"], "apns")
            self.assertEqual(reloaded["sim1"]["pn_param"], "ABCD1234.org.linphone.phone.voip")
            self.assertEqual(reloaded["sim1"]["pn_prid"], "deadbeef1234:voip")
            self.assertEqual(reloaded["sim1"]["pn_prid_remote"], "cafebabe:remote")
            self.assertEqual(reloaded["sim1"]["pn_param_remote"], "ABCD1234.org.linphone.phone.remote")

            linphone_push.enqueue_pending_sms(tmp, "1", "sim1", "+13025550100", "hello")
            popped = linphone_push.pop_pending_sms(tmp, "1", "sim1")
            self.assertEqual(len(popped), 1)
            self.assertEqual(popped[0]["body"], "hello")
            self.assertEqual(linphone_push.pop_pending_sms(tmp, "1", "sim1"), [])

    def test_linphone_provisioning_xml_and_single_use_http_handler(self):
        xml = linphone_push.render_linphone_provisioning_xml(
            host="sim.example.test",
            port=5061,
            username="sim1",
            password='p&<>"1',
            srtp="optional",
            turn_server="sim.example.test:8478",
            turn_username="1900000000:sip-1",
            turn_password="t&pass",
            nat_ref="mdd_turn_1",
            display_name="UK SIM",
        )
        self.assertIn('<section name="nat_policy_0">', xml)
        self.assertIn('<entry name="ref" overwrite="true">mdd_turn_1</entry>', xml)
        self.assertIn('<entry name="stun_server" overwrite="true">sim.example.test:8478</entry>', xml)
        self.assertIn('<entry name="protocols" overwrite="true">stun,turn,ice</entry>', xml)
        self.assertIn('<entry name="passwd" overwrite="true">p&amp;&lt;&gt;"1</entry>', xml)
        self.assertIn('<entry name="nat_policy_ref" overwrite="true">mdd_turn_1</entry>', xml)
        self.assertIn('<entry name="push_notification_allowed" overwrite="true">1</entry>', xml)
        self.assertIn('<entry name="transient_provisioning" overwrite="true">1</entry>', xml)

        tok, _exp = linphone_push.issue_provision_token(xml, ttl=120)
        # Normal SIP traffic returns None so the proxy forwards it to Asterisk.
        self.assertIsNone(sip_tls_proxy.handle_provision_http_request(b"REGISTER sip:sim.example.test SIP/2.0\r\n\r\n"))
        # Missing X-Linphone-Provisioning header is rejected with 404 (and does not consume token).
        req_no_hdr = f"GET /linphone-provision/{tok}.xml HTTP/1.1\r\nHost: sim.example.test:5061\r\n\r\n".encode()
        self.assertTrue(sip_tls_proxy.handle_provision_http_request(req_no_hdr).startswith(b"HTTP/1.1 404"))
        # Valid request succeeds once, then second fetch returns 404.
        req_ok = (
            f"GET /linphone-provision/{tok}.xml HTTP/1.1\r\n"
            "Host: sim.example.test:5061\r\n"
            "X-Linphone-Provisioning: 1\r\n\r\n"
        ).encode()
        resp1 = sip_tls_proxy.handle_provision_http_request(req_ok)
        self.assertTrue(resp1.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertIn(b"mdd_turn_1", resp1)
        resp2 = sip_tls_proxy.handle_provision_http_request(req_ok)
        self.assertTrue(resp2.startswith(b"HTTP/1.1 404"))

    def test_sip_tls_proxy_active_line_routing_and_push_mirror(self):
        import asyncio

        async def run():
            running = {"2": "172.19.0.9"}

            async def resolver(iid):
                return running.get(iid)

            with tempfile.TemporaryDirectory() as tmp:
                mgr = sip_tls_proxy.SipTlsProxyManager(resolver, data_dir=tmp)
                mgr._servers[5061] = (["1", "2"], None, True)
                iid, ip, cands = await mgr._resolve_active(5061)
                self.assertEqual((iid, ip, cands), ("2", "172.19.0.9", ["1", "2"]))
                raw_sip = (
                    "REGISTER sip:sim.example.test SIP/2.0\r\n"
                    'Contact: "sim1" <sip:sim1@172.19.0.3:44196;'
                    "pn-prid=deadbeef1234:voip;pn-provider=apns;"
                    'pn-param=ABCD1234.org.linphone.phone.voip&remote;transport=tls>\r\n\r\n'
                )
                mgr._sniff_to_lines("2", cands, raw_sip)
                self.assertEqual(linphone_push.load_cached_contacts(tmp, "1")["sim1"]["pn_provider"], "apns")
                self.assertEqual(linphone_push.load_cached_contacts(tmp, "2")["sim1"]["pn_provider"], "apns")

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
