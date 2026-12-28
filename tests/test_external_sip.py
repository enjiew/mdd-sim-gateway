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

        ext = env.get_template("extensions.conf.j2").render(**ctx)
        self.assertIn("PJSIP_DIAL_CONTACTS(webrtc)", ext)
        self.assertIn("PJSIP_DIAL_CONTACTS(sim1)", ext)
        self.assertIn("Dial(${BROWSER_CONTACTS},${BROWSER_PICKUP_REMAINING})", ext)
        self.assertIn("MessageSend(pjsip:sim1,${MESSAGE(from)})", ext)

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
        self.assertEqual(res["stack"], "v4")
        self.assertEqual(post_fn.call_count, 2)
        sent_headers = post_fn.call_args_list[1].args[1]
        self.assertEqual(sent_headers["From"], "sip:alice@sip.linphone.org")
        self.assertEqual(sent_headers["x-api-key"], "key123")

    def test_clean_push_param_strips_bare_ampersand_remote_and_proxy_sniffs_register(self):
        self.assertEqual(
            linphone_push.clean_push_param("ABCD1234.org.linphone.phone.voip&remote"),
            "ABCD1234.org.linphone.phone.voip",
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


if __name__ == "__main__":
    unittest.main()
