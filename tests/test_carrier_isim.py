"""Tests for carrier ISIM realm / IMPI domain overrides (AT&T / Red Pocket GSMA 310-280)."""
from __future__ import annotations

import unittest
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from control.app import carrier_profiles, config
from engine import render

ROOT = Path(__file__).resolve().parent.parent


class CarrierIsimTests(unittest.TestCase):
    def test_att_310_280_and_410_carrier_profiles_and_ims_realm(self):
        for mnc in ("280", "410"):
            self.assertEqual(carrier_profiles.realm_override("310", mnc), "one.att.net")
            self.assertEqual(carrier_profiles.impi_domain_override("310", mnc), "private.att.net")
            self.assertTrue(carrier_profiles.prefer_isim("310", mnc))
            self.assertEqual(config.ims_realm("310", mnc), "one.att.net")
        # Standard carriers without override keep 3GPP realm and USIM default.
        self.assertEqual(carrier_profiles.realm_override("234", "33"), "")
        self.assertEqual(carrier_profiles.impi_domain_override("234", "33"), "")
        self.assertFalse(carrier_profiles.prefer_isim("234", "33"))
        self.assertEqual(config.ims_realm("234", "33"), "ims.mnc033.mcc234.3gppnetwork.org")

    def test_pjsip_renders_separate_isim_impi_and_domain_for_att(self):
        env = Environment(
            loader=FileSystemLoader(str(ROOT / "engine" / "templates")),
            trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True,
        )
        cfg = {
            "id": "2",
            "imsi": "310280000000001",
            "mcc": "310",
            "mnc": "280",
            "msisdn": "+13025550100",
            "smsc": "+13123149810",
            "pcscf": "2001:db8::1",
            "ami_secret": "ami-s",
            "sip": {"webrtc": {"enable": True, "username": "webrtc", "password": "wpw"}},
        }
        ctx = render.build_context(cfg)
        self.assertEqual(ctx["realm"], "one.att.net")
        self.assertEqual(ctx["impi"], "310280000000001@private.att.net")
        self.assertTrue(ctx["prefer_isim"])
        pjsip = env.get_template("pjsip.conf.j2").render(**ctx)
        self.assertIn("server_uri=sip:one.att.net", pjsip)
        self.assertIn("client_uri=sip:310280000000001@one.att.net", pjsip)
        self.assertIn("username=310280000000001@private.att.net", pjsip)
        self.assertIn("[one.att.net]", pjsip)
        self.assertIn("[smsoip.one.att.net]", pjsip)


if __name__ == "__main__":
    unittest.main()
