"""Tests for server-side answered call recording (MixMonitor + control store/render)."""
from __future__ import annotations

import os
import tempfile
import unittest
import wave
from pathlib import Path
from unittest.mock import patch

from jinja2 import Environment, FileSystemLoader

from control.app import config, store
from engine import render


ROOT = Path(__file__).resolve().parent.parent


class CallRecordingTests(unittest.TestCase):
    def test_extensions_template_includes_mixmonitor_for_in_and_out(self):
        env = Environment(
            loader=FileSystemLoader(str(ROOT / "engine" / "templates")),
            trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True,
        )
        cfg = {
            "id": "1", "imsi": "234330000000001", "mcc": "234", "mnc": "033",
            "msisdn": "+447000000001", "smsc": "+447000000002",
            "ami_secret": "ami-secret",
            "sip": {"webrtc": {"enable": True, "username": "webrtc", "password": "pw"},
                    "call_recording_enabled": True},
        }
        ctx = render.build_context(cfg)
        self.assertTrue(ctx["call_recording_enabled"])
        rendered = env.get_template("extensions.conf.j2").render(**ctx)
        self.assertIn("TryExec(MixMonitor(${RECFILE},b,/usr/local/bin/notify.py call_recording in", rendered)
        self.assertIn("TryExec(MixMonitor(${RECFILE},b,/usr/local/bin/notify.py call_recording out", rendered)

        cfg["sip"]["call_recording_enabled"] = False
        ctx_off = render.build_context(cfg)
        self.assertFalse(ctx_off["call_recording_enabled"])
        rendered_off = env.get_template("extensions.conf.j2").render(**ctx_off)
        self.assertNotIn("MixMonitor(", rendered_off)

    def test_store_add_link_list_and_delete_recordings(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.multiple(store, DATA_DIR=tmp, DB_PATH=os.path.join(tmp, "db.sqlite")):
                store.init()
                call = store.add_call("1", "in", "+8613800138000", status="answered")
                rec, evicted = store.add_call_recording(
                    "1", "in", "+8613800138000", "recordings/rec-1.wav", 42, 672044)
                self.assertEqual(evicted, [])
                linked = store.link_recording_to_call("1", "in", "+8613800138000", rec["id"])
                self.assertEqual(linked["id"], call["id"])
                calls = store.list_calls("1")
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0]["recording"]["id"], rec["id"])
                self.assertEqual(calls[0]["recording"]["duration_seconds"], 42)
                paths = store.delete_call_recordings("1", [rec["id"]])
                self.assertEqual(paths, ["recordings/rec-1.wav"])
                self.assertEqual(store.list_call_recordings("1"), [])

    def test_config_default_and_per_line_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.multiple(config, DATA_DIR=tmp, CONFIG_PATH=os.path.join(tmp, "config.yaml")):
                settings = config.get_settings()
                self.assertTrue(settings["call_recording_enabled"])
                inst = {
                    "id": "1", "imsi": "234330000000001", "mcc": "234", "mnc": "033",
                    "ami_secret": "ami-s", "sip": {"webrtc": {"enable": True, "password": "pw"}},
                }
                rendered = config.render_instance_json(inst, settings)
                self.assertTrue(rendered["sip"]["call_recording_enabled"])
                inst["sip"]["call_recording_enabled"] = False
                rendered_off = config.render_instance_json(inst, settings)
                self.assertFalse(rendered_off["sip"]["call_recording_enabled"])


if __name__ == "__main__":
    unittest.main()
