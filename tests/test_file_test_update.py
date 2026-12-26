"""Pilot transport checks using synthetic replies. No signing, network or device."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

AUTO = Path(__file__).resolve().parents[1] / "tools/henge-auto-241.py"
cli = runpy.run_path(str(AUTO))["main"].__globals__


class Transport(unittest.TestCase):
    def setUp(self):
        self.posts = []
        self.reply = "OK FILE TEST LOOKUP / build 1 / VM running, JIT live"

    def http(self, method, name, body=None, length=None):
        if method == "PUT":
            if name == cli["REQUEST"]:
                self.posts.append(json.loads(body))
            else:
                self.fail("Inspection uploaded an IPA")
            return 201, b""
        if method == "GET" and name.endswith(".reply"):
            return 200, self.reply.encode()
        return 404, b""

    def invoke(self):
        with patch.object(sys, "argv", ["auto", "--inspect-file-test"]), \
             patch.dict(cli, guest_http=self.http, settings=None, resolve=None), \
             patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()):
            return cli["main"]()

    def test_read_only(self):
        self.assertEqual(self.invoke(), 0)
        req, = self.posts
        self.assertRegex(req.pop("id"), r"^[a-f0-9]{32}$")
        self.assertEqual(req, dict(op="inspect-file-test-v1", size=0, digest="",
                                   bundle="com.seesharp24.HengeFileTest241"))

    def test_wrong_reply_or_vm_stopped(self):
        for self.reply in ["OK INSTALL VERIFIED / VM running, JIT live",
                           "OK FILE TEST LOOKUP / build 1 / CHECK VM or JIT state"]:
            with self.assertRaises(ValueError):
                self.invoke()
        self.reply = "STOP Cancelled in Henge"
        self.assertEqual(self.invoke(), 1)


if __name__ == "__main__":
    unittest.main()
