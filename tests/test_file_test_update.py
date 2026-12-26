"""Pilot transport checks using synthetic replies. No signing, network or device."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import plistlib
import zipfile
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

    def test_single_app_inspection(self):
        self.reply = "OK APP LOOKUP / build 1 / user app / VM running, JIT live"
        with patch.dict(cli, guest_http=self.http, settings=None, resolve=None), \
             patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()):
            for bid in ["com.henge.app", "com.Henge.app.JITHelper", "com.apple.Preferences",
                        cli["PROBE"], "x..y", "a/b", "a.b\n"]:
                with patch.object(sys, "argv", ["auto", "--inspect-app", bid]), self.assertRaises(ValueError):
                    cli["main"]()
            self.assertFalse(self.posts)
            with patch.object(sys, "argv", ["auto", "--inspect-app", cli["SHARE_APP"]]):
                self.assertEqual(cli["main"](), 0)
        req, = self.posts
        req.pop("id")
        self.assertEqual(req, dict(op="inspect-app-v2", size=0, digest="", bundle=cli["SHARE_APP"]))

    def test_wrong_reply_or_vm_stopped(self):
        for self.reply in ["OK INSTALL VERIFIED / VM running, JIT live",
                           "OK FILE TEST LOOKUP / build 1 / CHECK VM or JIT state"]:
            with self.assertRaises(ValueError):
                self.invoke()
        self.reply = "STOP Cancelled in Henge"
        self.assertEqual(self.invoke(), 1)


class Update(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.ipa = Path(folder.name) / "test.ipa"
        self.operations = []
        self.replies = ["OK FILE TEST READY / match", "OK UPDATE VERIFIED / build 1 to 2"]
        self.fixture()

    def fixture(self, bid=cli["FILE_TEST"], version="2"):
        meta = dict(CFBundleIdentifier=bid, CFBundleExecutable="FileTest", CFBundlePackageType="APPL",
                    CFBundleVersion=version, CFBundleShortVersionString="1.1")
        with zipfile.ZipFile(self.ipa, "w") as z:
            root = "Payload/FileTest.app/"
            z.writestr(root+"Info.plist", plistlib.dumps(meta))
            z.writestr(root+"FileTest", b"synthetic")
            z.writestr(root+"Transfer sample.bin", b"x" * 2097189)
            z.writestr(root+"embedded.mobileprovision", b"synthetic")

    def http(self, method, name, body=None, length=None):
        if method == "PUT":
            if name == cli["REQUEST"]:
                self.operations.append(json.loads(body))
            return 201, b""
        if method == "GET" and name.endswith(".reply"):
            return 200, (self.replies.pop(0) + " / VM running, JIT live").encode()
        return 404, b""

    def send(self, previous=None):
        with patch.dict(cli, guest_http=self.http), patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()):
            return cli["send_update"](self.ipa, previous)

    def test_general_update(self):
        self.fixture("org.test.App", "1.10")
        self.replies = ["OK UPDATE READY / build 1.9 to 1.10 / match",
                        "OK UPDATE VERIFIED / build 1.9 to 1.10 / identity matched"]
        self.assertEqual(self.send("1.9"), 0)
        first, second = self.operations
        self.assertNotEqual(first.pop("id"), second.pop("id"))
        self.assertEqual(first.pop("op"), "prepare-update-v2")
        self.assertEqual(second.pop("op"), "upgrade-update-v2")
        self.assertEqual(first,second)
        self.assertEqual((first["previous"],first["candidate"]), ("1.9","1.10"))

    def test_general_update_never_falls_back(self):
        self.fixture("org.test.App")
        for response in ["OK FILE TEST READY / match", "OK UPDATE READY / build 1 to 3 / match",
                         "OK INSTALL VERIFIED / match"]:
            self.operations.clear()
            self.replies = [response]
            with self.assertRaises(ValueError):
                self.send("1")
            self.assertEqual([r["op"] for r in self.operations], ["prepare-update-v2"])
        self.operations.clear()
        self.replies = ["OK UPDATE READY / build 1 to 2 / match", "STOP Cancelled in Henge"]
        self.assertEqual(self.send("1"), 1)
        self.assertEqual(len(self.operations), 2)

    def test_general_build_limits(self):
        for version in ["", "1", "1.0", "1.0.0", "0", "02", "2.01", "2.", "2a", "2.3.4.5", "1234567890", 2]:
            self.fixture("org.test.App", version)
            with self.assertRaises(ValueError):
                self.send("1")
        for bid in [cli["FILE_TEST"], cli["FILE_TEST"].lower(), "com.henge.app",
                    "com.HENGE.app.JITHelper", "com.apple.Settings", cli["PROBE"]]:
            self.fixture(bid)
            with self.assertRaises(ValueError):
                self.send("1")
        self.assertFalse(self.operations)

    def test_explicit_offline_update_only(self):
        for flags in [["--from-build","1","--offline"], ["--from-build","1","--update"],
                      ["--update","--refresh"], ["--inspect-app","org.test.App","--offline"]]:
            with patch.object(sys, "argv", ["auto",*flags,str(self.ipa)]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exit:
                    cli["main"]()
                self.assertEqual(exit.exception.code, 2)

    def test_success(self):
        self.assertEqual(self.send(), 0)
        a,b = self.operations
        self.assertEqual([a["op"], b["op"]], ["prepare-file-test-v1", "upgrade-file-test-v1"])
        self.assertNotEqual(a["id"], b["id"])
        for k in ["bundle", "size", "digest"]:
            self.assertEqual(a[k], b[k])

    def test_cancellation(self):
        self.replies[0] = "STOP Cancelled"
        self.assertEqual(self.send(), 1)
        self.assertEqual(len(self.operations), 1)

    def test_no_install_fallback(self):
        self.replies[1] = "OK INSTALL VERIFIED"
        with self.assertRaises(ValueError):
            self.send()
        self.assertEqual(len(self.operations), 2)

    def test_mismatch(self):
        for bid in ["com.henge.app", "com.henge.app.JITHelper", "com.example.other"]:
            self.fixture(bid=bid)
            with self.assertRaises(ValueError):
                self.send()
        for v in ["0", "1", "02", 2, "2.0", "3"]:
            self.fixture(version=v)
            with self.assertRaises(ValueError):
                self.send()
        self.assertFalse(self.operations)

    def test_no_online_provisioning(self):
        with patch.object(sys, "argv", ["auto","--update",str(self.ipa)]), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exit:
                cli["main"]()
            self.assertEqual(exit.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
