"""Synthetic, offline tests. Only the optional device archive test needs macOS."""
import argparse
import contextlib
import io
import os
from pathlib import Path
import plistlib
import runpy
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

AUTO = Path(__file__).resolve().parents[1] / "tools/henge-auto-241.py"
cli = runpy.run_path(str(AUTO))["target"].__globals__
FW = "Frameworks/Signal.framework/"
LOAD = "@rpath/Signal.framework/Signal"


def command(cmd, text):
    offset = 12 if cmd == 0x8000001c else 24
    length = (offset + len(text) + 8) & ~7
    return (struct.pack("<III", cmd, length, offset).ljust(offset, b"\0") +
            text.encode()).ljust(length, b"\0")


def binary(framework=False, platform=2, name=LOAD, runpath="@executable_path/Frameworks",
           minimum=17, dependency=None):
    commands = [struct.pack("<IIIIII", 0x32, 24, platform, minimum << 16, 0, 0),
                command(0xd if framework else 0xc, name)]
    if runpath:
        commands.append(command(0x8000001c, runpath))
    if dependency:
        commands.append(command(0xc, dependency))
    data = b"".join(commands)
    return struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 6 if framework else 2,
                       len(commands), len(data), 0, 0) + data


def info(name, kind, minimum=17):
    return plistlib.dumps(dict(CFBundleIdentifier="org.test." + name, CFBundleExecutable=name,
                               CFBundlePackageType=kind, CFBundleSupportedPlatforms=["iPhoneOS"],
                               MinimumOSVersion=f"{minimum}.0"))


class Framework(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ipa = self.root / "in.ipa"
        self.files = {"Info.plist": info("Test", "APPL"), "Test": binary(),
                      FW+"Info.plist": info("Signal", "FMWK"), FW+"Signal": binary(True),
                      FW+"Resource.txt": b"data"}
        self.args = argparse.Namespace(ipa=self.ipa, update=False, inventory=False)

    def load(self):
        with zipfile.ZipFile(self.ipa, "w") as z:
            for name, data in self.files.items():
                z.writestr("Payload/Test.app/" + name, data)
        with patch.dict(cli, check_claims=lambda *a: None), contextlib.redirect_stdout(io.StringIO()):
            _, app, self.layout = cli["target"](self.args, Path(tempfile.mkdtemp(dir=self.root)))
            return app

    def test_code_modes_and_old_seals(self):
        self.files[FW+"_CodeSignature/CodeResources"] = b"old"
        self.files["_CodeSignature/CodeResources"] = b"old"
        app = self.load()
        for path in ["Test", FW+"Signal"]:
            self.assertTrue((app / path).stat().st_mode & stat.S_IXUSR)
        self.assertFalse((app / FW / "Resource.txt").stat().st_mode & stat.S_IXUSR)
        self.assertFalse(list(app.rglob("_CodeSignature")))

    def test_reject_before_provisioning(self):
        original = self.files.copy()
        for path, data, diagnostic in [
            ("Test", binary(False, platform=7), "physical iOS"),
            ("Test", binary(runpath=None), "runpath"),
            ("Test", binary(name="@rpath/Other.framework/Other"), "Unresolved"),
            ("Test", binary(runpath="/tmp"), "runpath"),
            (FW+"Signal", binary(True, name="other"), "install name"),
            (FW+"Signal", binary(), "dynamic framework"),
            (FW+"Signal", b"!<arch>\n"+bytes(80), "arm64"),
            (FW+"Signal", binary(True)[:39], "Truncated"),
            (FW+"Signal", binary(True, dependency="@rpath/Unknown.framework/Unknown"), "Unresolved"),
            (FW+"Info.plist", info("Other","FMWK"), "mismatch"),
            (FW+"embedded.mobileprovision", b"fake", "Unsupported nested"),
            ("PlugIns/Test.appex/Info.plist", b"fake", "Extensions"),
            ("Frameworks/libExample.dylib", b"fake", "loose dynamic"),
            ("Secret.bin", binary(), "Unexpected executable"),
            (FW+"Extra.framework/Info.plist", b"fake", "Unsupported nested"),
            (FW+"resource.TXT", b"duplicate", "duplicate"),
            ("../escape", b"outside", "Unsafe"),
            ("Test", binary(name="/private/Test"), "Unsupported embedded"),

        ]:
            with self.subTest(path=path, diagnostic=diagnostic):
                self.files = {**original, path: data}
                with self.assertRaisesRegex(ValueError, diagnostic):
                    self.load()

    def test_missing_executable(self):
        del self.files[FW+"Signal"]
        with self.assertRaisesRegex(ValueError, "Missing"):
            self.load()

    def test_unicode_and_parent_collisions(self):
        self.files[FW+"Café.txt"] = b"one"
        self.files[FW+"Cafe\u0301.txt"] = b"two"
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.load()
        del self.files[FW+"Cafe\u0301.txt"]
        self.files[FW+"Bundle/a"] = b"one"
        self.files[FW+"bundle/b"] = b"two"
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            self.load()

    def test_minimum_os(self):
        self.files[FW+"Info.plist"] = info("Signal", "FMWK", 18)
        self.files[FW+"Signal"] = binary(True, minimum=18)
        with self.assertRaisesRegex(ValueError, "newer"):
            self.load()

    def test_update_needs_installed_build(self):
        self.args.update = True
        self.args.from_build = None
        with self.assertRaisesRegex(ValueError, "from-build"):
            self.load()
        self.args.from_build = "1"
        info = plistlib.loads(self.files["Info.plist"])
        info["CFBundleVersion"] = "2"
        self.files["Info.plist"] = plistlib.dumps(info)
        self.assertTrue(self.load().is_dir())

    def test_signing_order_and_profile_scope(self):
        app = self.load()
        profile = self.root / "mock"
        profile.write_bytes(b"synthetic")
        calls = []

        def record(args, what):
            if "--sign" in args:
                calls.append(args)
                if len(calls) == 1:
                    self.assertFalse((app / "embedded.mobileprovision").exists())
            return b""

        with patch.dict(cli, run=record, check_claims=lambda *a: None), contextlib.redirect_stdout(io.StringIO()):
            path = cli["sign_and_zip"](app, profile, "-", {}, app.parents[1], self.layout, {})
        self.assertEqual([cmd[-1] for cmd in calls], [app / FW, app])
        self.assertNotIn("--entitlements", calls[0])
        self.assertIn("--entitlements", calls[1])
        self.assertFalse(any("--deep" in cmd for cmd in calls))
        with zipfile.ZipFile(path) as z:
            self.assertEqual([n for n in z.namelist() if n.endswith(".mobileprovision")],
                             ["Payload/Test.app/embedded.mobileprovision"])

    @unittest.skipUnless(os.environ.get("HENGE_FRAMEWORK_FIXTURE"), "set HENGE_FRAMEWORK_FIXTURE to the owned IPA")
    def test_native_sign_and_verify(self):
        self.args.ipa = Path(os.environ["HENGE_FRAMEWORK_FIXTURE"])
        root = self.root
        bid, app, layout = cli["target"](self.args, root)
        profile = root / "dummy"
        profile.write_bytes(b"synthetic")
        ent = {"com.apple.developer.team-identifier":"SYNTHETIC","application-identifier":"TESTPREFIX."+bid}
        archive = cli["sign_and_zip"](app, profile, "-", ent, root, layout, {})
        with zipfile.ZipFile(archive) as z:
            self.assertIsNone(z.testzip())
        resource = next((root / "verify").rglob("Beacon.txt"))
        resource.write_bytes(b"changed after signing")
        with self.assertRaisesRegex(ValueError, "verification"):
            cli["run"](["/usr/bin/codesign", "--verify", "--strict", resource.parent], "Tamper verification")


if __name__ == "__main__":
    unittest.main()
