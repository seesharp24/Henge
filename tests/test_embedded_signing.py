"""Guest-only signing checks. No Apple access, device requests or user signing keys."""
import argparse
import contextlib
import io
import os
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

share = runpy.run_path(str(Path(__file__).with_name("test_share_signing.py")))
cli = share["cli"]
binary = share["helpers"]["binary"]
claims = share["claims"]
APP = "org.example.Count"
CHILD = APP + ".Analyze"
CARD = "@rpath/Card.framework/Card"
WORDS = "@rpath/Words.framework/Words"
EXT = "PlugIns/Lens.appex/"
DYLIB = "@rpath/libMeasure.dylib"


def metadata(name, kind, bid):
    result = share["meta"](name, kind, bid)
    result["CFBundleVersion"] = "2"
    return result


def extension(bid=CHILD):
    info = metadata("SendText", "XPC!", bid)
    info["NSExtension"] = {
        "NSExtensionPointIdentifier": "com.apple.share-services",
        "NSExtensionPrincipalClass": "SendText.Panel",
        "NSExtensionAttributes": {"NSExtensionActivationRule": {"NSExtensionActivationSupportsText": True}},
    }
    return info


def sample():
    return {
        "Info.plist": plistlib.dumps(metadata("Count", "APPL", APP)),
        "Count": binary(name=CARD),
        "Frameworks/Card.framework/Info.plist": plistlib.dumps(metadata("Card", "FMWK", "org.example.Card")),
        "Frameworks/Card.framework/Card": binary(True, name=CARD, dependency=WORDS),
        "Frameworks/Words.framework/Info.plist": plistlib.dumps(metadata("Words", "FMWK", "org.example.Words")),
        "Frameworks/Words.framework/Words": binary(True, name=WORDS),
        EXT + "Info.plist": plistlib.dumps(extension()),
        EXT + "SendText": binary(name=CARD, runpath=cli["SHARE_RUNPATH"]),
    }


class Embedded(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.args = argparse.Namespace(ipa=self.root / "in.ipa", inventory=False, update=False,
                                       offline=True, sign_only=False, check=False, connect=False)
        self.files = sample()
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def pack(self):
        with zipfile.ZipFile(self.args.ipa, "w") as ipa:
            for path, data in self.files.items():
                ipa.writestr("Payload/Count.app/" + path, data)

    def load(self):
        self.pack()
        with patch.dict(cli, check_claims=lambda *a: None):
            return cli["target"](self.args, Path(tempfile.mkdtemp(dir=self.root)))

    def sign(self, target, native=False):
        bid, app, layout = target
        profile = self.root / "parent"
        profile.write_bytes(b"synthetic parent")
        children = {}
        for i, child in enumerate(layout.extensions):
            child_profile = self.root / f"child-{i}"
            child_profile.write_bytes(f"synthetic child {i}".encode())
            children[child.bid] = child_profile, claims(child.bid)
        self.calls = []
        original = cli["run"]

        def record(args, what):
            if "--sign" in args:
                self.calls.append(args[-1].name)
            return original(args, what) if native else b""

        with patch.dict(cli, run=record, check_claims=cli["check_claims"] if native else lambda *a: None):
            return cli["sign_and_zip"](app, profile, "-", claims(bid), app.parents[1], layout, children)

    def test_transitive_dependency_and_two_children(self):
        self.files["PlugIns/Second.appex/Info.plist"] = plistlib.dumps(extension(APP + ".Second"))
        self.files["PlugIns/Second.appex/SendText"] = binary(name=WORDS, runpath=cli["SHARE_RUNPATH"])
        target = self.load()
        self.assertEqual([e.bid for e in target[2].extensions], [CHILD, APP + ".Second"])
        archive = self.sign(target)
        self.assertEqual(self.calls, ["Words.framework", "Card.framework", "Lens.appex", "Second.appex", "Count.app"])
        with zipfile.ZipFile(archive) as z:
            embedded = [name for name in z.namelist() if name.endswith("embedded.mobileprovision")]
            self.assertEqual(len(embedded), 3)
            self.assertEqual(len({z.read(n) for n in embedded}), 3)
            self.assertTrue(all("/Frameworks/" not in n for n in embedded))
            self.assertEqual((z.getinfo("Payload/Count.app/" + EXT + "SendText").external_attr >> 16) & 0o777, 0o755)

    def test_share_without_frameworks(self):
        self.files = {k: v for k, v in self.files.items() if not k.startswith("Frameworks/")}
        for name in ("Count", EXT + "SendText"):
            self.files[name] = binary(name="/usr/lib/libSystem.B.dylib", runpath=None)
        self.sign(self.load())
        self.assertEqual(self.calls, ["Lens.appex", "Count.app"])

    def test_reject_unsupported_children(self):
        for key, value in [("CFBundleIdentifier", "org.example.CountOther.Share"),
                           ("CFBundleIdentifier", APP), ("CFBundleIdentifier", APP + "..Share"),
                           ("CFBundleVersion", "1"), ("CFBundleShortVersionString", "9.0"),
                           ("CFBundleExecutable", "../Count"),
                           ("NSExtension", {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                info = extension()
                info[key] = value
                self.files[EXT + "Info.plist"] = plistlib.dumps(info)
                self.load()
        for rule in ["TRUEPREDICATE", {}, {"NSExtensionActivationSupportsWebURLWithMaxCount": True},
                     {"NSExtensionActivationSupportsText": False}]:
            info = extension()
            info["NSExtension"]["NSExtensionAttributes"]["NSExtensionActivationRule"] = rule
            self.files[EXT + "Info.plist"] = plistlib.dumps(info)
            with self.assertRaisesRegex(ValueError, "activation"):
                self.load()

    def test_duplicate_nested_and_unresolved(self):
        for name, data in [
            (EXT + "SendText", binary(name=CARD)),
            (EXT + "Frameworks/Words.framework/Words", binary(True, name=WORDS)),
            (EXT + "embedded.mobileprovision", b"bad"),
            ("Frameworks/Words.framework/Words", binary(True, name=WORDS, dependency=CARD)),
            ("Frameworks/Card.framework/Card", binary(True, name=CARD)),
            ("Frameworks/Card.framework/Card", binary(True, name=CARD, dependency="@rpath/Missing")),
            ("PlugIns/Second.appex/Info.plist", plistlib.dumps(extension(CHILD.swapcase()))),
        ]:
            self.files = {**sample(), name: data}
            if "Second" in name:
                self.files["PlugIns/Second.appex/SendText"] = binary(name=CARD, runpath=cli["SHARE_RUNPATH"])
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load()

    def test_new_share_update_stops_before_apple_or_transport(self):
        self.args.update = True
        self.args.from_build = "1"
        self.pack()
        with patch.dict(cli, HOME=self.root, settings=lambda: {}, resolve_share=None, guest_http=None), \
             self.assertRaisesRegex(ValueError, "Pilot 4"):
            cli["run_auto"](self.args)

    def test_new_share_resolves_each_scoped_profile_and_reuses_cache(self):
        found = []
        def cached(cfg, bid, *, explicit):
            self.assertTrue(explicit)
            found.append(bid)
            return bid.encode(), {"pattern": bid}
        with patch.dict(cli, cached=cached, Apple=None, show_profile=lambda *a: None, matches_profile=lambda *a: True):
            result = cli["resolve_share"]({}, argparse.Namespace(offline=True, check=False, refresh=False),
                                          [APP, CHILD, APP + ".Other"])
            self.assertEqual(found, [APP, CHILD, APP + ".Other"])
            self.assertEqual(set(result), set(found))

    def test_loose_library_local_only(self):
        self.files["Frameworks/Words.framework/Words"] = binary(True, name=WORDS, dependency=DYLIB)
        self.files["Frameworks/libMeasure.dylib"] = binary(True, name=DYLIB)
        for sign, offline in [(False, True), (False, False), (True, False)]:
            self.args.sign_only, self.args.offline = sign, offline
            with self.assertRaisesRegex(ValueError, "loose dynamic"):
                self.load()
        self.args.offline = True
        self.sign(self.load())
        self.assertEqual(self.calls[:3], ["libMeasure.dylib", "Words.framework", "Card.framework"])
        for name in ["@rpath/libOther.dylib", "@rpath/../libMeasure.dylib"]:
            self.files["Frameworks/libMeasure.dylib"] = binary(True, name=name)
            with self.assertRaises(ValueError):
                self.load()

    @unittest.skipUnless(os.environ.get("HENGE_WORD_FIXTURE"), "set HENGE_WORD_FIXTURE to unsigned Word Lab")
    def test_native_word_lab(self):
        self.args.ipa = Path(os.environ["HENGE_WORD_FIXTURE"])
        target = cli["target"](self.args, self.root)
        archive = self.sign(target, native=True)
        self.assertEqual(self.calls, ["WordMeasure.framework", "WordCard.framework", "WordLens.appex", "WordLab.app"])
        with zipfile.ZipFile(archive) as z:
            self.assertIsNone(z.testzip())
        bundle = self.root / "verify/Payload/WordLab.app/Frameworks/WordMeasure.framework"
        (bundle / "Info.plist").write_bytes(b"damaged")
        with self.assertRaises(ValueError):
            cli["run"](["/usr/bin/codesign", "--verify", "--strict", bundle], "WordMeasure signature")

    @unittest.skipUnless(sys.platform == "darwin" and os.environ.get("HENGE_TEST_IOS_CLANG"),
                         "opt in with HENGE_TEST_IOS_CLANG=1 on macOS with Xcode")
    def test_native_loose_dylib(self):
        # Only local ad hoc signing. No iPad request or provisioning.
        clang = ["/usr/bin/xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios17.0",
                 "-Wl,-no_adhoc_codesign"]
        lib = self.root / "libMeasure.dylib"
        exe = self.root / "Count"
        subprocess.run([*clang, "-dynamiclib", "-install_name", DYLIB, "-o", lib, "-x", "c", "-"],
                       input=b"int measure(void) { return 19; }", env=cli["xcode_env"](), check=True)
        subprocess.run([*clang, "-Wl,-rpath,@executable_path/Frameworks", "-o", exe, lib, "-x", "c", "-"],
                       input=b"extern int measure(void); int main(void) { return measure(); }",
                       env=cli["xcode_env"](), check=True)
        self.files = {"Info.plist": self.files["Info.plist"], "Count": exe.read_bytes(),
                      "Frameworks/libMeasure.dylib": lib.read_bytes()}
        self.args.sign_only = True
        self.pack()
        self.sign(cli["target"](self.args, self.root), native=True)
        self.assertEqual(self.calls, ["libMeasure.dylib", "Count.app"])


if __name__ == "__main__":
    unittest.main()
