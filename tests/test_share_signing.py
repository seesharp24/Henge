"""Share fixture tests use synthetic data and never contact Apple or Henge."""
import argparse
import contextlib
import io
import os
from pathlib import Path
import plistlib
import runpy
import tempfile
import unittest
from unittest.mock import patch
import zipfile

helpers = runpy.run_path(str(Path(__file__).with_name("test_framework_signing.py")))
cli = helpers["cli"]
APP, CHILD, EXT = (cli[k] for k in ("SHARE_APP", "SHARE_ID", "SHARE_PATH"))
LIB = cli["SHARE_LIBRARY"]
TEAM = "com.apple.developer.team-identifier"


def meta(name, kind, bid):
    info = plistlib.loads(helpers["info"](name, kind))
    info.update(CFBundleIdentifier=bid, CFBundleVersion="1", CFBundleShortVersionString="1.0")
    return info


def synthetic():
    child = meta("HengeShare", "XPC!", CHILD)
    child["NSExtension"] = dict(NSExtensionPointIdentifier="com.apple.share-services",
                                NSExtensionPrincipalClass="HengeShare.ShareViewController",
                                NSExtensionAttributes=dict(NSExtensionActivationRule=dict(
                                    NSExtensionActivationSupportsText=True,
                                    NSExtensionActivationSupportsWebURLWithMaxCount=1)))
    binary = helpers["binary"]
    fw = "Frameworks/HengeTextKit.framework/"
    return {
        "Info.plist": plistlib.dumps(meta("ShareTest", "APPL", APP)),
        "ShareTest": binary(name=LIB),
        EXT + "/Info.plist": plistlib.dumps(child),
        EXT + "/HengeShare": binary(name=LIB, runpath=cli["SHARE_RUNPATH"]),
        fw + "Info.plist": plistlib.dumps(meta("HengeTextKit", "FMWK", "com.seesharp24.HengeTextKit241")),
        fw + "HengeTextKit": binary(framework=True, name=LIB),
    }


def claims(bid):
    return {TEAM: "TESTTEAM", "application-identifier": "TESTPREFIX." + bid}


def export_update_cases(archive, folder):
    """Feed the optional Rust offline_share_archives test with synthetic signatures only."""
    folder.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as source:
        for case in ("synthetic-share", "bad-build", "bad-profile", "bad-added", "bad-claims"):
            with zipfile.ZipFile(folder / (case + ".ipa"), "x") as output:
                for item in source.infolist():
                    name = item.filename
                    if case == "bad-profile" and name.endswith(".appex/embedded.mobileprovision"):
                        continue
                    data = source.read(item)
                    if case == "bad-build" and name.endswith(".appex/Info.plist"):
                        meta = plistlib.loads(data)
                        meta["CFBundleVersion"] = "1"
                        data = plistlib.dumps(meta)
                    if case == "bad-claims" and name.endswith(".appex/HengeShare"):
                        data = data.replace(b"TESTTEAM", b"BAD1TEAM")
                    output.writestr(name, data)
                if case == "bad-added":
                    output.writestr("Payload/ShareTest.app/PlugIns/Other.appex/Info.plist", b"unexpected")


class Share(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.profile = self.root / "parent"
        self.profile.write_bytes(b"synthetic parent")
        self.child = self.root / "child"
        self.child.write_bytes(b"synthetic child")
        self.share = (self.child, claims(CHILD))
        self.args = argparse.Namespace(ipa=self.root / "fixture.ipa", update=False, inventory=False)

    def load(self, entries):
        with zipfile.ZipFile(self.args.ipa, "w") as z:
            for key, data in entries.items():
                z.writestr("Payload/ShareTest.app/" + key, data)
        root = Path(tempfile.mkdtemp(dir=self.root))
        with patch.dict(cli, check_claims=lambda *a: None), contextlib.redirect_stdout(io.StringIO()):
            _, app, self.layout = cli["target"](self.args, root)
            return app

    def test_bad_child(self):
        for field, value in [("CFBundleIdentifier", APP + ".Unexpected"), ("CFBundleVersion", "2"),
                             ("CFBundleShortVersionString", "2.0"), ("CFBundlePackageType", "APPL"),
                             ("NSExtension", {})]:
            with self.subTest(field=field):
                entries = synthetic()
                key = EXT + "/Info.plist"
                info = plistlib.loads(entries[key])
                info[field] = value
                entries[key] = plistlib.dumps(info)
                with self.assertRaises(ValueError):
                    self.load(entries)

    def test_invalid_layout(self):
        for name, data in [(EXT + "/HengeShare", helpers["binary"](name=LIB)),
                           ("ShareTest", helpers["binary"](name=LIB, runpath=cli["SHARE_RUNPATH"])),
                           (EXT + "/embedded.mobileprovision", b"old"),
                           ("PlugIns/Other.appex/Info.plist", b"second"),
                           (EXT + "/Frameworks/Other.framework/Other", b"nested")]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load({**synthetic(), name: data})

    def test_wrong_plan(self):
        app = self.load(synthetic())
        for share in [None, (self.profile, claims(CHILD)), (self.child, claims(APP)),
                      (self.child, {**claims(CHILD), TEAM: "OTHER"})]:
            with self.assertRaises(ValueError):
                cli["sign_and_zip"](app, self.profile, "-", claims(APP), app.parents[1], self.layout,
                                    {CHILD: share} if share else {})

    def test_signing_order(self):
        app = self.load(synthetic())
        calls = []

        def record(args, what):
            if "--sign" in args:
                calls.append(args[-1].name)
            return b""

        with patch.dict(cli, run=record, check_claims=lambda *a: None), contextlib.redirect_stdout(io.StringIO()):
            archive = cli["sign_and_zip"](app, self.profile, "-", claims(APP), app.parents[1], self.layout, {CHILD: self.share})
        self.assertEqual(calls, ["HengeTextKit.framework", "HengeShare.appex", "ShareTest.app"])
        with zipfile.ZipFile(archive) as z:
            paths = [n for n in z.namelist() if n.endswith("embedded.mobileprovision")]
            self.assertEqual(len(paths), 2)
            self.assertEqual(z.read("Payload/ShareTest.app/" + EXT + "/embedded.mobileprovision"),
                             self.child.read_bytes())

    @unittest.skipUnless(os.environ.get("HENGE_SHARE_FIXTURE"), "set HENGE_SHARE_FIXTURE to owned IPA")
    def test_native_share_archive(self):
        self.args.ipa = Path(os.environ["HENGE_SHARE_FIXTURE"])
        cases = os.environ.get("HENGE_TEST_SHARE_DIR")
        if cases:
            self.args.update = True
            self.args.from_build = "1"
        _, app, layout = cli["target"](self.args, self.root)
        signed = cli["sign_and_zip"](app, self.profile, "-", claims(APP), self.root, layout, {CHILD: self.share})
        if cases:
            self.assertEqual(cli["update_build"](signed, "1"), "2")
            export_update_cases(signed, Path(cases))
        child = self.root / "verify/Payload/ShareTest.app" / EXT
        cli["check_claims"](child / "HengeShare", claims(CHILD))
        (child / "Info.plist").write_bytes(b"tamper")
        with self.assertRaises(ValueError):
            cli["run"](["/usr/bin/codesign", "--verify", "--strict", child], "Verify extension")


class Provision(unittest.TestCase):
    def setUp(self):
        self.actions = []
        self.saved = {}
        self.args = argparse.Namespace(offline=False, refresh=False, check=False)
        overrides = dict(Apple=lambda cfg: self, cache_id=lambda bid, cfg: bid, show_profile=lambda *a: None,
                         cached=lambda cfg, bid, explicit: self.saved.get(bid) if explicit else None,
                         matches_profile=lambda p, cfg, bid: True,
                         save_private=lambda bid, blob: self.saved.update({bid: (blob, {"pattern":bid})}))
        mock = patch.dict(cli, overrides)
        mock.start()
        self.addCleanup(mock.stop)

    def certificate(self):
        return "cert"

    def device(self, selected):
        return "device", None

    def lookup(self, bid, explicit=False):
        self.assertTrue(explicit)
        self.actions.append(("read", bid))
        return None, None

    def provision(self, bid, existing, cert, device):
        self.actions.append(("create", bid))
        if bid == CHILD and self.fail:
            raise ValueError("partial")
        return bid.encode(), {"pattern": bid}

    def resolve(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return cli["resolve_share"]({"device":"fake"}, self.args, [APP,CHILD])

    def test_partial_creation(self):
        self.fail = True
        with self.assertRaisesRegex(ValueError, "partial"):
            self.resolve()
        self.assertEqual(self.actions[:3], [("read", APP), ("read", CHILD), ("create", APP)])
        self.fail = False
        self.actions.clear()
        self.assertEqual(set(self.resolve()), {APP, CHILD})
        self.assertEqual(self.actions, [("read", CHILD), ("create", CHILD)])
        self.actions.clear()
        self.args.offline = True
        self.assertEqual(set(self.resolve()), {APP, CHILD})
        self.assertFalse(self.actions)

    def test_offline_miss_and_check(self):
        self.args.offline = True
        with self.assertRaises(ValueError):
            self.resolve()
        self.assertFalse(self.actions)
        self.args.offline = False
        self.args.check = True
        self.resolve()
        self.assertEqual(self.actions, [("read", APP), ("read", CHILD)])
        self.assertFalse(self.saved)


if __name__ == "__main__":
    unittest.main()
