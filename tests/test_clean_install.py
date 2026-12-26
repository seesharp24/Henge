"""Guest-only clean-install checks. No Apple calls, credentials or device transport."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

fixtures = runpy.run_path(str(Path(__file__).with_name("test_framework_signing.py")))
cli = fixtures["cli"]
binary = fixtures["binary"]
MEMORY = cli["INCREASED_MEMORY"]
DEBUG = cli["DEBUGGABLE"]
APP, NEW = "org.example.Source", "org.example.Other"
CHILD = "PlugIns/Worker.appex"
LIB = "Frameworks/libRuntime.dylib"
LINK = "@rpath/Kit.framework/Kit"


def info(name, kind, bid, version=17):
    data = plistlib.loads(fixtures["info"](name, kind, version))
    data.update(CFBundleIdentifier=bid, CFBundleVersion="23", CFBundleShortVersionString="1.0")
    return data


class Clean(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.args = argparse.Namespace(ipa=self.root/"input.ipa", clean_plan=self.root/"plan.json",
                                       update=False, offline=True, inventory=False)
        self.app = info("Source", "APPL", APP)
        self.app["BGTaskSchedulerPermittedIdentifiers"] = [APP + ".pairing.*"]
        self.app["CFBundleURLTypes"] = [dict(CFBundleURLName=APP, CFBundleURLSchemes=["original"])]
        self.child = info("Worker", "XPC!", APP + ".jithelper", 18)
        self.child["NSExtension"] = dict(NSExtensionPointIdentifier="com.apple.ar.viewer",
                                          NSExtensionPrincipalClass="Handler")
        self.data = {
            "Source": binary(name="/usr/lib/libSystem.B.dylib"),
            CHILD+"/Worker": binary(name=LINK, runpath=cli["SHARE_RUNPATH"], minimum=18),
            "Frameworks/Kit.framework/Info.plist": plistlib.dumps(info("Kit", "FMWK", APP+".Kit", 18)),
            "Frameworks/Kit.framework/Kit": binary(True, name=LINK, minimum=18),
            LIB: binary(True, name="@rpath/libRuntime.dylib"),
        }
        self.plan = dict(source_id=APP, new_id=NEW, helper_path=CHILD, helper_class="Handler",
                         display_name="Other 23", url_scheme="other23", runtime_libraries=[LIB])
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def load(self, **changes):
        with zipfile.ZipFile(self.args.ipa, "w") as z:
            for k, v in {**self.data, "Info.plist": plistlib.dumps(self.app),
                         CHILD+"/Info.plist": plistlib.dumps(self.child)}.items():
                z.writestr("Payload/Source.app/" + k, v)
        self.plan["source_sha256"] = cli["digest_file"](self.args.ipa)
        self.args.clean_plan.write_text(json.dumps({**self.plan, **changes}))
        with patch.dict(cli, check_claims=lambda *a: None, check_ad_hoc=lambda *a: None,
                        check_input_identity=lambda *a, **kw: None, run=lambda *a: b""):
            return cli["target"](self.args, Path(tempfile.mkdtemp(dir=self.root)))

    def test_copy_only_and_helper_kept(self):
        bid, app, layout = self.load()
        self.assertEqual(bid, NEW)
        child, = layout.extensions
        self.assertEqual(child.bid, NEW + ".jithelper")
        self.assertEqual(layout.dylibs, (LIB,))
        self.assertEqual((app / LIB).read_bytes(), self.data[LIB])
        meta = plistlib.loads((app/"Info.plist").read_bytes())
        self.assertEqual(meta["CFBundleIdentifier"], NEW)
        self.assertEqual(meta["BGTaskSchedulerPermittedIdentifiers"], [NEW + ".pairing.*"])
        self.assertEqual(meta["CFBundleURLTypes"][0]["CFBundleURLSchemes"], ["other23"])
        self.assertEqual(meta["CFBundleDisplayName"], "Other 23")
        self.assertEqual(cli["digest_file"](self.args.ipa), self.plan["source_sha256"])
        self.assertEqual(cli["validate_input"](self.args.ipa)[0], APP)

    def test_explicit_plan_required(self):
        for change in [dict(source_sha256="a"*64), dict(source_id=NEW), dict(new_id=APP),
                       dict(new_id=APP+".another"), dict(new_id="com.henge.app"), dict(new_id="com.apple.app"),
                       dict(helper_class="Other"), dict(runtime_libraries=[]), dict(url_scheme="original"),
                       dict(unknown_flag=True)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.load(**change)

    def test_does_not_weaken_extension_or_loader_checks(self):
        self.child["CFBundleVersion"] = "22"
        with self.assertRaisesRegex(ValueError, "version"):
            self.load()
        self.child["CFBundleVersion"] = "23"
        self.data["Source"] = binary(name=LINK)
        with self.assertRaisesRegex(ValueError, "newer iOS"):
            self.load()
        self.data["Source"] = binary(name="/usr/lib/libSystem.B.dylib")
        self.data[LIB] = binary(True, name="@rpath/libRuntime.dylib", dependency="@rpath/noSuch.dylib")
        with self.assertRaisesRegex(ValueError, "Unresolved"):
            self.load()

    def test_claims_fail_closed(self):
        ent = {cli["TEAM_ID"]: "TEST", cli["APP_ID"]: "TEST."+APP, DEBUG: True, MEMORY: True}
        for change in [{MEMORY: False}, {"extra": True}, {DEBUG: 1}, {cli["APP_ID"]: "TEST."+NEW}]:
            with patch.dict(cli, run=lambda *a: plistlib.dumps({**ent, **change})), self.assertRaises(ValueError):
                cli["check_input_identity"]("bundle", APP, parent=True)
        with patch.dict(cli, run=lambda *a: plistlib.dumps(ent)):
            cli["check_input_identity"]("bundle", APP, parent=True)

    def test_profile_memory_and_helper_separation(self):
        plan = self.load()[2].plan
        profile = dict(pattern=NEW, development=True, team="TEST", prefix="PREFIX")
        with patch.dict(cli, matches_profile=lambda *a: True):
            for wrong in [{}, dict(increased_memory=False), dict(increased_memory=1),
                          dict(increased_memory=True, pattern="*")]:
                with self.assertRaises(ValueError):
                    cli["signing_entitlements"]({**profile, **wrong}, {}, NEW, plan)
            profile.update(increased_memory=True)
            ent = cli["signing_entitlements"](profile, {}, NEW, plan)
            self.assertIs(ent[MEMORY], True)
            self.assertIs(ent[DEBUG], True)
            profile.update(pattern=plan.child_id)
            child = cli["signing_entitlements"](profile, {}, plan.child_id, plan)
            self.assertIs(child[DEBUG], True)
            self.assertNotIn(MEMORY, child)

    def test_never_update_or_provision(self):
        for flags in [[], ["--refresh"], ["--offline", "--update", "--from-build", "22"],
                      ["--offline", "--sample"], ["--sign-only"]]:
            with patch.object(sys, "argv", ["auto","--clean-plan","plan.json","app.ipa",*flags]), \
                 patch.dict(cli, settings=None, guest_http=None), contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as exc:
                cli["main"]()
            self.assertEqual(exc.exception.code, 2)

    @unittest.skipUnless(os.getenv("HENGE_CLEAN_PLAN") and os.getenv("HENGE_CLEAN_IPA"),
                         "opt in with the reviewed clean install plan and IPA")
    def test_native_adhoc_copy(self):
        self.args.clean_plan = Path(os.environ["HENGE_CLEAN_PLAN"])
        self.args.ipa = Path(os.environ["HENGE_CLEAN_IPA"])
        bid, app, layout = cli["target"](self.args, self.root)
        p = self.root/"parent"
        p.write_bytes(b"synthetic parent")
        q = self.root/"child"
        q.write_bytes(b"synthetic helper")
        plan = layout.plan
        def claims(identifier):
            return {cli["TEAM_ID"]: "SYNTHETIC", cli["APP_ID"]: "SYNTHETIC."+identifier, DEBUG: True}
        ent = {**claims(bid), MEMORY: True}
        children = {plan.child_id: (q, claims(plan.child_id))}
        with self.assertRaises(ValueError):
            cli["sign_and_zip"](app, p, "-", claims(bid), self.root, layout, children)
        path = cli["sign_and_zip"](app, p, "-", ent, self.root, layout, children)
        self.assertEqual(cli["validate_input"](path)[0], plan.new_id)
        with zipfile.ZipFile(path) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(len([n for n in z.namelist() if n.endswith("embedded.mobileprovision")]), 2)
        self.assertEqual(cli["digest_file"](self.args.ipa), plan.source_sha256)


if __name__ == "__main__":
    unittest.main()
