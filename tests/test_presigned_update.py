"""Pre-signed updates. Mock all transport and use only synthetic signing inputs."""
import contextlib
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[1]
tool = runpy.run_path(str(ROOT / "tools/henge-update-241.py"))["main"].__globals__
guest = tool["guest"]
GROUPS = tool["GROUPS"]
APP = "org.example.Editor"
CHILD = APP + ".Filter"
EXT = "PlugIns/Filter.appex"
LIB = "Frameworks/libPalette.dylib"
LEAF = b"renewed certificate"
CFG = dict(team="EXAMPLE", certificate=hashlib.sha256(b"old").hexdigest(), device="LOCAL")


def metadata(name, bid, kind):
    return dict(CFBundleIdentifier=bid, CFBundleExecutable=name, CFBundleVersion="8.2",
                CFBundleShortVersionString="2.0", CFBundlePackageType=kind,
                CFBundleSupportedPlatforms=["iPhoneOS"])


def claims(bid):
    ent = {guest.TEAM_ID: "EXAMPLE", guest.APP_ID: "PREFIX." + bid, guest.DEBUGGABLE: True}
    if bid == APP:
        ent.update({guest.INCREASED_MEMORY: True, GROUPS: ["group.example"]})
    return ent


def profile(bid):
    return dict(pattern=bid, team="EXAMPLE", team_entitlement="EXAMPLE", prefix="PREFIX",
                expiry=datetime.datetime.now(guest.UTC) + datetime.timedelta(days=1),
                devices={"LOCAL"}, certs=[LEAF], development=True,
                increased_memory=True, app_groups=["group.example"])


class SignedUpdate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "test.ipa"
        with zipfile.ZipFile(self.path, "w") as z:
            for name, data in [("Info.plist", plistlib.dumps(metadata("Editor", APP, "APPL"))),
                               ("Editor", b"synthetic"), ("embedded.mobileprovision", b"synthetic")]:
                z.writestr("Payload/Editor.app/" + name, data)
        self.operations, self.uploads = [], []
        self.lookup = "OK APP LOOKUP / build 8 / user app / 5 claims / extended-update-v1"
        self.ready = "OK UPDATE READY / build 8 to 8.2 / match"
        self.done = "OK UPDATE VERIFIED / build 8 to 8.2 / identity matched"
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def http(self, method, name, body=None, length=None):
        if method == "PUT":
            if name == guest.REQUEST:
                self.operations.append(json.loads(body))
            else:
                self.uploads.append(body.read())
            return 201, b""
        if method == "GET" and name.endswith(".reply"):
            return 200, (next(self.replies) + " / VM running, JIT live").encode()
        return 404, b""

    def send(self, *replies, digest=None):
        self.replies = iter(replies)
        self.operations.clear()
        self.uploads.clear()
        with patch.dict(guest.send.__globals__, guest_http=self.http), patch("time.sleep"):
            return tool["update"](self.path, APP, "8", digest or guest.digest_file(self.path))

    def test_uses_only_existing_operations(self):
        self.assertEqual(self.send(self.lookup, self.ready, self.done), 0)
        self.assertEqual([r.pop("op") for r in self.operations],
                         ["inspect-app-v2", "prepare-update-v2", "upgrade-update-v2"])
        self.assertEqual(len({r.pop("id") for r in self.operations}), 3)
        self.assertEqual(self.operations[1], self.operations[2])
        self.assertEqual(self.uploads, [self.path.read_bytes()] * 2)

    def test_old_host_mismatched_build_or_changed_archive_stops_before_upload(self):
        for text in [self.lookup.replace("extended-update-v1", "extended-update-v10"),
                     self.lookup.split(" / extended")[0], self.lookup.replace("build 8", "build 80")]:
            with self.assertRaises(ValueError):
                self.send(text)
            self.assertFalse(self.uploads)
        with self.assertRaises(ValueError):
            self.send(self.lookup, digest="0"*64)
        self.assertFalse(self.uploads)
        self.assertEqual(self.send("STOP Cancelled"), 1)
        self.assertFalse(self.uploads)

    def test_stops_without_install_or_retry(self):
        self.assertEqual(self.send(self.lookup, "STOP preflight"), 1)
        self.assertEqual(len(self.uploads), 1)
        self.assertEqual(self.send(self.lookup, self.ready, "STOP Cancelled"), 1)
        self.assertEqual(len(self.uploads), 2)
        with self.assertRaises(ValueError):
            self.send(self.lookup, self.ready, "OK INSTALL VERIFIED")
        self.assertEqual(len(self.operations), 3)

    def test_unexpected_resources_rejected_before_verification(self):
        for case, (name, data) in enumerate([("copy.bin", b"\xcf\xfa\xed\xfe"), ("key.p12", b"synthetic"),
                                              ("extra", b"#!/bin/sh"), ("other.bin", b"!<arch>\n"),
                                              ("../escape", b"data"), ("other.app/Info.plist", b"data")]):
            archive = self.root / f"case{case}.ipa"
            archive.write_bytes(self.path.read_bytes())
            with zipfile.ZipFile(archive, "a") as z:
                z.writestr("Payload/Editor.app/" + name, data)
            with self.subTest(member=name), self.assertRaises(ValueError):
                tool["unpack"](archive, self.root / str(case), "8")

    def test_renewal_must_still_be_authorized(self):
        check = tool["verify_profile"]
        check(profile(APP), claims(APP), APP, CFG, LEAF)
        for change in [dict(team="OTHER"), dict(team_entitlement="OTHER"), dict(prefix="WRONG"),
                       dict(pattern=CHILD), dict(certs=[b"old"]), dict(development=False),
                       dict(devices=set()), dict(app_groups=["group.other"]), dict(increased_memory=False),
                       dict(expiry=datetime.datetime.now(guest.UTC) - datetime.timedelta(days=1))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check({**profile(APP), **change}, claims(APP), APP, CFG, LEAF)
        with self.assertRaises(ValueError):
            check(profile(CHILD), {**claims(CHILD), GROUPS: ["group.example"]}, CHILD, CFG, LEAF, True)

    def test_check_does_not_use_transport_or_keychain_identities(self):
        settings = self.root / "settings.json"
        settings.write_text(json.dumps(CFG))
        with patch.dict(tool, verify=lambda *args: APP), patch.object(guest, "SETTINGS", settings), \
             patch.dict(guest.send.__globals__, identities=None, guest_http=None, STATE=self.root):
            self.assertEqual(tool["main"](["--check", "--from-build", "8", str(self.path)]), 0)

    @unittest.skipUnless(sys.platform == "darwin", "requires Swift on macOS")
    def test_native_approval_gate(self):
        swift = (ROOT / "ios/Henge/InstallPilot.swift").read_text()
        # Exercise the production request decoder and poll logic with a temporary local folder.
        source = swift[swift.index("    struct Request: Decodable"):swift.index("    func start(_ r: Request)")]
        harness = (ROOT / "tests/presigned_approval.swift").read_text()
        path = self.root / "main.swift"
        path.write_text(harness.replace("// REQUEST AND POLL", source))
        subprocess.run(["xcrun", "--sdk", "macosx", "swiftc", "-swift-version", "5", "-module-cache-path",
                        self.root / "cache", path, "-o", self.root / "gate"], check=True)
        subprocess.run([self.root / "gate", self.root], check=True)

    @unittest.skipUnless(os.environ.get("HENGE_TEST_IOS_CLANG"), "optional ad hoc iOS update fixture")
    def test_native_extended_fixture(self):
        app = self.root / "Payload/Editor.app"
        (app / EXT).mkdir(parents=True)
        (app / LIB).parent.mkdir()
        child = metadata("Filter", CHILD, "XPC!")
        child["NSExtension"] = dict(NSExtensionPointIdentifier="com.apple.share-services",
                                    NSExtensionPrincipalClass="Filter.Panel",
                                    NSExtensionAttributes=dict(NSExtensionActivationRule="TRUEPREDICATE"))
        (app / "Info.plist").write_bytes(plistlib.dumps(metadata("Editor", APP, "APPL")))
        (app / EXT / "Info.plist").write_bytes(plistlib.dumps(child))
        clang = ["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios17.0", "-Wl,-no_adhoc_codesign"]
        for name, flags in [(LIB, ["-dynamiclib", "-install_name", "@rpath/libPalette.dylib"]),
                            ("Editor", []), (EXT + "/Filter", [])]:
            subprocess.run([*clang, *flags, "-o", app / name, "-x", "c", "-"],
                           input=b"int main(void) { return 0; }", env=guest.xcode_env(), check=True)
        guest.sign_libraries(app, guest.Layout((LIB,)), "-")
        for bundle, bid in [(app / EXT, CHILD), (app, APP)]:
            stub = self.root / "synthetic"
            stub.write_bytes(bid.encode())
            guest.sign_target(bundle, stub, "-", claims(bid), self.root / "claims.plist")
        archive = self.root / "valid.ipa"
        guest.pack_signed(app, self.root, archive)
        # Exercise real ad hoc seals and claims. Mock the development trust chain only.
        for familiar in [False, True]:
            cfg = dict(CFG, certificate=hashlib.sha256(LEAF).hexdigest()) if familiar else CFG
            self.output.seek(0)
            self.output.truncate()
            with patch.dict(tool, verify_signature=lambda *a: LEAF), \
                 patch.object(guest, "decode_profile", side_effect=lambda raw: profile(raw.decode())):
                self.assertEqual(tool["verify"](archive, self.root / str(familiar), "8", cfg), APP)
            self.assertEqual("WARNING / Unfamiliar" in self.output.getvalue(), not familiar)
        if os.environ.get("HENGE_TEST_UPDATE_DIR"):
            export_cases(archive, Path(os.environ["HENGE_TEST_UPDATE_DIR"]))


def export_cases(archive, directory):
    """Only synthetic ad hoc payloads for Rust offline_extended_updates."""
    directory.mkdir(mode=0o700)
    root = "Payload/Editor.app/"
    with zipfile.ZipFile(archive) as z:
        files = {name[len(root):]: z.read(name) for name in z.namelist()}
    for case in ("valid", "team", "prefix", "version", "profile", "child", "extra", "library", "duplicate", "nested"):
        data = files.copy()
        if case in ("team", "prefix"):
            word = b"EXAMPLE" if case == "team" else b"PREFIX"
            key = EXT + "/Filter"
            data[key] = data[key].replace(word, b"X"*len(word))
        if case in ("version", "child"):
            key = EXT + "/Info.plist"
            info = plistlib.loads(data[key])
            info["CFBundleVersion" if case == "version" else "CFBundleIdentifier"] = "9" if case == "version" else "org.other.Child"
            data[key] = plistlib.dumps(info)
        if case == "profile":
            del data[EXT + "/embedded.mobileprovision"]
        if case == "extra":
            data["Document.bin"] = data[LIB]
        if case == "library":
            data[LIB] = data["Editor"]
        if case == "nested":
            data[EXT + "/" + LIB] = data[LIB]
        with zipfile.ZipFile(directory / (case + ".ipa"), "x") as out:
            for name, content in data.items():
                out.writestr(root + name, content)
            if case == "duplicate":
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    out.writestr(root + "Editor", data["Editor"])


if __name__ == "__main__":
    unittest.main()
