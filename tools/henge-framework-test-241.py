#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build an unsigned arm64 app with a separately linked Swift framework and resource."""
import hashlib
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile

SOURCE = Path(__file__).resolve().with_name("framework-test-241")
OUTPUT = Path.home() / "HengeFrameworkTest241.ipa"
BID = "com.seesharp24.HengeFrameworkTest241"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def main():
    if sys.argv[1:] in (["-h"], ["--help"]):
        print(__doc__)
        return
    require(not sys.argv[1:], "Run without arguments.")
    require(not OUTPUT.exists() and not OUTPUT.is_symlink(), f"Preserving existing {OUTPUT}.")
    require(shutil.which("xcodegen"), "XcodeGen is required.")
    env = dict(os.environ)
    for key in ("SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "IPHONEOS_DEPLOYMENT_TARGET",
                "XCODE_XCCONFIG_FILE", "CODE_SIGN_IDENTITY", "EXPANDED_CODE_SIGN_IDENTITY"):
        env.pop(key, None)
    env.setdefault("DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer")
    with tempfile.TemporaryDirectory(prefix="henge-framework-", dir=OUTPUT.parent) as tmp:
        root = Path(tmp)
        project = shutil.copytree(SOURCE, root / "project")
        data = (secrets.token_hex(32) + "\n").encode()
        digest = hashlib.sha256(data).hexdigest()
        (project / "Signal/Beacon.txt").write_bytes(data)
        (project / "App/Expected.swift").write_text(f'let expectedDigest = "{digest}"\n')
        subprocess.run(["xcodegen", "generate"], cwd=project, env=env, check=True)
        subprocess.run(["/usr/bin/xcodebuild", "-quiet", "-project", "FrameworkTest.xcodeproj",
                        "-scheme", "FrameworkTest", "-configuration", "Release", "-sdk", "iphoneos",
                        "-destination", "generic/platform=iOS", "-jobs", "1", "-derivedDataPath", root / "dd",
                        "ARCHS=arm64", "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO",
                        "CODE_SIGN_IDENTITY=", "DEVELOPMENT_TEAM=", "build"], cwd=project, env=env, check=True)
        app = root / "dd/Build/Products/Release-iphoneos/FrameworkTest.app"
        fw = app / "Frameworks/HengeSignal.framework"
        for bundle, kind, name, bid in [(app, "APPL", "FrameworkTest", BID),
                                         (fw, "FMWK", "HengeSignal", "com.seesharp24.HengeSignal241")]:
            meta = plistlib.loads((bundle / "Info.plist").read_bytes())
            require(meta["CFBundleIdentifier"] == bid and meta["CFBundleExecutable"] == name
                    and meta["CFBundlePackageType"] == kind and (bundle / name).is_file(),
                    f"Unexpected metadata in {bundle.name}.")
        require((fw / "Beacon.txt").read_bytes() == data, "Resource mismatch.")
        load = b"@rpath/HengeSignal.framework/HengeSignal"
        for flag, binary in [("-L", app / "FrameworkTest"), ("-D", fw / "HengeSignal")]:
            lines = subprocess.check_output(["/usr/bin/xcrun", "otool", flag, binary], env=env).splitlines()[1:]
            require(any(line.split()[0] == load for line in lines if line.strip()), "Dynamic link missing.")
        archive = root / OUTPUT.name
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for item in sorted(app.rglob("*")):
                require(not item.is_symlink() and item.name != "_CodeSignature" and
                        item.suffix.lower() not in (".mobileprovision", ".p8", ".p12", ".appex", ".dylib"),
                        "Unexpected signing data, nested code or link.")
                if item.is_file():
                    z.write(item, "Payload/" + item.relative_to(app.parent).as_posix())
        with zipfile.ZipFile(archive) as z:
            require(z.testzip() is None, "Corrupt archive.")
        os.link(archive, OUTPUT)
    print("UNSIGNED IPA OK /", OUTPUT, "/", BID)
    print("HengeSignal.framework / Beacon.txt / SHA-256", digest[:12])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit("STOP / " + str(exc))
