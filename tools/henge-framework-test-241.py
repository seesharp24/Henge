#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build an unsigned arm64 app with a Swift framework. Use --share [--v2] for the Share fixture."""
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




def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def main():
    if sys.argv[1:] in (["-h"], ["--help"]):
        print(__doc__)
        return
    require(sys.argv[1:] in ([], ["--share"], ["--share", "--v2"]), "Use no arguments or --share [--v2].")
    share = bool(sys.argv[1:])
    v2 = "--v2" in sys.argv
    source = Path(__file__).resolve().with_name("share-test-241" if share else "framework-test-241")
    name = "ShareTest" if share else "FrameworkTest"
    library = "HengeTextKit" if share else "HengeSignal"
    bid = "com.seesharp24.Henge" + name + "241"
    output = Path.home() / (f"Henge{name}241" + ("-v2" if v2 else "") + ".ipa")
    require(not output.exists() and not output.is_symlink(), f"Preserving existing {output}.")
    require(shutil.which("xcodegen"), "XcodeGen is required.")
    env = dict(os.environ)
    for key in ("SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "IPHONEOS_DEPLOYMENT_TARGET",
                "XCODE_XCCONFIG_FILE", "CODE_SIGN_IDENTITY", "EXPANDED_CODE_SIGN_IDENTITY"):
        env.pop(key, None)
    env.setdefault("DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer")
    with tempfile.TemporaryDirectory(prefix="henge-framework-", dir=output.parent) as tmp:
        root = Path(tmp)
        project = shutil.copytree(source, root / "project")
        if not share:
            data = (secrets.token_hex(32) + "\n").encode()
            digest = hashlib.sha256(data).hexdigest()
            (project / "Signal/Beacon.txt").write_bytes(data)
            (project / "App/Expected.swift").write_text(f'let expectedDigest = "{digest}"\n')
        subprocess.run(["xcodegen", "generate"], cwd=project, env=env, check=True)
        settings = ["CURRENT_PROJECT_VERSION=2", "MARKETING_VERSION=1.1",
                    "SWIFT_ACTIVE_COMPILATION_CONDITIONS=SHARE_V2"] if v2 else []
        subprocess.run(["/usr/bin/xcodebuild", "-quiet", "-project", name + ".xcodeproj",
                        "-scheme", name, "-configuration", "Release", "-sdk", "iphoneos",
                        "-destination", "generic/platform=iOS", "-jobs", "1", "-derivedDataPath", root / "dd",
                        "ARCHS=arm64", "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO",
                        "CODE_SIGN_IDENTITY=", "DEVELOPMENT_TEAM=", *settings, "build"], cwd=project, env=env, check=True)
        app = root / "dd/Build/Products/Release-iphoneos" / (name + ".app")
        fw = app / "Frameworks" / (library + ".framework")
        extension = app / "PlugIns/HengeShare.appex"
        targets = [(app, "APPL", name, bid), (fw, "FMWK", library, "com.seesharp24." + library + "241")]
        links = [("-L", app / name), ("-D", fw / library)]
        if share:
            targets.append((extension, "XPC!", "HengeShare", bid + ".Share"))
            links.append(("-L", extension / "HengeShare"))
        else:
            require((fw / "Beacon.txt").read_bytes() == data, "Resource mismatch.")
        for bundle, kind, exe, identifier in targets:
            meta = plistlib.loads((bundle / "Info.plist").read_bytes())
            if share:
                require(meta["CFBundleVersion"] == ("2" if v2 else "1") and
                        meta["CFBundleShortVersionString"] == ("1.1" if v2 else "1.0"),
                        f"Unexpected version in {bundle.name}.")
            require(meta["CFBundleIdentifier"] == identifier and meta["CFBundleExecutable"] == exe
                    and meta["CFBundlePackageType"] == kind and (bundle / exe).is_file(),
                    f"Unexpected metadata in {bundle.name}.")
        load = f"@rpath/{library}.framework/{library}".encode()
        for flag, binary in links:
            lines = subprocess.check_output(["/usr/bin/xcrun", "otool", flag, binary], env=env).splitlines()[1:]
            require(any(line.split()[0] == load for line in lines if line.strip()), "Dynamic link missing.")
        archive = root / output.name
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for item in sorted(app.rglob("*")):
                if item.suffix.lower() in (".appex", ".framework"):
                    require(item in [target[0] for target in targets], "Unexpected nested bundle.")
                require(not item.is_symlink() and item.name != "_CodeSignature" and
                        item.suffix.lower() not in (".mobileprovision", ".p8", ".p12", ".dylib"),
                        "Unexpected signing data, nested code or link.")
                if item.is_file():
                    z.write(item, "Payload/" + item.relative_to(app.parent).as_posix())
        with zipfile.ZipFile(archive) as z:
            require(z.testzip() is None, "Corrupt archive.")
        os.link(archive, output)
    print("UNSIGNED IPA OK /", output, "/", bid)
    if share:
        print("Henge Text /", bid + ".Share", "/ HengeTextKit shared by both executables")
    else:
        print("HengeSignal.framework / Beacon.txt / SHA-256", digest[:12])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit("STOP / " + str(exc))
