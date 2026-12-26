#!/usr/bin/env python3
"""Build only a small unsigned iPhoneOS IPA for testing Henge's file installer.

Run in the Henge Mac guest with python3 -I henge-file-test-241.py.
This builds a new standalone app from the Swift source below using the existing
Xcode installation. No provisioning, key access, signing or installation here.
Default output is ~/HengeFileTest241.ipa. Pass --v2 for build 2 at
~/HengeFileTest241-v2.ipa. Existing files are never overwritten.
"""
import hashlib
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import zipfile

HOME = Path.home()
APP_ID = "com.seesharp24.HengeFileTest241"
IPA = HOME / "HengeFileTest241.ipa"
IPA_V2 = HOME / "HengeFileTest241-v2.ipa"
SIZE = 2 * 1024 * 1024 + 37
ASSET = "Transfer sample.bin"

SWIFT = r'''
import Foundation
import SwiftUI
import CryptoKit

@main
struct HengeFileTest: App {
    var body: some Scene {
        WindowGroup { TransferView() }
    }
}

private struct FileCheck {
    let ok: Bool
    let code: String
    let size: Int

    static func read() -> FileCheck {
        guard let file = Bundle.main.url(forResource: "Transfer sample", withExtension: "bin"),
              let data = try? Data(contentsOf: file) else {
            return FileCheck(ok: false, code: "File missing", size: 0)
        }
        let hex = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return FileCheck(ok: data.count == __SIZE__ && hex == "__HASH__",
                         code: String(hex.prefix(12)), size: data.count)
    }
}

private struct TransferView: View {
    private static let result = FileCheck.read()
    @AppStorage("test.count") private var count = 0

    var body: some View {
        let result = Self.result
        let accent = result.ok ? Color(red: 0.36, green: __GREEN__, blue: __BLUE__) : Color.orange
        ZStack {
            Color(red: 0.035, green: 0.09, blue: 0.14).ignoresSafeArea()
            ViewThatFits(in: .vertical) {
                content(result, accent: accent)
                ScrollView { content(result, accent: accent) }
            }
        }
        .preferredColorScheme(.dark)
    }

    private func content(_ result: FileCheck, accent: Color) -> some View {
        VStack(spacing: 22) {
            Text("HENGE  /  FILE TEST__MARKER__").font(.caption.bold()).tracking(2).foregroundStyle(accent)
            Image(systemName: result.ok ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 78)).foregroundStyle(accent)
            Text(result.ok ? "File verified" : "File check failed")
                .font(.largeTitle.bold()).multilineTextAlignment(.center)
            VStack(spacing: 8) {
                Text("\(result.size) bytes").font(.headline.monospacedDigit())
                Text("File SHA-256   \(result.code)").font(.callout.monospaced())
            }
            Divider().overlay(Color.white.opacity(0.2))
            Button {
                count += 1
            } label: {
                Text("Taps   \(count)").font(.headline.monospacedDigit())
                    .frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent).tint(accent).foregroundStyle(.black)
            Text("Tap, close this app, then reopen it. Your count should stay the same.")
                .font(.subheadline).multilineTextAlignment(.center).foregroundStyle(.secondary)
        }
        .foregroundStyle(.white)
        .padding(26)
        .frame(maxWidth: 420)
    }
}
'''

# Same minimal Xcode project as the earlier unsigned device test.
PROJECT = r'''// !$*UTF8*$!
{
 archiveVersion = 1;
 classes = {};
 objectVersion = 56;
 objects = {
  A00000000000000000000001 = {
   isa = PBXProject; compatibilityVersion = "Xcode 14.0";
   buildConfigurationList = A00000000000000000000002;
   developmentRegion = en; hasScannedForEncodings = 0; knownRegions = (en, Base);
   mainGroup = A00000000000000000000004; productRefGroup = A00000000000000000000005;
   projectDirPath = ""; projectRoot = ""; targets = (A00000000000000000000006,);
  };
  A00000000000000000000002 = {
   isa = XCConfigurationList; buildConfigurations = (A00000000000000000000003,);
   defaultConfigurationIsVisible = 0; defaultConfigurationName = Release;
  };
  A00000000000000000000003 = {
   isa = XCBuildConfiguration; name = Release;
   buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; CLANG_ENABLE_MODULES = YES; SWIFT_VERSION = 5.0; };
  };
  A00000000000000000000004 = {
   isa = PBXGroup; sourceTree = "<group>";
   children = (A00000000000000000000007, A00000000000000000000005,);
  };
  A00000000000000000000005 = { isa = PBXGroup; children = (A00000000000000000000009,); name = Products; sourceTree = "<group>"; };
  A00000000000000000000006 = {
   isa = PBXNativeTarget; name = FileTest; productName = FileTest;
   buildConfigurationList = A0000000000000000000000A;
   buildPhases = (A0000000000000000000000B, A0000000000000000000000F,);
   buildRules = (); dependencies = (); productReference = A00000000000000000000009;
   productType = "com.apple.product-type.application";
  };
  A00000000000000000000007 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = FileTest.swift; sourceTree = "<group>"; };
  A00000000000000000000009 = { isa = PBXFileReference; explicitFileType = wrapper.application; path = FileTest.app; sourceTree = BUILT_PRODUCTS_DIR; };
  A0000000000000000000000A = {
   isa = XCConfigurationList; buildConfigurations = (A0000000000000000000000C,);
   defaultConfigurationIsVisible = 0; defaultConfigurationName = Release;
  };
  A0000000000000000000000B = {
   isa = PBXSourcesBuildPhase; buildActionMask = 2147483647;
   files = (A0000000000000000000000D,); runOnlyForDeploymentPostprocessing = 0;
  };
  A0000000000000000000000C = {
   isa = XCBuildConfiguration; name = Release;
   buildSettings = {
    GENERATE_INFOPLIST_FILE = YES; INFOPLIST_KEY_UIApplicationSceneManifest_Generation = YES;
    INFOPLIST_KEY_UILaunchScreen_Generation = YES; TARGETED_DEVICE_FAMILY = "1,2";
    PRODUCT_NAME = FileTest; INFOPLIST_KEY_CFBundleDisplayName = "Henge File Test"; PRODUCT_BUNDLE_IDENTIFIER = com.seesharp24.HengeFileTest241;
    CURRENT_PROJECT_VERSION = __BUILD__; MARKETING_VERSION = __VERSION__; SUPPORTED_PLATFORMS = iphoneos;
   };
  };
  A0000000000000000000000D = { isa = PBXBuildFile; fileRef = A00000000000000000000007; };
  A0000000000000000000000F = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
 };
 rootObject = A00000000000000000000001;
}
'''


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def developer_dir():
    for root in (Path("/Applications"), HOME / "Applications"):
        for app in [root / "Xcode.app"] + sorted(root.glob("Xcode*.app"), reverse=True):
            dev = app / "Contents/Developer"
            if (dev / "Platforms/iPhoneOS.platform").is_dir():
                return dev
    raise ValueError("Full Xcode with the iPhoneOS SDK is required.")


def build(root, fingerprint, v2):
    project = root / "FileTest.xcodeproj"
    project.mkdir()
    settings = PROJECT.replace("__BUILD__", "2" if v2 else "1").replace("__VERSION__", "1.1" if v2 else "1.0")
    (project / "project.pbxproj").write_text(settings, encoding="utf-8")
    source = (SWIFT.replace("__MARKER__", "  /  V2 • BUILD 2" if v2 else "")
              .replace("__GREEN__", "0.67" if v2 else "0.90").replace("__BLUE__", "1.0" if v2 else "0.76"))
    (root / "FileTest.swift").write_text(
        source.replace("__SIZE__", str(SIZE)).replace("__HASH__", fingerprint), encoding="utf-8")
    env = dict(os.environ)
    for name in ("SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "IPHONEOS_DEPLOYMENT_TARGET",
                 "XCODE_XCCONFIG_FILE", "CODE_SIGN_IDENTITY", "EXPANDED_CODE_SIGN_IDENTITY"):
        env.pop(name, None)
    env["DEVELOPER_DIR"] = str(developer_dir())
    args = ["/usr/bin/xcodebuild", "-quiet", "-project", project.name, "-target", "FileTest",
            "-configuration", "Release", "-sdk", "iphoneos", "-jobs", "1",
            "ARCHS=arm64", "ONLY_ACTIVE_ARCH=NO", "CODE_SIGNING_ALLOWED=NO",
            "CODE_SIGNING_REQUIRED=NO", "CODE_SIGN_IDENTITY=", "DEVELOPMENT_TEAM=",
            "ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES=NO", "SWIFT_COMPILATION_MODE=wholemodule",
            "CONFIGURATION_BUILD_DIR=" + str(root / "out"), "build"]
    subprocess.run(args, cwd=root, env=env, check=True)
    app = root / "out/FileTest.app"
    exe = app / "FileTest"
    require(exe.is_file() and exe.stat().st_size, "Missing device executable.")
    subprocess.run(["/usr/bin/xcrun", "lipo", exe, "-verify_arch", "arm64"],
                   cwd=root, env=env, check=True)
    versions = subprocess.check_output(["/usr/bin/xcrun", "vtool", "-show-build", exe],
                                       cwd=root, env=env, text=True)
    require(re.search(r"(?m)^\s*platform\s+IOS\s*$", versions), "Expected a physical iOS device build.")
    return app


def package(app, payload, fingerprint, temp, v2):
    info = plistlib.loads((app / "Info.plist").read_bytes())
    require(info.get("CFBundleIdentifier") == APP_ID and info.get("CFBundleExecutable") == "FileTest"
            and info.get("CFBundlePackageType") == "APPL", "Unexpected application metadata.")
    require(info.get("CFBundleVersion") == ("2" if v2 else "1") and
            info.get("CFBundleShortVersionString") == ("1.1" if v2 else "1.0"), "Unexpected File Test version.")
    require(not (app / "_CodeSignature").exists() and not (app / "embedded.mobileprovision").exists(),
            "Expected an unsigned app without a profile.")
    with (app / ASSET).open("xb") as f:
        f.write(payload)
    prefix = "Payload/FileTest.app/"
    with zipfile.ZipFile(temp, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=3) as z:
        for entry in sorted(app.rglob("*")):
            require(not entry.is_symlink() and entry.suffix.lower() not in
                    (".app", ".appex", ".dylib", ".framework", ".xpc", ".mobileprovision", ".p8", ".p12"),
                    "Unexpected nested code, signing file or symbolic link.")
            if entry.is_file():
                z.write(entry, prefix + entry.relative_to(app).as_posix())
    with zipfile.ZipFile(temp) as z:
        require(z.testzip() is None and hashlib.sha256(z.read(prefix + ASSET)).hexdigest() == fingerprint,
                "Archive content verification failed.")
    require(2 * 1024 * 1024 < temp.stat().st_size < 64 * 1024 * 1024, "Unexpected archive size.")


def main():
    if sys.argv[1:] in (["--help"], ["-h"]):
        print(__doc__)
        return
    require(sys.argv[1:] in ([], ["--v2"]), "Run without arguments or with --v2.")
    v2 = bool(sys.argv[1:])
    output = IPA_V2 if v2 else IPA
    require(sys.platform == "darwin", "Run in your Henge macOS guest.")
    require(not output.exists() and not output.is_symlink(),
            f"Output already exists. Preserving {output}.")
    payload = os.urandom(SIZE)
    fingerprint = hashlib.sha256(payload).hexdigest()
    with tempfile.TemporaryDirectory(dir=HOME, prefix="henge-file-build-") as folder:
        root = Path(folder)
        print("BUILD / standalone SwiftUI app for arm64 iPhoneOS", flush=True)
        app = build(root, fingerprint, v2)
        temp = root / output.name
        package(app, payload, fingerprint, temp, v2)
        os.link(temp, output)  # atomic publication, same volume, refuses an existing file
    print("UNSIGNED IPA OK /", output, "/", output.stat().st_size, "bytes")
    print("BUNDLE /", APP_ID)
    print("FILE SHA-256 /", fingerprint[:12], "/ compare with the launched app")
    print("This is the inner file's digest. Henge will separately show the signed IPA's digest.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit("STOP / Xcode device build or validation failed (exit %s)." % exc.returncode)
    except (ValueError, OSError, zipfile.BadZipFile, plistlib.InvalidFileException) as exc:
        sys.exit("STOP / " + str(exc))
    except KeyboardInterrupt:
        sys.exit("Interrupted.")
