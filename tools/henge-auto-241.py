#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Henge 241 automatic development provisioning for the Henge guest.

  python3 -I henge-auto-241.py --inventory MyApp.ipa  # local, no account access
  python3 -I henge-auto-241.py --inventory --clean-plan plan.json App.ipa
  python3 -I henge-auto-241.py --offline --clean-plan plan.json --sign-only App.ipa
  python3 -I henge-auto-241.py --inspect-file-test  # Pilot 3 read-only lookup
  python3 -I henge-auto-241.py --update --offline ~/HengeFileTest241-v2.ipa
  python3 -I henge-auto-241.py --inspect-app com.seesharp24.HengeShareTest241
  python3 -I henge-auto-241.py --update --offline --from-build 1 ~/HengeShareTest241-v2.ipa
  python3 -I henge-auto-241.py --connect    # verify Apple access, save local settings
  python3 -I henge-auto-241.py --check      # read-only plan for a new test app
  python3 -I henge-auto-241.py --sample     # compile, provision, sign and ask Henge to install
  python3 -I henge-auto-241.py MyApp.ipa    # unsigned iOS app, optionally with dynamic frameworks
  python3 -I henge-auto-241.py --check MyApp.ipa

Setup uses HengeProbe.mobileprovision to identify the development team, Keychain
identity and registered iPad. Keep AuthKey_*.p8 in a private guest location,
outside Shared. The script remembers its path, never copies the key and only
sends signed API tokens to api.appstoreconnect.apple.com over HTTPS.
--connect uses GET only and restricts the selected key file to its owner.
The full install command first checks local profiles, then Apple. It prompts
before creating an explicit bundle ID or iOS development profile. No certificate,
device registration, existing identifier or profile is modified or deleted.
The iPad confirmation is separate. Cancelling it leaves any new Apple records.
Flat dynamic frameworks need thin arm64 iOS device binaries, standard @rpath
links and no custom entitlements. New installs accept Share extensions with
a principal class, text or web URL activation and separate explicit profiles.
Pilot 4 extension updates remain limited to the original Share Test fixture.
By default loose @rpath dylibs support inventory and local signing tests only.
--clean-plan opts into a separate new install of a reviewed ad hoc IPA with a
JIT helper and explicitly listed runtime libraries. Device support is experimental.
It requires cached explicit profiles and preserves the increased memory request.
It cannot update, provision, or reuse the original app ID.
Libraries have no profile. --inventory works without setup.
Default installs use Pilot 2's new-app transport. Pilot 3 upgrades require both
--update and --offline, and only accept File Test build 1 to 2. 64 MiB max.
Pilot 4 supports other development apps with --update --offline --from-build.
Specify the exact installed CFBundleVersion. Only increasing numeric builds
are accepted. Both Check and Update need confirmation in Henge. Back up first.
"""
import argparse, base64, binascii, datetime, fcntl, getpass, hashlib, http.client
import json, os, plistlib, re, secrets, shutil, ssl, stat, subprocess as sp, sys
import struct, tempfile, time, unicodedata, urllib.parse, zipfile
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import NamedTuple

HOME = Path.home()
STATE = HOME / ".henge-provision-241"
SETTINGS = STATE / "settings.json"
SHARED = HOME / "Henge"
PROBE = "com.seesharp24.HengeProbe241"
SHARE_APP = "com.seesharp24.HengeShareTest241"
SHARE_ID = SHARE_APP + ".Share"
SHARE_PATH = "PlugIns/HengeShare.appex"
SHARE_RUNPATH = "@executable_path/../../Frameworks"
SHARE_LIBRARY = "@rpath/HengeTextKit.framework/HengeTextKit"
FILE_TEST = "com.seesharp24.HengeFileTest241"
SAMPLE = "com.seesharp24.HengeAuto241"
HOST = "api.appstoreconnect.apple.com"
DEV = "IOS_APP_DEVELOPMENT"
SECURITY = "/usr/bin/security"
OPENSSL = "/usr/bin/openssl"
UTC = datetime.timezone.utc
MAX_PROFILE = 4 * 1024 * 1024


MAX_IPA = 64 * 1024 * 1024
BLOCK = 128 * 1024
REQUEST = "HengeInstall.request"
def need(ok,msg):
    if not ok: raise ValueError(msg)

def run(args,what,env=None):
    p=sp.run([str(x) for x in args],stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    if p.returncode:
        # Never relay Keychain, certificate, signing or provisioning output.
        if what=="Demo compile":
            print(p.stderr.decode(errors="replace")[-1000:],file=sys.stderr)
        raise ValueError(what+" failed (exit "+str(p.returncode)+").")
    return p.stdout

def identities():
    out=run(["/usr/bin/security","find-identity","-v","-p","codesigning"],"Reading signing identities").decode(errors="replace")
    return set(m.upper() for m in re.findall(r'\d+\)\s+([0-9a-fA-F]{40})\s+"(?:Apple Development|iPhone Developer):',out))


def xcode_env():
    env=dict(os.environ)
    for key in ("SDKROOT","MACOSX_DEPLOYMENT_TARGET","IPHONEOS_DEPLOYMENT_TARGET"):
        env.pop(key,None)
    for root in [Path("/Applications"),Path.home()/"Applications"]:
        for app in [root/"Xcode.app"]+sorted(root.glob("Xcode*.app"),reverse=True):
            dev=app/"Contents/Developer"
            if (dev/"Platforms/iPhoneOS.platform").is_dir():
                env["DEVELOPER_DIR"]=str(dev)
                return env
    return env

DEMO=r'''
#import <UIKit/UIKit.h>
@interface Scene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation Scene
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = [UIColor colorWithRed:0.035 green:0.092 blue:0.14 alpha:1];
    UIImageView *check = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"checkmark.seal.fill"
        withConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:72 weight:UIImageSymbolWeightMedium]]];
    check.contentMode = UIViewContentModeCenter;
    check.tintColor = [UIColor colorWithRed:0.46 green:0.74 blue:1.0 alpha:1];
    UILabel *title = [UILabel new];
    title.font = [UIFont systemFontOfSize:30 weight:UIFontWeightBold];
    title.textColor = UIColor.whiteColor;
    title.text = @"Henge Auto";
    UILabel *detail = [UILabel new];
    detail.text = @"Automatic provisioning worked on this iPad.";
    detail.font = [UIFont systemFontOfSize:16];
    detail.textColor = [UIColor colorWithWhite:0.88 alpha:1];
    detail.numberOfLines = 0;
    detail.textAlignment = NSTextAlignmentCenter;
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[check,title,detail]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [vc.view addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerXAnchor constraintEqualToAnchor:vc.view.centerXAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:vc.view.centerYAnchor],
        [stack.widthAnchor constraintLessThanOrEqualToAnchor:vc.view.widthAnchor constant:-48]
    ]];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
}
@end
@interface App : UIResponder <UIApplicationDelegate>
@end
@implementation App
@end
int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc,argv,nil,NSStringFromClass([App class])); }
}
'''

def make_sample(root):
    app=root/"Payload/HengeAuto.app"
    app.mkdir(parents=True)
    (root/"main.m").write_text(DEMO)
    info={"CFBundleName":"HengeAuto","CFBundleDisplayName":"Henge Auto","CFBundleIdentifier":SAMPLE,
          "CFBundleShortVersionString":"1.0","CFBundleVersion":"1","CFBundleExecutable":"HengeAuto",
          "CFBundlePackageType":"APPL","CFBundleInfoDictionaryVersion":"6.0",
          "CFBundleSupportedPlatforms":["iPhoneOS"],"UIDeviceFamily":[1,2],
          "LSRequiresIPhoneOS":True,"MinimumOSVersion":"17.0","UILaunchScreen":{},
          "UIApplicationSceneManifest":{"UIApplicationSupportsMultipleScenes":False,
            "UISceneConfigurations":{"UIWindowSceneSessionRoleApplication":[
                {"UISceneConfigurationName":"Default","UISceneDelegateClassName":"Scene"}]}}}
    (app/"Info.plist").write_bytes(plistlib.dumps(info))
    env=xcode_env()
    sdk=run(["/usr/bin/xcrun","--sdk","iphoneos","--show-sdk-path"],"iPhoneOS SDK",env).decode().strip()
    run(["/usr/bin/xcrun","--sdk","iphoneos","clang","-target","arm64-apple-ios17.0","-isysroot",sdk,
         "-fobjc-arc","-Oz","-framework","Foundation","-framework","UIKit",root/"main.m","-o",app/"HengeAuto"],
         "Demo compile",env)
    return app

def validate_input(path):
    need(path.is_file() and path.suffix.lower()==".ipa" and 0<path.stat().st_size<=MAX_IPA,"Expected an IPA up to 64 MiB.")
    with zipfile.ZipFile(path) as z:
        items=z.infolist()
        need(0<len(items)<=4096 and sum(i.file_size for i in items)<=256*1024*1024,"Archive exceeds the pilot limits.")
        seen=set()
        for i in items:
            fn=i.filename.removesuffix("/")
            need(i.filename == i.orig_filename and fn.isprintable(), "Invalid ZIP path.")
            key = unicodedata.normalize("NFC", fn).casefold()
            need(stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFDIR if i.is_dir() else stat.S_IFREG),
                 "Expected regular ZIP members without links.")
            need("\\" not in fn and all(s not in ("",".","..") for s in fn.split("/")) and
                 key not in seen and not (i.flag_bits&1),
                 "Unsafe, encrypted or duplicate ZIP member.")
            seen.add(key)
        infos=[i for i in items if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist",i.filename)]
        need(len(infos)==1 and infos[0].file_size<=524288,"Expected one iOS application.")
        folder=infos[0].filename.rsplit("/",1)[0]
        need(all(not i.filename.startswith('Payload/') or i.filename=='Payload/' or i.filename.startswith(folder+'/') for i in items),
             "Multiple top-level payloads are unsupported.")
        meta=plistlib.loads(z.read(infos[0]))
        need(isinstance(meta,dict), "Invalid Info.plist.")
        appid=meta.get("CFBundleIdentifier","")
        need(isinstance(appid,str) and re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",appid) and len(appid)<=180 and
             meta.get("CFBundlePackageType")=="APPL","Invalid iOS app metadata.")
        return appid,folder,meta.get("CFBundleExecutable",""),folder+"/embedded.mobileprovision" in z.namelist()

# Flat iOS frameworks only. All archive reads are bounded by validate_input.
MACH_MAGICS = {bytes.fromhex(m) for m in
               ("feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca")}


def device_binary(path, expected_name, extension=False, *, loader_frameworks=False):
    """Read the thin arm64 Mach-O header and load commands without loading code."""
    with path.open("rb") as f:
        header = f.read(32)
        need(len(header) == 32, "Truncated Mach-O header.")
        magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", header)
        need((magic, cpu, subtype & 0xffffff) == (0xfeedfacf, 0x0100000c, 0),
             "Expected a thin arm64 device binary, not a static archive or universal binary.")
        need(kind == (6 if expected_name else 2), "Expected a dynamic framework or app executable.")
        need(0 < count <= 4096 and count * 8 <= size <= 1024 * 1024, "Invalid load command count or size.")
        commands = f.read(size)
        need(len(commands) == size, "Truncated load commands.")
    offset = 0
    versions, names, loads, rpaths = [], [], [], []
    for _ in range(count):
        need(offset + 8 <= size, "Missing load command.")
        cmd, length = struct.unpack_from("<II", commands, offset)
        need(length >= 8 and length % 8 == 0 and offset + length <= size, "Malformed load command.")
        block = commands[offset:offset+length]
        offset += length
        if cmd == 0x32:  # LC_BUILD_VERSION
            need(length >= 24, "Missing device platform.")
            platform, minimum = struct.unpack_from("<II", block, 8)
            need(platform == 2 and minimum > 0, "Only physical iOS builds are supported.")
            versions.append(minimum)
        elif cmd in (0xc, 0xd, 0x80000018, 0x8000001f, 0x20, 0x80000023, 0x8000001c):
            # LOAD, ID, WEAK, REEXPORT, LAZY, UPWARD, RPATH.
            rpath = cmd == 0x8000001c
            base = 12 if rpath else 24
            need(length >= base, "Truncated library command.")
            start, = struct.unpack_from("<I", block, 8)
            need(base <= start < length and b"\0" in block[start:], "Invalid library name.")
            raw = block[start:].split(b"\0", 1)[0]
            need(raw and all(32 <= c <= 126 for c in raw), "Invalid library path.")
            value = raw.decode("ascii")
            if extension and rpath and value == SHARE_RUNPATH:
                rpaths.append(value)
                continue
            need(".." not in value.split("/"), "Parent traversal in library path.")
            if rpath:
                need(value in ("/usr/lib/swift", "@executable_path/Frameworks")
                     or (loader_frameworks and value == "@loader_path/Frameworks"), "Unsupported runpath.")
                rpaths.append(value)
            elif cmd == 0xd:
                names.append(value)
            elif not value.startswith(("/System/Library/Frameworks/", "/usr/lib/")):
                need(value.startswith("@rpath/"), "Unsupported embedded library path.")
                loads.append(value)
    need(offset == size and len(versions) == 1, "Expected one unambiguous device platform.")
    need(names == ([expected_name] if expected_name else []),
         "Library install name does not match its embedded path.")
    return versions[0], loads, rpaths


def executable_claims(binary, *, allow_unsigned=False):
    result = sp.run(["/usr/bin/codesign", "-d", "--entitlements", ":-", str(binary)],
                    capture_output=True, env={**os.environ, "LC_ALL": "C"})
    need(result.returncode == 0 or (allow_unsigned and b"not signed at all" in result.stderr),
         "Unable to inspect executable entitlements.")
    return plistlib.loads(result.stdout) if result.stdout else {}


def check_claims(binary, expected):
    claims = executable_claims(binary, allow_unsigned=not expected)
    need(claims == expected, "Unexpected executable entitlements. Capabilities must be preserved explicitly.")


class Extension(NamedTuple):
    path: str
    bid: str
    executable: str


class Layout(NamedTuple):
    # Paths are relative to the containing .app. Libraries are ordered by
    # dependencies during inventory. No profile or entitlements for libraries.
    libraries: tuple = ()
    extensions: tuple = ()
    plan: "CleanPlan | None" = None

    @property
    def dylibs(self):
        return tuple(p for p in self.libraries if p.endswith(".dylib"))

    @property
    def frameworks(self):
        return tuple(p for p in self.libraries if p.endswith(".framework"))

    def binaries(self, exe):
        return ({exe, *self.dylibs} | {p + "/" + Path(p).stem for p in self.frameworks}
                | {ext.path + "/" + ext.executable for ext in self.extensions})


INCREASED_MEMORY = "com.apple.developer.kernel.increased-memory-limit"
DEBUGGABLE = "get-task-allow"
APP_ID = "application-identifier"
TEAM_ID = "com.apple.developer.team-identifier"


class CleanPlan(NamedTuple):
    """An explicitly reviewed ad hoc archive for a separate development install."""
    source_sha256: str
    source_id: str
    new_id: str
    helper_path: str
    helper_class: str
    display_name: str
    url_scheme: str
    runtime_libraries: tuple

    @property
    def child_id(self):
        return self.new_id + ".jithelper"

    @classmethod
    def read(cls, path, ipa, bid, layout):
        path = path.expanduser()
        need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 65536,
             "Expected a local clean-install JSON plan.")
        data = json.loads(path.read_bytes())
        need(isinstance(data, dict) and set(data) == set(cls._fields) and
             all(isinstance(data[k], str) for k in cls._fields if k != "runtime_libraries")
             and isinstance(data["runtime_libraries"], list), "Invalid clean-install plan fields.")
        data["runtime_libraries"] = tuple(data["runtime_libraries"])
        plan = cls(**data)
        need(plan.source_sha256 == digest_file(ipa) and plan.source_id == bid,
             "Clean-install plan does not match this IPA and bundle ID.")
        check_target(plan.new_id)
        check_target(plan.child_id)
        need(plan.new_id.lower() not in {bid.lower(), FILE_TEST.lower(), SHARE_APP.lower(), SHARE_ID.lower(),
                                         SAMPLE.lower(), (bid + ".jithelper").lower()}
             and not plan.new_id.lower().startswith(bid.lower() + "."),
             "Use a distinct new bundle ID outside the original app namespace.")
        need(len(layout.extensions) == 1 and layout.extensions[0].path == plan.helper_path
             and layout.extensions[0].bid == bid + ".jithelper"
             and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", plan.helper_class, re.ASCII),
             "Expected one reviewed JIT helper with the original parent ID.")
        need(plan.runtime_libraries == layout.dylibs,
             "Runtime libraries differ from the reviewed list of sorted paths.")
        need(plan.display_name.isprintable() and 1 <= len(plan.display_name.strip()) <= 64 and
             re.fullmatch(r"[a-z][a-z0-9.+-]{1,63}", plan.url_scheme),
             "Invalid clean-install name or URL scheme.")
        return plan


def validate_extension(meta, parent, plan):
    if not plan:
        return validate_share(meta, parent)
    bid = parent["CFBundleIdentifier"]
    need(bid in (plan.source_id, plan.new_id) and meta.get("CFBundleIdentifier") == bid + ".jithelper"
         and meta.get("CFBundlePackageType") == "XPC!", "Incorrect JIT helper identity.")
    for key in ("CFBundleVersion", "CFBundleShortVersionString"):
        value = parent.get(key)
        need(isinstance(value, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", value)
             and meta.get(key) == value, "JIT helper version differs from parent.")
    need(meta.get("NSExtension") == {"NSExtensionPointIdentifier": "com.apple.ar.viewer",
                                     "NSExtensionPrincipalClass": plan.helper_class},
         "Unexpected JIT helper entry point.")


def check_ad_hoc(obj):
    result = sp.run(["/usr/bin/codesign", "-dv", obj], capture_output=True, env={**os.environ, "LC_ALL": "C"})
    need(result.returncode == 0 and b"Signature=adhoc" in result.stderr.splitlines(),
         "Clean install expects existing ad hoc signatures.")
    run(["/usr/bin/codesign", "--verify", "--strict", obj], "Verify input " + obj.name)


def check_signed_identifier(bundle, expected):
    details = sp.run(["/usr/bin/codesign", "-dv", bundle], capture_output=True,
                     env={**os.environ, "LC_ALL": "C"})
    need(details.returncode == 0 and b"Identifier=" + expected.encode("ascii") in details.stderr.splitlines(),
         "Signature identifier differs from the clean-install target.")


def check_input_identity(bundle, bid, *, parent):
    # Only identity fields may be replaced. Never silently drop a capability.
    raw = run(["/usr/bin/codesign", "-d", "--entitlements", ":-", bundle], "Inspect input claims")
    ent = plistlib.loads(raw) if raw else {}
    expected = {APP_ID, DEBUGGABLE} | ({TEAM_ID, INCREASED_MEMORY} if parent else set())
    need(isinstance(ent, dict) and set(ent) == expected and ent.get(DEBUGGABLE) is True
         and (not parent or ent.get(INCREASED_MEMORY) is True), "Unsupported input entitlement set.")
    appid = ent[APP_ID]
    need(isinstance(appid, str) and appid.partition(".")[0] and appid.partition(".")[2] == bid,
         "Input application identifier and bundle ID differ.")


def prepare_clean_copy(app, layout):
    """Edit only structured metadata in the private temporary app, never executable bytes."""
    plan = layout.plan
    ext, = layout.extensions
    child = app / ext.path
    parent = plistlib.loads((app / "Info.plist").read_bytes())
    helper = plistlib.loads((child / "Info.plist").read_bytes())
    need(parent["CFBundleIdentifier"] == plan.source_id and helper["CFBundleIdentifier"] == ext.bid,
         "Clean-install source IDs changed.")
    tasks = parent.get("BGTaskSchedulerPermittedIdentifiers", [])
    need(isinstance(tasks, list) and all(isinstance(t, str) and t.startswith(plan.source_id + ".") for t in tasks),
         "Background tasks must belong to the source application.")
    if tasks:
        parent["BGTaskSchedulerPermittedIdentifiers"] = [plan.new_id + t[len(plan.source_id):] for t in tasks]
    urls = parent.get("CFBundleURLTypes")
    need(isinstance(urls, list) and len(urls) == 1 and isinstance(urls[0], dict)
         and urls[0].get("CFBundleURLName") == plan.source_id and
         isinstance(urls[0].get("CFBundleURLSchemes"), list) and len(urls[0]["CFBundleURLSchemes"]) == 1
         and plan.url_scheme.casefold() != urls[0]["CFBundleURLSchemes"][0].casefold(),
         "Expected a distinct URL scheme for the separate install.")
    urls[0].update(CFBundleURLName=plan.new_id, CFBundleURLSchemes=[plan.url_scheme])
    parent.update(CFBundleIdentifier=plan.new_id, CFBundleDisplayName=plan.display_name)
    helper["CFBundleIdentifier"] = plan.child_id
    validate_extension(helper, parent, plan)
    for obj, info in [(app, parent), (child, helper)]:
        (obj / "Info.plist").write_bytes(plistlib.dumps(info, sort_keys=False))
    print("CLEAN INSTALL /", plan.new_id, "/", plan.display_name, "/ build", parent["CFBundleVersion"])
    print("HELPER /", plan.child_id, "/ required / increased memory required on parent")
    print("RUNTIME /", len(layout.dylibs), "reviewed loose libraries / device acceptance untested")
    return layout._replace(extensions=(ext._replace(bid=plan.child_id),))


def executable_name(name):
    return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_ .+-]+", name) and name not in (".", "..")


def code_layout(z, folder):
    libraries, children = set(), set()
    members = set(z.namelist())
    for item in z.infolist():
        if not item.filename.startswith(folder + "/"):
            continue
        inner = item.filename[len(folder)+1:].rstrip("/")
        parts = inner.split("/")
        base = "/".join(parts[:2])
        if len(parts) >= 2:
            if parts[0].lower() == "plugins":
                need(re.fullmatch(r"PlugIns/[A-Za-z0-9_ .+-]+\.appex", base),
                     "Extensions must be direct children of PlugIns.")
                children.add(base)
            elif parts[0].lower() == "frameworks":
                need(re.fullmatch(r"Frameworks/[A-Za-z0-9_+-]+\.(?:framework|dylib)", base),
                     "Expected flat dynamic frameworks or libraries in Frameworks.")
                if base.endswith(".dylib"):
                    need(len(parts) == 2 and not item.is_dir(), "A loose dynamic library must be a file.")
                libraries.add(base)
        for i, part in enumerate(parts):
            if part.lower().endswith((".appex", ".framework", ".xpc", ".dylib")):
                need(i == 1 and (base in libraries or base in children), "Unsupported nested code layout.")
    extensions = []
    for child in sorted(children):
        path = folder + "/" + child + "/Info.plist"
        need(path in members and z.getinfo(path).file_size <= 524288,
             "Extensions need a bounded Info.plist.")
        try:
            info = plistlib.loads(z.read(path))
        except (ValueError, plistlib.InvalidFileException):
            raise ValueError("Extensions require a valid Info.plist.") from None
        need(isinstance(info, dict) and executable_name(info.get("CFBundleExecutable"))
             and isinstance(info.get("CFBundleIdentifier"), str), "Invalid extension metadata.")
        extensions.append(Extension(child, info["CFBundleIdentifier"], info["CFBundleExecutable"]))
    return Layout(tuple(sorted(libraries)), tuple(extensions))


def validate_share(meta, parent):
    parent_id, bid = parent["CFBundleIdentifier"], meta["CFBundleIdentifier"]
    need(bid.startswith(parent_id + "."), "Share extension ID must be under the parent app ID.")
    check_target(bid)
    for key in ("CFBundleVersion", "CFBundleShortVersionString"):
        v = parent.get(key)
        need(isinstance(v, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", v)
             and meta.get(key) == v, "Share extension version must match the app.")
    ext = meta.get("NSExtension")
    need(isinstance(ext, dict) and ext.get("NSExtensionPointIdentifier") == "com.apple.share-services",
         "Only Share extensions are supported.")
    principal = ext.get("NSExtensionPrincipalClass")
    need(isinstance(principal, str) and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", principal, re.ASCII)
         and "NSExtensionMainStoryboard" not in ext, "Expected a Share principal class without a storyboard.")
    attrs = ext.get("NSExtensionAttributes")
    rule = attrs.get("NSExtensionActivationRule") if isinstance(attrs, dict) else None
    text = "NSExtensionActivationSupportsText"
    url = "NSExtensionActivationSupportsWebURLWithMaxCount"
    need(isinstance(rule, dict) and rule and set(rule) <= {text, url}
         and (text not in rule or rule[text] is True)
         and (url not in rule or (type(rule[url]) is int and rule[url] > 0)),
         "Expected a declarative text or web URL activation rule.")
    if parent_id == SHARE_APP:
        need(bid == SHARE_ID and principal == "HengeShare.ShareViewController"
             and rule == {text: True, url: 1}, "Unexpected Share Test extension metadata.")


def library_binary(relative):
    return relative if relative.endswith(".dylib") else relative + "/" + Path(relative).stem


def install_name(relative):
    return "@rpath/" + library_binary(relative).removeprefix("Frameworks/")


def signing_order(layout, nodes, *, runtime_libraries=()):
    """Follow static dependencies from executables and any reviewed runtime libraries."""
    names = {install_name(p): p for p in layout.libraries}
    todo = ["main"] + [ext.path for ext in layout.extensions]
    if layout.plan:
        runtime_libraries = layout.plan.runtime_libraries
    todo.extend(install_name(p) for p in runtime_libraries)
    reached = set()
    while todo:
        name = todo.pop()
        need(name in nodes, "Unresolved embedded library dependency.")
        if name not in reached:
            reached.add(name)
            todo.extend(nodes[name])
    need(len(reached) == len(nodes), "Unreferenced embedded framework or library.")
    try:
        ordered = tuple(names[n] for n in TopologicalSorter(nodes).static_order() if n in names)
        return layout._replace(libraries=ordered)
    except CycleError:
        raise ValueError("Cyclic embedded library dependencies.") from None


def extract_framework_app(z, root, folder, exe, layout, fixture):
    """Inventory, extract and validate device code before provisioning."""
    app = root / folder
    children = [*layout.frameworks, *(ext.path for ext in layout.extensions)]
    executables = layout.binaries(exe)
    signatures = {"_CodeSignature"} | {child + "/_CodeSignature" for child in children}
    need(executable_name(exe), "Invalid main executable.")
    if fixture:
        need(exe == "ShareTest" and layout.libraries == ("Frameworks/HengeTextKit.framework",)
             and layout.extensions == (Extension(SHARE_PATH, SHARE_ID, "HengeShare"),),
             "Expected the original Share Test app, extension and framework.")
    prefixes, files = {}, set()
    for item in z.infolist():
        if not item.filename.startswith(folder + "/"):
            continue
        inner = item.filename[len(folder)+1:].rstrip("/")
        if not inner:
            continue
        parts = inner.split("/")
        need(len(parts) <= 64 and len(inner.encode()) <= 1024, "Excessive bundle path depth or length.")
        for count in range(1, len(parts)+1):
            part = "/".join(parts[:count])
            key = unicodedata.normalize("NFC", part).casefold()
            need(prefixes.setdefault(key, part) == part, "Ambiguous normalized bundle paths.")
            if parts[count-1].lower().endswith((".app", ".framework", ".dylib", ".appex", ".xpc",
                                               ".mobileprovision", ".p8", ".p12", ".a")):
                need(part in children or part in layout.dylibs, "Unsupported nested code, signing data or framework layout.")
        if item.is_dir():
            continue
        if inner.rpartition("/")[0] in signatures:
            need(parts[-1] == "CodeResources", "Unexpected signature resource.")
            if not layout.plan:
                continue
        else:
            need("_codesignature" not in inner.lower().split("/"), "Unexpected signature directory.")
        need(inner not in children and inner not in ("Frameworks", "PlugIns"), "Expected a bundle directory.")
        files.add(inner)
        dest = app / inner
        dest.parent.mkdir(parents=True, exist_ok=True)
        with z.open(item) as source, dest.open("xb") as out:
            head = source.read(8)
            if inner not in executables:
                need(head[:4] not in MACH_MAGICS and head != b"!<arch>\n" and not head.startswith(b"#!"),
                     "Unexpected executable or archive in resources.")
            out.write(head)
            shutil.copyfileobj(source, out, BLOCK)
        dest.chmod(0o755 if inner in executables else 0o644)

    required = executables | {"Info.plist"} | {child + "/Info.plist" for child in children}
    need(required <= files, "Missing or incorrectly cased bundle executable or Info.plist.")
    if layout.plan:
        for path in [*layout.libraries, *(e.path for e in layout.extensions), ""]:
            check_ad_hoc(app / path)
        run(["/usr/bin/codesign", "--verify", "--deep", "--strict", app], "Verify original nested app")
    nodes, minimums = {}, {}
    ids = set()
    extensions = {ext.path: ext for ext in layout.extensions}
    for relative in ["", *children]:
        base = app / relative
        extension = extensions.get(relative)
        library = relative in layout.frameworks
        name = base.stem if library else extension.executable if extension else exe
        info = base / "Info.plist"
        binary = base / name
        need(info.is_file() and info.stat().st_size <= 524288 and binary.is_file(),
             "Bundle missing its executable or valid Info.plist.")
        meta = plistlib.loads(info.read_bytes())
        need(isinstance(meta, dict) and meta.get("CFBundleExecutable") == name and
             meta.get("CFBundlePackageType") == ("FMWK" if library else "XPC!" if extension else "APPL") and
             meta.get("CFBundleSupportedPlatforms") == ["iPhoneOS"], "Bundle type, executable or platform mismatch.")
        bid = meta.get("CFBundleIdentifier")
        need(isinstance(bid, str) and re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bid)
             and len(bid) <= 180 and bid.lower() not in ids, "Invalid or duplicate bundle identifier.")
        ids.add(bid.lower())
        key = install_name(relative) if library else relative or "main"
        minimum, loads, rpaths = device_binary(binary, key if library else None, bool(extension))
        if not relative:
            parent = meta
        if fixture:
            if library:
                need(bid == "com.seesharp24.HengeTextKit241", "Unexpected shared framework ID.")
            else:
                need(loads == [SHARE_LIBRARY], "Both executables must link the shared framework.")
        version = (minimum >> 16, (minimum >> 8) & 255, minimum & 255)
        declared = meta.get("MinimumOSVersion", "")
        need(isinstance(declared, str) and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}", declared)
             and tuple(map(int, declared.split("."))) in (version, version[:2] if not version[2] else ()),
             "Minimum OS metadata differs from the binary.")
        if not relative:
            app_minimum = minimum
            need(not loads or "@executable_path/Frameworks" in rpaths, "Missing app framework runpath.")
        elif extension:
            validate_extension(meta, parent, layout.plan)
            need(bid == extension.bid, "Extension ID changed after inventory.")
            need(not loads or SHARE_RUNPATH in rpaths, "Extension cannot find the containing app's framework.")
            if not layout.plan:
                need(minimum == app_minimum, "Share extension minimum OS must match the app.")
        elif not layout.plan:
            need(minimum <= app_minimum, "Framework requires a newer iOS version than the app.")
        if layout.plan and not library:
            check_input_identity(base, bid, parent=not relative)
        else:
            check_claims(binary, {})
        minimums[key] = minimum
        nodes[key] = loads
        purpose = "DYLIB / no entitlements" if library else "EXECUTE / application ID and team"
        print("CODE /", base.relative_to(root), "/", bid, "/ arm64 iOS", declared, "/", purpose)
        print("LINK /", key, "/ loads", ", ".join(loads) or "system only", "/ runpaths", ", ".join(rpaths) or "none")
    for relative in layout.dylibs:
        binary = app / relative
        key = install_name(relative)
        minimum, loads, rpaths = device_binary(binary, key)
        need(minimum <= app_minimum, "Library requires a newer iOS version than the app.")
        check_claims(binary, {})
        minimums[key] = minimum
        nodes[key] = loads
        use = "reviewed runtime library" if layout.plan else "local signing test only"
        print("CODE /", binary.relative_to(root), "/ arm64 iOS", minimum >> 16,
              "/ DYLIB / no entitlements /", use)
        print("LINK /", key, "/ loads", ", ".join(loads) or "system only", "/ runpaths", ", ".join(rpaths) or "none")
    layout = signing_order(layout, nodes)
    if layout.plan:
        # A framework used only by a newer extension need not load in the app.
        for node, loads in nodes.items():
            need(all(minimums[dep] <= minimums[node] for dep in loads),
                 "Dependency requires a newer iOS version than its loader.")
        latest = max(minimums.values())
        print(f"FULL LAYOUT / requires iOS {latest >> 16}.{(latest >> 8) & 255}.{latest & 255} or later")
        layout = prepare_clean_copy(app, layout)
    return app, layout


def extract_simple(path,root,folder,exe):
    need(re.fullmatch(r"[A-Za-z0-9_ .+-]+",exe) and exe not in (".",".."),"Invalid executable name.")
    with zipfile.ZipFile(path) as z:
        for item in z.infolist():
            name=item.filename
            if not name.startswith(folder+"/") or item.is_dir(): continue
            inner=name[len(folder)+1:]
            need(not any(x.lower().endswith((".appex",".framework",".dylib",".app",".xpc")) for x in inner.split("/")),
                 "Pilot signing supports standalone apps only. Supply a correctly signed archive with nested code.")
            if inner.startswith("_CodeSignature/") or inner=="embedded.mobileprovision": continue
            dest=root/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            with z.open(item) as inp, dest.open("xb") as out: shutil.copyfileobj(inp,out,BLOCK)
            dest.chmod(0o755 if inner==exe else 0o644)
    app=root/folder
    need((app/exe).is_file(),"Main executable missing.")
    old=sp.run(["/usr/bin/codesign","-d","--entitlements",":-",str(app/exe)],capture_output=True,env={**os.environ,"LC_ALL":"C"})
    need(old.returncode == 0 or b"not signed at all" in old.stderr,
         "Unable to inspect the main executable with codesign.")
    if old.stdout:
        need(not plistlib.loads(old.stdout),"App already declares entitlements. Supply a properly signed IPA to preserve its capabilities.")
    return app

def verify_framework_archive(path, app, layout, profile, ent, root, children):
    """Verify every repacked signature, resource seal, profile and executable mode."""
    bid, folder, exe, embedded = validate_input(path)
    need(embedded and folder == app.relative_to(root).as_posix(), "Signed app layout changed.")
    code = {folder + "/" + name for name in layout.binaries(exe)}
    check = root / "verify"
    with zipfile.ZipFile(path) as z:
        actual = code_layout(z, folder)
        need(actual.extensions == layout.extensions and set(actual.libraries) == set(layout.libraries),
             "Nested targets changed during repacking.")
        for item in z.infolist():
            is_code = item.filename in code
            need((item.external_attr >> 16) & 0o777 == (0o755 if is_code else 0o644),
                 "Unexpected file mode in signed archive.")
            dest = check / item.filename
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(item) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out, BLOCK)
            dest.chmod(0o755 if is_code else 0o644)
    outer = check / folder
    parent = plistlib.loads((outer / "Info.plist").read_bytes())
    if layout.plan:
        need(bid == layout.plan.new_id and parent.get("CFBundleDisplayName") == layout.plan.display_name
             and parent == plistlib.loads((app / "Info.plist").read_bytes()),
             "Clean-install app metadata changed during packaging.")
        check_signed_identifier(outer, bid)
    need((outer / "embedded.mobileprovision").read_bytes() == profile.read_bytes(),
         "Signed profile differs from the selected profile.")
    for relative in layout.libraries:
        library = outer / relative
        need(not (library / "embedded.mobileprovision").exists(), "Unexpected library profile.")
        run(["/usr/bin/codesign", "--verify", "--strict", library], "Verify repacked " + library.name)
        check_claims(outer / library_binary(relative), {})
    for ext in layout.extensions:
        child_profile, child_ent = children[ext.bid]
        child = outer / ext.path
        need((child / "embedded.mobileprovision").read_bytes() == child_profile.read_bytes(),
             "Extension profile changed during packaging.")
        validate_extension(plistlib.loads((child / "Info.plist").read_bytes()), parent, layout.plan)
        if layout.plan:
            check_signed_identifier(child, ext.bid)
        run(["/usr/bin/codesign", "--verify", "--strict", child], "Verify repacked extension")
        check_claims(child / ext.executable, child_ent)
        print("HELPER SIGN OK /" if layout.plan else "SHARE SIGN OK /", ext.bid,
              "/ child profile, claims and signature verified")
    run(["/usr/bin/codesign", "--verify", "--deep", "--strict", outer], "Verify repacked application")
    check_claims(outer / exe, ent)
    print("NESTED SIGN OK /", bid, "/", len(layout.frameworks), "dynamic framework(s) /",
          len(layout.dylibs), "loose library file(s) / repacked IPA verified")


def sign_target(bundle, profile, identity, ent, plist):
    shutil.copyfile(profile, bundle / "embedded.mobileprovision")
    plist.write_bytes(plistlib.dumps(ent))
    run(["/usr/bin/codesign", "--force", "--sign", identity, "--timestamp=none",
         "--generate-entitlement-der", "--entitlements", plist, bundle], "Signing " + bundle.name)


def validate_signing_plan(app, layout, profile, ent, children):
    need(set(children) == {ext.bid for ext in layout.extensions}, "Missing or unexpected extension signing plan.")
    need({p.name for p in (app / "PlugIns").glob("*")} == {Path(ext.path).name for ext in layout.extensions}
         and {p.name for p in (app / "Frameworks").glob("*")} == {Path(p).name for p in layout.libraries},
         "Embedded code differs from the validated inventory.")
    if not children:
        return
    parent = plistlib.loads((app / "Info.plist").read_bytes())
    if layout.plan:
        need(parent.get("CFBundleIdentifier") == layout.plan.new_id
             and set(children) == {layout.plan.child_id}, "Unexpected clean-install signing IDs.")
    team_key = "com.apple.developer.team-identifier"
    app_key = "application-identifier"
    team = ent.get(team_key)
    used = set()
    for bid, (path, claims) in [(parent["CFBundleIdentifier"], (profile, ent)), *children.items()]:
        digest = digest_file(path)
        prefix, _, suffix = claims.get(app_key, "").partition(".")
        required = set()
        if layout.plan:
            required.add(DEBUGGABLE)
            if bid == layout.plan.new_id:
                required.add(INCREASED_MEMORY)
        need(set(claims) == {app_key, team_key} | required and all(claims[k] is True for k in required)
             and team and team == claims[team_key] and prefix and suffix == bid and digest not in used,
             "Mismatched extension signing plan.")
        used.add(digest)
    for ext in layout.extensions:
        meta = plistlib.loads((app / ext.path / "Info.plist").read_bytes())
        need(meta.get("CFBundleIdentifier") == ext.bid and meta.get("CFBundleExecutable") == ext.executable,
             "Extension changed since inventory.")
        validate_extension(meta, parent, layout.plan)


def sign_libraries(app, layout, identity):
    for relative in layout.libraries:
        library = app / relative
        run(["/usr/bin/codesign", "--force", "--sign", identity, "--timestamp=none", library],
            "Signing " + library.name)
        run(["/usr/bin/codesign", "--verify", "--strict", library], "Signature verification for " + library.name)
        check_claims(app / library_binary(relative), {})


def pack_signed(app, root, result):
    # The workspace stays private. Preserve normal device bundle modes inside the IPA.
    for entry in app.rglob("*"):
        if entry.is_file():
            entry.chmod(0o755 if entry.stat().st_mode & stat.S_IXUSR else 0o644)
    run(["/usr/bin/codesign","--verify","--strict",app],"Signature verification")
    with zipfile.ZipFile(result,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=2) as z:
        for entry in sorted(app.rglob("*")):
            if entry.is_file(): z.write(entry,entry.relative_to(root))


def sign_and_zip(app, profile, identity, ent, root, layout, children):
    validate_signing_plan(app, layout, profile, ent, children)
    if identity != "-":
        print("Signing with the matching guest Keychain identity. Approve codesign locally if prompted.",flush=True)
    sign_libraries(app, layout, identity)
    for index, ext in enumerate(layout.extensions):
        child_profile, child_ent = children[ext.bid]
        child = app / ext.path
        sign_target(child, child_profile, identity, child_ent, root / f"extension-{index}.plist")
        run(["/usr/bin/codesign", "--verify", "--strict", child], "Extension signature verification")
        check_claims(child / ext.executable, child_ent)
    sign_target(app, profile, identity, ent, root / "signing.plist")
    result=root/"signed.ipa"
    pack_signed(app, root, result)
    if layout.libraries or layout.extensions:
        verify_framework_archive(result, app, layout, profile, ent, root, children)
    return result

def guest_http(method,name,body=None,length=None):
    connection=http.client.HTTPConnection("10.0.2.4",80,timeout=90 if body else 8,blocksize=BLOCK)
    try:
        connection.request(method,"/"+name,body,headers={} if length is None else {"Content-Length":str(length)})
        r=connection.getresponse()
        data=r.read(2049)
        need(len(data)<2049,"Unexpectedly large control response.")
        return r.status,data
    finally:
        connection.close()

def digest_file(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda:f.read(BLOCK),b""): h.update(part)
    return h.hexdigest()

def check_v2(path):
    bid, folder, exe, _ = validate_input(path)
    need(bid == FILE_TEST and folder == "Payload/FileTest.app" and exe == "FileTest",
         "Updates are limited to the original File Test app.")
    with zipfile.ZipFile(path) as z:
        meta = plistlib.loads(z.read(folder + "/Info.plist"))
        need(meta.get("CFBundleVersion") == "2" and meta.get("CFBundleShortVersionString") == "1.1",
             "Only File Test version 1.1 build 2 can replace build 1.")
        asset = z.getinfo(folder + "/Transfer sample.bin")
        need(asset.file_size == 2 * 1024 * 1024 + 37, "Unexpected File Test payload.")
        return hashlib.sha256(z.read(asset)).hexdigest()[:12]


def check_target(bid):
    name = bid.lower()
    need(len(bid) <= 180 and re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bid)
         and name not in ("com.henge.app", "com.apple", PROBE.lower())
         and not name.startswith(("com.apple.", "com.henge.app.")),
         "Invalid or protected app ID. Henge, Henge Probe and Apple IDs are excluded.")


def build_number(value):
    need(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,8}(?:\.(?:0|[1-9][0-9]{0,8})){0,2}", value),
         "Use a positive build number with up to three numeric components and no leading zeros.")
    return (tuple(map(int, value.split("."))) + (0, 0))[:3]


def update_build(path, previous):
    bid, folder, exe, _ = validate_input(path)
    check_target(bid)
    need(bid.lower() != FILE_TEST.lower(), "File Test uses its dedicated update without --from-build.")
    need(bid.lower() not in (SHARE_APP.lower(), SHARE_ID.lower()) or bid == SHARE_APP,
         "Update the original containing Share app and its extension together.")
    with zipfile.ZipFile(path) as z:
        candidate = plistlib.loads(z.read(folder + "/Info.plist")).get("CFBundleVersion")
        need(build_number(candidate) > build_number(previous), "Update requires a newer CFBundleVersion.")
        need(0 < z.getinfo(folder + "/" + exe).file_size <= 16 * 1024 * 1024,
             "Pilot 4 updates support main executables up to 16 MiB.")
    return candidate


def send_update(path, previous=None):
    transition = {}
    if previous is None:
        print("File Test update / compare the new resource on launch /", check_v2(path), flush=True)
    else:
        transition = dict(previous=previous, candidate=update_build(path, previous))
    if send(path, phase="prepare", transition=transition):
        return 1
    try:
        return send(path, phase="upgrade", transition=transition)
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("Update connection lost. Inspect the installed build before retrying.") from exc


def send(path=None, *, inspect=False, phase=None, transition=None):
    token=secrets.token_hex(16)
    ipa="HengeInstall-"+token+".ipa"
    reply="HengeInstall-"+token+".reply"
    bid,sha,n="","",0
    op = "install" if path else "probe"
    expected = "OK INSTALL VERIFIED" if path else "OK PROBE VERIFIED"
    if inspect:
        need(path is None, "Inspection takes no archive.")
        if inspect is True:
            bid, op, expected = FILE_TEST, "inspect-file-test-v1", "OK FILE TEST LOOKUP / "
            print("Inspect File Test / requires Pilot 3 / no installation", flush=True)
        else:
            check_target(inspect)
            bid, op, expected = inspect, "inspect-app-v2", "OK APP LOOKUP / "
            print("Inspect", bid, "/ requires Pilot 4 / no installation", flush=True)
    if path:
        bid,_,_,hasprofile=validate_input(path)
        need(hasprofile,"Signed IPA missing its profile.")
        sha=digest_file(path)
        n=path.stat().st_size
        label = "New install"
        if phase:
            need(phase in ("prepare", "upgrade"), "Invalid update phase.")
            if transition:
                old, new = transition["previous"], transition["candidate"]
                need(update_build(path, old) == new, "Update build changed.")
                op = phase + "-update-v2"
                status = "UPDATE READY" if phase == "prepare" else "UPDATE VERIFIED"
                expected = f"OK {status} / build {old} to {new} / "
                label = ("Check only" if phase == "prepare" else "Update") + f" {old} -> {new}"
            else:
                need(bid == FILE_TEST, "Invalid File Test target.")
                op = phase + "-file-test-v1"
                expected = "OK FILE TEST READY / " if phase == "prepare" else "OK UPDATE VERIFIED / "
                label = "Check only" if phase == "prepare" else "Update 1 -> 2"
        print(f"{label} / {bid} / {n} bytes / SHA-256 prefix {sha[:16]}",flush=True)
    need(guest_http("HEAD",REQUEST)[0]==404,"A request is pending. Wait or remove only a stale HengeInstall.request from Shared.")
    req=json.dumps({"id":token,"op":op,"bundle":bid,"size":n,"digest":sha,**(transition or {})}).encode()
    posted=False
    try:
        if path:
            with path.open("rb") as f: need(guest_http("PUT",ipa,f,n)[0] in (200,201,204),"Failed to stage IPA.")
        need(guest_http("PUT",REQUEST,req)[0] in (200,201,204),"Could not reach Henge Shared.")
        posted=True
        start=time.monotonic()
        previous=""
        print("Confirm in Henge. Keep the Mac in front and SideStore closed.",flush=True)
        while time.monotonic()-start<270:
            time.sleep(1)
            code,raw=guest_http("GET",reply)
            grace = 8 if inspect or phase == "prepare" else 38
            if code==404 and not previous and time.monotonic()-start<grace:continue
            if phase == "prepare" and code==404:
                host = "Pilot 4" if transition else "Pilot 3 or later"
                raise ValueError(f"Check needs a running {host} host. No update was requested.")
            if inspect and code==404:
                host = "Pilot 3 or later" if inspect is True else "Pilot 4"
                raise ValueError(f"Inspection needs a running {host} host. No installation requested.")
            if phase == "upgrade" and code != 200:
                raise ValueError("Update outcome unknown. Inspect the installed build before retrying.")
            need(code==200,"No response. Check that the pilot Henge build is running and its dialogs are closed.")
            text=raw.decode("utf-8",errors="replace").strip()
            need(text.isprintable(),"Invalid control response.")
            if text!=previous: print(text,flush=True)
            previous=text
            if text.startswith("STOP "):return 1
            if text.startswith("OK "):
                need(text.startswith(expected) and "VM running, JIT live" in text, "Check the app and VM before retrying.")
                print("GUEST ALIVE / Terminal received the result after the endpoint closed.")
                return 0
            need(text.startswith("WAIT "),"Unexpected control reply.")
        raise ValueError("Timeout. Check the iPad before retrying. An installation may have completed.")
    finally:
        try:
            if posted and guest_http("GET",REQUEST)==(200,req): guest_http("DELETE",REQUEST)
            if path: guest_http("DELETE",ipa)
            if posted: guest_http("DELETE",reply)
        except (OSError,ValueError,http.client.HTTPException):pass


# Profile selection is pinned to the successful Probe's team, public certificate
# and one registered iPad. No private signing key is read by Python.
def state_folder(create=False):
    if create:
        STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.is_symlink() or STATE.exists():
        st = STATE.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077,
             "Use a private, owner-only ~/.henge-provision-241 directory.")


def save_private(path, data):
    state_folder(True)
    need(path.parent == STATE and not path.is_symlink(), "Unsafe settings or cache path.")
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as f:
        scratch = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(scratch, path)
        finally:
            scratch.unlink(missing_ok=True)


def read_profile(path):
    need(path.suffix.lower() == ".mobileprovision" and not path.is_symlink()
         and path.is_file() and 0 < path.stat().st_size <= MAX_PROFILE,
         "Expected a development .mobileprovision file. Keep HengeProbe.mobileprovision in ~/Henge for setup.")
    with path.open("rb") as f:
        return f.read(MAX_PROFILE + 1)


def decode_profile(blob):
    need(0 < len(blob) <= MAX_PROFILE, "Unexpected mobileprovision size.")
    r = sp.run([SECURITY, "cms", "-D"], input=blob, capture_output=True, timeout=25)
    need(r.returncode == 0, "macOS could not decode a provisioning profile.")
    try:
        p = plistlib.loads(r.stdout)
        ent = p["Entitlements"]
        prefix, = p["ApplicationIdentifierPrefix"]
        team, = p["TeamIdentifier"]
        expiry = p["ExpirationDate"]
        certs = p["DeveloperCertificates"]
        allowed = ent["application-identifier"]
        devices = p.get("ProvisionedDevices") or []
        if not (isinstance(certs, list) and all(isinstance(c, bytes) and 0 < len(c) < 65536 for c in certs)
                and isinstance(expiry, datetime.datetime) and isinstance(devices, list)
                and all(isinstance(d, str) and re.fullmatch("[a-zA-Z0-9-]{16,64}", d) for d in devices)
                and all(re.fullmatch("[A-Za-z0-9]{1,32}", a) for a in (team, prefix))
                and isinstance(allowed, str) and allowed.startswith(prefix + ".")
                and ent.get("com.apple.developer.team-identifier", team) == team):
            raise ValueError()
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=UTC)
        return dict(team=team, prefix=prefix, pattern=allowed[len(prefix)+1:],
                    devices={d.upper() for d in devices}, expiry=expiry, certs=certs,
                    app_groups=ent.get("com.apple.security.application-groups", []),
                    team_entitlement=ent.get(TEAM_ID), platforms=p.get("Platform"),
                    increased_memory=ent.get(INCREASED_MEMORY) is True,
                    development=("iOS" in p.get("Platform", ["iOS"]) and bool(devices)
                                 and ent.get("get-task-allow") is True and not p.get("ProvisionsAllDevices")))
    except (TypeError, KeyError, IndexError, ValueError, AttributeError, plistlib.InvalidFileException):
        raise ValueError("Unexpected Apple provisioning profile fields.") from None


def covers(pattern, bid):
    return (pattern == bid or pattern == "*" or
            (pattern.endswith(".*") and pattern.count("*") == 1 and bid.startswith(pattern[:-1])))


def apple_identity(cert):
    # 'security find-identity' and codesign use the SHA-1 display ID.
    return hashlib.sha1(cert).hexdigest().upper()


def seed_profile(path):
    raw = read_profile(path)
    p = decode_profile(raw)
    need(p["development"] and p["expiry"] > datetime.datetime.now(UTC),
         "Setup requires a current iOS development profile with a registered device.")
    valid = identities()
    matches = {c for c in p["certs"] if apple_identity(c) in valid}
    need(matches, "No valid Apple Development identity matches the setup profile. Check your guest Keychain.")
    need(len(matches) == 1, "More than one Keychain identity matches. Use a profile with just the intended certificate.")
    cert = matches.pop()
    print("LOCAL OK / one matching Apple Development identity /", len(p["devices"]), "profile device(s) /",
          "wildcard" if "*" in p["pattern"] else "explicit app ID", flush=True)
    return raw, p, dict(team=p["team"], identity=apple_identity(cert),
                        certificate=hashlib.sha256(cert).hexdigest())


def matches_profile(p, cfg, bid):
    return (p["development"] and p["team"] == cfg["team"] and cfg["device"] in p["devices"]
            and p["expiry"] > datetime.datetime.now(UTC) and covers(p["pattern"], bid)
            and any(hashlib.sha256(c).hexdigest() == cfg["certificate"] and
                    apple_identity(c) == cfg["identity"] for c in p["certs"]))


def signing_entitlements(p, cfg, bid, plan=None):
    need(matches_profile(p, cfg, bid), "Profile, app, team, device or certificate mismatch.")
    ent = {APP_ID: p["prefix"] + "." + bid, TEAM_ID: p["team"]}
    if plan:
        need(bid in (plan.new_id, plan.child_id) and p["pattern"] == bid and p["development"],
             "Clean installs require a distinct explicit development profile for each app.")
        ent[DEBUGGABLE] = True
        if bid == plan.new_id:
            need(p.get("increased_memory") is True,
                 "The app profile lacks Increased Memory Limit. Stopped before signing.")
            ent[INCREASED_MEMORY] = True
    return ent


def cache_id(pattern, cfg):
    name = "\n".join((cfg["team"], cfg["device"], cfg["certificate"], pattern))
    return STATE / (hashlib.sha256(name.encode()).hexdigest() + ".mobileprovision")


def patterns(bid):
    parts = bid.split(".")
    return [bid] + [".".join(parts[:n] + ["*"]) for n in range(len(parts)-1, -1, -1)]


def cached(cfg, bid, *, explicit=False):
    for pattern in ([bid] if explicit else patterns(bid)):
        path = cache_id(pattern, cfg)
        if path.is_file():
            blob = read_profile(path)
            p = decode_profile(blob)
            if p["pattern"] == pattern and matches_profile(p, cfg, bid):
                return blob, p
    return None


def show_profile(origin, p):
    print("PROFILE OK /", origin, "/", "wildcard" if "*" in p["pattern"] else "explicit",
          "/ team, iPad and Keychain certificate matched / expires", p["expiry"].date(), flush=True)


# App Store Connect team API key. The name and issuer are public identifiers.
# Only the OpenSSL subprocess doing the ES256 signature needs the private key.
def key_path(path, setup=False):
    if not path:
        choices = sorted((HOME / "Downloads").glob("AuthKey_*.p8"))
        need(len(choices) == 1, "Specify one .p8 with --key /private/path/AuthKey_ID.p8 or keep just one in the guest's Downloads.")
        path = choices[0]
    path = Path(path).expanduser()
    need(not path.is_symlink() and path.is_file(), "Missing local team key. Run --connect with --key /private/path/AuthKey_ID.p8.")
    path = path.resolve()
    match = re.fullmatch(r"AuthKey_([A-Za-z0-9]{10})\.p8", path.name)
    need(match, "Keep the original Apple filename AuthKey_XXXXXXXXXX.p8.")
    need(HOME.resolve() in path.parents and SHARED.resolve() not in path.parents
         and path.stat().st_dev == HOME.stat().st_dev and
         all(not (d / ".git").exists() for d in path.parents if HOME.resolve() in d.parents),
         "Place the team key in a private guest folder under your home, outside Henge Shared and Git.")
    st = path.stat()
    need(st.st_uid == os.getuid() and st.st_nlink == 1 and 0 < st.st_size < 16384,
         "The team key should be a single local file owned by this account.")
    if setup and st.st_mode & 0o077:
        path.chmod(0o600)
        print("LOCAL / restricted the selected .p8 to its owner.")
    need(not path.stat().st_mode & 0o077, "Protect the key with chmod 600, then try again.")
    return path, match[1]


def openssl_call(args, data=b""):
    r = sp.run([OPENSSL] + [str(a) for a in args], input=data, capture_output=True,
               timeout=15, env={"PATH": "/usr/bin:/bin", "HOME": str(HOME), "LC_ALL": "C"})
    need(r.returncode == 0, "Could not use the .p8. Select an unmodified App Store Connect team API key.")
    return r.stdout


def url64(blob):
    return base64.urlsafe_b64encode(blob).rstrip(b"=")


def raw_signature(der):
    # OpenSSL returns ASN.1 DER. JOSE needs two fixed-width P-256 values.
    msg = "Unexpected OpenSSL ES256 signature format."
    need(8 <= len(der) <= 72 and der[:2] == bytes([0x30, len(der)-2]), msg)
    offset = 2
    raw = b""
    for _ in range(2):
        need(offset + 2 < len(der) and der[offset] == 2, msg)
        count = der[offset+1]
        val = der[offset+2:offset+2+count]
        need(len(val) == count and 1 <= count <= 33 and val[0] < 0x80, msg)
        if val[0] == 0:
            need(count > 1 and val[1] >= 0x80, msg)
            val = val[1:]
        need(len(val) <= 32, msg)
        raw += val.rjust(32, b"\x00")
        offset += count + 2
    need(offset == len(der), msg)
    return raw


def bearer(cfg):
    path, kid = key_path(cfg["path"])
    need(kid == cfg["kid"], "The API key ID changed. Run --connect again.")
    public = openssl_call(["pkey", "-in", path, "-passin", "pass:", "-pubout", "-outform", "DER"])
    # SubjectPublicKeyInfo with id-ecPublicKey, prime256v1, uncompressed point.
    need(len(public) == 91 and public.startswith(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")),
         "Expected an Apple P-256 team key.")
    now = int(time.time())
    def encode(obj):
        return url64(json.dumps(obj, separators=(",", ":")).encode())
    header = encode(dict(alg="ES256", kid=kid, typ="JWT"))
    claims = encode(dict(iss=cfg["issuer"], aud="appstoreconnect-v1", iat=now-10, exp=now+110))
    msg = header + b"." + claims
    der = openssl_call(["dgst", "-sha256", "-sign", path], msg)
    return "Bearer " + (msg + b"." + url64(raw_signature(der))).decode("ascii")


def unbase64(value):
    need(isinstance(value, str) and 0 < len(value) < 8*1024*1024, "Missing or invalid Apple download.")
    try:
        return base64.b64decode("".join(value.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid Apple download encoding.") from None


def rid(row):
    value = row.get("id")
    need(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value), "Invalid Apple resource ID.")
    return value


def api_problem(code, blob, action, post):
    # Don't print request bodies, raw errors, device IDs, bearer tokens or credentials.
    tag = ""
    try:
        err = json.loads(blob)["errors"][0].get("code", "")
        if re.fullmatch(r"[A-Z][A-Z0-9_.-]{1,85}", err):
            tag = " " + err
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        pass
    why = {400: "Apple rejected the request fields.",
           401: "Check the Team Key, Issuer ID and guest clock.",
           403: "Check Team Keys, role permissions and pending Apple agreements. Individual keys cannot provision.",
           404: "Apple could not find this resource.",
           409: "Check for a taken bundle ID, incompatible profile or a concurrent change.",
           429: "Apple rate limit. Wait before checking again."}.get(code, "Unexpected response from Apple.")
    if post:
        why += " Run with --check before retrying. Apple may have saved a change."
    return ValueError(f"Apple {action} / HTTP {code}{tag} / {why}")


class Apple:
    def __init__(self, cfg):
        self.cfg = cfg
        self.permit = []

    def request(self, resource, url, data=None):
        method = "POST" if data is not None else "GET"
        action = method + " " + resource
        need(re.fullmatch(r"/v1/[a-zA-Z0-9_/-]+", resource) and url.partition("?")[0] == resource,
             "Unexpected API URL.")
        if data is not None:
            need(resource in ("/v1/bundleIds", "/v1/profiles") and self.permit
                 and self.permit.pop(0) == resource, "No approval for this Apple operation.")
        headers = {"Authorization": bearer(self.cfg), "Accept": "application/json"}
        payload = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps({"data": data}, separators=(",", ":")).encode()
        # Direct verified TLS, fixed host, no redirects, cookies, proxies or retries.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_default_certs()
        if sys.platform == "darwin" and Path("/etc/ssl/cert.pem").is_file() and not ctx.cert_store_stats().get("x509_ca"):
            ctx.load_verify_locations("/etc/ssl/cert.pem")
        c = http.client.HTTPSConnection(HOST, timeout=35, context=ctx)
        try:
            c.request(method, url, body=payload, headers=headers)
            response = c.getresponse()
            code = response.status
            body = response.read(16*1024*1024 + 1)
        except (OSError, http.client.HTTPException) as e:
            why = "TLS verification failed. Check the guest clock and CA certificates." if isinstance(
                e, ssl.SSLCertVerificationError) else "Check the guest's network and clock."
            if data is not None:
                why += " Write outcome unknown. Run with --check before retrying."
            raise ValueError("Apple " + action + " / " + why) from None
        finally:
            c.close()
        if code != (201 if data is not None else 200):
            raise api_problem(code, body, action, data is not None)
        need(len(body) <= 16*1024*1024, "Apple response too large.")
        try:
            page = json.loads(body)
        except ValueError:
            raise ValueError("Apple returned unreadable data. Run with --check before retrying.") from None
        need(isinstance(page, dict) and "data" in page, "Malformed Apple response.")
        return page

    def rows(self, resource, **params):
        url = resource + "?" + urllib.parse.urlencode({"limit": 100, **params})
        seen = set()
        while url:
            need(url not in seen and len(seen) < 60, "Invalid or excessive Apple pagination.")
            seen.add(url)
            page = self.request(resource, url)
            rows = page["data"]
            need(isinstance(rows, list), "Expected an Apple resource list.")
            for row in rows:
                need(isinstance(row, dict) and isinstance(row.get("attributes"), dict),
                     "Missing Apple resource attributes.")
                yield row
            link = (page.get("links") or {}).get("next")
            if not link:
                break
            u = urllib.parse.urlsplit(link)
            need(u.scheme == "https" and u.netloc == HOST and u.path == resource and not u.fragment,
                 "Unexpected Apple pagination link.")
            url = resource + "?" + u.query

    def create(self, kind, **details):
        path = "/v1/" + kind
        row = self.request(path, path, dict(type=kind, **details))["data"]
        need(isinstance(row, dict) and row.get("type") == kind, "Unexpected resource created. Run with --check.")
        rid(row)
        return row

    def certificate(self):
        query = {"filter[certificateType]": "DEVELOPMENT,IOS_DEVELOPMENT",
                 "fields[certificates]": "certificateType,certificateContent"}
        for row in self.rows("/v1/certificates", **query):
            a = row["attributes"]
            if a.get("certificateType") not in ("DEVELOPMENT", "IOS_DEVELOPMENT"):
                continue
            content = a.get("certificateContent")
            if not content:
                path = "/v1/certificates/" + rid(row)
                content = self.request(path, path)["data"]["attributes"]["certificateContent"]
            der = unbase64(content)
            if hashlib.sha256(der).hexdigest() == self.cfg["certificate"]:
                print("APPLE OK / existing development certificate matches the guest.", flush=True)
                return rid(row)
        raise ValueError("Apple did not return the development certificate in this profile. Check the team and certificate status.")

    def device(self, selected):
        query = {"filter[status]": "ENABLED", "fields[devices]": "udid,deviceClass,status"}
        if len(selected) == 1:
            query["filter[udid]"] = next(iter(selected))
        choices = {}
        for row in self.rows("/v1/devices", **query):
            a = row["attributes"]
            udid = a.get("udid", "").upper()
            if udid in selected and a.get("deviceClass") == "IPAD" and a.get("status") == "ENABLED":
                choices[udid] = rid(row)
        need(choices, "No enabled iPad in the selected team matches the setup profile. No devices registered.")
        if len(choices) > 1:
            print("Several iPads match. Identify this iPad locally using its UDID suffix in Apple Developer.")
            suffix = getpass.getpass("Last 6 or more UDID characters (hidden): ").strip().upper()
            choices = {k:v for k,v in choices.items() if len(suffix) >= 6 and k.endswith(suffix)}
            need(len(choices) == 1, "The suffix did not select a unique iPad.")
        print("APPLE OK / one enabled iPad matched.", flush=True)
        return next(iter(choices.items()))

    def bundle_ids(self, bid):
        # Fetch only identifiers and platforms to find existing explicit or wildcard IDs.
        result = {}
        for row in self.rows("/v1/bundleIds", **{"fields[bundleIds]": "identifier,platform"}):
            a = row["attributes"]
            label = a["identifier"]
            if a.get("platform") not in ("UNIVERSAL", "IOS") or not covers(label, bid):
                continue
            need(label not in result, "Several Apple IDs cover this exact pattern. Review them before provisioning.")
            result[label] = rid(row)
        return result

    def download(self, row):
        attr = row.get("attributes") or {}
        if not all(attr.get(name) for name in ("profileState", "profileType", "profileContent")):
            path = "/v1/profiles/" + rid(row)
            attr = self.request(path, path)["data"]["attributes"]
        need(attr["profileState"] == "ACTIVE" and attr["profileType"] == DEV,
             "Apple did not return an active iOS development profile.")
        blob = unbase64(attr["profileContent"])
        return blob, decode_profile(blob)

    def lookup(self, bid, *, explicit=False):
        ids = self.bundle_ids(bid)
        for label in ([bid] if explicit else patterns(bid)):
            if label not in ids:
                continue
            best = None
            path = "/v1/bundleIds/" + ids[label] + "/profiles"
            for row in self.rows(path, **{"fields[profiles]": "profileType,profileState,profileContent"}):
                a = row["attributes"]
                if a["profileType"] != DEV or a["profileState"] != "ACTIVE":
                    continue
                blob, p = self.download(row)
                if explicit and p["pattern"] != bid:
                    continue
                if matches_profile(p, self.cfg, bid) and (not best or p["expiry"] > best[1]["expiry"]):
                    best = blob, p
            if best:
                return ids.get(bid), best
        return ids.get(bid), None

    def provision(self, bid, existing, cert, device):
        action = "a development profile" if existing else "the App ID and a development profile"
        print("APPLE PLAN / create", action, "for", bid, "/ one existing certificate, one iPad.")
        print("These records stay in Apple Developer even if installation is cancelled.")
        need(input("Create these records in your developer team? [y/N] ").strip().lower() in ("y", "yes"),
             "Cancelled before creating Apple records.")
        self.permit = (["/v1/bundleIds"] if not existing else []) + ["/v1/profiles"]
        label = "Henge " + re.sub(r"[^a-zA-Z0-9]", " ", bid)[-32:].strip() + " " + hashlib.sha256(bid.encode()).hexdigest()[:8]
        if not existing:
            row = self.create("bundleIds", attributes=dict(name=label, identifier=bid, platform="IOS"))
            need(row["attributes"]["identifier"] == bid, "Apple returned a different bundle ID. Stopped before profile creation.")
            existing = rid(row)
            print("APP ID CREATED /", bid, flush=True)
        attrs = dict(name=label + " Dev " + secrets.token_hex(4), profileType=DEV)
        links = dict(bundleId={"data": dict(type="bundleIds", id=existing)},
                     certificates={"data": [dict(type="certificates", id=cert)]},
                     devices={"data": [dict(type="devices", id=device)]})
        row = self.create("profiles", attributes=attrs, relationships=links)
        print("PROFILE CREATED / verifying Apple's response.", flush=True)
        blob, p = self.download(row)
        need(p["pattern"] == bid and p["devices"] == {self.cfg["device"]} and
             len(p["certs"]) == 1 and matches_profile(p, self.cfg, bid),
             "New Apple profile did not exactly match this app, team, device and certificate. Stopped before signing.")
        return blob, p


def connect(args):
    raw, p, cfg = seed_profile(args.seed.expanduser() if args.seed else SHARED / "HengeProbe.mobileprovision")
    if not args.seed:
        need(covers(p["pattern"], PROBE), "The default profile does not cover the installed Henge Probe.")
    key, kid = key_path(args.key, setup=True)
    issuer = getpass.getpass("App Store Connect Issuer ID (UUID, hidden): ").strip()
    need(re.fullmatch("[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", issuer),
         "Use the Issuer ID from Team Keys, including hyphens. The short Key ID comes from the filename.")
    cfg.update(path=str(key), kid=kid, issuer=issuer)
    print("CHECK / read-only App Store Connect requests.", flush=True)
    api = Apple(cfg)
    api.certificate()
    cfg["device"], _ = api.device(p["devices"])
    check = api.request("/v1/profiles", "/v1/profiles?limit=1&fields%5Bprofiles%5D=profileType")
    need(isinstance(check["data"], list), "Could not verify provisioning profile read permission.")
    found, available = api.lookup(SAMPLE)
    print("ACCESS OK / certificate, device, bundle ID and profile reads succeeded.")
    if available or matches_profile(p, cfg, SAMPLE):
        print("SAMPLE / a profile already covers", SAMPLE)
    else:
        print("SAMPLE / would create", "a profile" if found else "an App ID and profile", "for", SAMPLE)
    save_private(cache_id(p["pattern"], cfg), raw)
    if available:
        save_private(cache_id(available[1]["pattern"], cfg), available[0])
    save_private(SETTINGS, json.dumps(cfg, sort_keys=True).encode())
    print("CONNECTED / settings and profile cache saved privately. Keep the .p8 at its current path.")
    print("No Apple changes. Write access is untested. Next run with --sample.")
    return 0


def settings():
    state_folder()
    need(SETTINGS.is_file() and not SETTINGS.is_symlink(), "Run --connect once to select this iPad and team.")
    cfg = json.loads(SETTINGS.read_bytes())
    need(isinstance(cfg, dict) and all(isinstance(cfg.get(k), str) and cfg[k] for k in
         ("issuer", "path", "kid", "team", "certificate", "identity", "device")), "Invalid settings. Run --connect.")
    need(cfg["identity"] in identities(), "Your original development signing identity is no longer valid. Check Keychain.")
    return cfg


def resolve(cfg, bid, args):
    pair = None if args.refresh else cached(cfg, bid)
    if pair:
        show_profile("local cache", pair[1])
        return pair
    if args.offline:
        raise ValueError("No matching cached profile. Offline mode made no Apple requests.")
    api = Apple(cfg)
    print("APPLE / looking for a matching active development profile.", flush=True)
    cert = api.certificate()
    _, device = api.device({cfg["device"]})
    existing, pair = api.lookup(bid)
    if pair:
        show_profile("Apple", pair[1])
    elif args.check:
        print("PLAN / would ask before creating", "a profile" if existing else "an App ID and profile", "for", bid)
        return None
    else:
        pair = api.provision(bid, existing, cert, device)
        show_profile("new Apple profile", pair[1])
    if not args.check:
        save_private(cache_id(pair[1]["pattern"], cfg), pair[0])
    return pair


def resolve_share(cfg, args, ids):
    """Plan all explicit targets first. Reconcile each independently on retry."""
    need(len(ids) > 1 and len(set(b.lower() for b in ids)) == len(ids)
         and all(b.startswith(ids[0] + ".") for b in ids[1:]), "Invalid Share provisioning target list.")
    for bid in ids:
        check_target(bid)
    profiles, missing = {}, {}
    if not args.refresh:
        for bid in ids:
            pair = cached(cfg, bid, explicit=True)
            if pair:
                profiles[bid] = pair
                show_profile("local cache / " + bid, pair[1])
    pending = [bid for bid in ids if bid not in profiles]
    if pending:
        need(not args.offline, "Missing explicit cached profile for " + ", ".join(pending) +
             ". Offline mode made no Apple requests.")
        api = Apple(cfg)
        cert = api.certificate()
        _, device = api.device({cfg["device"]})
        for bid in pending:
            existing, pair = api.lookup(bid, explicit=True)
            if pair:
                profiles[bid] = pair
                show_profile("Apple / " + bid, pair[1])
            else:
                missing[bid] = existing
        for bid, existing in missing.items():
            print("PLAN /", bid, "/ needs", "a profile" if existing else "an App ID and profile", flush=True)
        if not args.check:
            for bid in pending:
                if bid in missing:
                    profiles[bid] = api.provision(bid, missing[bid], cert, device)
                    show_profile("new Apple profile / " + bid, profiles[bid][1])
                blob, p = profiles[bid]
                need(p["pattern"] == bid and matches_profile(p, cfg, bid), "Unexpected Share profile.")
                save_private(cache_id(bid, cfg), blob)
    for bid, (_, p) in profiles.items():
        need(p["pattern"] == bid and matches_profile(p, cfg, bid), "Expected an explicit profile per Share target.")
    if not args.check:
        need(set(profiles) == set(ids), "Incomplete Share provisioning.")
    return profiles


def target(args, root):
    layout = Layout()
    if args.ipa:
        # Snapshot the input once before any API operation. Keep it outside Payload.
        path = args.ipa.expanduser()
        need(path.is_file() and path.suffix.lower() == ".ipa" and 0 < path.stat().st_size <= MAX_IPA,
             "Expected one unsigned IPA up to 64 MiB.")
        local = root / "input.ipa"
        with path.open("rb") as src, local.open("xb") as dst:
            for chunk in iter(lambda: src.read(BLOCK), b""):
                need(dst.tell() + len(chunk) <= MAX_IPA, "Input grew beyond 64 MiB.")
                dst.write(chunk)
        bid, folder, exe, embedded = validate_input(local)
        need(not embedded, "This command expects an unsigned app. Use the original Pilot 2 guest command for signed IPAs.")
        check_target(bid)
        need(isinstance(exe, str), "Invalid main executable.")
        clean = getattr(args, "clean_plan", None)
        if clean:
            need(not args.update and (args.inventory or args.offline),
                 "A clean-install plan is only for inventory or an offline new install.")
        if args.update:
            if args.from_build is None:
                need(bid == FILE_TEST, "Pilot 4 updates require --from-build with the exact installed build.")
                check_v2(local)
            else:
                update_build(local, args.from_build)
        with zipfile.ZipFile(local) as z:
            layout = code_layout(z, folder)
            fixture = bid == SHARE_APP
            need(bid.lower() not in (SHARE_APP.lower(), SHARE_ID.lower()) or fixture,
                 "Expected the original Share Test parent ID.")
            if clean:
                need(not fixture and bid.lower() != FILE_TEST.lower(), "Cannot remap a reserved fixture.")
                layout = layout._replace(plan=CleanPlan.read(clean, local, bid, layout))
            elif layout.dylibs:
                need(not args.update and (args.inventory or (getattr(args, "sign_only", False) and args.offline)),
                     "Use --inventory or --offline --sign-only for loose dynamic libraries. "
                     "For iOS installation, package custom libraries as frameworks.")
            if args.update and layout.extensions:
                need(fixture, "Pilot 4 can update only the original Share Test extension layout.")
            if layout.libraries or layout.extensions or fixture or args.inventory or (args.update and args.from_build is not None):
                need(not ((layout.libraries or layout.extensions) and bid.casefold() == FILE_TEST.casefold()),
                     "File Test cannot contain embedded code.")
                app, layout = extract_framework_app(z, root, folder, exe, layout, fixture)
                if layout.plan:
                    bid = layout.plan.new_id
            else:
                app = extract_simple(local, root, folder, exe)
    else:
        bid = SAMPLE
        app = None if args.check else make_sample(root)
    if app is not None:
        meta = plistlib.loads((app / "Info.plist").read_bytes())
        need(meta["CFBundleIdentifier"] == bid and "iPhoneOS" in meta.get("CFBundleSupportedPlatforms", ["iPhoneOS"]),
             "Expected an iOS device app with the original bundle ID.")
    print("APP /", bid, flush=True)
    return bid, app, layout


def run_auto(args):
    if args.connect:
        return connect(args)
    if args.check and not SETTINGS.exists() and not args.ipa:
        _, p, _ = seed_profile(SHARED / "HengeProbe.mobileprovision")
        print("SAMPLE /", "covered" if covers(p["pattern"], SAMPLE) else "needs a different profile")
        print("LOCAL CHECK OK / run --connect with the team key to verify Apple access.")
        return 0
    cfg = settings()
    with tempfile.TemporaryDirectory(prefix="henge-auto-", dir=HOME) as d:
        root = Path(d)
        bid, app, layout = target(args, root)
        if layout.extensions:
            ids = [bid, *(ext.bid for ext in layout.extensions)]
            profiles = resolve_share(cfg, args, ids)
            pair = profiles.get(bid)
        else:
            pair = resolve(cfg, bid, args)
        if layout.plan:
            for target_id, (_, matched) in profiles.items():
                signing_entitlements(matched, cfg, target_id, layout.plan)
            print("CAPABILITIES OK / debugging on both targets, Increased Memory Limit on parent")
        if args.check:
            print("CHECK OK / no changes to Apple, no signing or installation.")
            return 0
        children = {}
        for index, ext in enumerate(layout.extensions):
            child_blob, child_p = profiles[ext.bid]
            child_path = root / f"extension-{index}.mobileprovision"
            child_path.write_bytes(child_blob)
            children[ext.bid] = (child_path, signing_entitlements(child_p, cfg, ext.bid, layout.plan))
        blob, p = pair
        profile = root / "app.mobileprovision"
        profile.write_bytes(blob)
        ent = signing_entitlements(p, cfg, bid, layout.plan)
        path = sign_and_zip(app, profile, cfg["identity"], ent, root, layout, children)
        need(validate_input(path)[0] == bid, "Bundle ID changed during signing.")
        if args.update:
            claims = run(["/usr/bin/codesign", "-d", "--entitlements", ":-", app], "Verify signed identity")
            need(plistlib.loads(claims) == ent, "Signed app claims differ from the matched profile.")
            if args.from_build is None:
                check_v2(path)
            else:
                new = update_build(path, args.from_build)
                need(new == plistlib.loads((app / "Info.plist").read_bytes())["CFBundleVersion"],
                     "Build changed during repacking.")
                print(f"Pilot 4 / expected build {args.from_build} -> signed build {new}", flush=True)
        print("SIGN OK / verified the signed app.", flush=True)
        if args.sign_only:
            print("SIGN TEST OK / temporary signed IPA discarded. No install requested.")
            return 0
        return send_update(path, args.from_build) if args.update else send(path)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 allow_abbrev=False)
    ap.add_argument("ipa", nargs="?", type=Path, help="path to an unsigned iOS app")
    ap.add_argument("--inventory", action="store_true", help="inspect an unsigned arm64 IPA locally without credentials")
    ap.add_argument("--update", action="store_true", help="explicit in-place upgrade, requires --offline")
    ap.add_argument("--clean-plan", type=Path, help="reviewed ad hoc IPA plan, offline new installs only")
    ap.add_argument("--from-build", help="Pilot 4 expected installed build, required except for File Test")
    ap.add_argument("--inspect-app", metavar="ID", help="Pilot 4 read-only lookup of one installed user app")
    ap.add_argument("--inspect-file-test", action="store_true", help="Pilot 3 read-only File Test lookup")
    ap.add_argument("--connect", action="store_true", help="one-time account check and guest setup")
    ap.add_argument("--key", type=Path, help="guest-local AuthKey_ID.p8 (default one in Downloads)")
    ap.add_argument("--seed", type=Path, help="setup profile (default ~/Henge/HengeProbe.mobileprovision)")
    ap.add_argument("--check", action="store_true", help="read-only plan, defaults to the sample")
    ap.add_argument("--sample", action="store_true", help="use the distinct Henge Auto test app")
    ap.add_argument("--sign-only", action="store_true", help="provision and test signing, skip install")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--offline", action="store_true", help="only use the local profile cache")
    group.add_argument("--refresh", action="store_true", help="check Apple even when profiles are cached")
    a = ap.parse_args()
    if a.clean_plan is not None and (not a.ipa or a.update or a.from_build is not None or
            a.connect or a.sample or a.inspect_app is not None or a.inspect_file_test or
            a.key or a.seed or a.refresh or not (a.offline or a.inventory)):
        ap.error("--clean-plan requires one IPA and --offline or --inventory, never an update")
    if a.inventory:
        if not a.ipa or (not a.clean_plan and len(sys.argv) != 3) or a.check or a.sign_only or a.offline:
            ap.error("--inventory takes an IPA and optional --clean-plan")
        with tempfile.TemporaryDirectory(prefix="henge-inventory-") as temp:
            target(a, Path(temp))
        print("INVENTORY OK / no provisioning, signing or installation.")
        return 0
    if a.inspect_app is not None:
        if len(sys.argv) != 3 or sys.argv[1] != "--inspect-app":
            ap.error("--inspect-app takes only a bundle ID")
        check_target(a.inspect_app)
        return send(inspect=a.inspect_app)
    if a.from_build is not None and not a.update:
        ap.error("--from-build requires --update")
    if a.update and (not a.ipa or not a.offline or a.connect or a.sample or a.inspect_file_test):
        ap.error("--update requires --offline and an unsigned IPA")
    if a.inspect_file_test:
        if len(sys.argv) != 2:
            ap.error("--inspect-file-test takes no other arguments")
        return send(inspect=True)
    if a.connect:
        if any((a.ipa, a.check, a.sample, a.offline, a.refresh, a.sign_only)):
            ap.error("--connect takes only --key and --seed")
    elif a.key or a.seed:
        ap.error("--key and --seed are only for --connect")
    elif a.sample and a.ipa:
        ap.error("choose one IPA or --sample")
    elif a.sign_only and a.check:
        ap.error("choose --check or --sign-only")
    elif not (a.ipa or a.sample or a.check):
        ap.print_help()
        return 0
    need(sys.platform == "darwin", "Run in your Henge macOS guest.")
    os.umask(0o077)
    # An advisory lock guards against two competing registrations or installs.
    state_folder(not a.check)
    if a.check:
        return run_auto(a)
    fd = os.open(STATE / "guest.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Another Henge provisioning command is running.") from None
        return run_auto(a)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as exc:
        if type(exc) is ValueError:
            sys.exit("STOP / " + str(exc))
        sys.exit("STOP / invalid input, settings or Apple response.")
    except (KeyError, TypeError, AttributeError, IndexError, RuntimeError, zipfile.BadZipFile, plistlib.InvalidFileException):
        sys.exit("STOP / unexpected app, profile or Apple response format. No automatic retry.")
    except sp.TimeoutExpired:
        sys.exit("STOP / a macOS helper timed out.")
    except (OSError, http.client.HTTPException) as exc:
        sys.exit("STOP / local file, Keychain or Henge connection error (" + type(exc).__name__ + ").")
    except (KeyboardInterrupt, EOFError):
        sys.exit("Interrupted. Check Apple and the iPad before retrying.")
