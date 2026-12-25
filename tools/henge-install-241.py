#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Henge Install Pilot 1, run in the macOS guest.

  python3 henge-install-241.py --doctor                 # local checks, no app changes
  python3 henge-install-241.py --probe                  # Henge lookup and AFC read only
  python3 henge-install-241.py --sample --profile My.mobileprovision
  python3 henge-install-241.py MyApp.ipa --profile My.mobileprovision
  python3 henge-install-241.py MySignedApp.ipa

Use your own software. The sample and simple unsigned apps need a matching
development profile and signing identity in the guest Keychain. Existing iPad
apps are never intentionally overwritten. Keep Henge in front during the test.
"""
import argparse, datetime, hashlib, http.client, json, os, plistlib, re, secrets
import shutil, stat, subprocess as sp, sys, tempfile, time, zipfile
from pathlib import Path

SAMPLE = "com.seesharp24.HengeProbe241"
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

def doctor():
    if not Path("/usr/bin/security").is_file():
        print("Signing check unavailable outside macOS.")
        return
    try:
        n=len(identities())
        print("SIGNING CHECK /", n, "valid Apple Development identities in the guest Keychain.")
        if not n: print("The read-only probe still works. To sign later, import your development identity into login Keychain.")
    except (ValueError,OSError):
        print("SIGNING CHECK unavailable. The connection test does not depend on it.")

def profile_info(path,bid):
    need(path.is_file() and path.suffix.lower()==".mobileprovision","Pass a development .mobileprovision, never a .p12 here.")
    raw=run(["/usr/bin/security","cms","-D","-i",path],"Reading profile")
    return choose_profile(plistlib.loads(raw),bid,identities())

def choose_profile(profile,bid,ids):
    ent=profile.get("Entitlements",{})
    prefix=(profile.get("ApplicationIdentifierPrefix") or [""])[0]
    team=(profile.get("TeamIdentifier") or [""])[0]
    when=profile.get("ExpirationDate")
    need(when and when.replace(tzinfo=datetime.timezone.utc)>datetime.datetime.now(datetime.timezone.utc),"Expired profile.")
    need(team and prefix and profile.get("ProvisionedDevices") and ent.get("get-task-allow") is True,
         "Use an iOS App Development profile that includes this iPad.")
    need("iOS" in profile.get("Platform",["iOS"]),"Use an iOS profile.")
    actual=prefix+"."+bid
    approved=ent.get("application-identifier","")
    need(approved==actual or (approved.startswith(prefix+".") and approved.endswith("*") and actual.startswith(approved[:-1])),
         "This profile does not cover "+bid+".")
    matches={hashlib.sha1(cert).hexdigest().upper() for cert in profile.get("DeveloperCertificates",[])} & ids
    need(matches,"No matching Apple Development identity. Import the corresponding certificate and private key into Keychain.")
    need(len(matches)==1,"This profile matches multiple identities. Use a profile containing only your intended certificate.")
    return next(iter(matches)),{"application-identifier":actual,"com.apple.developer.team-identifier":team}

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
    UIImageView *check = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"checkmark.circle.fill"
        withConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:72 weight:UIImageSymbolWeightMedium]]];
    check.contentMode = UIViewContentModeCenter;
    check.tintColor = [UIColor colorWithRed:0.39 green:0.88 blue:0.73 alpha:1];
    UILabel *title = [UILabel new];
    title.font = [UIFont systemFontOfSize:30 weight:UIFontWeightBold];
    title.textColor = UIColor.whiteColor;
    title.text = @"Henge Probe";
    UILabel *detail = [UILabel new];
    detail.text = @"The test app launched on this iPad.";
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
    app=root/"Payload/HengeProbe.app"
    app.mkdir(parents=True)
    (root/"main.m").write_text(DEMO)
    info={"CFBundleName":"HengeProbe","CFBundleDisplayName":"Henge Probe","CFBundleIdentifier":SAMPLE,
          "CFBundleShortVersionString":"1.0","CFBundleVersion":"1","CFBundleExecutable":"HengeProbe",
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
         "-fobjc-arc","-Oz","-framework","Foundation","-framework","UIKit",root/"main.m","-o",app/"HengeProbe"],
         "Demo compile",env)
    return app

def validate_input(path):
    need(path.is_file() and path.suffix.lower()==".ipa" and 0<path.stat().st_size<=MAX_IPA,"Expected an IPA up to 64 MiB.")
    with zipfile.ZipFile(path) as z:
        items=z.infolist()
        need(0<len(items)<=4096 and sum(i.file_size for i in items)<=256*1024*1024,"Archive exceeds the pilot limits.")
        seen=set()
        for i in items:
            fn=i.filename.rstrip("/")
            need("\\" not in fn and all(s not in ("",".","..") for s in fn.split("/")) and
                 not stat.S_ISLNK(i.external_attr>>16) and fn.casefold() not in seen and not (i.flag_bits&1),
                 "Unsafe, encrypted or duplicate ZIP member.")
            seen.add(fn.casefold())
        infos=[i for i in items if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist",i.filename)]
        need(len(infos)==1 and infos[0].file_size<=524288,"Expected one iOS application.")
        folder=infos[0].filename.rsplit("/",1)[0]
        need(all(not i.filename.startswith('Payload/') or i.filename=='Payload/' or i.filename.startswith(folder+'/') for i in items),
             "Multiple top-level payloads are unsupported.")
        meta=plistlib.loads(z.read(infos[0]))
        appid=meta.get("CFBundleIdentifier","")
        need(re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",appid) and len(appid)<=180 and
             meta.get("CFBundlePackageType")=="APPL","Invalid iOS app metadata.")
        return appid,folder,meta.get("CFBundleExecutable",""),folder+"/embedded.mobileprovision" in z.namelist()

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
    old=sp.run(["/usr/bin/codesign","-d","--entitlements",":-",str(app/exe)],capture_output=True)
    if old.stdout:
        need(not plistlib.loads(old.stdout),"App already declares entitlements. Supply a properly signed IPA to preserve its capabilities.")
    return app

def sign_and_zip(app,profile,identity,ent,root):
    shutil.copyfile(profile,app/"embedded.mobileprovision")
    plist=root/"signing.plist"
    plist.write_bytes(plistlib.dumps(ent))
    print("Signing with the matching guest Keychain identity. Approve codesign locally if prompted.",flush=True)
    run(["/usr/bin/codesign","--force","--sign",identity,"--timestamp=none","--generate-entitlement-der",
         "--entitlements",plist,app],"Signing")
    run(["/usr/bin/codesign","--verify","--strict",app],"Signature verification")
    result=root/"signed.ipa"
    with zipfile.ZipFile(result,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=2) as z:
        for entry in sorted(app.rglob("*")):
            if entry.is_file(): z.write(entry,entry.relative_to(root))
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

def send(path=None):
    token=secrets.token_hex(16)
    ipa="HengeInstall-"+token+".ipa"
    reply="HengeInstall-"+token+".reply"
    bid,sha,n="","",0
    if path:
        bid,_,_,hasprofile=validate_input(path)
        need(hasprofile,"Missing profile. Use --profile for a simple unsigned development app.")
        sha=digest_file(path)
        n=path.stat().st_size
        print(f"New install / {bid} / {n} bytes / SHA-256 prefix {sha[:16]}",flush=True)
    need(guest_http("HEAD",REQUEST)[0]==404,"A request is pending. Wait or remove only a stale HengeInstall.request from Shared.")
    req=json.dumps({"id":token,"op":"install" if path else "probe","bundle":bid,"size":n,"digest":sha}).encode()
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
            if code==404 and not previous and time.monotonic()-start<38:continue
            need(code==200,"No response. Check that the pilot Henge build is running and its dialogs are closed.")
            text=raw.decode("utf-8",errors="replace").strip()
            need(text.isprintable(),"Invalid control response.")
            if text!=previous: print(text,flush=True)
            previous=text
            if text.startswith("STOP "):return 1
            if text.startswith("OK "):
                expected="OK INSTALL VERIFIED" if path else "OK PROBE VERIFIED"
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

def main():
    ap=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    g=ap.add_mutually_exclusive_group()
    for name in ("probe","doctor","sample"):g.add_argument("--"+name,action="store_true")
    ap.add_argument("ipa",nargs="?",type=Path,help="fresh app IPA")
    ap.add_argument("--profile",type=Path,help="development .mobileprovision for signing")
    a=ap.parse_args()
    if (a.probe or a.sample or a.doctor) and a.ipa:ap.error("use a mode or an IPA path")
    if a.doctor or a.probe or not (a.sample or a.ipa):
        need(not a.profile or a.doctor,"Specify --sample or a simple IPA with --profile.")
        doctor()
        if a.doctor and a.profile:
            profile_info(a.profile,SAMPLE)
            print("SIGNING MATCH / certificate and sample app profile. Check iPad selection in Apple Developer.")
        return 0 if a.doctor else send()
    if a.sample:need(a.profile,"Use --sample --profile HengeProbe.mobileprovision")
    if not a.profile: return send(a.ipa)
    bid,folder,exe=(SAMPLE,None,None) if a.sample else validate_input(a.ipa)[:3]
    identity,ent=profile_info(a.profile,bid)
    with tempfile.TemporaryDirectory(prefix="henge-sign-",dir=Path.home()) as temp:
        root=Path(temp)
        app=make_sample(root) if a.sample else extract_simple(a.ipa,root,folder,exe)
        path=sign_and_zip(app,a.profile,identity,ent,root)
        return send(path)

if __name__=="__main__":
    try:sys.exit(main())
    except (ValueError,RuntimeError,KeyError,TypeError,zipfile.BadZipFile,plistlib.InvalidFileException,OSError,http.client.HTTPException) as exc:
        sys.exit("STOP "+str(exc))
    except KeyboardInterrupt:
        sys.exit("Interrupted. Check the iPad before trying another install.")
