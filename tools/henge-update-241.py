#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check or update one pre-signed development IPA. Never sign, provision or install."""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import shutil
import struct
import sys
import tempfile
from types import SimpleNamespace
import unicodedata
import zipfile

guest = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("henge-auto-241.py"))))
need = guest.need
GROUPS = "com.apple.security.application-groups"
MARKER = "extended-update-v1"
MAX_CODE = 16 * 1024 * 1024


def local_settings():
    # Pre-signed input needs no private key or live Keychain identity.
    guest.state_folder()
    need(guest.SETTINGS.is_file() and not guest.SETTINGS.is_symlink(), "Missing local team and iPad settings.")
    cfg = json.loads(guest.SETTINGS.read_bytes())
    need(isinstance(cfg, dict) and all(isinstance(cfg.get(k), str) and cfg[k]
         for k in ("team", "device", "certificate")) and re.fullmatch("[a-zA-Z0-9]{1,32}", cfg["team"]),
         "Invalid local team or device settings.")
    return {key: cfg[key] for key in ("team", "device", "certificate")}


def unpack(path, root, previous):
    bid, folder, exe, embedded = guest.validate_input(path)
    need(embedded and guest.executable_name(exe), "Expected a pre-signed application.")
    new = guest.update_build(path, previous)
    with zipfile.ZipFile(path) as z:
        layout = guest.code_layout(z, folder)
        need(len(layout.extensions) <= 1, "Expected at most one direct extension.")
        binaries = layout.binaries(exe)
        prefixes = {}
        for item in z.infolist():
            need(item.filename.startswith(folder + "/") and not item.is_dir(),
                 "Expected regular files inside one application.")
            rel = item.filename[len(folder)+1:]
            parts = rel.split("/")
            need(len(parts) <= 64 and len(rel.encode()) <= 1024, "Excessive bundle path length or depth.")
            for index, part in enumerate(parts):
                need(not part.lower().endswith((".p8", ".p12", ".app", ".xpc", ".a")),
                     "Unexpected nested app, key or archive.")
                prefix = "/".join(parts[:index+1])
                key = unicodedata.normalize("NFC", prefix).casefold()
                need(prefixes.setdefault(key, prefix) == prefix, "Ambiguous bundle path.")
            code = rel in binaries
            if code:
                need(0 < item.file_size <= MAX_CODE, "Update executable exceeds 16 MiB.")
            dest = root / item.filename
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(item) as src, dest.open("xb") as dst:
                magic = src.read(8)
                need(code or (magic[:4] not in guest.MACH_MAGICS and magic != b"!<arch>\n"
                              and not magic.startswith(b"#!")), "Unexpected executable in update resources.")
                dst.write(magic)
                shutil.copyfileobj(src, dst, guest.BLOCK)
                need(dst.tell() == item.file_size, "Update member length mismatch.")
            dest.chmod(0o755 if code else 0o644)
    return root / folder, bid, exe, new, layout


def verify_signature(obj, team, expected=None):
    with tempfile.TemporaryDirectory() as d:
        prefix = Path(d) / "cert"
        requirement = 'anchor apple generic and certificate leaf[subject.OU] = "' + team + '"'
        guest.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, obj],
                  "Checking Apple signature and team")
        guest.run(["/usr/bin/codesign", "-d", "--extract-certificates=" + str(prefix), obj],
                  "Reading signer certificates")
        chain = sorted(Path(d).glob("cert[0-9]"))
        need(chain and chain[0].name == "cert0", "Missing signing certificate.")
        leaf = chain[0].read_bytes()
        if expected is None:
            args = [guest.SECURITY, "verify-cert", "-L", "-R", "offline", "-p", "codeSign"]
            for cert in chain:
                args.extend(["-c", cert])
            guest.run(args, "Checking local certificate validity")
        else:
            need(leaf == expected, "Nested code uses a different signing certificate.")
        return leaf


def verify_profile(profile, claims, bid, cfg, leaf, child=False):
    # Validate the actual signer against the current profile, even after a renewal.
    signer = dict(cfg, certificate=hashlib.sha256(leaf).hexdigest(), identity=guest.apple_identity(leaf))
    need(guest.matches_profile(profile, signer, bid) and profile["team_entitlement"] == cfg["team"],
         "Profile does not cover this team, device, app and valid development certificate.")
    need(isinstance(claims, dict) and claims.get(guest.TEAM_ID) == cfg["team"] and
         claims.get(guest.APP_ID) == profile["prefix"] + "." + bid, "Signing identity mismatch.")
    allowed = {guest.TEAM_ID, guest.APP_ID, guest.DEBUGGABLE}
    if not child:
        allowed.update((guest.INCREASED_MEMORY, GROUPS))
    need(set(claims) <= allowed and all(type(claims[k]) is bool
         for k in (guest.DEBUGGABLE, guest.INCREASED_MEMORY) if k in claims), "Unsupported development claims.")
    need(not claims.get(guest.INCREASED_MEMORY) or profile["increased_memory"],
         "Profile lacks increased memory capability.")
    if GROUPS in claims:
        groups = claims[GROUPS]
        need(isinstance(groups, list) and groups and isinstance(profile["app_groups"], list) and
             all(isinstance(g, str) and g.startswith("group.") and len(g) > 6 and g in profile["app_groups"]
                 for g in groups), "Profile does not authorize the signed App Groups.")


def verify(path, root, previous, cfg):
    app, bid, exe, new, layout = unpack(path, root, previous)
    leaf = verify_signature(app, cfg["team"])
    parent = plistlib.loads((app / "Info.plist").read_bytes())
    targets = [("", bid, exe)] + list(layout.extensions)
    for rel, target, binary in targets:
        obj = app / rel
        if rel:
            guest.check_target(target)
            meta = plistlib.loads((obj / "Info.plist").read_bytes())
            ext = meta.get("NSExtension")
            need(target.startswith(bid + ".") and meta.get("CFBundlePackageType") == "XPC!" and
                 meta.get("CFBundleVersion") == new and parent.get("CFBundleShortVersionString") and
                 meta.get("CFBundleShortVersionString") == parent["CFBundleShortVersionString"] and
                 isinstance(ext, dict) and ext.get("NSExtensionPointIdentifier"), "Extension identity or version mismatch.")
            verify_signature(obj, cfg["team"], leaf)
        guest.check_signed_identifier(obj, target)
        profile = guest.decode_profile(guest.read_profile(obj / "embedded.mobileprovision"))
        verify_profile(profile, guest.executable_claims(obj / binary), target, cfg, leaf, bool(rel))
        if not rel:
            prefix = profile["prefix"]
        else:
            need(profile["prefix"] == prefix, "Extension application prefix mismatch.")
    for rel in layout.libraries:
        verify_signature(app / rel, cfg["team"], leaf)
        need(guest.executable_claims(app / guest.library_binary(rel)) == {}, "Unexpected library entitlements.")
    for binary in layout.binaries(exe):
        with (app / binary).open("rb") as f:
            header = f.read(16)
        kind = 6 if binary.startswith("Frameworks/") else 2
        need(len(header) == 16 and struct.unpack("<II4xI", header) == (0xfeedfacf, 0x0100000c, kind),
             "Expected signed arm64 code.")
    guest.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", app], "Checking complete signed application")
    if hashlib.sha256(leaf).hexdigest() != cfg["certificate"]:
        print("WARNING / Unfamiliar valid signing certificate for the same team. Saved identity unchanged.")
    print(f"SIGNED UPDATE OK / {bid} / {previous} -> {new} / {len(layout.binaries(exe))} code objects")
    return bid


def update(path, bid, previous, digest):
    # The pinned transport returns a status and prints the validated host reply.
    # Consume only its final lookup line. Keep the original sender byte-for-byte.
    print("Confirm the read-only app lookup in Henge. Keep the Mac in front and SideStore closed.", flush=True)
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        status = guest.send(inspect=bid)
    lines = output.getvalue().splitlines()
    if status:
        print(next((line for line in lines if line.startswith("STOP ")), "STOP App inspection failed."))
        return status
    replies = [line.split(" / ") for line in lines if line.startswith("OK APP LOOKUP / ")]
    need(len(replies) == 1 and MARKER in replies[0] and replies[0][-1] == "VM running, JIT live",
         "Host lacks extended-update-v1. No IPA sent.")
    need(replies[0][1] == "build " + previous, "Installed build mismatch. No IPA sent.")
    print(" / ".join(replies[0]), flush=True)
    need(guest.digest_file(path) == digest, "Verified IPA changed. No IPA sent.")
    return guest.send_update(path, previous)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true", help="offline only, no transfer")
    modes.add_argument("--update", action="store_true", help="inspect, check and request in-place Upgrade")
    parser.add_argument("--from-build", required=True, help="expected installed CFBundleVersion")
    parser.add_argument("ipa", type=Path)
    args = parser.parse_args(argv)
    guest.build_number(args.from_build)
    cfg = local_settings()
    source = args.ipa.expanduser()
    need(source.is_file() and not source.is_symlink() and source.suffix.lower() == ".ipa" and
         0 < source.stat().st_size <= guest.MAX_IPA, "Expected one signed IPA up to 64 MiB.")
    with tempfile.TemporaryDirectory(prefix="henge-update-") as tmp:
        root = Path(tmp)
        path = root / "candidate.ipa"
        with source.open("rb") as src, path.open("xb") as dst:
            for chunk in iter(lambda: src.read(guest.BLOCK), b""):
                need(dst.tell() + len(chunk) <= guest.MAX_IPA, "IPA grew beyond transfer limit.")
                dst.write(chunk)
        path.chmod(0o400)
        digest = guest.digest_file(path)
        bid = verify(path, root, args.from_build, cfg)
        print(path.stat().st_size, "bytes / SHA-256", digest)
        if args.check:
            print("OFFLINE OK / installed state untested / no transfer")
            return 0
        fd = os.open(guest.STATE / "guest.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return update(path, bid, args.from_build, digest)
        finally:
            os.close(fd)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except ValueError as exc:
        sys.exit("STOP / " + (str(exc) if type(exc) is ValueError else "Invalid local data."))
    except BlockingIOError:
        sys.exit("STOP / Another guest operation is running.")
    except (OSError, TypeError, KeyError, IndexError, AttributeError, RuntimeError, zipfile.BadZipFile,
            plistlib.InvalidFileException, http.client.HTTPException):
        sys.exit("STOP / Local verification or connection failed. Inspect the installed build before retrying.")
