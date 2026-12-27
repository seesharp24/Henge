// SPDX-License-Identifier: GPL-2.0-or-later
//! Scope lookups to one user app. Check build and identity before and after Upgrade.
use super::Check;
use plist::{Dictionary, Value};
use std::{collections::{HashMap, HashSet}, fs::File, io::{Read, Seek}};

pub const ID: &str = "com.seesharp24.HengeFileTest241";
const SHARE: &str = "com.seesharp24.HengeShareTest241";
const CHILD: &str = "PlugIns/HengeShare.appex/";
const TEXT_KIT: &str = "Frameworks/HengeTextKit.framework/";
const TEAM: &str = "com.apple.developer.team-identifier";

fn string<'a>(d: &'a Dictionary, key: &str) -> Option<&'a str> {
    d.get(key)?.as_string()
}

fn valid_id(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric())
}

// The app ID prefix and team need independent checks. Never emit either value.
#[derive(PartialEq, Eq)]
struct Identity<'a> {
    team: &'a str,
    app: &'a str,
}

fn identity<'a>(d: &'a Dictionary, bid: &str) -> Check<Identity<'a>> {
    let team = string(d, TEAM).filter(|s| valid_id(s)).ok_or("missing or invalid team entitlement")?;
    let app = string(d, "application-identifier").ok_or("missing application identifier")?;
    if !matches!(app.split_once('.'), Some((prefix, suffix)) if valid_id(prefix) && suffix == bid) {
        return Err("invalid application identifier");
    }
    Ok(Identity { team, app })
}

fn record<'a>(apps: &'a HashMap<String, Value>, bid: &str) -> Check<&'a Dictionary> {
    // A scoped lookup can omit the target. Only distinct returned keys can collide.
    let mut matches = apps.iter().filter(|(key, _)| key.eq_ignore_ascii_case(bid));
    let (key, value) = matches.next().ok_or("Target app missing from lookup")?;
    if matches.next().is_some() {
        return Err("Target app ambiguous (multiple bundle IDs differ only in case)");
    }
    if key != bid { return Err("Target bundle ID capitalization mismatch"); }
    let d = value.as_dictionary().ok_or("Invalid target app lookup")?;
    if string(d, "CFBundleIdentifier") != Some(bid) {
        return Err("Target app identifier missing or inconsistent");
    }
    Ok(d)
}

fn installed_claims<'a>(d: &'a Dictionary, bid: &str) -> Check<&'a Dictionary> {
    if string(d, "ApplicationType") != Some("User") {
        return Err("user app type unconfirmed");
    }
    let ent = d.get("Entitlements").and_then(Value::as_dictionary).ok_or("missing entitlements")?;
    let result = identity(ent, bid)?;
    if d.contains_key("TeamIdentifier") && string(d, "TeamIdentifier") != Some(result.team) {
        return Err("conflicting team metadata");
    }
    Ok(ent)
}

pub fn inspect(apps: &HashMap<String, Value>) -> Check<String> {
    let d = record(apps, ID)?;
    let build = match string(d, "CFBundleVersion") {
        Some("1") => "1",
        Some("2") => "2",
        Some(_) => "other",
        None => "unavailable",
    };
    let check = installed_claims(d, ID).map(|_| "user app, team and application ID present")
        .unwrap_or_else(|reason| reason);
    let has = |key| if string(d, key).is_some() { "yes" } else { "no" };
    Ok(format!("FILE TEST LOOKUP / build {build} / {check} / version field {} / team field {}",
        has("CFBundleShortVersionString"), has("TeamIdentifier")))
}

fn build(s: &str) -> Option<[u32; 3]> {
    let mut parts = [0; 3];
    for (i, part) in s.split('.').enumerate() {
        if !(1..=9).contains(&part.len()) || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit()) { return None; }
        *parts.get_mut(i)? = part.parse().ok()?;
    }
    (parts[0] > 0).then_some(parts)
}

pub fn increasing(old: &str, new: &str) -> bool {
    matches!((build(old), build(new)), (Some(a), Some(b)) if a < b)
}

pub fn inspect_app(apps: &HashMap<String, Value>, bid: &str) -> Check<String> {
    let d = record(apps, bid)?;
    let count = installed_claims(d, bid)?.len();
    let version = string(d, "CFBundleVersion").filter(|v| build(v).is_some())
        .ok_or("Missing or unsupported installed build")?;
    Ok(format!("APP LOOKUP / build {version} / user app, team and application ID present / {count} claims / extended-update-v1"))
}

// Bound the read of a thin arm64 executable and locate only the
// XML entitlements slot in its LC_CODE_SIGNATURE. iPadOS validates the signature
// and profile. These claims are an additional mismatch check, not proof of trust.
fn claims(exe: &[u8]) -> Option<Dictionary> {
    signed_code(exe, 2)
}

// MH_EXECUTE requires a claims dictionary. MH_DYLIB must have no entitlement slots.
fn signed_code(exe: &[u8], kind: usize) -> Option<Dictionary> {
    fn word(data: &[u8], offset: usize) -> Option<[u8; 4]> {
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()
    }
    let le = |p| word(exe, p).map(u32::from_le_bytes).map(|n| n as usize);
    if le(0)? != 0xfeedfacf || le(4)? != 0x0100000c || le(12)? != kind { return None; }
    let mut pos = 32;
    let end = 32 + le(20)?;
    if end > exe.len() || le(16)? > 1024 { return None; }
    let mut signature = None;
    for _ in 0..le(16)? {
        let size = le(pos + 4)?;
        if size < 8 || pos + size > end { return None; }
        if le(pos)? == 0x1d {
            if size != 16 || signature.is_some() { return None; }
            let offset = le(pos + 8)?;
            if offset < end { return None; }
            signature = Some(exe.get(offset..offset + le(pos + 12)?)?);
        }
        pos += size;
    }
    if pos != end { return None; }
    let block = signature?;
    let be = |p| word(block, p).map(u32::from_be_bytes).map(|n| n as usize);
    if be(0)? != 0xfade0cc0 || be(4)? > block.len() || be(8)? > 64 { return None; }
    let mut ent = None;
    let mut directory = false;
    let table_end = 12 + 8 * be(8)?;
    if table_end > be(4)? { return None; }
    for i in (12..table_end).step_by(8) {
        let slot = be(i)?;
        if slot == 0 {
            let start = be(i + 4)?;
            if directory || start < table_end || be(start)? != 0xfade0c02 ||
                be(start+4)? < 8 || start + be(start+4)? > be(4)? { return None; }
            directory = true;
        }
        if kind == 6 && matches!(slot, 5 | 7) { return None; }
        if slot != 5 { continue; }
        let start = be(i + 4)?;
        if ent.is_some() || start < table_end || be(start)? != 0xfade7171 { return None; }
        let len = be(start + 4)?;
        if !(9..=32768).contains(&len) || start + len > be(4)? { return None; }
        ent = Some(plist::from_bytes(block.get(start+8..start+len)?).ok()?);
    }
    if !directory { return None; }
    if kind == 6 { Some(Dictionary::new()) } else { ent }
}

pub fn file_test(file: &mut File) -> Check<Dictionary> {
    const ROOT: &str = "Payload/FileTest.app/";
    let mut zip = zip::ZipArchive::new(&mut *file).map_err(|_| "Invalid File Test ZIP")?;
    // The fixture has no nested code, links, directories or alternative payloads.
    let allowed = ["FileTest", "Info.plist", "Transfer sample.bin", "PkgInfo",
                   "embedded.mobileprovision", "_CodeSignature/CodeResources"];
    if zip.len() != allowed.len() || zip.file_names().any(|n| !allowed.contains(&n.strip_prefix(ROOT).unwrap_or(""))) {
        return Err("Expected the standalone File Test layout");
    }
    let mut read = |name: &str, limit: u64| -> Check<Vec<u8>> {
        let mut data = Vec::new();
        zip.by_name(&format!("{ROOT}{name}")).map_err(|_| "Missing File Test entry")?
            .take(limit+1).read_to_end(&mut data).map_err(|_| "File Test entry read failed")?;
        if data.is_empty() || data.len() as u64 > limit {return Err("Invalid File Test entry size")}
        Ok(data)
    };
    let info: Dictionary = plist::from_bytes(&read("Info.plist", 524288)?).map_err(|_| "Invalid candidate plist")?;
    check_candidate(&info)?;
    let ent = claims(&read("FileTest", 2*1024*1024)?).ok_or("Cannot inspect candidate signing claims")?;
    identity(&ent, ID)?;
    if ent.len() != 2 {return Err("Unexpected File Test entitlements")}
    drop(zip);
    file.rewind().map_err(|_| "Cannot rewind candidate")?;
    Ok(ent)
}

fn check_candidate(info: &Dictionary) -> Check<()> {
    if string(info,"CFBundleIdentifier") != Some(ID) || string(info,"CFBundleExecutable") != Some("FileTest")
        || string(info,"CFBundleVersion") != Some("2") || string(info,"CFBundleShortVersionString") != Some("1.1") {
        return Err("Expected File Test version 1.1 build 2");
    }
    Ok(())
}

type Archive<'a> = zip::ZipArchive<&'a mut File>;

fn entry(zip: &mut Archive<'_>, path: &str, limit: u64) -> Check<Vec<u8>> {
    let file = zip.by_name(path).map_err(|_| "Missing update entry")?;
    if !(1..=limit).contains(&file.size()) { return Err("Invalid update entry size"); }
    let size = file.size();
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(size + 1).read_to_end(&mut bytes).map_err(|_| "Cannot read update entry")?;
    if bytes.len() as u64 != size { return Err("Invalid update entry length"); }
    Ok(bytes)
}

fn metadata(zip: &mut Archive<'_>, base: &str, kind: &str) -> Check<Dictionary> {
    let info: Dictionary = plist::from_bytes(&entry(zip, &format!("{base}Info.plist"), 524288)?)
        .map_err(|_| "Invalid update metadata")?;
    if string(&info, "CFBundlePackageType") != Some(kind) {
        return Err("Unexpected bundle type in update");
    }
    Ok(info)
}

fn signed_app(zip: &mut Archive<'_>, base: &str, info: &Dictionary, bid: &str, new: &str,
              code: &mut HashSet<String>) -> Check<Dictionary> {
    if string(info, "CFBundleIdentifier") != Some(bid) || string(info, "CFBundleVersion") != Some(new) {
        return Err("Candidate ID or build differs from approval");
    }
    let exe = string(info, "CFBundleExecutable").filter(|s| !s.is_empty() && !s.contains('/') &&
        s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_ .+-".contains(&b)))
        .ok_or("Invalid executable name")?;
    if !zip.by_name(&format!("{base}embedded.mobileprovision")).is_ok_and(|f| (1..=4*1024*1024).contains(&f.size())) {
        return Err("Missing update provisioning profile");
    }
    let path = format!("{base}{exe}");
    let ent = claims(&entry(zip, &path, 16*1024*1024)?)
        .ok_or("Cannot inspect update signing claims")?;
    identity(&ent, bid)?;
    code.insert(path);
    Ok(ent)
}

fn library(zip: &mut Archive<'_>, path: String, code: &mut HashSet<String>) -> Check<()> {
    signed_code(&entry(zip, &path, 16*1024*1024)?, 6).ok_or("Invalid signed dynamic library")?;
    code.insert(path);
    Ok(())
}

// zip 6 indexes by name, so an exact duplicate can disappear from file_names().
// These bounded updates use a single disk and a conventional central directory.
fn finish_archive(zip: Archive<'_>) -> Check<()> {
    let count = zip.len();
    let offset = 22 + zip.comment().len() as i64;
    let file = zip.into_inner();
    let mut end = [0u8; 12];
    file.seek(std::io::SeekFrom::End(-offset)).and_then(|_| file.read_exact(&mut end))
        .map_err(|_| "Cannot read update directory")?;
    if &end[..8] != b"PK\x05\x06\0\0\0\0" || end[8..10] != end[10..12] ||
        u16::from_le_bytes([end[10], end[11]]) as usize != count {
        return Err("Duplicate or inconsistent update directory");
    }
    file.rewind().map_err(|_| "Cannot rewind candidate")?;
    Ok(())
}

// Reject additional executable code disguised as a resource. Read only the magic.
fn check_resources(zip: &mut Archive<'_>, code: &HashSet<String>) -> Check<()> {
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|_| "Invalid update entry")?;
        if f.unix_mode().is_some_and(|m| !matches!(m & 0o170000, 0 | 0o100000)) {
            return Err("Expected regular update files");
        }
        if code.contains(f.name()) { continue; }
        let mut magic = [0u8; 8];
        let n = f.size().min(8) as usize;
        f.read_exact(&mut magic[..n]).map_err(|_| "Cannot inspect update resource")?;
        let word = u32::from_be_bytes(magic[..4].try_into().unwrap());
        if magic.starts_with(b"#!") || &magic == b"!<arch>\n" ||
           matches!(word, 0xfeedface | 0xcefaedfe | 0xfeedfacf | 0xcffaedfe |
                    0xcafebabe | 0xbebafeca | 0xcafebabf | 0xbfbafeca) {
            return Err("Unexpected code outside update executables");
        }
    }
    Ok(())
}

// The parent is compared in full against the installed record. A child has no
// equivalent independent record, so only identity and debug claims are allowed.
fn capabilities(ent: &Dictionary, child: bool) -> Check<()> {
    for (key, value) in ent {
        let valid = match key.as_str() {
            TEAM | "application-identifier" => true, // already checked by identity()
            "get-task-allow" => value.as_boolean().is_some(),
            "com.apple.developer.kernel.increased-memory-limit" if !child => value.as_boolean().is_some(),
            "com.apple.security.application-groups" if !child => value.as_array().is_some_and(|groups|
                !groups.is_empty() && groups.iter().all(|g| g.as_string().is_some_and(|s| s.starts_with("group.") && s.len() > 6))),
            _ => false,
        };
        if !valid { return Err("Unsupported update entitlements"); }
    }
    Ok(())
}

// Accept flat iOS development apps. iPadOS still verifies the actual
// signatures and profiles. Never extract or execute code from this archive.
pub fn candidate(file: &mut File, bid: &str, new: &str) -> Check<Dictionary> {
    if (bid.eq_ignore_ascii_case(SHARE) && bid != SHARE) ||
        bid.eq_ignore_ascii_case(&format!("{SHARE}.Share")) {
        return Err("Update the original containing Share app");
    }
    let mut zip = zip::ZipArchive::new(&mut *file).map_err(|_| "Invalid update ZIP")?;
    let root = zip.file_names().find_map(|name| {
        let base = name.strip_suffix("Info.plist")?;
        (base.starts_with("Payload/") && base.ends_with(".app/") &&
            base.matches('/').count() == 2).then(|| base.to_owned())
    }).ok_or("Missing update app")?;
    let mut frameworks = HashSet::new();
    let mut libraries = Vec::new();
    let mut helper = None;
    for name in zip.file_names() {
        let path = name.strip_prefix(&root).ok_or("Unexpected file outside update app")?;
        if path.len() > 1024 || path.split('/').count() > 64 || path.split('/').any(|p| p.is_empty()) {
            return Err("Invalid update member");
        }
        let mut parts = path.split('/');
        let folder = parts.next().unwrap_or("");
        let nested = parts.next().unwrap_or("");
        let extension = folder == "PlugIns" && nested.strip_suffix(".appex").is_some_and(|s|
            !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_ .+-".contains(&c)));
        let framework = folder == "Frameworks" && nested.strip_suffix(".framework").is_some_and(|s|
            !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_+-".contains(&c)));
        let dylib = bid != SHARE && folder == "Frameworks" && parts.next().is_none() &&
            nested.strip_suffix(".dylib").is_some_and(|s| !s.is_empty() &&
                s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_+.-".contains(&c)));
        if (folder.eq_ignore_ascii_case("PlugIns") && !extension) ||
           (folder.eq_ignore_ascii_case("Frameworks") && !framework && !dylib) {
            return Err("Unexpected extension or library in update");
        }
        if extension {
            let base = format!("PlugIns/{nested}/");
            if !path.starts_with(&base) || (bid == SHARE && base != CHILD) ||
                helper.as_ref().is_some_and(|prior| prior != &base) {
                return Err("Expected one direct app extension");
            }
            helper = Some(base);
        }
        if dylib { libraries.push(name.to_owned()); }
        if framework { frameworks.insert(nested.to_owned()); }
        for (i, part) in path.split('/').enumerate() {
            let p = part.to_ascii_lowercase();
            if p.ends_with(".app") || p.ends_with(".xpc") || p.ends_with(".p8") || p.ends_with(".p12") || p.ends_with(".a") ||
               (p.ends_with(".dylib") && !(i == 1 && dylib)) ||
               (p.ends_with(".appex") && !(i == 1 && extension)) ||
               (p.ends_with(".framework") && !(i == 1 && framework)) ||
               (p.ends_with(".mobileprovision") && path != "embedded.mobileprovision" &&
                !(extension && path == format!("PlugIns/{nested}/embedded.mobileprovision"))) {
                return Err("Unsupported nested update layout");
            }
        }
    }
    let mut code = HashSet::new();
    let info = metadata(&mut zip, &root, "APPL")?;
    let ent = signed_app(&mut zip, &root, &info, bid, new, &mut code)?;
    capabilities(&ent, false)?;
    for path in libraries { library(&mut zip, path, &mut code)?; }
    for name in &frameworks {
        let base = format!("{root}Frameworks/{name}/");
        let fw = metadata(&mut zip, &base, "FMWK")?;
        let exe = name.trim_end_matches(".framework");
        if string(&fw,"CFBundleExecutable") != Some(exe) ||
            !string(&fw,"CFBundleIdentifier").is_some_and(super::alnum_id) ||
            (bid == SHARE && (base != format!("{root}{TEXT_KIT}") ||
                string(&fw,"CFBundleIdentifier") != Some("com.seesharp24.HengeTextKit241"))) {
            return Err("Invalid embedded framework");
        }
        library(&mut zip, format!("{base}{exe}"), &mut code)?;
    }
    if bid == SHARE && (helper.is_none() || ent.len() != 2) {
        return Err("Expected the original Share app and extension");
    }
    if let Some(relative) = helper {
        let base = format!("{root}{relative}");
        let child = metadata(&mut zip, &base, "XPC!")?;
        let id = string(&child, "CFBundleIdentifier").filter(|s| super::alnum_id(s) &&
            s.starts_with(&format!("{bid}."))).ok_or("Extension ID outside parent")?;
        let child_ent = signed_app(&mut zip, &base, &child, id, new, &mut code)?;
        capabilities(&child_ent, true)?;
        let a = identity(&ent, bid)?;
        let b = identity(&child_ent, id)?;
        let extension = child.get("NSExtension").and_then(Value::as_dictionary)
            .ok_or("Missing extension metadata")?;
        let version = string(&info, "CFBundleShortVersionString").filter(|v| !v.is_empty())
            .ok_or("Missing parent version")?;
        if a.team != b.team || a.app.strip_suffix(bid) != b.app.strip_suffix(id) ||
            string(&child,"CFBundleShortVersionString") != Some(version) ||
            !string(extension,"NSExtensionPointIdentifier").is_some_and(super::alnum_id) {
            return Err("Extension identity, version or extension point mismatch");
        }
        if bid == SHARE && (id != format!("{bid}.Share") || child_ent.len() != 2 ||
            frameworks.len() != 1 || string(&info,"CFBundleExecutable") != Some("ShareTest") ||
            string(&child,"CFBundleExecutable") != Some("HengeShare") ||
            string(extension,"NSExtensionPointIdentifier") != Some("com.apple.share-services") ||
            string(extension,"NSExtensionPrincipalClass") != Some("HengeShare.ShareViewController")) {
            return Err("Share extension differs from the approved app");
        }
    }
    check_resources(&mut zip, &code)?;
    finish_archive(zip)?;
    Ok(ent)
}

// Compare identity on the initial lookup, immediately before Upgrade, and after
// reconnecting. An absent target must never fall through to a fresh install.
pub fn check(apps: &HashMap<String, Value>, bid: &str, ent: &Dictionary, build: &str) -> Check<()> {
    let d = record(apps, bid)?;
    if string(d,"CFBundleVersion") != Some(build) {return Err("Installed build mismatch")}
    let installed = installed_claims(d, bid)?;
    if identity(installed, bid)? != identity(ent, bid)? {return Err("Target signing identity mismatch")}
    // Never add or lose a capability on a general update.
    if bid != ID && installed != ent {
        return Err("Installed entitlements differ from this development app");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> HashMap<String, Value> {
        let mut ent = Dictionary::new();
        ent.insert(TEAM.into(), "TESTTEAM".into());
        ent.insert("application-identifier".into(), format!("OTHER.{ID}").into());
        let mut d = Dictionary::new();
        d.insert("CFBundleIdentifier".into(), ID.into());
        d.insert("CFBundleVersion".into(), "1".into());
        d.insert("ApplicationType".into(), "User".into());
        d.insert("Entitlements".into(), ent.into());
        HashMap::from([(ID.into(), d.into())])
    }

    #[test]
    fn only_report_fixed_diagnostics() {
        let mut apps = fixture();
        let reply = inspect(&apps).unwrap();
        assert!(reply.contains("build 1 / user app"));
        assert!(!reply.contains("TESTTEAM") && !reply.contains("OTHER"));
        let d = apps.get_mut(ID).unwrap().as_dictionary_mut().unwrap();
        d.insert("CFBundleVersion".into(), "private text".into());
        d.remove("Entitlements");
        let reply = inspect(&apps).unwrap();
        assert!(reply.contains("build other / missing entitlements") && !reply.contains("private"));
    }

    #[test]
    fn distinguish_missing_ambiguous_and_mismatched_lookups() {
        let mut apps = fixture();
        let exact = apps.remove(ID).unwrap();
        let ent = exact.as_dictionary().unwrap()["Entitlements"].as_dictionary().unwrap();
        let rejected = |apps: &HashMap<String, Value>, reason: &'static str| {
            assert_eq!(inspect(apps).unwrap_err(), reason);
            assert_eq!(inspect_app(apps, ID).unwrap_err(), reason);
            assert_eq!(check(apps, ID, ent, "1").unwrap_err(), reason);
        };
        rejected(&apps, "Target app missing from lookup");
        apps.insert("org.example.Other".into(), false.into());
        rejected(&apps, "Target app missing from lookup");
        apps.insert(ID.to_ascii_lowercase(), exact.clone());
        rejected(&apps, "Target bundle ID capitalization mismatch");
        apps.insert(ID.into(), exact.clone());
        rejected(&apps, "Target app ambiguous (multiple bundle IDs differ only in case)");
        apps.remove(&ID.to_ascii_lowercase());
        assert!(check(&apps, ID, ent, "1").is_ok());
        apps.insert(ID.into(), false.into());
        rejected(&apps, "Invalid target app lookup");
    }

    #[test]
    fn exact_transition_only() {
        let mut apps = fixture();
        let ent = apps[ID].as_dictionary().unwrap()["Entitlements"].as_dictionary().unwrap().clone();
        assert!(check(&apps,ID,&ent,"1").is_ok());
        assert!(check(&apps,ID,&ent,"2").is_err()); // Complete with old build is a no-op.
        assert!(check(&HashMap::new(),ID,&ent,"1").is_err());
        for (key, val) in [(TEAM,"WRONG".to_string()), ("application-identifier",format!("WRONG.{ID}"))] {
            let mut bad = ent.clone();
            bad.insert(key.into(),val.into());
            assert!(check(&apps,ID,&bad,"1").is_err());
        }
        apps.get_mut(ID).unwrap().as_dictionary_mut().unwrap().insert("CFBundleVersion".into(),"2".into());
        assert!(check(&apps,ID,&ent,"1").is_err());
        assert!(check(&apps,ID,&ent,"2").is_ok());
        let d = apps.get_mut(ID).unwrap().as_dictionary_mut().unwrap();
        d.insert("CFBundleExecutable".into(), "FileTest".into());
        d.insert("CFBundleShortVersionString".into(), "1.1".into());
        assert!(check_candidate(d).is_ok());
        for v in ["","0","1","02","2.0","3"] {
            d.insert("CFBundleVersion".into(),v.into());
            assert!(check_candidate(d).is_err());
        }
        d.remove("CFBundleVersion");
        assert!(check_candidate(d).is_err());
        d.insert("ApplicationType".into(),"System".into());
        assert!(installed_claims(d, ID).is_err());
    }
    #[test]
    fn general_update_checks_the_exact_installed_record() {
        let mut apps = fixture();
        let mut app = apps.remove(ID).unwrap().into_dictionary().unwrap();
        app.insert("CFBundleIdentifier".into(), SHARE.into());
        let claims = app.get_mut("Entitlements").unwrap().as_dictionary_mut().unwrap();
        claims.insert("application-identifier".into(), format!("OTHER.{SHARE}").into());
        let ent = claims.clone();
        apps.insert(SHARE.into(),app.into());
        let reply = inspect_app(&apps, SHARE).unwrap();
        assert!(reply.contains("build 1") && reply.contains("2 claims") && !reply.contains("TESTTEAM"));
        assert!(check(&apps,SHARE,&ent,"1").is_ok());
        assert!(check(&apps,SHARE,&ent,"2").is_err());
        assert!(check(&apps,ID,&ent,"1").is_err());
        let app = apps.get_mut(SHARE).unwrap().as_dictionary_mut().unwrap();
        app.insert("TeamIdentifier".into(),"WRONG".into());
        assert!(check(&apps,SHARE,&ent,"1").is_err());
        let app = apps.get_mut(SHARE).unwrap().as_dictionary_mut().unwrap();
        app.remove("TeamIdentifier");
        app.get_mut("Entitlements").unwrap().as_dictionary_mut().unwrap()
            .insert("keychain-access-groups".into(),Value::Array(vec![]));
        assert!(check(&apps,SHARE,&ent,"1").is_err());
    }
    #[test]
    fn extended_claims_follow_the_installed_user_app() {
        let id = "org.example.Editor";
        let groups = "com.apple.security.application-groups";
        let mut app = fixture().remove(ID).unwrap().into_dictionary().unwrap();
        app.insert("CFBundleIdentifier".into(), id.into());
        let ent = app.get_mut("Entitlements").unwrap().as_dictionary_mut().unwrap();
        ent.insert("application-identifier".into(), format!("OTHER.{id}").into());
        ent.insert("get-task-allow".into(), true.into());
        ent.insert(groups.into(), Value::Array(vec!["group.example".into()]));
        let candidate = ent.clone();
        let mut apps = HashMap::from([(id.to_owned(), app.into())]);
        assert!(capabilities(&candidate, false).is_ok());
        assert!(capabilities(&candidate, true).is_err());
        assert!(inspect_app(&apps, id).unwrap().ends_with(" / extended-update-v1"));
        assert!(check(&apps, id, &candidate, "1").is_ok());
        assert!(check(&apps, id, &candidate, "2").is_err());
        for (key, value) in [(groups, Value::Array(vec!["group.other".into()])),
             ("application-identifier", format!("CHANGED.{id}").into()), (TEAM, "WRONG".into()),
             ("com.apple.developer.kernel.increased-memory-limit", true.into())] {
            let mut altered = candidate.clone();
            altered.insert(key.into(), value);
            assert!(check(&apps, id, &altered, "1").is_err());
        }
        let mut lost = candidate.clone();
        lost.remove(groups);
        assert!(check(&apps, id, &lost, "1").is_err());
        apps.get_mut(id).unwrap().as_dictionary_mut().unwrap().insert("CFBundleVersion".into(), "2".into());
        assert!(check(&apps, id, &candidate, "2").is_ok());
        assert!(check(&apps, id, &candidate, "1").is_err());
        apps.insert(id.to_lowercase(), false.into());
        assert!(check(&apps, id, &candidate, "2").is_err());
        assert!(check(&HashMap::new(), id, &candidate, "2").is_err());
    }

    #[test]
    fn reject_malformed_code() {
        for len in 0..80 { assert!(claims(&vec![0xff;len]).is_none()); }
    }
}
