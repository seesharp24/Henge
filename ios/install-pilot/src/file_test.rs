// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed scope for the first update experiment. No arbitrary device queries.
use super::Check;
use plist::{Dictionary, Value};
use std::collections::HashMap;

pub const ID: &str = "com.seesharp24.HengeFileTest241";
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

fn identity(d: &Dictionary) -> Check<Identity<'_>> {
    let team = string(d, TEAM).filter(|s| valid_id(s)).ok_or("missing or invalid team entitlement")?;
    let app = string(d, "application-identifier").ok_or("missing application identifier")?;
    if !matches!(app.split_once('.'), Some((prefix, ID)) if valid_id(prefix)) {
        return Err("invalid application identifier");
    }
    Ok(Identity { team, app })
}

fn record(apps: &HashMap<String, Value>) -> Check<&Dictionary> {
    if apps.keys().filter(|k| k.eq_ignore_ascii_case(ID)).count() != 1 {
        return Err("File Test missing or ambiguous");
    }
    let d = apps.get(ID).and_then(Value::as_dictionary).ok_or("Invalid File Test lookup")?;
    if string(d, "CFBundleIdentifier") != Some(ID) {
        return Err("File Test identifier missing or inconsistent");
    }
    Ok(d)
}

fn installed_identity(d: &Dictionary) -> Check<Identity<'_>> {
    if string(d, "ApplicationType") != Some("User") {
        return Err("user app type unconfirmed");
    }
    let ent = d.get("Entitlements").and_then(Value::as_dictionary).ok_or("missing entitlements")?;
    let result = identity(ent)?;
    if d.contains_key("TeamIdentifier") && string(d, "TeamIdentifier") != Some(result.team) {
        return Err("conflicting team metadata");
    }
    Ok(result)
}

pub fn inspect(apps: &HashMap<String, Value>) -> Check<String> {
    let d = record(apps)?;
    let build = match string(d, "CFBundleVersion") {
        Some("1") => "1",
        Some("2") => "2",
        Some(_) => "other",
        None => "unavailable",
    };
    let check = installed_identity(d).map(|_| "user app, team and application ID present")
        .unwrap_or_else(|reason| reason);
    let has = |key| if string(d, key).is_some() { "yes" } else { "no" };
    Ok(format!("FILE TEST LOOKUP / build {build} / {check} / version field {} / team field {}",
        has("CFBundleShortVersionString"), has("TeamIdentifier")))
}

// This fixture is a thin arm64 executable. Bound the read and locate only the
// XML entitlements slot in its LC_CODE_SIGNATURE. iPadOS validates the signature
// and profile. These claims are an additional mismatch check, not proof of trust.
fn claims(exe: &[u8]) -> Option<Dictionary> {
    fn word(data: &[u8], offset: usize) -> Option<[u8; 4]> {
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()
    }
    let le = |p| word(exe, p).map(u32::from_le_bytes).map(|n| n as usize);
    if le(0)? != 0xfeedfacf || le(4)? != 0x0100000c || le(12)? != 2 { return None; }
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
    let table_end = 12 + 8 * be(8)?;
    if table_end > be(4)? { return None; }
    for i in (12..table_end).step_by(8) {
        if be(i)? != 5 { continue; }
        let start = be(i + 4)?;
        if ent.is_some() || start < table_end || be(start)? != 0xfade7171 { return None; }
        let len = be(start + 4)?;
        if !(9..=32768).contains(&len) || start + len > be(4)? { return None; }
        ent = Some(plist::from_bytes(block.get(start+8..start+len)?).ok()?);
    }
    ent
}

pub fn candidate(file: &mut std::fs::File) -> Check<Dictionary> {
    use std::io::{Read, Seek};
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
    identity(&ent)?;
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

// Compare identity on the initial lookup, immediately before Upgrade, and after
// reconnecting. An absent target must never fall through to a fresh install.
pub fn check(apps: &HashMap<String, Value>, ent: &Dictionary, build: &str) -> Check<()> {
    let d = record(apps)?;
    if string(d,"CFBundleVersion") != Some(build) {return Err("File Test build mismatch")}
    if installed_identity(d)? != identity(ent)? {return Err("File Test signing identity mismatch")}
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
        apps.insert(ID.to_lowercase(), false.into());
        assert!(inspect(&apps).is_err());
        assert!(inspect(&HashMap::new()).is_err());
    }

    #[test]
    fn exact_transition_only() {
        let mut apps = fixture();
        let ent = apps[ID].as_dictionary().unwrap()["Entitlements"].as_dictionary().unwrap().clone();
        assert!(check(&apps,&ent,"1").is_ok());
        assert!(check(&apps,&ent,"2").is_err()); // Complete with old build is a no-op.
        assert!(check(&HashMap::new(),&ent,"1").is_err());
        for (key, val) in [(TEAM,"WRONG".to_string()), ("application-identifier",format!("WRONG.{ID}"))] {
            let mut bad = ent.clone();
            bad.insert(key.into(),val.into());
            assert!(check(&apps,&bad,"1").is_err());
        }
        apps.get_mut(ID).unwrap().as_dictionary_mut().unwrap().insert("CFBundleVersion".into(),"2".into());
        assert!(check(&apps,&ent,"1").is_err());
        assert!(check(&apps,&ent,"2").is_ok());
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
        assert!(installed_identity(d).is_err());
    }
    #[test]
    fn reject_malformed_code() {
        for len in 0..80 { assert!(claims(&vec![0xff;len]).is_none()); }
    }
}