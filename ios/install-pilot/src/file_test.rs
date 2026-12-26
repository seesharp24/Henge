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
}
