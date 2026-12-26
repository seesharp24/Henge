// SPDX-License-Identifier: GPL-2.0-or-later
//! Foreground pilot. No PIN flow, discovery, app inventory or uninstall. Only File Test 1 -> 2 may upgrade.
//! The iPad host supplies the existing pairing and a port confirmed by the JIT helper.
#[cfg(not(test))]
mod husk;
#[cfg(not(test))]
mod peer;
mod file_test;

use idevice::{
    RsdService, afc::{AfcClient, opcode::AfcFopenMode},
    installation_proxy::InstallationProxyClient as Installer,
    remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket, connect_tls_psk_tunnel_native},
    rsd::RsdHandshake, tcp::adapter::Adapter,
};
use sha2::{Digest, Sha256};
use std::{cell::Cell, ffi::{CStr, c_char}, fs::File, io::{Read, Seek}, net::{IpAddr, Ipv4Addr},
          time::Duration};
use tokio::{net::TcpStream, time::timeout};

const DEVICE: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const CHUNK: usize = 128 * 1024;
type Check<T> = Result<T, &'static str>;

fn alnum_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 180 && s.split('.').count() > 1 &&
        s.split('.').all(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}
fn hex_id(s: &str,n: usize) -> bool {
    s.len()==n && s.bytes().all(|c| c.is_ascii_hexdigit())
}

// The guest does not choose the path used on the device, the endpoint or the host identity.
// Verify the actual archive the user approved. No IPA contents are extracted by Henge.
fn package(path: &str, bid: &str, host: &str, expected: &str) -> Check<File> {
    if !alnum_id(bid) || bid.eq_ignore_ascii_case(host) || !hex_id(expected,64) {
        return Err("Invalid target or fingerprint");
    }
    let meta=std::fs::symlink_metadata(path).map_err(|_| "Missing staged IPA")?;
    if !meta.is_file() || !(1..=MAX_BYTES).contains(&meta.len()) {return Err("IPA must be a regular file up to 64 MiB")}
    let mut f=File::open(path).map_err(|_| "Cannot open staged IPA")?;
    let mut sha=Sha256::new();
    let mut buf=vec![0u8;CHUNK];
    loop {
        let n=f.read(&mut buf).map_err(|_| "IPA read failed")?;
        if n==0 {break}
        sha.update(&buf[..n]);
    }
    if format!("{:x}",sha.finalize())!=expected {return Err("IPA fingerprint mismatch")}
    f.rewind().map_err(|_| "Cannot rewind IPA")?;
    {
        let mut zip=zip::ZipArchive::new(&mut f).map_err(|_| "Invalid IPA ZIP")?;
        if zip.len()>4096 {return Err("Too many entries for the pilot")}
        let mut root=String::new();
        let mut info=false;
        let mut provision=false;
        let mut seen=std::collections::HashSet::new();
        let mut total=0u64;
        for i in 0..zip.len() {
            let entry=zip.by_index(i).map_err(|_| "Unsupported ZIP entry")?;
            total=total.saturating_add(entry.size());
            let name=entry.name().to_string();
            if total>256*1024*1024 || entry.enclosed_name().is_none() || name.contains('\\') ||
                name.split('/').any(|s| s=="." || s=="..") ||
                !seen.insert(name.to_ascii_lowercase()) ||
                entry.unix_mode().is_some_and(|m| m&0o170000==0o120000) {
                return Err("Unsafe, duplicate or oversized ZIP entry")
            }
            if name=="Payload/" || !name.starts_with("Payload/") {continue}
            let (_,rest)=name.split_once('/').ok_or("Missing Payload")?;
            let (app,part)=rest.split_once('/').ok_or("Invalid app directory")?;
            if !app.ends_with(".app") || (!root.is_empty() && root!=app) {return Err("Expected one iOS app")}
            if root.is_empty() {root=app.to_owned()}
            if part=="embedded.mobileprovision" && entry.size()>0 {provision=true}
            if part=="Info.plist" {
                if info || entry.size()>524288 {return Err("Invalid Info.plist size")}
                let mut bytes=Vec::new();
                entry.take(524289).read_to_end(&mut bytes).map_err(|_| "Cannot read Info.plist")?;
                if bytes.len()>524288 {return Err("Oversized Info.plist")}
                let dict:plist::Dictionary=plist::from_bytes(&bytes).map_err(|_| "Malformed Info.plist")?;
                if dict.get("CFBundleIdentifier").and_then(|v|v.as_string())!=Some(bid) ||
                   dict.get("CFBundlePackageType").and_then(|v|v.as_string())!=Some("APPL") {
                    return Err("App ID differs from the approved request")
                }
                info=true;
            }
        }
        if !info || !provision {return Err("Missing application metadata or mobileprovision")}
    }
    f.rewind().map_err(|_| "Cannot rewind verified IPA")?;
    Ok(f)
}

async fn stage(afc:&mut AfcClient, path:&str, file:&mut File) -> Check<()> {
    let expected=file.metadata().map_err(|_| "Cannot stat upload")?.len();
    let mut fd=afc.open(path,AfcFopenMode::WrOnly).await.map_err(|_| "AFC open failed")?;
    let result:Check<()> = async {
        let mut buf=vec![0u8;CHUNK];
        loop {
            let n=file.read(&mut buf).map_err(|_| "Reading staged IPA failed")?;
            if n==0 {break}
            fd.write_entire(&buf[..n]).await.map_err(|_| "AFC chunk write failed")?;
        }
        Ok(())
    }.await;
    let closed=fd.close().await;
    result?;
    closed.map_err(|_| "AFC close failed")?;
    let actual=afc.get_file_info(path).await.map_err(|_| "AFC stat failed")?;
    if actual.size as u64 != expected {return Err("AFC upload length mismatch")}
    Ok(())
}
fn classify_install(reason:&str)->&'static str {
    let r=reason.to_ascii_lowercase();
    if r.contains("0xe8008015") || r.contains("provision") { "iPadOS rejected the provisioning profile. Check device, ID, certificate and expiry" }
    else if r.contains("entitlement") || r.contains("0xe8008016") { "iPadOS rejected app entitlements" }
    else if r.contains("verif") || r.contains("signature") { "iPadOS rejected the app signature" }
    else if r.contains("disk") || r.contains("space") { "iPadOS reported a storage issue" }
    else { "Installation Proxy failed. Check the iPad before retrying" }
}

fn validate_request(op:&str, bid:&str, own:&str, size:u64, path:&str, hash:&str) -> Check<()> {
    if !bid.is_empty() && (bid.eq_ignore_ascii_case(own) ||
        bid.eq_ignore_ascii_case(&format!("{own}.JITHelper")) ||
        bid.eq_ignore_ascii_case("com.henge.app") || bid.eq_ignore_ascii_case("com.henge.app.JITHelper")) {
        return Err("Henge and its helper are protected");
    }
    let archive = (1..=MAX_BYTES).contains(&size) && !path.is_empty() && alnum_id(bid) && hex_id(hash,64);
    match op {
        "probe" if bid.is_empty() && size==0 && path.is_empty() && hash.is_empty() => Ok(()),
        "inspect-file-test-v1" if bid==file_test::ID && size==0 && path.is_empty() && hash.is_empty() => Ok(()),
        "install" if archive => Ok(()),
        "prepare-file-test-v1" | "upgrade-file-test-v1" if archive && bid == file_test::ID => Ok(()),
        _ => Err("Invalid operation or target"),
    }
}

struct Job<'a> {
    op:&'a str, size:u64, data:&'a [u8], port:u16, own:&'a str, path:&'a str, bid:&'a str, hash:&'a str, nonce:&'a str,
}
async fn run(j:Job<'_>, step:&Cell<&'static str>) -> Check<String> {
    if !(1..=65536).contains(&j.data.len()) || j.port==0 || !alnum_id(j.own) || !hex_id(j.nonce,32) {
        return Err("Invalid handoff parameters")
    }
    validate_request(j.op,j.bid,j.own,j.size,j.path,j.hash)?;
    let mut input=if j.path.is_empty() {None} else {Some(package(j.path,j.bid,j.own,j.hash)?)};
    if let Some(f)=&input {
        if f.metadata().map_err(|_|"Cannot stat approved file")?.len()!=j.size {
            return Err("IPA size differs from approval");
        }
    }
    let candidate = match j.op {
        "prepare-file-test-v1" | "upgrade-file-test-v1" =>
            Some(file_test::candidate(input.as_mut().ok_or("Missing File Test IPA")?)?),
        _ => None,
    };
    step.set("pairing record");
    let mut record=RpPairingFile::from_bytes(j.data).map_err(|_| "Remote pairing file format unsupported")?;
    step.set("connect to JIT pairing service");
    let socket=TcpStream::connect((DEVICE,j.port)).await.map_err(|_| "Cannot reach the JIT pairing service")?;
    let mut peer=RemotePairingClient::new(RpPairingSocket::new(socket),"Henge");
    step.set("verify existing pairing");
    peer.attempt_pair_verify().await.map_err(|_| "Remote pairing handshake failed")?;
    peer.validate_pairing(&mut record).await.map_err(|_| "Existing pairing was rejected. No re-pair attempted")?;
    step.set("create authenticated tunnel");
    let port=peer.create_tcp_listener().await.map_err(|_| "The device declined the tunnel")?;
    let tcp=TcpStream::connect((DEVICE,port)).await.map_err(|_| "Tunnel connection failed")?;
    let tunnel=connect_tls_psk_tunnel_native(tcp,peer.encryption_key()).await.map_err(|_| "Tunnel setup failed")?;
    let local:IpAddr=tunnel.info.client_address.parse().map_err(|_| "Tunnel client address invalid")?;
    let remote:IpAddr=tunnel.info.server_address.parse().map_err(|_| "Tunnel peer address invalid")?;
    let mtu=tunnel.info.mtu as usize;
    let rp=tunnel.info.server_rsd_port;
    let mut stack=Adapter::new(Box::new(tunnel.into_inner()),local,remote);
    stack.set_mss(mtu.saturating_sub(60));
    let mut adapter=stack.to_async_handle();
    step.set("remote service discovery");
    let stream=adapter.connect(rp).await.map_err(|_| "RSD connection failed")?;
    let mut rsd=RsdHandshake::new(stream).await.map_err(|_| "RSD handshake failed")?;
    step.set("Installation Proxy");
    let mut inst=Installer::connect_rsd(&mut adapter,&mut rsd).await.map_err(|_| "Paired but Installation Proxy is unavailable")?;
    step.set("Henge lookup");
    let mut ids=vec![j.own.to_owned()];
    if !j.bid.is_empty(){ids.push(j.bid.to_owned())}
    let apps=inst.get_apps(None,Some(ids)).await.map_err(|_| "Installation Proxy lookup failed")?;
    if !apps.contains_key(j.own) {return Err("Lookup did not confirm this Henge app")}
    if j.op=="inspect-file-test-v1" {return file_test::inspect(&apps)}
    if let Some(ent) = &candidate {
        file_test::check(&apps, ent, "1")?;
        if j.op == "prepare-file-test-v1" {
            return Ok("FILE TEST READY / build 1 to 2 / team and application ID match".into());
        }
    } else if input.is_some() && apps.keys().any(|x|x.eq_ignore_ascii_case(j.bid)) {
        return Err("App already installed. Pilot will not update it");
    }
    drop(apps);
    drop(inst);
    step.set("file transfer service");
    let mut afc=AfcClient::connect_rsd(&mut adapter,&mut rsd).await.map_err(|_| "Lookup passed but AFC is unavailable")?;
    let storage=afc.get_device_info_raw().await.map_err(|_| "AFC is open but metadata query failed")?;
    if storage.is_empty() {return Err("AFC returned no metadata")}
    let Some(mut file)=input else {return Ok("PROBE VERIFIED / pairing, Henge lookup and AFC read passed".into())};
    step.set("staging");
    if afc.get_file_info("PublicStaging").await.is_err() {
        afc.mk_dir("PublicStaging").await.map_err(|_| "AFC cannot create PublicStaging")?;
    }
    let dst=format!("PublicStaging/Henge-{}.ipa",j.nonce);
    if afc.get_file_info(&dst).await.is_ok() {return Err("Staging name is already taken")}
    let transaction = async {
        step.set("upload");
        stage(&mut afc,&dst,&mut file).await?;
        if let Some(ent) = &candidate {
            step.set("pre-write lookup");
            let mut verify=Installer::connect_rsd(&mut adapter,&mut rsd).await.map_err(|_| "Cannot recheck File Test")?;
            let current=verify.get_apps(None, Some(vec![file_test::ID.to_owned()])).await
                .map_err(|_|"Cannot recheck target before update")?;
            file_test::check(&current, ent, "1")?;
            drop(current);
            drop(verify);
            let mut install=Installer::connect_rsd(&mut adapter,&mut rsd).await.map_err(|_| "Cannot reconnect to Installation Proxy")?;
            let mut opts=plist::Dictionary::new();
            opts.insert("CFBundleIdentifier".into(),file_test::ID.into());
            step.set("Upgrade (outcome unknown)");
            install.upgrade(dst.clone(),Some(opts.into())).await.map_err(|e| {
                let reason=classify_install(&e.to_string());
                if reason.starts_with("iPadOS") {reason}
                else {"Update outcome unknown. Inspect File Test before retrying"}
            })?;
        } else {
            step.set("installation");
            let mut install=Installer::connect_rsd(&mut adapter,&mut rsd).await.map_err(|_| "Cannot reconnect to Installation Proxy")?;
            install.install(dst.clone(),None).await.map_err(|e|classify_install(&e.to_string()))?;
        }
        Ok(())
    };
    let result = if candidate.is_some() {
        timeout(Duration::from_secs(100), transaction).await
            .unwrap_or(Err("Update timed out. Inspect File Test before retrying"))
    } else {
        transaction.await
    };
    step.set("staging cleanup");
    let removed=timeout(Duration::from_secs(4),afc.remove(&dst)).await;
    result?;
    let clean = matches!(removed, Ok(Ok(_)));
    drop(afc);
    if let Some(ent) = &candidate {
        step.set("update verification (outcome unknown)");
        for _ in 0..4 {
            if let Ok(mut check)=Installer::connect_rsd(&mut adapter,&mut rsd).await {
                if let Ok(apps)=check.get_apps(None,Some(vec![file_test::ID.to_owned()])).await {
                    if file_test::check(&apps, ent, "2").is_ok() {
                        let suffix = if clean {""} else {" / staging cleanup unconfirmed"};
                        return Ok(format!("UPDATE VERIFIED / File Test build 1 to 2 / check taps on iPad{suffix}"));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        return Err("Update outcome unknown. Build 2 and identity not confirmed. Inspect File Test before retrying");
    }
    step.set("verify installed bundle");
    for _ in 0..4 {
        let mut check=Installer::connect_rsd(&mut adapter,&mut rsd).await.map_err(|_| "Install returned success. Verification service unavailable")?;
        let ids=vec![j.bid.to_owned()];
        let installed=check.get_apps(None,Some(ids)).await.map_err(|_| "Install returned success. Verification lookup failed")?;
        if installed.contains_key(j.bid) {return Ok("INSTALL VERIFIED / iPadOS confirmed the new bundle ID".into())}
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err("Install returned success but a new lookup did not confirm the app")
}

// Inputs are borrowed solely for the duration of this synchronous call on a private worker.
// Report only fixed status messages. The pairing and the device's app records never leave iOS.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn henge_pilot_run(bytes:*const u8, len:usize, port:u16,
    host:*const c_char, op:*const c_char, size:u64, path:*const c_char, bid:*const c_char, hash:*const c_char, nonce:*const c_char,
    out:*mut c_char, cap:usize) -> i32 {
    if bytes.is_null() || out.is_null() || cap<2 || len==0 || len>65536 ||
        [host,op,path,bid,hash,nonce].iter().any(|v| v.is_null()) {return -1}
    let result=std::panic::catch_unwind(|| -> Check<String> {
        let decode=|p|unsafe{CStr::from_ptr(p)}.to_str().map_err(|_| "Invalid UTF-8 in request");
        let job=Job{op:decode(op)?,size,data:unsafe{std::slice::from_raw_parts(bytes,len)},port,own:decode(host)?,
                    path:decode(path)?,bid:decode(bid)?,hash:decode(hash)?,nonce:decode(nonce)?};
        let deadline=if job.path.is_empty() || job.op=="prepare-file-test-v1" {40}else{160};
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| "Cannot start Pilot 3 runtime")?;
        let step=Cell::new("preflight");
        let local=tokio::task::LocalSet::new();
        // The combined pairing, RSD and AFC future is large. Pin it on the heap
        // before entering LocalSet so the timer and scheduler carry only a handle.
        // Keep timer creation inside Tokio and all borrowed data within this call.
        let operation=Box::pin(run(job,&step));
        let result=local.block_on(&runtime,async move {
            timeout(Duration::from_secs(deadline),operation).await
        });
        match result {
            Ok(r)=>r,
            Err(_)=>Ok(format!("TIMEOUT during {}. Check device before retrying",step.get())),
        }
    }).unwrap_or(Err("Installer worker stopped safely"));
    let (code,info)=match &result {
        Ok(text) if !text.starts_with("TIMEOUT")=>(0,text.as_str()),
        Ok(text)=>(1,text.as_str()),Err(err)=>(1,*err)
    };
    let n=info.len().min(cap-1);
    unsafe {
        std::ptr::copy_nonoverlapping(info.as_ptr(),out.cast::<u8>(),n);
        *out.add(n)=0;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pilot_polls_the_real_ffi_entry_on_a_bounded_stack() {
        // Port zero stops in preflight, before pairing, reading files, or connecting.
        // This exercises the actual runtime, LocalSet and first poll in both modes.
        let t=std::thread::Builder::new().stack_size(8*1024*1024).spawn(|| {
            for path in [c"",c"/not-an-input.ipa"] {
                let record=[0u8;1];
                let mut reply=[0 as c_char;512];
                let rc=unsafe { henge_pilot_run(record.as_ptr(),record.len(),0,
                    c"com.henge.app".as_ptr(),c"probe".as_ptr(),0,path.as_ptr(),c"com.example.sample".as_ptr(),
                    c"".as_ptr(),c"0123456789abcdef0123456789abcdef".as_ptr(),
                    reply.as_mut_ptr(),reply.len()) };
                assert_eq!(rc,1);
                assert_eq!(unsafe { CStr::from_ptr(reply.as_ptr()) },c"Invalid handoff parameters");
            }
        }).expect("start pilot test thread");
        t.join().expect("poll and tear down pilot worker");
    }

    #[test] fn operation_scope() {
        let host="com.henge.app.resigned";
        let check=|bid| validate_request("inspect-file-test-v1",bid,host,0,"","");
        assert!(check(file_test::ID).is_ok());
        assert!(check("com.example.other").is_err());
        assert!(validate_request("inspect-file-test-v1",file_test::ID,host,1,"ipa","").is_err());
        for op in ["upgrade-file-test-v1","prepare-file-test-v1"] {
            for target in [host,"com.henge.app.RESIGNED.JITHelper","com.apple.app","com.example.other"] {
                assert!(validate_request(op,target,host,1,"ipa",&"a".repeat(64)).is_err());
            }
            assert!(validate_request(op,file_test::ID,host,1,"ipa",&"a".repeat(64)).is_ok());
        }
        for target in [host,"com.henge.app.RESIGNED.JITHelper","com.Henge.app","com.henge.app.JITHelper"] {
            assert!(validate_request("install",target,host,1,"ipa",&"a".repeat(64)).is_err());
        }
    }

    // Optional local integration with an ad-hoc signed synthetic File Test.
    // This opens only the supplied archive and never starts any device service.
    #[test]
    #[ignore = "requires a synthetic signed archive"]
    fn offline_v2_archive() {
        let path=std::env::var("HENGE_TEST_FILE_TEST_V2").expect("Provide a synthetic signed fixture");
        let expected=format!("{:x}",Sha256::digest(std::fs::read(&path).unwrap()));
        let mut file=package(&path,file_test::ID,"com.henge.app",&expected).unwrap();
        assert!(file_test::candidate(&mut file).is_ok());
        assert_eq!(file.stream_position().unwrap(),0);
        assert!(package(&path,file_test::ID,"com.henge.app",&"0".repeat(64)).is_err());
    }

    #[test] fn gate() {
        assert!(alnum_id("com.seesharp24.HengeProbe241"));
        assert!(!alnum_id("app/../../path"));
        assert!(!alnum_id("a..b"));
        assert!(!hex_id("not-a-job",32));
        assert!(package("/missing","com.henge.app","com.Henge.app",&"1".repeat(64)).is_err());
        assert!(classify_install("0xe8008015").contains("provisioning"));
    }
}
