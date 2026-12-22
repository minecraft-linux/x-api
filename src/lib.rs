use core::slice;
use std::{
    ffi::{CStr, CString, c_char},
    hash::Hash,
    io::pipe,
    mem::ManuallyDrop,
    ops::{Deref, Index, Sub},
    process::{Stdio, exit},
    ptr::null,
    str::FromStr,
    sync::{Arc, Condvar, Mutex},
    thread::sleep,
    time::{Duration, SystemTime},
};

mod xbox_utils;
use aes::cipher::common::rand_core::SeedableRng;
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncReadExt, sync::mpsc::error::TryRecvError, task::LocalSet};
use xodus::{
    api::{
        live::exchange_device_token,
        xbox::{authenticate_xbox_user, request_xsts_token},
    },
    auth::do_sisu,
    models::{
        live::{DAProperty, ExchangeUserTokenOutcome},
        packagespc::{PackageDetails, PackageResponse},
        secrets::{LegacyToken, Token},
        soap,
    },
    secrets,
    tokens::{TokenManager, device::ensure_device_credentials},
    xal::{
        self, DeviceType, XalAppParameters, XalAuthenticator,
        oauth2::{AccessToken, EmptyExtraTokenFields},
        response,
    },
};

use crate::{
    license::get_license,
    streaming2::{HttpReaderFactory, Package},
};

pub struct Runtime {
    tokio: tokio::runtime::Runtime,
    client: reqwest::Client,
}

#[unsafe(no_mangle)]
pub extern "system" fn initialize() -> *mut Runtime {
    Box::into_raw(Box::new(Runtime {
        tokio: tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
        client: Client::new(),
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn uninitialize(handle: *mut Runtime) {
    drop(unsafe { Box::from_raw(handle) })
}

#[unsafe(no_mangle)]
pub extern "system" fn fetch_package(
    runtime: *const Runtime,
    url: *const c_char,
    p: u64,
    success: unsafe extern "system" fn(u64, *const Package),
    failure: unsafe extern "system" fn(u64, error: *const c_char),
) {
    let runtime = unsafe { &*runtime };
    let client = runtime.client.clone();
    let url = unsafe { CStr::from_ptr(url) }.to_string_lossy().to_string();
    runtime.tokio.spawn(async move {
        match streaming2::stream_fast(HttpReaderFactory {
            client: client,
            urls: vec![url],
        })
        .await
        {
            Ok(v) => unsafe { success(p, Arc::into_raw(Arc::new(v))) },
            Err(e) => unsafe { failure(p, CString::new(e.to_string()).unwrap().as_ptr()) },
        }
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn destroy_package(package: *const Package) {
    drop(unsafe { Arc::from_raw(package) });
}

#[derive(Serialize, Deserialize)]
pub struct Device {
    sts: xodus::models::secrets::LegacyToken,
    license: xodus::models::secrets::Device,
}

impl Device {
    fn fill(&self, mgr: &TokenManager) -> Result<(), xodus::tokens::store::TokenStoreError> {
        mgr.save_device_license(&self.license)?;
        mgr.save_device_token(
            self.sts.key_name.as_ref().cloned().unwrap(),
            Token::Legacy(self.sts.clone()),
        )
    }
    fn from(mgr: &TokenManager) -> Result<Device, xodus::tokens::store::TokenStoreError> {
        let u = mgr.get_device_license()?;
        let t = mgr.get_device_sts_token()?;
        let Token::Legacy(lt) = t else {
            return Err(xodus::tokens::store::TokenStoreError::NotFound);
        };
        Ok(Device {
            license: u,
            sts: lt,
        })
    }
}

#[derive(Serialize, Deserialize)]
pub struct User {
    puid: String,
    username: String,
    sts: xodus::models::secrets::LegacyToken,
    xuid: Option<String>,
}

impl User {
    fn fill(&self, mgr: &TokenManager) -> Result<(), xodus::tokens::store::TokenStoreError> {
        mgr.save_user(&xodus::models::secrets::User {
            puid: self.puid.clone(),
            username: self.username.clone(),
        })?;
        mgr.save_user_token(
            self.sts
                .key_name
                .as_ref()
                .cloned()
                .unwrap_or("http://Passport.NET/STS".to_owned()),
            Token::Legacy(self.sts.clone()),
        )
    }

    fn from(
        mgr: &TokenManager,
        xuid: Option<String>,
    ) -> Result<User, xodus::tokens::store::TokenStoreError> {
        let u = mgr.get_user()?;
        let t = mgr.get_user_sts_token()?;
        let Token::Legacy(lt) = t else {
            return Err(xodus::tokens::store::TokenStoreError::NotFound);
        };
        Ok(User {
            puid: u.puid,
            username: u.username,
            sts: lt,
            xuid: xuid,
        })
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn download_all(
    runtime: *const Runtime,
    package: *const Package,
    device: *const Device,
    user: *const User,
    url: *const c_char,
    destination: *const c_char,
    ucontext: u64,
    success: unsafe extern "system" fn(c: u64),
    failure: unsafe extern "system" fn(c: u64, error: *const c_char),
) {
    let runtime = unsafe { &*runtime };
    let tokens = TokenManager::with_memory();
    if !device.is_null() {
        unsafe { &*device }.fill(&tokens).unwrap();
    }
    if !user.is_null() {
        unsafe { &*user }.fill(&tokens).unwrap();
    }
    let package = ManuallyDrop::new(unsafe { Arc::from_raw(package) })
        .deref()
        .clone();
    let client = runtime.client.clone();
    let url = unsafe { CStr::from_ptr(url) }.to_string_lossy().to_string();
    let destination = unsafe { CStr::from_ptr(destination) }
        .to_string_lossy()
        .to_string();
    runtime.tokio.spawn(async move {
        let license = get_license(
            &client,
            &tokens,
            package.xvd_header.vduid.to_string(),
            "neutral".to_owned(),
        )
        .await;
        if let Err(err) = license {
            let cerr = CString::from_str(&err).unwrap();
            unsafe { failure(ucontext, cerr.as_ptr()) };
            return;
        }
        let (key, game_splicense) = license.unwrap();
        if game_splicense.content_keys.len() != 1 {
            unsafe { failure(ucontext, c"unexpected number of content keys".as_ptr()) };
            return;
        }
        let Some((_, content_key)) = game_splicense.content_keys.into_iter().next() else {
            unsafe { failure(ucontext, c"E-1343".as_ptr()) };
            return;
        };

        let full_key = match content_key.unpack(&key) {
            Ok(v) => v,
            Err(e) => {
                let cerr =
                    CString::from_str(&format!("failed to unpack {}", e.to_string())).unwrap();
                unsafe { failure(ucontext, cerr.as_ptr()) };
                return;
            }
        };

        match package
            .download_all(
                HttpReaderFactory {
                    client: client,
                    urls: vec![url],
                },
                destination,
                Some(*full_key),
            )
            .await
        {
            Ok(_) => unsafe { success(ucontext) },
            Err(e) => unsafe { failure(ucontext, CString::new(e.to_string()).unwrap().as_ptr()) },
        }
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn get_device_key_chain() -> *const Device {
    secrets::init_secrets().expect("Unable to initialize credentials");
    let def_store = TokenManager::with_keychain_and_memory();
    Device::from(&def_store).map_or_default(|d| Arc::into_raw(Arc::new(d)))
}

#[unsafe(no_mangle)]
pub extern "system" fn device_export(
    user: *const Device,
    context: u64,
    callback: unsafe extern "system" fn(context: u64, serialized: *const c_char),
) {
    let serialized = CString::new(serde_json::to_string(unsafe { &*user }).unwrap()).unwrap();
    unsafe { callback(context, serialized.as_ptr()) };
}

#[unsafe(no_mangle)]
pub extern "system" fn device_import(serialized: *const c_char) -> *const Device {
    let user =
        serde_json::from_str(&unsafe { CStr::from_ptr(serialized) }.to_string_lossy()).unwrap();
    Arc::into_raw(Arc::new(user))
}

#[unsafe(no_mangle)]
pub extern "system" fn device_create(
    runtime: *const Runtime,
    context: u64,
    success: unsafe extern "system" fn(u64, *const Device),
    _failure: unsafe extern "system" fn(u64, error: *const c_char),
) {
    let runtime = unsafe { &*runtime };
    secrets::init_secrets().expect("Unable to initialize credentials");
    runtime.tokio.spawn(async move {
        let def_store = TokenManager::with_memory();
        ensure_device_credentials(&runtime.client, &def_store).await;
        unsafe {
            success(
                context,
                Device::from(&def_store).map_or_default(|d| Arc::into_raw(Arc::new(d))),
            )
        }
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn device_release(user: *const Device) {
    drop(unsafe { Arc::from_raw(user) });
}

#[unsafe(no_mangle)]
pub extern "system" fn get_user_key_chain() -> *const User {
    secrets::init_secrets().expect("Unable to initialize credentials");
    let def_store = TokenManager::with_keychain_and_memory();
    User::from(&def_store, None).map_or_default(|d| Arc::into_raw(Arc::new(d)))
}

#[unsafe(no_mangle)]
pub extern "system" fn user_export(
    user: *const User,
    context: u64,
    callback: unsafe extern "system" fn(context: u64, serialized: *const c_char),
) {
    let serialized = CString::new(serde_json::to_string(unsafe { &*user }).unwrap()).unwrap();
    unsafe { callback(context, serialized.as_ptr()) };
}

#[unsafe(no_mangle)]
pub extern "system" fn user_xuid(
    user: *const User,
    context: u64,
    callback: unsafe extern "system" fn(context: u64, xuid: *const c_char),
) {
    if let Some(Ok(xuid)) = unsafe { &*user }.xuid.as_ref().cloned().map(CString::new) {
        unsafe { callback(context, xuid.as_ptr()) };
    } else {
        unsafe { callback(context, null()) };
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn user_import(serialized: *const c_char) -> *const User {
    let user =
        serde_json::from_str(&unsafe { CStr::from_ptr(serialized) }.to_string_lossy()).unwrap();
    Arc::into_raw(Arc::new(user))
}

#[unsafe(no_mangle)]
pub extern "system" fn user_release(user: *const User) {
    drop(unsafe { Arc::from_raw(user) });
}

const CLIENT_ID: &str = "0000000040159362";
const USER_AUTH_SCOPE: &str = "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0&clientid=0000000040159362&ssoappgroup=none";

pub struct UserWebviewContext {
    sender: tokio::sync::mpsc::Sender<Option<DAProperty>>,
}

#[unsafe(no_mangle)]
pub extern "system" fn user_webview_submit(
    context: *const UserWebviewContext,
    payload: *const c_char,
) {
    let context = unsafe { &*context };
    if payload.is_null() {
        context.sender.blocking_send(None).unwrap();
        return;
    }
    let p = unsafe { CStr::from_ptr(payload) }
        .to_string_lossy()
        .to_string();
    println!("SERVERDATA {}", p);
    context
        .sender
        .blocking_send(match serde_json::from_str(&p) {
            Ok(v) => Some(v),
            Err(e) => {
                println!("Error: {}", e);
                None
            }
        })
        .unwrap();
}

#[unsafe(no_mangle)]
pub extern "system" fn device_refresh(
    runtime: *const Runtime,
    device: *const Device,
    force_refresh: bool,
    ucontext: u64,
    success: unsafe extern "system" fn(u64, *const Device),
    failure: unsafe extern "system" fn(u64, error: *const c_char),
) {
    match (|| -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
        let tokens = TokenManager::with_memory();
        let tokens2 = TokenManager::with_memory();
        let create_new = device.is_null();
        if !create_new {
            let cdevice = unsafe { &*device };
            let issued = chrono::DateTime::parse_from_rfc3339(&cdevice.sts.lifetime.created)?;
            let issued = SystemTime::from(issued);
            let expires = chrono::DateTime::parse_from_rfc3339(&cdevice.sts.lifetime.expires)?;
            let expires = SystemTime::from(expires);
            let du = expires.duration_since(issued)?;
            let now = SystemTime::now();
            match now.duration_since(issued) {
                Ok(dur) => {
                    if dur.ge(&Duration::from_hours(24 * 7)) || force_refresh {
                        cdevice.fill(&tokens)?;
                        cdevice.fill(&tokens2)?;
                        if dur.ge(&du) {
                            tokens.remove_persistent()?;
                            tokens2.remove_persistent()?;
                        }
                    } else {
                        unsafe { success(ucontext, null()) };
                        return Ok(());
                    }
                }
                Err(_) => {
                    // refresh
                }
            }
        }
        let runtime = unsafe { &*runtime };
        let client = runtime.client.clone();
        let client2 = runtime.client.clone();
        runtime.tokio.spawn(async move {
            match tokio::spawn(async move {
                match (async || -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
                    ensure_device_credentials(&client, &tokens).await;
                    let Token::Legacy(lt) = tokens.get_device_sts_token()? else {
                        panic!()
                    };
                    // token test
                    xodus::api::live::exchange_device_token(
                            &client,
                            lt.clone(),
                            "000000004424da1f".to_string(),
                            "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0&clientid=000000004424da1f".to_owned(),
                            Some(soap::PolicyReference::token_broker()),
                        )
                        .await?;

                    let d = Device::from(&tokens)?;
                    if d.sts.token != lt.token || create_new {
                        unsafe {
                            success(
                                ucontext,
                                Arc::into_raw(Arc::new(d)),
                            )
                        }
                    } else {
                        unsafe {
                            success(
                                ucontext,
                                null(),
                            )
                        }
                    }
                    Ok(())
                })().await {
                    Ok(_) => {},
                    Err(_) => {
                        tokens.remove_persistent().unwrap();
                        ensure_device_credentials(&client, &tokens).await;
                        unsafe {
                            success(
                                ucontext,
                                Device::from(&tokens).map_or_default(|d| Arc::into_raw(Arc::new(d))),
                            )
                        }
                    },
                }
            })
            .await
            {
                Ok(_) => {},
                Err(_) => {
                    match tokio::spawn(async move {
                        tokens2.remove_persistent().unwrap();
                        ensure_device_credentials(&client2, &tokens2).await;
                        unsafe {
                            success(
                                ucontext,
                                Device::from(&tokens2).map_or_default(|d| Arc::into_raw(Arc::new(d))),
                            )
                        }
                    }).await {
                        Ok(_) => {},
                        Err(_) => unsafe { failure(ucontext, c"Critical Failure".as_ptr()) },
                    }
                },
            }
        });
        Ok(())
    })() {
        Ok(_) => {}
        Err(e) => unsafe {
            failure(
                ucontext,
                CString::new(e.to_string())
                    .unwrap_or_else(|_| c"Unknown Error".to_owned())
                    .as_ptr(),
            )
        },
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn user_refresh(
    runtime: *const Runtime,
    device: *const Device,
    user: *const User,
    ucontext: u64,
    webview: unsafe extern "system" fn(
        u64,
        context: *const UserWebviewContext,
        start_url: *const c_char,
        end_url: *const c_char,
    ),
    success: unsafe extern "system" fn(u64, *const User),
    failure: unsafe extern "system" fn(u64, error: *const c_char),
) {
    let tokens = TokenManager::with_memory();
    unsafe { &*device }.fill(&tokens).unwrap();
    let mut xuid = None;
    if !user.is_null() {
        unsafe { &*user }.fill(&tokens).unwrap();
        xuid = unsafe { &*user }.xuid.as_ref().cloned();
    }

    let token = tokens.get_device_sts_token().unwrap();
    let Token::Legacy(token) = token else {
        unsafe { failure(ucontext, c"Invalid STS token".as_ptr()) };
        return;
    };
    let device_token = token.clone();
    let client_id = CLIENT_ID.to_string().clone();
    let username = "USERNAME".to_owned();
    let mut user_token = if let Ok(Token::Legacy(token)) = tokens.get_user_sts_token() {
        token
    } else {
        xodus::models::secrets::LegacyToken {
        key_name: Some("http://Passport.NET/STS".to_owned()),
        token: "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" Id=\"devicesoftware\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#tripledes-cbc\"></EncryptionMethod><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:KeyName>http://Passport.NET/STS</ds:KeyName></ds:KeyInfo><CipherData><CipherValue></CipherValue></CipherData></EncryptedData>".to_owned(),
        binary_secret: None,
        tpm_key: None,
        lifetime: soap::Timestamp {
            id: None,
            created: "".to_owned(),
            expires: "".to_owned(),
        },
    }
    };

    let mut scopes = vec![(
        USER_AUTH_SCOPE.to_string(),
        Some(soap::PolicyReference::token_broker()),
    )];
    if !user.is_null() {
        // sts token refresh
        scopes.push(("http://Passport.NET/tb".to_string(), None));
    }

    let runtime = unsafe { &*runtime };
    let client = runtime.client.clone();

    runtime.tokio.spawn(async move {
        let mut user_data = None;
        loop {
            let outcome = match xodus::api::live::exchange_user_token(
                &client,
                user_token.clone(),
                username.clone(),
                device_token.clone(),
                None,
                None,
                client_id.clone(),
                &scopes,
            )
            .await
            {
                Ok(v) => v,
                Err(_) => {
                    let (s, mut r) = tokio::sync::mpsc::channel(1);
                    let context = Box::pin(UserWebviewContext { sender: s });
                    unsafe {
                        webview(
                            ucontext,
                            context.as_ref().get_ref(),
                            null(),
                            c"https://login.live.com/ppsecure/post.srf".as_ptr(),
                        )
                    };
                    let Some(rdata) = r.recv().await.unwrap() else {
                        unsafe { failure(ucontext, c"webview dismissed".as_ptr()) };
                        break;
                    };
                    user_token.token = rdata.da_token.clone();
                    user_token.lifetime.created = rdata.da_start_time.clone();
                    user_token.lifetime.expires = rdata.da_expires.clone();
                    user_data = Some(rdata);
                    continue;
                }
            };

            let final_token: Token = match outcome {
                ExchangeUserTokenOutcome::Fault(Some(pp)) => {
                    println!("login url: {}", pp.inline_auth_url.as_deref().unwrap());
                    println!(
                        "login end url: {}",
                        pp.inline_end_auth_url.as_deref().unwrap()
                    );
                    let (s, mut r) = tokio::sync::mpsc::channel(1);
                    let context = Box::pin(UserWebviewContext { sender: s });
                    let login_url =
                        CString::from_str(pp.inline_auth_url.as_deref().unwrap()).unwrap();
                    unsafe {
                        webview(
                            ucontext,
                            context.as_ref().get_ref(),
                            login_url.as_ptr(),
                            c"https://login.live.com/ppsecure/post.srf".as_ptr(),
                        )
                    };
                    let Some(rdata) = r.recv().await.unwrap() else {
                        unsafe { failure(ucontext, c"webview dismissed".as_ptr()) };
                        break;
                    };
                    user_token.token = rdata.da_token.clone();
                    user_token.lifetime.created = rdata.da_start_time.clone();
                    user_token.lifetime.expires = rdata.da_expires.clone();
                    user_data = Some(rdata);
                    continue;
                }
                ExchangeUserTokenOutcome::Fault(_) => {
                    unreachable!();
                }
                ExchangeUserTokenOutcome::Issued(
                    soap::BodyContent::RequestSecurityTokenResponseCollection(mut collection),
                ) => {
                    let token = collection.security_tokens.remove(0);
                    for token in collection.security_tokens {
                        let address = token.applies_to.endpoint_reference.address.clone();
                        let token = token.into();
                        let address = if let Token::Legacy(legacy) = &token {
                            legacy.key_name.clone().unwrap_or(address)
                        } else {
                            address
                        };
                        tokens.save_user_token(address, token).unwrap();
                    }
                    token.into()
                }
                ExchangeUserTokenOutcome::Issued(
                    soap::BodyContent::RequestSecurityTokenResponse(token),
                ) => (*token).into(),
                _ => unreachable!("Only responses are handled"),
            };

            let compact_token = match final_token {
                Token::Legacy(legacy_token) => unimplemented!("legacy {}", legacy_token.token),
                Token::Compact(c) => c,
            };

            if let Some(user_data) = &user_data {
                tokens
                    .save_user(&xodus::models::secrets::User {
                        puid: user_data.puid.clone(),
                        username: user_data.username.clone(),
                    })
                    .unwrap();
                tokens
                    .save_user_token(
                        "http://Passport.NET/STS".to_string(),
                        Token::Legacy(user_token),
                    )
                    .unwrap();
            }

            if xuid == None {
                // fetch xuid
                if let Ok(resp) = authenticate_xbox_user(&client, compact_token).await {
                    // Workaround hidden xid claim in xodus authenticate_xbox_user
                    if let Ok(xsts) =
                        request_xsts_token(&client, resp.token, "http://xboxlive.com").await
                    {
                        if let Ok(users) = xbox_utils::fetch_me(
                            &client,
                            &xodus::api::xbox::get_xsts_auth_header(xsts),
                        )
                        .await
                        {
                            xuid = users.keys().next().cloned();
                        }
                    }
                }
                if xuid == None {
                    println!("Failed to fetch xuid...")
                }
            }

            let result = User::from(&tokens, xuid).map_or_default(|d| Arc::into_raw(Arc::new(d)));

            unsafe { success(ucontext, result) };
            return;
        }
    });
}

#[repr(C)]
pub struct CProgress {
    cur: usize,
    total: usize,
}

#[unsafe(no_mangle)]
pub extern "system" fn get_progress_all(package: *const Package) -> CProgress {
    let package = unsafe { &*package };
    let Ok((c, t)) = package.get_progress(vec![]) else {
        return CProgress { cur: 0, total: 1 };
    };
    CProgress { cur: c, total: t }
}

#[unsafe(no_mangle)]
pub extern "system" fn package_dump(package: *const Package) {
    (unsafe { &*package }).dump();
}

use std::collections::HashMap;
use std::os::fd::{AsFd, IntoRawFd};
use std::path::Path;
use std::process::ExitCode;

use msixvc::layout::PAGE_SIZE;
use msixvc::xvd::{SegmentFile, XvdFile};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
#[cfg(target_os = "linux")]
use rustix::fs::{MemfdFlags, memfd_create};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
#[cfg(not(target_os = "linux"))]
use tempfile::{tempdir, tempfile, tempfile_in};
use tokio::fs::{File, OpenOptions};
use tokio::process::Command;

struct MemDisk {
    mount_dir: String,
    device: String,
}

impl MemDisk {
    #[cfg(target_os = "macos")]
    pub async fn new(lfiles: &HashMap<String, SegmentFile>) -> Self {
        let disk_size: u64 = lfiles
            .iter()
            .filter(|f| f.1.keep_encrypted)
            .map(|f| f.1.length + 4 * PAGE_SIZE as u64)
            .reduce(|o, s| o + s)
            .unwrap();

        let device_s = String::from_utf8(
            Command::new("/usr/bin/hdiutil")
                .arg("attach")
                .arg("-nomount")
                .arg(format!("ram://{}", disk_size.div_ceil(256)))
                .output()
                .await
                .unwrap()
                .stdout,
        )
        .unwrap();

        let device = device_s.trim();

        let vol = uuid::Uuid::new_v4().to_string();

        let fmt = Command::new("/sbin/newfs_hfs")
            .arg("-v")
            .arg(vol)
            .arg(device)
            .status()
            .await
            .unwrap();
        assert!(fmt.success());

        let mount_dir_obj = tempdir().unwrap();
        let mount_dir = mount_dir_obj.path().to_str().unwrap();

        let mnt = Command::new("/sbin/mount")
            .arg("-t")
            .arg("hfs")
            .arg("-o")
            .arg("nobrowse")
            .arg("-v")
            .arg(device)
            .arg(mount_dir)
            .status()
            .await
            .unwrap();
        assert!(mnt.success());
        let mount_dir_cl = mount_dir.to_string();
        let device_cl = device.to_string();

        MemDisk {
            mount_dir: mount_dir_cl,
            device: device_cl,
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub async fn new(_: &HashMap<String, SegmentFile>) -> Self {
        MemDisk {
            mount_dir: "".to_owned(),
            device: "".to_owned(),
        }
    }

    #[cfg(target_os = "macos")]
    pub async fn cleanup(&self) {
        let mnt = Command::new("/sbin/umount")
            .arg("-f")
            .arg(&self.mount_dir)
            .status()
            .await
            .unwrap();
        assert!(mnt.success());

        let mnt = Command::new("/usr/bin/hdiutil")
            .arg("detach")
            .arg("-force")
            .arg(&self.device)
            .status()
            .await
            .unwrap();
        assert!(mnt.success());
    }

    #[cfg(not(target_os = "macos"))]
    pub async fn cleanup(&self) {}

    #[cfg(target_os = "linux")]
    fn make_temp_file(&self) -> std::io::Result<std::fs::File> {
        let fd = memfd_create("xodus", MemfdFlags::CLOEXEC).map_err(std::io::Error::from)?;
        Ok(std::fs::File::from(fd))
    }

    #[cfg(not(target_os = "linux"))]
    fn make_temp_file(&self) -> std::io::Result<std::fs::File> {
        if self.mount_dir.is_empty() {
            tempfile()
        } else {
            tempfile_in(&self.mount_dir)
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct Executable {
    #[serde(rename = "@Name")]
    pub name: String,
    // #[serde(rename = "@TargetDeviceFamily")]
    // pub target_device_family: String,
    #[serde(rename = "@Id")]
    pub id: String,
}

#[derive(Deserialize, Debug)]
pub struct ExecutableList {
    #[serde(rename = "Executable", default)]
    pub executables: Vec<Executable>,
}

#[derive(Deserialize, Debug)]
pub struct Game {
    #[serde(rename = "StoreId")]
    pub store_id: String,
    #[serde(rename = "TitleId")]
    pub title_id: String,
    #[serde(rename = "MSAAppId")]
    pub msa_app_id: Option<String>,
    #[serde(rename = "ExecutableList")]
    pub executable_list: ExecutableList,
}

#[unsafe(no_mangle)]
pub extern "system" fn get_game_versions(
    runtime: *const Runtime,
    device: *const Device,
    content_id: *const c_char,
    version: *const c_char,
    context: u64,
    success: unsafe extern "system" fn(context: u64, version: *const c_char),
    failure: unsafe extern "system" fn(context: u64, version: *const c_char),
) {
    let runtime = unsafe { &*runtime };
    let client = runtime.client.clone();
    let tokens = TokenManager::with_memory();
    if !device.is_null() {
        unsafe { &*device }.fill(&tokens).unwrap();
    }
    let user = get_user_key_chain();
    if !user.is_null() {
        unsafe { &*user }.fill(&tokens).unwrap();
    }
    let content_id = unsafe { CStr::from_ptr(content_id) }
        .to_string_lossy()
        .to_string();
    let version = if version.is_null() {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr(version) }
                .to_string_lossy()
                .to_string(),
        )
    };
    runtime.tokio.spawn(async move {
        // match get_packages_ex(&client, &tokens, content_id, version).await.map(|v|serde_json::to_string(&v).ok().map(CString::new)) {
        match get_packages_ex(&client, &tokens, content_id, version)
            .await
            .map(|v| CString::new(v))
        {
            Ok(Ok(v)) => unsafe { success(context, v.as_ptr()) },
            Err(e) => unsafe {
                failure(
                    context,
                    CString::new(e.to_string())
                        .ok()
                        .unwrap_or(c"Unknown error".to_owned())
                        .as_ptr(),
                )
            },
            _ => unsafe { failure(context, c"Unknown error".as_ptr()) },
        }
    });
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct VersionToCheck {
    content_id: String,
    version_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct IsContentUpdateAvailableBatch {
    versions_to_check: Vec<VersionToCheck>,
    update_mode: i32,
    check_predownload: bool,
}

use xodus::XBOX_LIVE_PACKAGES_PC;
pub async fn get_packages_ex(
    client: &reqwest::Client,
    tokens: &TokenManager,
    content_id: String,
    version: Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    let Token::Legacy(device_token) = tokens.get_device_sts_token()? else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };
    let device_token_resp: soap::RequestSecurityTokenResponse =
        xodus::api::live::exchange_device_token(
            client,
            device_token.clone(),
            "000000004424da1f".to_string(),
            "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0&clientid=000000004424da1f".to_owned(),
            Some(soap::PolicyReference::token_broker()),
        )
        .await?;

    let Token::Compact(ms_device_token) = device_token_resp.into() else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };

    // let Token::Legacy(token) = tokens.get_user_sts_token()? else {
    //     return Err(Box::new(std::io::Error::new(
    //         std::io::ErrorKind::BrokenPipe,
    //         "error",
    //     )));
    // };
    // let scope = "xboxlive.signin";

    // let user_token = xodus::api::live::exchange_user_token(
    //     client,
    //     token,
    //     "USERNAME".to_string(),
    //     device_token,
    //     None,
    //     Some("Silent".to_string()),
    //     "000000004424da1f".to_string(),
    //     &[
    //         (
    //             format!("scope={scope}&api-version=2.0&clientid={}&ssoappgroup=none", "000000004424da1f"),
    //             Some(soap::PolicyReference::token_broker()),
    //         ),
    //         ("http://Passport.NET/tb".to_string(), None),
    //     ],
    // )
    // .await?;

    // let ExchangeUserTokenOutcome::Issued(
    //     soap::BodyContent::RequestSecurityTokenResponseCollection(mut collection),
    // ) = user_token
    // else {
    //     return Err(Box::new(std::io::Error::new(
    //         std::io::ErrorKind::BrokenPipe,
    //         "error",
    //     )));
    // };

    // if let Some(sts) = collection.security_tokens.pop() {
    //     let address = sts.applies_to.endpoint_reference.address.clone();
    //     let sts: Token = sts.into();
    //     let address = if let Token::Legacy(legacy) = &sts {
    //         legacy.key_name.clone().unwrap_or(address)
    //     } else {
    //         address
    //     };
    //     if let Err(err) = tokens.save_user_token(address, sts) {
    //         // tracing::warn!("Failed to persist refreshed STS token: {err}");
    //     }
    // }
    // let token: soap::RequestSecurityTokenResponse = collection.security_tokens.remove(0);
    // let token: Token = token.into();
    // let user_token = match token {
    //     Token::Compact(t) => t,
    //     _ => {
    //         return Err(Box::new(std::io::Error::new(
    //             std::io::ErrorKind::BrokenPipe,
    //             "error",
    //         )));
    //     }
    // };

    let mut auth = XalAuthenticator::new(
        XalAppParameters {
            client_id: CLIENT_ID.to_owned(),
            title_id: None,
            auth_scopes: vec![],
            redirect_uri: None,
            client_secret: None,
        },
        xal::XalClientParameters {
            user_agent: "XAL GRTS 2025.11.20251105.000".to_string(),
            device_type: DeviceType::WIN32,
            client_version: "10.0.22621".to_string(),
            query_display: String::new(),
        },
        "RETAIL".to_owned(),
    );

    let data = auth
        .get_device_token_rps(ms_device_token.to_owned())
        .await?;

    // let utoken = auth.get_user_token(&response::WindowsLiveTokens::new(AccessToken::new(user_token), xal::oauth2::basic::BasicTokenType::Bearer, EmptyExtraTokenFields{}), xal::AccessTokenPrefix::D).await?;
    //Some(&utoken)
    let token = auth
        .get_xsts_token(Some(&data), None, None, "http://update.xboxlive.com")
        .await?;

    let response = client
        .get(version.map_or_else(
            || format!("{XBOX_LIVE_PACKAGES_PC}/GetBasePackage/{content_id}"),
            |version| {
                format!("{XBOX_LIVE_PACKAGES_PC}/GetSpecificBasePackage/{content_id}/{version}")
            },
        ))
        .header("x-xbl-contract-version", "3")
        .header("Authorization", format!("XBL3.0 x={};{}", "-", token.token))
        .send()
        .await?;

    // let res: PackageResponse = response.json().await?;

    // let PackageResponse::Found(package) = res else {
    //     return Err(Box::new(std::io::Error::other(
    //         "Package was not found, is it owned by the user?",
    //     )));
    // };
    // Ok(package)
    let r = response.text().await?;
    Ok(r)
}

pub async fn check_updates(
    client: &reqwest::Client,
    tokens: &TokenManager,
    content_id: String,
    version: String,
) -> Result<String, Box<dyn std::error::Error>> {
    let Token::Legacy(device_token) = tokens.get_device_sts_token()? else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };
    let device_token_resp: soap::RequestSecurityTokenResponse =
        xodus::api::live::exchange_device_token(
            client,
            device_token.clone(),
            "000000004424da1f".to_string(),
            "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0&clientid=000000004424da1f".to_owned(),
            Some(soap::PolicyReference::token_broker()),
        )
        .await?;

    let Token::Compact(ms_device_token) = device_token_resp.into() else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };

    let mut auth = XalAuthenticator::new(
        XalAppParameters {
            client_id: CLIENT_ID.to_owned(),
            title_id: None,
            auth_scopes: vec![],
            redirect_uri: None,
            client_secret: None,
        },
        xal::XalClientParameters {
            user_agent: "XAL GRTS 2025.11.20251105.000".to_string(),
            device_type: DeviceType::WIN32,
            client_version: "10.0.22621".to_string(),
            query_display: String::new(),
        },
        "RETAIL".to_owned(),
    );

    let data = auth
        .get_device_token_rps(ms_device_token.to_owned())
        .await?;

    let token = auth
        .get_xsts_token(Some(&data), None, None, "http://update.xboxlive.com")
        .await?;

    let response = client
        .post("https://updatepc.xboxlive.com/IsContentUpdateAvailable/Batch")
        .json(&IsContentUpdateAvailableBatch {
            versions_to_check: vec![VersionToCheck {
                content_id: content_id,
                version_id: version,
            }],
            check_predownload: false,
            update_mode: 2,
        })
        .header("x-xbl-contract-version", "3")
        .header("Authorization", format!("XBL3.0 x={};{}", "-", token.token))
        .send()
        .await?;

    let r = response.text().await?;
    println!("{}", r);
    Ok(r)
}

#[unsafe(no_mangle)]
pub extern "system" fn run_game(
    runtime: *const Runtime,
    device: *const Device,
    suser: *const User,
    xuser: *const User,
    source: *const c_char,
    wine: *const c_char,
) -> i32 {
    let runtime = unsafe { &*runtime };
    let client = runtime.client.clone();
    let tokens = TokenManager::with_memory();
    let mut env = HashMap::new();
    if !device.is_null() {
        unsafe { &*device }.fill(&tokens).unwrap();
        env.insert(
            "XODUS_DEVICE".to_owned(),
            serde_json::to_string(unsafe { &*device }).unwrap(),
        );
    }
    if !suser.is_null() {
        unsafe { &*suser }.fill(&tokens).unwrap();
        env.insert(
            "XODUS_S_USER".to_owned(),
            serde_json::to_string(unsafe { &*suser }).unwrap(),
        );
    }
    if !xuser.is_null() {
        env.insert(
            "XODUS_X_USER".to_owned(),
            serde_json::to_string(unsafe { &*xuser }).unwrap(),
        );
    }

    let source = unsafe { CStr::from_ptr(source).to_string_lossy().to_string() };
    let wine = unsafe { CStr::from_ptr(wine).to_string_lossy().to_string() };

    let r = runtime.tokio.block_on(async move {
        run_game_async_impl(&client, &tokens, source, wine, None, None, env, 0, None).await
    });
    match r {
        Ok(_) => {
            eprintln!("wine completed");
            0
        }
        Err(err) => {
            eprintln!("wine failed {}", err);
            1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn run_game_async(
    runtime: *const Runtime,
    device: *const Device,
    suser: *const User,
    xuser: *const User,
    source: *const c_char,
    wine: *const c_char,
    env_json: *const c_char,
    user: u64,
    write_log: Option<unsafe extern "system" fn(u64, log: *const c_char, len: u64)>,
    success: unsafe extern "system" fn(u64),
    failure: unsafe extern "system" fn(u64, error: *const c_char),
) {
    let runtime = unsafe { &*runtime };
    let client = runtime.client.clone();
    let tokens = TokenManager::with_memory();
    let mut env: HashMap<String, String> =
        serde_json::from_str(unsafe { &CStr::from_ptr(env_json).to_str().unwrap() }).unwrap();
    if !device.is_null() {
        unsafe { &*device }.fill(&tokens).unwrap();
        env.insert(
            "XODUS_DEVICE".to_owned(),
            serde_json::to_string(unsafe { &*device }).unwrap(),
        );
    }
    if !suser.is_null() {
        unsafe { &*suser }.fill(&tokens).unwrap();
        env.insert(
            "XODUS_S_USER".to_owned(),
            serde_json::to_string(unsafe { &*suser }).unwrap(),
        );
    }
    if !xuser.is_null() {
        env.insert(
            "XODUS_X_USER".to_owned(),
            serde_json::to_string(unsafe { &*xuser }).unwrap(),
        );
    }

    let source = unsafe { CStr::from_ptr(source).to_string_lossy().to_string() };
    let wine = unsafe { CStr::from_ptr(wine).to_string_lossy().to_string() };

    let _ = runtime.tokio.spawn(async move {
        let wh = tokio::spawn(async move {
            let code = run_game_async_impl(
                &client, &tokens, source, wine, None, None, env, user, write_log,
            )
            .await;
            match code {
                Ok(()) => unsafe { success(user) },
                Err(e) => unsafe {
                    failure(
                        user,
                        CString::new(e.to_string())
                            .ok()
                            .unwrap_or(c"Unknown error".to_owned())
                            .as_ptr(),
                    )
                },
            }
        })
        .await;
        match wh {
            Ok(_) => { /* already handled */ }
            Err(_) => unsafe { failure(user, c"Unexpected failure".as_ptr()) },
        }
    });
}

pub async fn run_game_async_impl(
    client: &reqwest::Client,
    tokens: &TokenManager,
    source: String,
    wine: String,
    exe: Option<String>,
    market: Option<String>,
    env: HashMap<String, String>,
    user: u64,
    write_log: Option<unsafe extern "system" fn(u64, log: *const c_char, len: u64)>,
) -> Result<(), Box<dyn std::error::Error + Send>> {
    let exe = if let Ok(mut fs) =
        tokio::fs::File::open(Path::new(&source).join("MicrosoftGame.config")).await
    {
        use tokio::io::AsyncReadExt;
        let mut bytes = String::new();
        fs.read_to_string(&mut bytes).await.unwrap();

        let config: Game = quick_xml::de::from_str(&bytes).unwrap();

        config
            .executable_list
            .executables
            .first()
            .map(|r| &r.name)
            .cloned()
    } else {
        exe
    };

    let mut lfiles: HashMap<String, SegmentFile> = HashMap::new();

    let out: &Path = Path::new(&source);
    let out_absolute = std::fs::canonicalize(out).unwrap();
    let final_path = out.join(".xodus-streaming.msixvc");

    let mut file = OpenOptions::new()
        .read(true)
        .open(final_path.to_owned())
        .await
        .unwrap();

    let xvd = XvdFile::parse(&mut file).await.expect("no err");

    let files = xvd.parse_user_package_files(&mut file).await.expect("ok");
    for (k, v) in &files {
        if k == "SegmentMetadata.bin" {
            let sfiles = xvd.parse_segment_metadata(&mut file, v).await.expect("ok");
            lfiles = sfiles;
        }
    }

    // Classic files
    if lfiles.is_empty() {
        let sfiles = xvd
            .parse_ntfs_segment_metadata(&mut file, !lfiles.is_empty())
            .await
            .expect("ok");
        for (n, sfile) in &sfiles {
            if sfile.length.div_ceil(PAGE_SIZE as u64) as usize != sfile.data_hashs.len() {
                println!("{}: {} {}", n, sfile.offset, sfile.length);
            }
        }
        lfiles.extend(sfiles);
    }

    let license = get_license(
        client,
        tokens,
        xvd.content_id().to_string(),
        market.unwrap_or("neutral".to_string()),
    )
    .await;
    if let Err(err) = license {
        eprintln!("{}", err);
        return Err(Box::new(std::io::Error::other(err)));
    }
    let (key, game_splicense) = license.unwrap();
    if game_splicense.content_keys.len() != 1 {
        eprintln!(
            "unexpected number of content keys {}",
            game_splicense.content_keys.len()
        );
        return Err(Box::new(std::io::Error::other(
            "unexpected number of content keys",
        )));
    }
    let Some((_, content_key)) = game_splicense.content_keys.into_iter().next() else {
        return Err(Box::new(std::io::Error::other("no content key found")));
    };

    let full_key = content_key.unpack(&key).expect("failed to unpack");

    let mut fds = vec![];

    let mem_disk = MemDisk::new(&lfiles).await;

    for file in &lfiles {
        if !file.1.keep_encrypted {
            continue;
        }
        let mut game_exe = File::from_std(mem_disk.make_temp_file().unwrap());

        let source_path = out.join(file.0.replace("\\", "/"));

        let mut i = File::open(&source_path).await.unwrap();

        match xvd
            .mount_mem_fd(&mut i, &mut game_exe, file.1, *full_key, |_, _| {})
            .await
        {
            Ok(_) => (),
            Err(_) => {
                fds.push((file.0, 0));
                continue;
            }
        }

        let stdf = game_exe.into_std().await;

        let mut flags = fcntl_getfd(stdf.as_fd()).unwrap();
        flags.remove(FdFlags::CLOEXEC);
        fcntl_setfd(stdf.as_fd(), flags).unwrap();

        fds.push((file.0, stdf.into_raw_fd()));
    }

    let mut env_value = String::new();
    let prefix = out_absolute.to_string_lossy();
    let prefix = prefix.trim_end_matches('/');

    let mut nt_entry = None;

    for fd in fds {
        let suffix = fd.0.replace("\\", "/");
        let suffix = suffix.trim_start_matches('/');
        let unix_path = format!("{}/{}", prefix, suffix);
        if let Some(exe) = &exe {
            if exe == fd.0 {
                nt_entry = Some(unix_path)
            }
        } else if nt_entry.is_none() {
            nt_entry = Some(unix_path)
        }
        if fd.1 == 0 {
            continue;
        }
        println!("{suffix}");

        if !env_value.is_empty() {
            env_value.push('|');
        }
        env_value.push_str(&format!("{}:{}/{}", fd.1, prefix, suffix))
    }

    let Some(nt_entry) = nt_entry else {
        eprintln!("Could not find .exe");
        return Err(Box::new(std::io::Error::other("Could not find .exe")));
    };

    let mut command_builder = Command::new(wine);
    command_builder
        .arg(nt_entry)
        .env("WINE_EXE_FILE_MAP", env_value)
        .envs(env);

    match write_log {
        Some(write_log) => {
            let (reader, writer) = pipe().unwrap();
            let writer_err = writer.try_clone().unwrap();

            command_builder.stdout(writer).stderr(writer_err);

            let std_file = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
            let mut async_reader = File::from_std(std_file);

            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut p = 0;
                loop {
                    let Ok(n) = async_reader.read(&mut buf[p..]).await else {
                        break;
                    };
                    let line_length = p + buf[p..p + n].iter().take_while(|e| **e != 10).count();
                    if line_length < p + n {
                        let to_send = &buf[..line_length];
                        unsafe {
                            write_log(
                                user,
                                to_send.as_ptr() as *const c_char,
                                to_send.len() as u64,
                            )
                        }
                        buf.copy_within(line_length + 1..p + n, 0);
                        p = p + n - line_length - 1;
                    } else if p + n == buf.len() {
                        let to_send = &buf;
                        unsafe {
                            write_log(
                                user,
                                to_send.as_ptr() as *const c_char,
                                to_send.len() as u64,
                            )
                        }
                        p = 0;
                    } else {
                        // line buffer
                        p += n;
                    }
                }
                let to_send = &buf[..p];
                unsafe {
                    write_log(
                        user,
                        to_send.as_ptr() as *const c_char,
                        to_send.len() as u64,
                    )
                }
            });
        }
        None => {}
    }

    let mut wn = match command_builder.spawn() {
        Ok(x) => x,
        Err(e) => return Err(Box::new(std::io::Error::other(e))),
    };

    let status = match wn.wait().await {
        Ok(x) => x,
        Err(e) => return Err(Box::new(std::io::Error::other(e))),
    };

    mem_disk.cleanup().await;

    if status.success() {
        Ok(())
    } else {
        match status.code() {
            Some(code) => Err(Box::new(std::io::Error::other(format!(
                "Exited with status code: {code}"
            )))),
            None => {
                return Err(Box::new(std::io::Error::other(
                    "Process terminated by signal",
                )));
            }
        }
    }
}

mod license;
pub mod streaming2;

unsafe extern "system" fn test_success(d: u64, pkg: *const Package) {
    package_dump(pkg);
    // let dev = get_device_key_chain();
    // let user = get_user_key_chain();
    // download_all(runtime, package, device, user, url, destination, success, failure);

    // unsafe { Arc::from_raw(d as *const (Condvar, Mutex<()>) ) }.0.notify_all();
    unsafe { Arc::from_raw(d as *const tokio::sync::mpsc::Sender<*const Package>) }
        .try_send(pkg)
        .unwrap();
}

unsafe extern "system" fn test_failure(d: u64, msg: *const c_char) {
    let url = unsafe { CStr::from_ptr(msg) }.to_string_lossy().to_string();
    println!("{}", url);
    // unsafe { Arc::from_raw(d as *const (Condvar, Mutex<()>) ) }.0.notify_all();
    unsafe { Arc::from_raw(d as *const tokio::sync::mpsc::Sender<*const Package>) }
        .try_send(null())
        .unwrap();
}

#[unsafe(no_mangle)]
pub extern "system" fn demo() {
    let r = Arc::new((Condvar::new(), Mutex::new(())));

    let rt = initialize();
    fetch_package(rt, c"http://assets2.xboxlive.com/14/aa14a80d-58ae-492a-8a48-b9e5ae421187/1d4dfd7a-d46b-4eaa-b2d2-d855c95bbbd1/1.75.0.0.119fa092-373a-4e87-a067-e3c4f7efa433/RawFury.StarTrucker_1.75.0.0_x64__9s0pnehqffj7t.msixvc".as_ptr(), Arc::into_raw(r.clone()) as u64, test_success, test_failure);

    let g = r.1.lock().unwrap();
    let g = r.0.wait(g).unwrap();
    drop(g);
}

unsafe extern "system" fn test_webview(
    c: u64,
    wc: *const UserWebviewContext,
    start: *const i8,
    end: *const i8,
) {
    println!("{}", unsafe { CStr::from_ptr(start).to_string_lossy() });
    user_webview_submit(wc, null());
}

unsafe extern "system" fn test_webview_success(c: u64, u: *const User) {}
unsafe extern "system" fn test_webview_failure(c: u64, error: *const c_char) {}

unsafe extern "system" fn test_success2(d: u64) {
    unsafe { Arc::from_raw(d as *const tokio::sync::mpsc::Sender<Result<(), String>>) }
        .try_send(Ok(()))
        .unwrap();
}

unsafe extern "system" fn test_failure2(d: u64, msg: *const c_char) {
    let url = unsafe { CStr::from_ptr(msg) }.to_string_lossy().to_string();
    println!("{}", url);
    unsafe { Arc::from_raw(d as *const tokio::sync::mpsc::Sender<Result<(), String>>) }
        .try_send(Err(url))
        .unwrap();
}

#[test]
fn test() {
    // let r = Arc::new((Condvar::new(), Mutex::new(())));
    let (r, mut t) = tokio::sync::mpsc::channel(1);
    let r = Arc::new(r);

    let rt = initialize();
    fetch_package(rt, c"http://assets2.xboxlive.com/14/aa14a80d-58ae-492a-8a48-b9e5ae421187/1d4dfd7a-d46b-4eaa-b2d2-d855c95bbbd1/1.75.0.0.119fa092-373a-4e87-a067-e3c4f7efa433/RawFury.StarTrucker_1.75.0.0_x64__9s0pnehqffj7t.msixvc".as_ptr(), Arc::into_raw(r.clone()) as u64, test_success, test_failure);

    // let dev = get_device_key_chain();
    // let user = get_user_key_chain();
    // user_refresh(rt, dev, user, 0, test_webview, test_webview_success, test_webview_failure);

    let p: *const Package = t.blocking_recv().unwrap();
    let dev = get_device_key_chain();
    let user = get_user_key_chain();

    let (r, mut t) = tokio::sync::mpsc::channel(1);
    let r = Arc::new(r);
    download_all(rt, p, dev, user, c"http://assets2.xboxlive.com/14/aa14a80d-58ae-492a-8a48-b9e5ae421187/1d4dfd7a-d46b-4eaa-b2d2-d855c95bbbd1/1.75.0.0.119fa092-373a-4e87-a067-e3c4f7efa433/RawFury.StarTrucker_1.75.0.0_x64__9s0pnehqffj7t.msixvc".as_ptr(), c"/tmp/out".as_ptr(), Arc::into_raw(r.clone()) as u64, test_success2, test_failure2);

    // get_progress_all(package)

    // let result: Result<(), String> = t.blocking_recv().unwrap();
    // match result {
    //     Ok(_) => {},
    //     Err(e) => todo!("{}", e),
    // }
    loop {
        let result: Result<Result<(), String>, TryRecvError> = t.try_recv();
        match result {
            Ok(Ok(_)) => break,
            Ok(Err(e)) => todo!("{}", e),
            Err(TryRecvError::Empty) => {
                let p = get_progress_all(p);
                println!("{} / {}", p.cur, p.total);
                sleep(Duration::from_secs(1));
            }
            Err(e) => todo!("{}", e),
        }
    }
    // let g = r.1.lock().unwrap();
    // let g = r.0.wait(g).unwrap();
    // drop(g);
}

#[tokio::test]
async fn test_pkg() {
    let c = Client::new();
    secrets::init_secrets().expect("Unable to initialize credentials");
    let t = TokenManager::with_keychain_and_memory();
    check_updates(
        &c,
        &t,
        "98bd2335-9b01-4e4c-bd05-ccc01614078b".to_owned(),
        "1.26.7026.0.3006d31b-5add-4522-998f-a517b1578301".to_owned(),
    )
    .await;
}
