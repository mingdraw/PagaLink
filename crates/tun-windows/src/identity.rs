use pagalink_tun_protocol::release::{Pair, proof_path};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::TRUST_E_NOSIGNATURE,
    Security::{
        Cryptography::{CERT_SHA256_HASH_PROP_ID, CertGetCertificateContextProperty},
        WinTrust::*,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
};

const CLIENT: &str = "PagaLink.exe";
const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn authenticode<T>(
    path: &Path,
    inspect: fn(&WINTRUST_DATA) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let path = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwUIChoice: WTD_UI_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: all backing memory remains live. Inspect only a successful
    // verification and close its provider state even on invalid signatures.
    unsafe {
        let status = WinVerifyTrust(std::ptr::null_mut(), &mut policy, (&raw mut data).cast());
        let result = match status {
            0 => inspect(&data).map(Some),
            TRUST_E_NOSIGNATURE => Ok(None),
            _ => Err(DENIED.into()),
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut policy, (&raw mut data).cast());
        result
    }
}

fn publisher(data: &WINTRUST_DATA) -> io::Result<[u8; 32]> {
    // SAFETY: the caller holds the verified WinTrust state open. No returned
    // pointer outlives it. Compare the primary signing certificate, not a TSA.
    unsafe {
        if data.hWVTStateData.is_null() {
            return Err(DENIED.into());
        }
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return Err(DENIED.into());
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() {
            return Err(DENIED.into());
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0)
            .as_ref()
            .ok_or(DENIED)?;
        let mut hash = [0u8; 32];
        let mut len = hash.len() as u32;
        if cert.pCert.is_null()
            || CertGetCertificateContextProperty(
                cert.pCert,
                CERT_SHA256_HASH_PROP_ID,
                hash.as_mut_ptr().cast(),
                &mut len,
            ) == 0
            || len as usize != hash.len()
        {
            return Err(DENIED.into());
        }
        Ok(hash)
    }
}

fn signed_pair(client: &Path, service: &Path) -> io::Result<bool> {
    match (
        authenticode(client, publisher)?,
        authenticode(service, publisher)?,
    ) {
        (Some(a), Some(b)) if a == b => Ok(true),
        (None, None) => Ok(false),
        _ => Err(DENIED.into()),
    }
}

// Wintun always requires Authenticode, regardless of the desktop's trust path.
#[cfg(feature = "service")]
pub fn signed(path: &Path) -> io::Result<()> {
    authenticode(path, |_| Ok(()))?.ok_or(DENIED.into())
}

fn locked(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(DENIED.into());
    }
    Ok(file)
}

// Deny write/delete sharing through the entire UAC prompt and installation.
// The elevated copy independently opens and authenticates the same two files.
pub struct Package {
    pub service: PathBuf,
    _files: [File; 2],
    #[cfg(feature = "service")]
    pub pair: Pair,
    #[cfg(feature = "service")]
    pub proof_hash: Option<String>,
}

impl Package {
    pub fn open(current: &str) -> io::Result<Self> {
        let image = std::env::current_exe()?;
        if image.file_name() != Some(OsStr::new(current)) {
            return Err(DENIED.into());
        }
        let dir = image.parent().ok_or(DENIED)?;
        let client = dir.join(CLIENT);
        let service = dir.join(crate::EXE);
        let files = [locked(&client)?, locked(&service)?];
        let pair = Pair::from_files(files[0].try_clone()?, files[1].try_clone()?)?;
        let proof_hash = if signed_pair(&client, &service)? {
            None
        } else {
            Some(pair.verify_file(locked(&proof_path(dir)?)?)?.0)
        };
        #[cfg(not(feature = "service"))]
        let _ = proof_hash;
        Ok(Self {
            service,
            _files: files,
            #[cfg(feature = "service")]
            pair,
            #[cfg(feature = "service")]
            proof_hash,
        })
    }
}

#[cfg(feature = "service")]
pub fn verify_release() -> io::Result<()> {
    let package = Package::open(crate::EXE)?;
    if package.proof_hash.is_none() {
        let path = proof_path(package.service.parent().ok_or(DENIED)?)?;
        package.pair.verify_file(locked(&path)?)?;
    }
    Ok(())
}

#[cfg(feature = "service")]
pub mod peer {
    use super::*;
    use std::{
        ffi::OsString,
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::PathBuf,
    };
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::{
        Foundation::{HANDLE, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            EqualSid, GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::{Pipes::GetNamedPipeClientProcessId, RemoteDesktop::*, Threading::*},
    };

    pub fn create(name: &str) -> io::Result<NamedPipeServer> {
        let acl = wide("D:P(A;;GA;;;SY)(A;;GRGW;;;IU)");
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: the allocated descriptor is used only during pipe creation
        // and then freed with LocalFree. Network clients are always rejected.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                acl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut attr = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let result = ServerOptions::new()
                .max_instances(1)
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    name,
                    (&mut attr as *mut SECURITY_ATTRIBUTES).cast(),
                );
            LocalFree(descriptor);
            result
        }
    }
    fn token_user(token: &OwnedHandle) -> io::Result<Vec<usize>> {
        let mut user = vec![0usize; 256];
        let mut count = 0;
        // SAFETY: TOKEN_USER and its variable SID fit in the aligned buffer
        // on success. On ERROR_INSUFFICIENT_BUFFER no fields are inspected.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                size_of_val(user.as_slice()) as u32,
                &mut count,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(user)
    }
    fn interactive(process: HANDLE, pid: u32) -> io::Result<()> {
        let mut session = 0;
        let mut state = std::ptr::null_mut();
        let mut len = 0;
        // SAFETY: WTS allocates the state and two independent token handles.
        // Neither an idle service session nor an unrelated logged-in SID may connect.
        unsafe {
            if ProcessIdToSessionId(pid, &mut session) == 0
                || session == 0
                || WTSQuerySessionInformationW(
                    std::ptr::null_mut(),
                    session,
                    WTSConnectState,
                    &mut state,
                    &mut len,
                ) == 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let active =
                len >= 4 && !state.is_null() && state.cast::<i32>().read_unaligned() == WTSActive;
            WTSFreeMemory(state.cast());
            let mut token = std::ptr::null_mut();
            if !active || WTSQueryUserToken(session, &mut token) == 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let user = OwnedHandle::from_raw_handle(token);
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let client = OwnedHandle::from_raw_handle(token);
            let (a, b) = (token_user(&user)?, token_user(&client)?);
            if EqualSid(
                (*a.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                (*b.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            ) == 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(())
    }
    pub fn verify(pipe: &NamedPipeServer, dir: &Path, candidate: Option<&str>) -> io::Result<u32> {
        let denied = io::ErrorKind::PermissionDenied;
        let mut pid = 0;
        let mut buffer = vec![0u16; 32768];
        let mut n = buffer.len() as u32;
        // SAFETY: the PID comes from the kernel, not a client-supplied field.
        // Keep the process handle through the SID and executable checks.
        let process = unsafe {
            if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) == 0 {
                return Err(denied.into());
            }
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return Err(denied.into());
            }
            let process = OwnedHandle::from_raw_handle(handle);
            if QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut n) == 0 {
                return Err(denied.into());
            }
            process
        };
        interactive(process.as_raw_handle(), pid)?;
        let image = PathBuf::from(OsString::from_wide(&buffer[..n as usize]));
        let stored = std::fs::read(dir.join("client.json"))?;
        let client: serde_json::Value =
            serde_json::from_slice(&stored).map_err(io::Error::other)?;
        let expected = PathBuf::from(client["path"].as_str().ok_or(denied)?);
        let file = locked(&image)?;
        if image.canonicalize()? != expected.canonicalize()? {
            return Err(denied.into());
        }
        let hash = pagalink_tun_protocol::digest_file(file.try_clone()?)?;
        let pinned = hash == client["sha256"].as_str().ok_or(denied)?;
        let service = dir.join(crate::EXE);
        match client.get("release") {
            Some(proof) => {
                let pair = Pair {
                    client: hash,
                    service: pagalink_tun_protocol::digest(&service)?,
                };
                let installed = proof.as_str().ok_or(denied)?;
                if pinned {
                    pair.verify(installed)?;
                } else {
                    let floor = pagalink_tun_protocol::release::installed_tag(installed)?;
                    pair.verify_upgrade(&floor, candidate)?;
                }
            }
            None => {
                // Also covers pre-attestation installations.
                if !pinned || !signed_pair(&image, &service)? {
                    return Err(denied.into());
                }
            }
        }
        Ok(pid)
    }
}
