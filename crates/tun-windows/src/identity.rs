use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::Path};
use windows_sys::Win32::Security::WinTrust::*;

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

pub fn signed(path: &Path) -> io::Result<()> {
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
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: no UI or persistent state, all backing memory remains valid until return.
    if unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut policy,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    } != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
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
    pub fn verify(pipe: &NamedPipeServer, dir: &Path) -> io::Result<u32> {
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
        if image.canonicalize()? != expected.canonicalize()?
            || pagalink_tun_protocol::digest(&image)? != client["sha256"].as_str().ok_or(denied)?
        {
            return Err(denied.into());
        }
        signed(&image)?;
        Ok(pid)
    }
}
