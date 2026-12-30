use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    },
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
};

fn sid(process: HANDLE) -> io::Result<String> {
    let mut raw = ptr::null_mut();
    let mut info = [0usize; 128];
    let mut n = 0;
    let mut text = ptr::null_mut();
    // SAFETY: use the aligned buffer only on success; the SID is borrowed
    // while the buffer lives. The OS allocates a NUL-terminated SID string.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(raw);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            info.as_mut_ptr().cast(),
            size_of_val(&info) as u32,
            &mut n,
        ) == 0
            || ConvertSidToStringSidW((*info.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text)
                == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(result)
    }
}

fn user() -> io::Result<String> {
    // SAFETY: the pseudo-handle is borrowed and never closed.
    sid(unsafe { GetCurrentProcess() })
}

fn verify(pipe: &impl AsRawHandle, owner: &str) -> io::Result<()> {
    let denied = io::ErrorKind::PermissionDenied;
    let mut pid = 0;
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    // SAFETY: use the kernel's peer pid. Keep the process alive for both
    // checks and inspect only the reported number of UTF-16 code units.
    unsafe {
        if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) == 0 {
            return Err(denied.into());
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(denied.into());
        }
        let handle = OwnedHandle::from_raw_handle(process);
        if sid(handle.as_raw_handle())? != owner
            || QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len) == 0
        {
            return Err(denied.into());
        }
    }
    let path = String::from_utf16_lossy(&buffer[..len as usize]);
    let name = path.rsplit('\\').next().ok_or(denied)?;
    if !name.eq_ignore_ascii_case("pagashell.exe") {
        return Err(denied.into());
    }
    Ok(())
}

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Security::{
    Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
    SECURITY_ATTRIBUTES,
};

pub(super) struct Listener {
    pipe: NamedPipeServer,
    owner: String,
}

fn create(owner: &str, first: bool) -> io::Result<NamedPipeServer> {
    let name = format!(r"\\.\pipe\PagaLink-SFTP-v1-{owner}");
    let acl: Vec<_> = format!("D:P(A;;GA;;;{owner})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the ACL and attributes live throughout pipe creation. The
    // kernel copies the security descriptor and we free the original.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attrs).cast());
        LocalFree(descriptor);
        pipe
    }
}

impl Listener {
    pub fn bind() -> io::Result<Self> {
        let owner = user()?;
        Ok(Self {
            pipe: create(&owner, true)?,
            owner,
        })
    }

    pub async fn accept(&mut self) -> io::Result<Option<NamedPipeServer>> {
        let connected = self.pipe.connect().await;
        let next = create(&self.owner, false)?;
        let pipe = std::mem::replace(&mut self.pipe, next);
        connected?;
        Ok(verify(&pipe, &self.owner).is_ok().then_some(pipe))
    }
}
