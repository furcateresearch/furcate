//! Peer credentials from the kernel for a connected local stream.
//! Authorize by effective uid. The pid is only audit metadata.
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

#[derive(Debug)]
pub struct Peer {
    pub uid: u32,
    pub pid: Option<u32>,
}

#[cfg(target_os = "macos")]
pub fn credentials(stream: &UnixStream) -> io::Result<Peer> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the stream stays live and both output pointers are valid.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let size = std::mem::size_of_val(&pid) as libc::socklen_t;
    let mut len = size;
    // SAFETY: pid is writable for exactly the supplied size.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    let pid = (rc == 0 && len == size && pid > 0).then_some(pid as u32);
    Ok(Peer { uid, pid })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn credentials(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let mut len = size;
    // SAFETY: the kernel may write at most the supplied size into cred.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short peer credentials",
        ));
    }
    Ok(Peer {
        uid: cred.uid,
        pid: Some(cred.pid as u32),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_of_connected_peer() {
        let path = std::env::temp_dir().join(format!("fc-peer-{}.sock", std::process::id()));
        let server = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (stream, _) = server.accept().unwrap();
        std::fs::remove_file(path).unwrap();
        let peer = credentials(&stream).unwrap();
        // SAFETY: geteuid has no preconditions.
        assert_eq!(peer.uid, unsafe { libc::geteuid() });
        assert_eq!(peer.pid, Some(std::process::id()));
    }
}
