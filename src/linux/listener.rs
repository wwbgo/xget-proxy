use anyhow::{ensure, Context, Result};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const FLAG: &str = "--linux-bind-loopback";

fn allowed(addr: SocketAddr) -> bool {
    addr.ip().is_loopback() && (1..1024).contains(&addr.port())
}

// Linux SCM_RIGHTS transfers ownership of a duplicate socket without inheriting
// other descriptors into pkexec or opening a user-controlled filesystem path.
#[repr(C, align(16))]
struct Control([u8; 64]);

fn transfer(fd: RawFd, send: Option<RawFd>) -> io::Result<Option<OwnedFd>> {
    let mut byte = b'L';
    let mut vec = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut control = Control([0; 64]);
    // SAFETY: both buffers remain live through sendmsg/recvmsg. Control is
    // aligned for cmsghdr and CMSG_SPACE for one Linux fd fits the buffer.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut vec;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        let bytes = std::mem::size_of::<RawFd>() as libc::c_uint;
        msg.msg_controllen = libc::CMSG_SPACE(bytes) as usize;
        let actual = if let Some(socket) = send {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(bytes) as usize;
            libc::CMSG_DATA(cmsg)
                .cast::<RawFd>()
                .write_unaligned(socket);
            libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL)
        } else {
            libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC)
        };
        if actual < 0 {
            return Err(io::Error::last_os_error());
        }
        if send.is_some() {
            return Ok(None);
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "No authorized listener descriptor received",
            ));
        }
        let payload = (*cmsg).cmsg_len.saturating_sub(libc::CMSG_LEN(0) as usize);
        let count = payload / std::mem::size_of::<RawFd>();
        let mut sockets = Vec::new();
        for i in 0..count {
            let socket = libc::CMSG_DATA(cmsg)
                .cast::<RawFd>()
                .add(i)
                .read_unaligned();
            sockets.push(OwnedFd::from_raw_fd(socket));
        }
        if actual != 1 || byte != b'L' || count != 1 || msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid authorized listener descriptor",
            ));
        }
        Ok(sockets.pop())
    }
}

pub(crate) fn bind(addr: SocketAddr) -> Result<TcpListener> {
    ensure!(
        allowed(addr),
        "Authorization is only available for low loopback ports"
    );
    ensure!(
        Path::new("/usr/bin/pkexec").is_file(),
        "Missing pkexec; install the pkexec package"
    );
    ensure!(
        Path::new("/usr/bin/xget-proxy").is_file(),
        "Install the Ubuntu .deb to authorize low loopback ports"
    );
    let (local, child) = UnixDatagram::pair()?;
    let output = Command::new("/usr/bin/pkexec")
        .args(["/usr/bin/xget-proxy", FLAG, &addr.to_string()])
        .stdout(Stdio::from(OwnedFd::from(child)))
        .stderr(Stdio::piped())
        .output()?;
    ensure!(
        output.status.success(),
        "Port authorization or bind failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    local.set_read_timeout(Some(Duration::from_secs(2)))?;
    let socket = transfer(local.as_raw_fd(), None)?.context("Missing port descriptor")?;
    let listener = TcpListener::from(socket);
    ensure!(
        listener.local_addr()? == addr,
        "Authorized listener bound the wrong address"
    );
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub(super) fn helper() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != FLAG {
        return None;
    }
    Some((|| {
        let addr: SocketAddr = args
            .next()
            .and_then(|arg| arg.into_string().ok())
            .context("Missing loopback address")?
            .parse()?;
        // SAFETY: geteuid has no arguments or preconditions.
        ensure!(
            args.next().is_none() && allowed(addr) && unsafe { libc::geteuid() } == 0,
            "Listener helper requires authorization for a privileged loopback address"
        );
        let listener = TcpListener::bind(addr).with_context(|| format!("Could not bind {addr}"))?;
        transfer(libc::STDOUT_FILENO, Some(listener.as_raw_fd()))?;
        Ok(())
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_transfer_keeps_only_the_bound_loopback_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (send, receive) = UnixDatagram::pair().unwrap();
        transfer(send.as_raw_fd(), Some(listener.as_raw_fd())).unwrap();
        drop(listener);
        let received = TcpListener::from(transfer(receive.as_raw_fd(), None).unwrap().unwrap());
        assert_eq!(received.local_addr().unwrap(), addr);
        assert!(!allowed("0.0.0.0:443".parse().unwrap()));
        assert!(!allowed("127.0.0.1:1024".parse().unwrap()));
        assert!(allowed("127.0.0.1:443".parse().unwrap()));
    }
}
