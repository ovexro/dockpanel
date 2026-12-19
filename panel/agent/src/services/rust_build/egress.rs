//! Cargo runs in its own network namespace. A per-build Unix socket is
//! the only bridge out; the host resolves and dials two fixed HTTPS origins.
use std::{io, os::unix::fs::PermissionsExt, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};

fn destination(first_line: &[u8]) -> Option<&'static str> {
    match first_line {
        b"CONNECT index.crates.io:443 HTTP/1.1" => Some("index.crates.io"),
        b"CONNECT static.crates.io:443 HTTP/1.1" => Some("static.crates.io"),
        _ => None,
    }
}

async fn tunnel(mut socket: UnixStream) -> io::Result<()> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 4096 {
            return Ok(());
        }
        header.push(socket.read_u8().await?);
    }
    let line = header.split(|b| *b == b'\r').next().unwrap_or_default();
    let Some(host) = destination(line) else {
        return socket.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
    };
    let addresses: Vec<_> = tokio::net::lookup_host((host, 443))
        .await?
        .filter(|a| !super::super::ssrf_guard::ip_is_internal(a.ip()))
        .collect();
    let mut upstream = TcpStream::connect(&addresses[..]).await?;
    socket
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    copy_bidirectional(&mut socket, &mut upstream).await?;
    Ok(())
}

pub(super) fn listen(path: &Path) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    // Parent remains 0700, only this socket is mounted into the transient unit.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

pub(super) async fn serve(listener: UnixListener) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if tasks.len() < 12 => {
                let (socket, _) = accepted?;
                tasks.spawn(timeout(Duration::from_secs(300), tunnel(socket)));
            },
            _ = tasks.join_next(), if !tasks.is_empty() => (),
        }
    }
}

/// Cargo expects a TCP proxy, so relay inside the isolated namespace. This
/// forwarder runs with the same unprivileged user and CPU quota as Cargo.
pub(super) async fn bridge(listener: TcpListener) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if tasks.len() < 12 => {
                let (mut client, _) = accepted?;
                tasks.spawn(async move {
                    let mut socket = UnixStream::connect("/run/registry.sock").await?;
                    copy_bidirectional(&mut client, &mut socket).await
                });
            },
            _ = tasks.join_next(), if !tasks.is_empty() => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allow_only_cargo_registry_https_origins() {
        assert_eq!(
            destination(b"CONNECT index.crates.io:443 HTTP/1.1"),
            Some("index.crates.io")
        );
        assert_eq!(
            destination(b"CONNECT static.crates.io:443 HTTP/1.1"),
            Some("static.crates.io")
        );
        for invalid in [
            "CONNECT localhost:443 HTTP/1.1",
            "CONNECT index.crates.io:80 HTTP/1.1",
            "CONNECT static.crates.io.example:443 HTTP/1.1",
            "GET / HTTP/1.1",
        ] {
            assert_eq!(destination(invalid.as_bytes()), None);
        }
    }
}
