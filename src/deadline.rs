//! A TCP stream with an overall time limit.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

/// A [`TcpStream`] whose reads and writes fail with
/// [`io::ErrorKind::TimedOut`] once a fixed point in time has passed.
///
/// A socket timeout alone restarts on every read, so a server that keeps
/// sending a byte at a time never trips it. TLS handshakes run over this
/// stream instead, which makes it the stream type of
/// [`TLSError::Handshake`](crate::TLSError::Handshake).
#[derive(Debug)]
pub struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
    peer: Option<IpAddr>,
    received: bool,
}

impl DeadlineStream {
    /// Limits `stream`, which must be in blocking mode, to `deadline`.
    pub(crate) fn new(stream: TcpStream, deadline: Instant) -> Self {
        // Now, because a closed socket no longer tells.
        let peer = stream.peer_addr().ok().map(|addr| addr.ip());
        DeadlineStream {
            stream,
            deadline,
            peer,
            received: false,
        }
    }

    /// Whether anything was read from the server: a reset before that is
    /// the server, or something in front of it, refusing the ClientHello
    /// without a word (#316).
    pub(crate) fn received_any(&self) -> bool {
        self.received
    }

    /// The address the stream is connected to.
    pub(crate) fn peer(&self) -> Option<IpAddr> {
        self.peer
    }

    /// The time left, which is never zero: a socket timeout cannot be.
    fn remaining(&self) -> io::Result<Duration> {
        match self.deadline.saturating_duration_since(Instant::now()) {
            Duration::ZERO => Err(timed_out()),
            remaining => Ok(remaining),
        }
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for the server")
}

/// An expired socket timeout reads as `WouldBlock` on Unix, which OpenSSL
/// takes as "try again later" rather than as a failure.
fn name_timeout(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => timed_out(),
        _ => error,
    }
}

/// macOS refuses to set a timeout (`EINVAL`) once the peer has reset the
/// connection, though what arrived before, such as the alert that says why,
/// can still be read. Without a timeout is fine then: a read or write on such
/// a socket returns at once.
fn allow_reset(set_timeout: io::Result<()>) -> io::Result<()> {
    match set_timeout {
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(()),
        result => result,
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        allow_reset(self.stream.set_read_timeout(Some(self.remaining()?)))?;
        let read = self.stream.read(buf).map_err(name_timeout)?;
        self.received |= read > 0;
        Ok(read)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        allow_reset(self.stream.set_write_timeout(Some(self.remaining()?)))?;
        self.stream.write(buf).map_err(name_timeout)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Sends the start of a 16 KiB TLS record, then one byte every 20 ms for
    /// `lasting`: each read succeeds, but the handshake never gets anywhere.
    pub(crate) fn drip(mut stream: TcpStream, lasting: Duration) {
        let _ = stream.set_nodelay(true);
        let end = Instant::now() + lasting;
        let mut bytes = &[22, 3, 3, 0x40, 0][..];
        while stream.write_all(bytes).is_ok() && Instant::now() < end {
            bytes = &[0];
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A loopback server that [`drip`]s on every connection.
    pub(crate) fn spawn_dripping_server(lasting: Duration) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || drip(stream, lasting));
            }
        });
        port
    }

    #[test]
    fn test_reads_and_writes_stop_at_the_deadline() {
        // A peer that accepts and then neither reads nor writes.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let start = Instant::now();
        let mut stream = DeadlineStream::new(tcp, start + Duration::from_millis(200));

        // Writes succeed until the socket buffers are full.
        let error = loop {
            if let Err(error) = stream.write(&[0; 65536]) {
                break error;
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        // The time is gone for reads too: they fail at once.
        let error = stream.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    /// Reads the first 5 bytes, answers with a fatal `protocol_version` alert
    /// and closes. What it left unread makes the system reset the connection.
    #[cfg(unix)]
    fn refuse(mut stream: TcpStream) {
        let _ = stream.read_exact(&mut [0; 5]);
        let _ = stream.write_all(&[21, 3, 3, 0, 2, 2, 70]);
    }

    // Unix only: Windows discards received data when the connection is reset.
    #[test]
    #[cfg(unix)]
    fn test_what_arrived_before_a_reset_can_still_be_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut stream = DeadlineStream::new(tcp, Instant::now() + Duration::from_secs(5));
        stream.write_all(&[0; 100]).unwrap();
        refuse(listener.accept().unwrap().0);
        std::thread::sleep(Duration::from_millis(100));

        // macOS refuses to set a timeout on the socket from here on.
        let mut alert = [0; 7];
        stream.read_exact(&mut alert).unwrap();
        assert_eq!(alert, [21, 3, 3, 0, 2, 2, 70]);
    }

    #[test]
    #[cfg(unix)]
    fn test_a_refusal_followed_by_a_reset_is_retried_with_legacy_protocols() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&connections);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                seen.fetch_add(1, Ordering::SeqCst);
                refuse(stream);
            }
        });

        let timeout = Duration::from_secs(5);
        let err = crate::TLS::from_with_timeout("127.0.0.1", Some(port), false, false, timeout)
            .err()
            .expect("the server refuses every handshake");
        assert!(err.to_string().contains("alert protocol version"), "{err}");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_a_dripping_server_cannot_outlast_the_handshake_timeout() {
        let port = spawn_dripping_server(Duration::from_secs(5));
        let start = Instant::now();
        let err = crate::TLS::from_with_timeout(
            "127.0.0.1",
            Some(port),
            false,
            false,
            Duration::from_millis(300),
        )
        .err()
        .expect("the handshake cannot complete");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "took {:?}: {err}",
            start.elapsed()
        );
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn test_a_dripping_server_cannot_outlast_a_scan_probe() {
        let port = spawn_dripping_server(Duration::from_secs(1));
        let start = Instant::now();
        let scan = crate::probe::scan_tls_with_timeout(
            "127.0.0.1",
            Some(port),
            Duration::from_millis(100),
        )
        .unwrap();
        assert!(scan.protocols.iter().all(|p| !p.supported));
        // Eleven probes: one per version, TLS 1.3 once more, and the weak
        // suites twice at each version below it.
        assert!(
            start.elapsed() < Duration::from_millis(2500),
            "took {:?}",
            start.elapsed()
        );
    }
}
