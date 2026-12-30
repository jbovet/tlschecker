//! Downloads OCSP responses and CRLs within limits of time and size.
//!
//! Their URLs come from the certificate under inspection, so the server at
//! the other end may answer slowly, endlessly, or not at all (#263, #264).

use std::future::Future;
use std::time::Duration;

use reqwest::{Client, RequestBuilder};
use tokio::time::{timeout_at, Instant};

use crate::error_chain;
use crate::reach::Reach;

/// How much of a response is downloaded before it needs a part of the memory
/// that downloads share, so that most CRLs never wait for others.
pub(crate) const FREE_BYTES: usize = 512 * 1024;

/// What a larger response must keep up with, per second: 2 Mbit.
const MIN_RATE: usize = 256 * 1024;

/// How long a larger response may stall, or lag behind [`MIN_RATE`].
const MAX_STALL: Duration = Duration::from_secs(5);

/// Sends a request to `url` and returns the body of a successful response of
/// at most `limit` bytes, or why there is none. It connects only to addresses
/// within `reach`.
///
/// The first [`FREE_BYTES`] must arrive within `time`. If there are more,
/// `set_aside` is called with the size of the whole body, and returns for how
/// long that much memory can be kept, or refuses. It must not wait for it: a
/// server drops a client that stops reading. The rest then has as long as it
/// takes at [`MIN_RATE`], and not longer than that.
pub(crate) fn fetch(
    url: &str,
    reach: Reach,
    request: impl FnOnce(&Client, &str) -> RequestBuilder,
    time: Duration,
    limit: usize,
    set_aside: impl FnOnce(usize) -> Result<Duration, String>,
) -> Result<Vec<u8>, String> {
    let client = reach.client(url)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("could not set up the request: {}", error_chain(&e)))?;
    let request = request(&client, url);
    let body = runtime.block_on(download(request, time, limit, set_aside));
    // Dropping it would wait for a DNS lookup that is still running, which
    // can take much longer than `time`.
    runtime.shutdown_background();
    body
}

async fn download(
    request: RequestBuilder,
    time: Duration,
    limit: usize,
    set_aside: impl FnOnce(usize) -> Result<Duration, String>,
) -> Result<Vec<u8>, String> {
    let mut deadline = Instant::now() + time;
    let mut response = in_time(deadline, "request failed", request.send()).await?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let too_large = || format!("response exceeds the {} limit", format_bytes(limit));
    // Content-Length can be absent, or beyond what fits.
    let size = match response.content_length() {
        Some(declared) => usize::try_from(declared).unwrap_or(usize::MAX),
        None => limit,
    };
    if size > limit {
        return Err(too_large());
    }

    let mut body = Vec::with_capacity(size.min(FREE_BYTES));
    let mut set_aside = Some(set_aside);
    // When the memory was set aside, for how long, and how much had arrived by
    // then.
    let mut resumed = None;
    while let Some(chunk) =
        in_time(deadline, "could not read the response", response.chunk()).await?
    {
        let received = body.len() + chunk.len();
        if received > size {
            return Err(too_large());
        }
        if received > FREE_BYTES {
            // For the whole body at once: downloads that each held a part and
            // waited for more would wait for each other. And only now: a
            // server could hold memory by announcing a size and sending
            // nothing.
            if let Some(set_aside) = set_aside.take() {
                let kept = set_aside(size)?;
                body.reserve_exact(size - body.len());
                resumed = Some((Instant::now(), kept, received));
            }
        }
        body.extend_from_slice(&chunk);
        if let Some((since, kept, before)) = resumed {
            let earned = Duration::from_secs_f64((received - before) as f64 / MIN_RATE as f64);
            deadline = (Instant::now() + MAX_STALL)
                .min(since + MAX_STALL + earned)
                .min(since + kept);
        }
    }
    Ok(body)
}

/// The result of `step`, unless it fails or takes until after `deadline`.
async fn in_time<T>(
    deadline: Instant,
    what: &str,
    step: impl Future<Output = reqwest::Result<T>>,
) -> Result<T, String> {
    match timeout_at(deadline, step).await {
        Ok(result) => result.map_err(|e| format!("{what}: {}", error_chain(&e.without_url()))),
        Err(_) => Err(format!("{what}: timed out")),
    }
}

/// `16 MiB` / `32 KiB` / `100 bytes`, for limit messages.
pub(crate) fn format_bytes(n: usize) -> String {
    match n {
        n if n >= 1024 * 1024 && n % (1024 * 1024) == 0 => format!("{} MiB", n / (1024 * 1024)),
        n if n >= 1024 && n % 1024 == 0 => format!("{} KiB", n / 1024),
        n => format!("{n} bytes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// The URL of a server that declares `size` bytes and leaves sending them
    /// to `send`.
    fn serve(size: usize, send: impl Fn(&mut dyn Write) + Send + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.read(&mut [0; 4096]);
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
                send(&mut stream);
            }
        });
        url
    }

    fn get(
        url: &str,
        time: Duration,
        limit: usize,
        set_aside: impl FnOnce(usize) -> Result<Duration, String>,
    ) -> Result<Vec<u8>, String> {
        let request = |client: &Client, url: &str| client.get(url);
        fetch(url, Reach::Loopback, request, time, limit, set_aside)
    }

    #[test]
    fn test_a_large_body_may_take_longer_if_it_keeps_coming() {
        let size = 2 * 1024 * 1024;
        let url = serve(size, move |stream| {
            for _ in 0..8 {
                let _ = stream.write_all(&vec![0; size / 8]);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        // Too little for the whole body, which takes 700 ms. The time spent
        // waiting for memory does not count either.
        let time = Duration::from_millis(450);
        let body = get(&url, time, size, |asked| {
            assert_eq!(asked, size);
            std::thread::sleep(Duration::from_millis(500));
            Ok(Duration::from_secs(60))
        });
        assert_eq!(body.map(|body| body.len()), Ok(size));

        // Though not longer than the memory can be kept.
        let kept = |_| Ok(Duration::from_millis(200));
        let body = get(&url, time, size, kept);
        assert_eq!(
            body,
            Err("could not read the response: timed out".to_string())
        );
    }

    #[test]
    fn test_a_large_body_may_not_stall() {
        let size = 16 * 1024 * 1024;
        let url = serve(size, |stream| {
            let _ = stream.write_all(&vec![0; 8 * 1024 * 1024]);
            std::thread::sleep(Duration::from_secs(20));
        });
        let start = Instant::now();
        let body = get(&url, Duration::from_secs(1), size, |_| {
            Ok(Duration::from_secs(60))
        });
        assert_eq!(
            body,
            Err("could not read the response: timed out".to_string())
        );
        assert!(start.elapsed() < MAX_STALL + Duration::from_secs(3));
    }

    #[test]
    fn test_a_hung_dns_lookup_does_not_outlast_the_request() {
        let size = FREE_BYTES + 1;
        let url = serve(size, move |stream| {
            let _ = stream.write_all(&vec![0; size]);
        });
        let start = Instant::now();
        let body = get(&url, Duration::from_secs(5), size, |_| {
            // Stands for the lookup, which runs like this.
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(10)));
            std::thread::sleep(Duration::from_millis(100));
            Err("busy".to_string())
        });
        assert_eq!(body, Err("busy".to_string()));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn test_only_addresses_within_reach_are_contacted() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        // Redirects every request to the URL after its first slash, counting
        // the requests it gets.
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let counter = Arc::clone(&hits);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap_or(0);
                counter.fetch_add(1, Ordering::SeqCst);
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                let path = request.split(' ').nth(1).unwrap_or("/");
                let _ = match &path[1..] {
                    "" => write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
                    to => write!(
                        stream,
                        "HTTP/1.1 307 X\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n"
                    ),
                };
            }
        });
        let request = |url: &str, reach| {
            hits.store(0, Ordering::SeqCst);
            let post = |client: &Client, url: &str| client.post(url).body("x");
            let result = fetch(url, reach, post, Duration::from_secs(5), 100, |_| {
                Ok(Duration::ZERO)
            });
            (result, hits.load(Ordering::SeqCst))
        };

        for host in ["127.0.0.1", "localhost", "LOCALHOST."] {
            let url = format!("http://{host}:{port}/");
            // By address or by name, this machine is out of reach of others.
            for reach in [Reach::Public, Reach::Internal] {
                let (result, hits) = request(&url, reach);
                let reason = result.unwrap_err();
                assert!(reason.contains("is this machine"), "{url}: {reason}");
                assert_eq!(hits, 0, "{url}");
            }
            assert_eq!(
                request(&url, Reach::Loopback),
                (Ok(b"ok".to_vec()), 1),
                "{url}"
            );
            // A redirect is followed to an address within reach...
            let redirected = format!("http://127.0.0.1:{port}/{url}");
            let expected = (Ok(b"ok".to_vec()), 2);
            assert_eq!(
                request(&redirected, Reach::Loopback),
                expected,
                "{redirected}"
            );
        }
        // ...and not to any other.
        let url = format!("http://127.0.0.1:{port}/http://169.254.169.254/latest/");
        let (result, hits) = request(&url, Reach::Loopback);
        let reason = result.unwrap_err();
        assert!(
            reason.contains("169.254.169.254 is a link-local"),
            "{reason}"
        );
        assert_eq!(hits, 1);
    }
}
