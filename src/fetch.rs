//! Downloads OCSP responses and CRLs within limits of time and size.
//!
//! Their URLs come from the certificate under inspection, so the server at
//! the other end may answer slowly, endlessly, or not at all (#263, #264).

use std::future::Future;
use std::time::Duration;

use reqwest::{Client, RequestBuilder};
use tokio::time::{timeout_at, Instant};

use crate::error_chain;

/// How much of a response is downloaded before it needs a part of the memory
/// that downloads share, so that most CRLs never wait for others.
pub(crate) const FREE_BYTES: usize = 512 * 1024;

/// What a larger response must keep up with, per second: 2 Mbit.
const MIN_RATE: usize = 256 * 1024;

/// How long a larger response may stall, or lag behind [`MIN_RATE`].
const MAX_STALL: Duration = Duration::from_secs(5);

/// Sends a request and returns the body of a successful response of at most
/// `limit` bytes, or why there is none.
///
/// The first [`FREE_BYTES`] must arrive within `time`. If there are more,
/// `set_aside` is called with the size of the whole body, and returns for how
/// long that much memory can be kept, or refuses. It must not wait for it: a
/// server drops a client that stops reading. The rest then has as long as it
/// takes at [`MIN_RATE`], and not longer than that.
pub(crate) fn fetch(
    request: impl FnOnce(&Client) -> RequestBuilder,
    time: Duration,
    limit: usize,
    set_aside: impl FnOnce(usize) -> Result<Duration, String>,
) -> Result<Vec<u8>, String> {
    let set_up = |e: &dyn std::error::Error| format!("could not set up: {}", error_chain(e));
    // HTTP/2 connections buffer more than `FREE_BYTES`, which nothing here
    // would count.
    let client = Client::builder().http1_only();
    let client = client.build().map_err(|e| set_up(&e))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| set_up(&e))?;
    let body = runtime.block_on(download(request(&client), time, limit, set_aside));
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
        let body = fetch(
            |c| c.get(&url),
            time,
            size,
            |asked| {
                assert_eq!(asked, size);
                std::thread::sleep(Duration::from_millis(500));
                Ok(Duration::from_secs(60))
            },
        );
        assert_eq!(body.map(|body| body.len()), Ok(size));

        // Though not longer than the memory can be kept.
        let kept = |_| Ok(Duration::from_millis(200));
        let body = fetch(|c| c.get(&url), time, size, kept);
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
        let body = fetch(
            |c| c.get(&url),
            Duration::from_secs(1),
            size,
            |_| Ok(Duration::from_secs(60)),
        );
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
        let body = fetch(
            |c| c.get(&url),
            Duration::from_secs(5),
            size,
            |_| {
                // Stands for the lookup, which runs like this.
                tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(10)));
                std::thread::sleep(Duration::from_millis(100));
                Err("busy".to_string())
            },
        );
        assert_eq!(body, Err("busy".to_string()));
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
