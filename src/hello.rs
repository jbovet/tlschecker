//! A ClientHello built here and the start of the server's answer read here,
//! for the cipher suites the linked OpenSSL cannot offer (#268).
//!
//! The vendored OpenSSL is built without RC4 and 3DES (`no-weak-ssl-ciphers`),
//! and no OpenSSL since 1.1.0 has single DES or the EXPORT suites, so a scan
//! through the library could never see a server accept them. Which suite a
//! server takes shows in its ServerHello, before any of it is needed to go
//! on, so offering a suite takes only the bytes of a ClientHello and reading
//! the answer takes only the start of one: the handshake is never finished,
//! and nothing here encrypts or decrypts anything.
//!
//! Everything read comes from the checked server: lengths are bounded and
//! every answer that is not a ServerHello at the version offered, or a fatal
//! alert, is [`Answer::Other`], which says nothing about the server.

use std::io::Read;
use std::net::IpAddr;

/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746), which OpenSSL sends too:
/// some servers refuse a ClientHello that does not say it can renegotiate
/// securely.
const EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;

/// Groups for the ECDHE suites, those the scan offers through OpenSSL at TLS
/// 1.2 (`TLS12_CURVES` in `probe.rs`): x25519, secp256r1, x448, secp384r1,
/// secp521r1, the brainpool curves, then the older ones of RFC 4492.
const GROUPS: [u16; 30] = [
    0x001d, 0x0017, 0x001e, 0x0018, 0x0019, 0x001a, 0x001b, 0x001c, 0x0016, 0x0015, 0x0014, 0x0013,
    0x0012, 0x0010, 0x0011, 0x000f, 0x000e, 0x000d, 0x000c, 0x000b, 0x000a, 0x0009, 0x0008, 0x0007,
    0x0006, 0x0005, 0x0004, 0x0003, 0x0002, 0x0001,
];

/// Signature algorithms offered at TLS 1.2, those OpenSSL offers: a server
/// picks a certificate by them, so one missing here reads as its suites being
/// refused. ECDSA, Ed25519, Ed448, RSA-PSS (both kinds of key) and RSA
/// PKCS#1, then SHA-224 and SHA-1 for older servers, and DSA for the DSS
/// suites.
const SIGNATURE_ALGORITHMS: [u16; 23] = [
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401,
    0x0501, 0x0601, 0x0303, 0x0301, 0x0203, 0x0201, 0x0302, 0x0202, 0x0402, 0x0502, 0x0602,
];

/// The largest record a server may send (RFC 5246 §6.2.3: 2^14 plus 2048 of
/// expansion).
const MAX_RECORD: usize = (1 << 14) + 2048;

/// How much is read before giving up on finding the ServerHello: it is the
/// first message, so a server that sends more without one is not answering.
const MAX_READ: usize = 4 * MAX_RECORD;

/// What a server answered a ClientHello with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// A ServerHello at the version offered, choosing this suite.
    Chose(u16),
    /// A fatal alert, with its description: the server does not take the
    /// offer.
    Refused(u8),
    /// Anything else: no answer, a closed connection, a ServerHello at
    /// another version, or bytes that are not TLS. Says nothing about the
    /// server.
    Other,
}

/// A ClientHello at `version` (`0x0300` for SSLv3, `0x0301` for TLS 1.0 to
/// `0x0303` for TLS 1.2) offering `suites`, as a record ready to send, naming
/// `host` for SNI unless it is an IP address.
pub(crate) fn client_hello(version: u16, suites: &[u16], host: &str) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    let mut random = [0u8; 32];
    // The random only has to differ between connections, not be secret.
    let _ = openssl::rand::rand_bytes(&mut random);
    body.extend(random);
    body.push(0); // no session to resume
    let offered: Vec<u16> = suites
        .iter()
        .copied()
        .chain([EMPTY_RENEGOTIATION_INFO_SCSV])
        .collect();
    push_list(&mut body, &offered);
    body.extend([1, 0]); // compression: null only

    // Extensions as OpenSSL sends them, so that the ClientHello gives a
    // server no other reason to refuse it than its suites. SSLv3 has none.
    let mut extensions = Vec::new();
    if let (true, Some(name)) = (version >= 0x0301, server_name(host)) {
        let mut entry = vec![0]; // host_name
        push_u16(&mut entry, name.len());
        entry.extend(name);
        let mut list = Vec::new();
        push_u16(&mut list, entry.len());
        list.extend(entry);
        push_extension(&mut extensions, 0x0000, &list);
    }
    if version >= 0x0301 {
        let mut groups = Vec::new();
        push_list(&mut groups, &GROUPS);
        push_extension(&mut extensions, 0x000a, &groups);
        push_extension(&mut extensions, 0x000b, &[1, 0]); // point formats: uncompressed
        push_extension(&mut extensions, 0x0023, &[]); // session_ticket
        push_extension(&mut extensions, 0x0016, &[]); // encrypt_then_mac
        push_extension(&mut extensions, 0x0017, &[]); // extended_master_secret
    }
    if version >= 0x0303 {
        let mut algorithms = Vec::new();
        push_list(&mut algorithms, &SIGNATURE_ALGORITHMS);
        push_extension(&mut extensions, 0x000d, &algorithms);
    }
    // Some servers hang on a ClientHello of 256 to 511 bytes; OpenSSL pads
    // those to 512 (RFC 7685), and so does this.
    let length = 4 + body.len() + 2 + extensions.len();
    if (256..512).contains(&length) {
        let padding = (512 - length).saturating_sub(4).max(1);
        push_extension(&mut extensions, 0x0015, &vec![0; padding]);
    }
    if !extensions.is_empty() {
        push_u16(&mut body, extensions.len());
        body.extend(extensions);
    }

    let mut message = vec![1]; // client_hello
    message.extend(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    // Record version 1.0, as OpenSSL sends a first ClientHello.
    let mut record = vec![22, 0x03, 0x01];
    push_u16(&mut record, message.len());
    record.extend(message);
    record
}

/// The name to send for SNI: none for an IP address (RFC 6066 §3) or one
/// that does not fit the field.
fn server_name(host: &str) -> Option<&[u8]> {
    let valid = !host.is_empty() && host.len() < 256 && host.parse::<IpAddr>().is_err();
    valid.then_some(host.as_bytes())
}

/// Appends `value` as two bytes. Every length here is far below 2^16.
fn push_u16(out: &mut Vec<u8>, value: usize) {
    out.extend((value as u16).to_be_bytes());
}

/// Appends `items` as a list with a two-byte length.
fn push_list(out: &mut Vec<u8>, items: &[u16]) {
    push_u16(out, items.len() * 2);
    for item in items {
        out.extend(item.to_be_bytes());
    }
}

/// Appends an extension of type `kind` holding `data`.
fn push_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend(kind.to_be_bytes());
    push_u16(out, data.len());
    out.extend(data);
}

/// Reads what the server answered a ClientHello at `version` with, up to the
/// suite of its ServerHello or a fatal alert. Warning alerts are skipped, as
/// OpenSSL skips them: some servers send one about the name before their
/// ServerHello.
pub(crate) fn read_answer(stream: &mut impl Read, version: u16) -> Answer {
    let mut handshake = Vec::new();
    let mut read = 0;
    loop {
        let mut header = [0u8; 5];
        if stream.read_exact(&mut header).is_err() {
            return Answer::Other;
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        read += header.len() + length;
        if length == 0 || length > MAX_RECORD || read > MAX_READ {
            return Answer::Other;
        }
        let mut payload = vec![0; length];
        if stream.read_exact(&mut payload).is_err() {
            return Answer::Other;
        }
        match (header[0], payload.as_slice()) {
            // A warning, other than close_notify, which ends the connection.
            (21, [1, description, ..]) if *description != 0 => continue,
            (21, [2, description, ..]) => return Answer::Refused(*description),
            (22, _) => {
                handshake.extend(payload);
                if let Some(answer) = server_hello(&handshake, version) {
                    return answer;
                }
            }
            _ => return Answer::Other,
        }
    }
}

/// The answer in `data`, the handshake bytes read so far, or `None` when
/// more are needed to tell.
fn server_hello(data: &[u8], version: u16) -> Option<Answer> {
    let (&kind, rest) = data.split_first()?;
    if kind != 2 {
        return Some(Answer::Other);
    }
    // Length (3), version (2), random (32), session id length (1).
    let fixed = rest.get(..38)?;
    let length = usize::from(fixed[0]) << 16 | usize::from(fixed[1]) << 8 | usize::from(fixed[2]);
    let session_id = usize::from(fixed[37]);
    let suite_at = 38 + session_id;
    if session_id > 32 || length < suite_at - 3 + 2 {
        return Some(Answer::Other);
    }
    let suite = rest.get(suite_at..suite_at + 2)?;
    if u16::from_be_bytes([fixed[3], fixed[4]]) != version {
        return Some(Answer::Other);
    }
    Some(Answer::Chose(u16::from_be_bytes([suite[0], suite[1]])))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    /// What a ClientHello offered.
    #[derive(Debug)]
    pub(crate) struct Offered {
        /// The client_version field.
        pub version: u16,
        pub suites: Vec<u16>,
        /// Extension types, in order.
        pub extensions: Vec<u16>,
        /// The SNI host name, if one was sent.
        pub server_name: Option<String>,
        /// The length of the handshake message.
        pub length: usize,
    }

    impl Offered {
        /// Whether it offers TLS 1.3 (a supported_versions extension).
        pub fn tls13(&self) -> bool {
            self.extensions.contains(&0x002b)
        }
    }

    /// Splits `n` bytes off `data`.
    fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = (data.get(..n)?, data.get(n..)?);
        *data = tail;
        Some(head)
    }

    fn take_u16(data: &mut &[u8]) -> Option<usize> {
        take(data, 2).map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    /// Parses a ClientHello record, checking every length in it.
    pub(crate) fn parse_client_hello(record: &[u8]) -> Option<Offered> {
        let mut data = record;
        let header = take(&mut data, 5)?;
        if header[0] != 22 || usize::from(u16::from_be_bytes([header[3], header[4]])) != data.len()
        {
            return None;
        }
        let message = take(&mut data, 4)?;
        let length =
            usize::from(message[1]) << 16 | usize::from(message[2]) << 8 | usize::from(message[3]);
        if message[0] != 1 || length != data.len() {
            return None;
        }
        let version = take_u16(&mut data)?;
        take(&mut data, 32)?;
        let session_id = usize::from(take(&mut data, 1)?[0]);
        take(&mut data, session_id)?;
        let suites_length = take_u16(&mut data)?;
        let suites = take(&mut data, suites_length)?
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let compression = usize::from(take(&mut data, 1)?[0]);
        take(&mut data, compression)?;
        let mut extensions = Vec::new();
        let mut server_name = None;
        if !data.is_empty() {
            let total = take_u16(&mut data)?;
            let mut list = take(&mut data, total)?;
            while !list.is_empty() {
                let kind = take_u16(&mut list)? as u16;
                let size = take_u16(&mut list)?;
                let mut value = take(&mut list, size)?;
                if kind == 0 {
                    take_u16(&mut value)?;
                    take(&mut value, 1)?;
                    let size = take_u16(&mut value)?;
                    server_name = Some(String::from_utf8(take(&mut value, size)?.to_vec()).ok()?);
                }
                extensions.push(kind);
            }
        }
        data.is_empty().then_some(Offered {
            version: version as u16,
            suites,
            extensions,
            server_name,
            length: 4 + length,
        })
    }

    /// A ServerHello at `version` choosing `suite`, as one record.
    pub(crate) fn server_hello_record(version: u16, suite: u16) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([7u8; 32]);
        body.push(32);
        body.extend([9u8; 32]);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut message = vec![2];
        message.extend(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend(body);
        let mut record = vec![22, 0x03, 0x03];
        record.extend((message.len() as u16).to_be_bytes());
        record.extend(message);
        record
    }

    /// An alert record.
    pub(crate) fn alert_record(level: u8, description: u8) -> Vec<u8> {
        vec![21, 0x03, 0x03, 0, 2, level, description]
    }

    /// What a fake server does with a ClientHello.
    pub(crate) enum Reply {
        /// Sends these bytes, then closes.
        Send(Vec<u8>),
        /// Closes without a word.
        Close,
    }

    /// A loopback server that reads one ClientHello per connection and
    /// answers it as `answer` says, closing at once whatever does not parse.
    /// It never finishes a handshake, so it only stands in for a server
    /// whose answer to the ClientHello is all a test needs.
    pub(crate) fn spawn_fake_server(
        answer: impl Fn(&Offered) -> Reply + Send + Sync + 'static,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = std::sync::Arc::new(answer);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let answer = answer.clone();
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some(offered) = read_client_hello(&mut stream) else {
                        return;
                    };
                    if let Reply::Send(bytes) = answer(&offered) {
                        let _ = stream.write_all(&bytes);
                    }
                });
            }
        });
        port
    }

    /// Reads and parses one ClientHello record.
    fn read_client_hello(stream: &mut TcpStream) -> Option<Offered> {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).ok()?;
        let mut record = header.to_vec();
        record.resize(
            5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
            0,
        );
        stream.read_exact(&mut record[5..]).ok()?;
        parse_client_hello(&record)
    }

    #[test]
    fn test_client_hello_is_well_formed() {
        let suites = [0x000a, 0x0005, 0xc012];
        let hello = client_hello(0x0303, &suites, "example.com");
        let offered = parse_client_hello(&hello).unwrap();
        assert_eq!(offered.version, 0x0303);
        assert_eq!(offered.suites, [0x000a, 0x0005, 0xc012, 0x00ff]);
        assert_eq!(offered.server_name.as_deref(), Some("example.com"));
        assert_eq!(
            offered.extensions,
            [0x0000, 0x000a, 0x000b, 0x0023, 0x0016, 0x0017, 0x000d]
        );

        // Below TLS 1.2 there are no signature algorithms to offer, and an
        // IP address is not sent as a name.
        let offered = parse_client_hello(&client_hello(0x0301, &suites, "192.0.2.1")).unwrap();
        assert_eq!(offered.version, 0x0301);
        assert_eq!(offered.extensions, [0x000a, 0x000b, 0x0023, 0x0016, 0x0017]);
        assert_eq!(offered.server_name, None);
        let offered = parse_client_hello(&client_hello(0x0302, &suites, "::1")).unwrap();
        assert_eq!(offered.server_name, None);
        // SSLv3 has no extensions.
        let offered = parse_client_hello(&client_hello(0x0300, &suites, "example.com")).unwrap();
        assert!(offered.extensions.is_empty());
    }

    /// A ClientHello of 256 to 511 bytes is padded to 512.
    #[test]
    fn test_client_hello_avoids_lengths_some_servers_hang_on() {
        for length in 0..300 {
            let host = "a".repeat(length.max(1));
            let offered = parse_client_hello(&client_hello(0x0303, &[0x000a], &host)).unwrap();
            assert!(
                !(256..512).contains(&offered.length),
                "{length}: {}",
                offered.length
            );
        }
        let many: Vec<u16> = (1..=200).collect();
        let offered = parse_client_hello(&client_hello(0x0303, &many, "example.com")).unwrap();
        assert!(offered.length > 512);
        assert!(!offered.extensions.contains(&0x0015));
    }

    fn answer_to(bytes: &[u8]) -> Answer {
        read_answer(&mut &bytes[..], 0x0303)
    }

    #[test]
    fn test_read_answer() {
        assert_eq!(
            answer_to(&server_hello_record(0x0303, 0x000a)),
            Answer::Chose(0x000a)
        );
        assert_eq!(answer_to(&alert_record(2, 40)), Answer::Refused(40));
        // A warning before the ServerHello is skipped.
        let mut warned = alert_record(1, 112);
        warned.extend(server_hello_record(0x0303, 0x0005));
        assert_eq!(answer_to(&warned), Answer::Chose(0x0005));
        // close_notify is not a refusal, nor is a warning followed by nothing.
        assert_eq!(answer_to(&alert_record(1, 0)), Answer::Other);
        assert_eq!(answer_to(&alert_record(1, 112)), Answer::Other);
        assert_eq!(answer_to(&[]), Answer::Other);
        // A ServerHello at another version says nothing about this one.
        assert_eq!(
            answer_to(&server_hello_record(0x0301, 0x000a)),
            Answer::Other
        );
        // Neither does another message, record type or garbage.
        assert_eq!(answer_to(&[22, 3, 3, 0, 4, 11, 0, 0, 0]), Answer::Other);
        assert_eq!(answer_to(&[23, 3, 3, 0, 1, 0]), Answer::Other);
        assert_eq!(
            answer_to(b"HTTP/1.1 400 Bad Request\r\n\r\n"),
            Answer::Other
        );
    }

    /// A ServerHello split over records, as a server may send it, is put
    /// back together; one cut short is not read past its end.
    #[test]
    fn test_read_answer_across_records() {
        let whole = server_hello_record(0x0303, 0xc012);
        let message = &whole[5..];
        let mut split = Vec::new();
        for chunk in message.chunks(3) {
            split.extend([22, 3, 3, 0, chunk.len() as u8]);
            split.extend(chunk);
        }
        assert_eq!(answer_to(&split), Answer::Chose(0xc012));
        assert_eq!(answer_to(&split[..split.len() - 12]), Answer::Other);
    }

    /// Lengths from the server are bounded: a ServerHello whose own length
    /// ends before its suite, a session id over 32 bytes, an empty or
    /// oversized record, or records that never bring a ServerHello.
    #[test]
    fn test_read_answer_bounds_what_the_server_says() {
        let mut short = server_hello_record(0x0303, 0x000a);
        short[8] = 40; // the message length, now ending inside the session id
        assert_eq!(answer_to(&short), Answer::Other);
        let mut long_id = server_hello_record(0x0303, 0x000a);
        long_id[5 + 4 + 34] = 33;
        assert_eq!(answer_to(&long_id), Answer::Other);
        assert_eq!(answer_to(&[22, 3, 3, 0, 0]), Answer::Other);
        assert_eq!(answer_to(&[22, 3, 3, 0x48, 0x01]), Answer::Other);
        // Warnings without end are read only up to the limit.
        let warning = alert_record(1, 112);
        let endless = warning.repeat(MAX_READ / warning.len() + 2);
        let mut reader = &endless[..];
        assert_eq!(read_answer(&mut reader, 0x0303), Answer::Other);
        assert!(endless.len() - reader.len() <= MAX_READ + warning.len());
    }
}
