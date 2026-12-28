//! Minimal fail-closed SOCKS5h (RFC 1928) client using only `std::net`.
//!
//! Only SOCKS5 CONNECT with no authentication is implemented. Domain targets
//! use ATYP 3 and are resolved by the proxy (SOCKS5h); Gram never performs a
//! local DNS lookup for a proxied target. There is no direct-connect fallback:
//! if the proxy is unreachable, refuses, returns a malformed/oversized reply or
//! cannot complete the tunnel, the call returns `Err(NetError::Socks(_))`.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::NetError;

pub const DEFAULT_SOCKS_TIMEOUT_MS: u64 = 10_000;
/// Worst-case successful reply: VER/REP/RSV/ATYP + 255-byte domain + port.
pub const SOCKS_REPLY_MAX_BYTES: usize = 4 + 255 + 2;
const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Proxy {
    pub addr: SocketAddr,
}

impl Socks5Proxy {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }
}

/// CONNECT destination. Domain names are sent verbatim as ATYP 3, never
/// resolved locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Socks5Target {
    Socket(SocketAddr),
    Domain { host: String, port: u16 },
}

impl Socks5Target {
    pub fn domain(host: impl Into<String>, port: u16) -> Self {
        Self::Domain {
            host: host.into(),
            port,
        }
    }
}

fn socks_error(message: impl Into<String>) -> NetError {
    NetError::Socks(message.into())
}

fn read_exact_limited<S: Read + ?Sized>(stream: &mut S, out: &mut [u8], label: &str) -> Result<(), NetError> {
    stream
        .read_exact(out)
        .map_err(|error| socks_error(format!("{label}: {error}")))
}

fn encode_domain(host: &str) -> Result<Vec<u8>, NetError> {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(socks_error("domain length outside 1..=255"));
    }
    if bytes.iter().any(|byte| *byte == 0) {
        return Err(socks_error("domain contains NUL"));
    }
    Ok(bytes.to_vec())
}

/// Build the exact CONNECT request for a target. Kept public for tests of
/// ATYP/domain wire bytes.
pub fn encode_connect_request(target: &Socks5Target) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::with_capacity(262);
    out.extend_from_slice(&[SOCKS_VERSION, CMD_CONNECT, 0x00]);
    match target {
        Socks5Target::Socket(addr) => {
            if addr.port() == 0 {
                return Err(socks_error("target port is zero"));
            }
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(ATYP_IPV4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(ATYP_IPV6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Socks5Target::Domain { host, port } => {
            if *port == 0 {
                return Err(socks_error("target port is zero"));
            }
            let domain = encode_domain(host)?;
            out.push(ATYP_DOMAIN);
            out.push(domain.len() as u8);
            out.extend_from_slice(&domain);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(out)
}

fn read_connect_reply<S: Read + ?Sized>(stream: &mut S) -> Result<(), NetError> {
    let mut head = [0u8; 4];
    read_exact_limited(stream, &mut head, "connect reply header")?;
    if head[0] != SOCKS_VERSION {
        return Err(socks_error(format!(
            "malformed reply version {}",
            head[0]
        )));
    }
    if head[2] != 0x00 {
        return Err(socks_error("malformed reserved byte"));
    }
    if head[1] != 0x00 {
        return Err(socks_error(format!(
            "proxy refused CONNECT with reply code {}",
            head[1]
        )));
    }
    let address_len = match head[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact_limited(stream, &mut len, "connect reply domain length")?;
            if len[0] == 0 {
                return Err(socks_error("malformed empty bound domain"));
            }
            len[0] as usize
        }
        other => {
            return Err(socks_error(format!(
                "malformed reply address type {other}"
            )))
        }
    };
    let total = address_len + 2;
    if total > SOCKS_REPLY_MAX_BYTES {
        return Err(socks_error("oversized SOCKS reply"));
    }
    let mut remainder = vec![0u8; total];
    read_exact_limited(stream, &mut remainder, "connect reply address")?;
    Ok(())
}

/// Connect through the configured SOCKS5 proxy. No path in this function ever
/// opens a direct socket to the target; proxy errors propagate as
/// [`NetError::Socks`].
pub fn socks5h_connect(
    proxy: &Socks5Proxy,
    target: &Socks5Target,
    timeout: Duration,
) -> Result<TcpStream, NetError> {
    if timeout.is_zero() {
        return Err(socks_error("timeout must be nonzero"));
    }
    // Fail closed: the only TCP connect is to the explicitly configured proxy.
    let mut stream = TcpStream::connect_timeout(&proxy.addr, timeout)
        .map_err(|error| socks_error(format!("proxy unreachable: {error}")))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| socks_error(format!("set proxy read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| socks_error(format!("set proxy write timeout: {error}")))?;

    // Greeting: one method, no authentication.
    stream
        .write_all(&[SOCKS_VERSION, 0x01, METHOD_NO_AUTH])
        .map_err(|error| socks_error(format!("write greeting: {error}")))?;
    stream
        .flush()
        .map_err(|error| socks_error(format!("flush greeting: {error}")))?;
    let mut method = [0u8; 2];
    read_exact_limited(&mut stream, &mut method, "greeting reply")?;
    if method[0] != SOCKS_VERSION {
        return Err(socks_error("malformed greeting version"));
    }
    match method[1] {
        METHOD_NO_AUTH => {}
        METHOD_NONE_ACCEPTABLE => {
            return Err(socks_error("proxy has no acceptable authentication method"))
        }
        other => return Err(socks_error(format!("unsupported proxy method {other}"))),
    }

    let request = encode_connect_request(target)?;
    if request.len() > 4 + 1 + 255 + 2 {
        return Err(socks_error("oversized CONNECT request"));
    }
    stream
        .write_all(&request)
        .map_err(|error| socks_error(format!("write CONNECT: {error}")))?;
    stream
        .flush()
        .map_err(|error| socks_error(format!("flush CONNECT: {error}")))?;
    read_connect_reply(&mut stream)?;
    Ok(stream)
}

/// Convenience for callers with a separate hostname and port.
pub fn socks5h_connect_domain(
    proxy: &Socks5Proxy,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, NetError> {
    socks5h_connect(
        proxy,
        &Socks5Target::Domain {
            host: host.to_owned(),
            port,
        },
        timeout,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn read_connect_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).unwrap();
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(head[..3], [5, 1, 0]);
        let mut rest = Vec::new();
        match head[3] {
            1 => rest.resize(6, 0),
            4 => rest.resize(18, 0),
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).unwrap();
                rest.resize(len[0] as usize + 2, 0);
                let mut request = head.to_vec();
                request.push(len[0]);
                stream.read_exact(&mut rest).unwrap();
                request.extend_from_slice(&rest);
                return request;
            }
            other => panic!("unexpected atyp {other}"),
        }
        stream.read_exact(&mut rest).unwrap();
        let mut request = head.to_vec();
        request.extend_from_slice(&rest);
        request
    }

    #[test]
    fn proxies_ipv4_ipv6_and_domain_remote_dns() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                seen.push(read_connect_request(&mut stream));
                stream
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .unwrap();
            }
            seen
        });
        let proxy = Socks5Proxy::new(proxy_addr);
        let timeout = Duration::from_secs(2);
        drop(socks5h_connect(&proxy, &Socks5Target::Socket("192.0.2.1:8333".parse().unwrap()), timeout).unwrap());
        drop(
            socks5h_connect(
                &proxy,
                &Socks5Target::Socket("[2001:db8::1]:8333".parse().unwrap()),
                timeout,
            )
            .unwrap(),
        );
        drop(
            socks5h_connect(
                &proxy,
                &Socks5Target::Domain {
                    host: "seed.example.invalid".into(),
                    port: 8333,
                },
                timeout,
            )
            .unwrap(),
        );
        let seen = server.join().unwrap();
        assert_eq!(seen[0], vec![5, 1, 0, 1, 192, 0, 2, 1, 0x20, 0x8d]);
        assert_eq!(
            seen[1],
            vec![
                5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x20, 0x8d
            ]
        );
        // Domain is transmitted verbatim and never resolved locally.
        let mut domain_request = vec![5, 1, 0, 3];
        domain_request.push("seed.example.invalid".len() as u8);
        domain_request.extend_from_slice(b"seed.example.invalid");
        domain_request.extend_from_slice(&8333u16.to_be_bytes());
        assert_eq!(seen[2], domain_request);
    }

    #[test]
    fn refused_proxy_or_malformed_reply_never_falls_back_to_direct() {
        // Unreachable/refused proxy: there is no other socket path.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let err = socks5h_connect(
            &Socks5Proxy::new(addr),
            &Socks5Target::Socket("192.0.2.1:8333".parse().unwrap()),
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(matches!(err, NetError::Socks(_)), "{err:?}");

        // Malformed oversized/truncated reply yields Err.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            stream.read_exact(&mut greet).unwrap();
            stream.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).unwrap();
            // Consume domain request body.
            if head[3] == 3 {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).unwrap();
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).unwrap();
            }
            // Truncated oversized domain reply (claims 255 but closes).
            stream
                .write_all(&[5, 0, 0, 3, 255, b'x', b'y'])
                .unwrap();
        });
        let err = socks5h_connect(
            &Socks5Proxy::new(addr),
            &Socks5Target::Domain {
                host: "example.invalid".into(),
                port: 8333,
            },
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(matches!(err, NetError::Socks(_)), "{err:?}");
        server.join().unwrap();
    }

    #[test]
    fn oversized_or_empty_domain_is_rejected_before_connect() {
        let proxy = Socks5Proxy::new("127.0.0.1:1".parse().unwrap());
        let long = "a".repeat(256);
        let err = socks5h_connect(
            &proxy,
            &Socks5Target::Domain {
                host: long,
                port: 8333,
            },
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert!(matches!(err, NetError::Socks(_)));
        assert!(matches!(
            encode_connect_request(&Socks5Target::Domain {
                host: String::new(),
                port: 8333
            }),
            Err(NetError::Socks(_))
        ));
    }
}
