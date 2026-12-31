//! Parser for `wg-quick` style `.conf` files.
//!
//! Script hooks (`PreUp`, `PostUp`, ...) are never executed: the service runs
//! as SYSTEM and the file comes from the user.

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ipnet::IpNet;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_CONF_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub [u8; 32]);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// `host:port`; the host may be a name that still has to be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub private_key: SecretKey,
    pub addresses: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub mtu: u16,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<SecretKey>,
    pub endpoint: Endpoint,
    pub keepalive: Option<u16>,
    /// Whether the peer accepts all IPv6 traffic too.
    pub ipv6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfError {
    #[error("Файл слишком большой")]
    TooLarge,
    #[error("Строка {0}: не удалось разобрать")]
    Syntax(usize),
    #[error("Строка {0}: неверное значение {1}")]
    Value(usize, &'static str),
    #[error("В файле нет обязательного поля {0}")]
    Missing(&'static str),
    #[error("Поддерживается ровно один сервер ([Peer]) в файле")]
    PeerCount,
    #[error("Это профиль AmneziaWG, он не поддерживается. Нужен обычный профиль WireGuard")]
    Amnezia,
    #[error("Профиль направляет в VPN не весь трафик: в AllowedIPs нужен 0.0.0.0/0")]
    NotFullTunnel,
}

const DEFAULT_MTU: u16 = 1420;
/// Smallest MTU that IPv6 allows on a link.
const MIN_MTU: u16 = 1280;

#[derive(PartialEq)]
enum Section {
    None,
    Interface,
    Peer,
}

pub fn parse(text: &str) -> Result<TunnelConfig, ConfError> {
    if text.len() > MAX_CONF_BYTES {
        return Err(ConfError::TooLarge);
    }
    let mut section = Section::None;
    let mut peers = 0;
    let mut private_key = None;
    let mut addresses: Vec<IpNet> = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = DEFAULT_MTU;
    let mut public_key = None;
    let mut preshared_key = None;
    let mut endpoint = None;
    let mut keepalive = None;
    let mut allowed: Vec<IpNet> = Vec::new();

    for (index, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let n = index + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = if line.eq_ignore_ascii_case("[interface]") {
                Section::Interface
            } else if line.eq_ignore_ascii_case("[peer]") {
                peers += 1;
                Section::Peer
            } else {
                return Err(ConfError::Syntax(n));
            };
            continue;
        }
        // Keys end with '=', so only the first one separates name and value.
        let (name, value) = line.split_once('=').ok_or(ConfError::Syntax(n))?;
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());

        match (&section, name.as_str()) {
            (Section::None, _) => return Err(ConfError::Syntax(n)),
            (Section::Interface, "privatekey") => {
                private_key = Some(SecretKey(
                    key(value).ok_or(ConfError::Value(n, "PrivateKey"))?,
                ));
            }
            (Section::Interface, "address") => {
                for item in list(value) {
                    addresses.push(net(item).ok_or(ConfError::Value(n, "Address"))?);
                }
            }
            (Section::Interface, "dns") => {
                // Search domains are allowed here by wg-quick and are ignored.
                dns.extend(list(value).filter_map(|v| v.parse::<IpAddr>().ok()));
            }
            (Section::Interface, "mtu") => {
                mtu = value
                    .parse()
                    .ok()
                    .filter(|m| (MIN_MTU..=1500).contains(m))
                    .ok_or(ConfError::Value(n, "MTU"))?;
            }
            (Section::Peer, "publickey") => {
                public_key = Some(key(value).ok_or(ConfError::Value(n, "PublicKey"))?);
            }
            (Section::Peer, "presharedkey") => {
                preshared_key = Some(SecretKey(
                    key(value).ok_or(ConfError::Value(n, "PresharedKey"))?,
                ));
            }
            (Section::Peer, "endpoint") => {
                endpoint = Some(parse_endpoint(value).ok_or(ConfError::Value(n, "Endpoint"))?);
            }
            (Section::Peer, "persistentkeepalive") => {
                keepalive = if value.eq_ignore_ascii_case("off") {
                    None
                } else {
                    let secs: u16 = value
                        .parse()
                        .map_err(|_| ConfError::Value(n, "PersistentKeepalive"))?;
                    (secs != 0).then_some(secs)
                };
            }
            (Section::Peer, "allowedips") => {
                for item in list(value) {
                    allowed.push(net(item).ok_or(ConfError::Value(n, "AllowedIPs"))?);
                }
            }
            (Section::Interface, name) if changes_protocol(name, value) => {
                return Err(ConfError::Amnezia);
            }
            // Unknown fields, including script hooks, are ignored.
            _ => {}
        }
    }

    if peers != 1 {
        return Err(ConfError::PeerCount);
    }
    if !covers_all(&allowed, false) {
        return Err(ConfError::NotFullTunnel);
    }
    if !addresses.iter().any(|a| a.addr().is_ipv4()) {
        return Err(ConfError::Missing("Address (IPv4)"));
    }
    if !dns.iter().any(IpAddr::is_ipv4) {
        return Err(ConfError::Missing("DNS"));
    }
    let ipv6 = covers_all(&allowed, true) && addresses.iter().any(|a| a.addr().is_ipv6());
    if !ipv6 {
        addresses.retain(|a| a.addr().is_ipv4());
        dns.retain(IpAddr::is_ipv4);
    }
    Ok(TunnelConfig {
        private_key: private_key.ok_or(ConfError::Missing("PrivateKey"))?,
        addresses,
        dns,
        mtu,
        peer_public_key: public_key.ok_or(ConfError::Missing("PublicKey"))?,
        preshared_key,
        endpoint: endpoint.ok_or(ConfError::Missing("Endpoint"))?,
        keepalive,
        ipv6,
    })
}

/// Fields of AmneziaWG that change the packets themselves, so an ordinary
/// client gets no answer. Its other fields (`Jc`, `Jmin`, `Jmax`) only add junk
/// that an ordinary server ignores, and the usual values change nothing.
fn changes_protocol(name: &str, value: &str) -> bool {
    let usual = match name {
        "s1" | "s2" | "s3" | "s4" => 0,
        "h1" => 1,
        "h2" => 2,
        "h3" => 3,
        "h4" => 4,
        _ => return false,
    };
    value.parse() != Ok(usual)
}

/// Accepts a default route or the usual pair of `/1` routes.
fn covers_all(nets: &[IpNet], v6: bool) -> bool {
    let family = nets.iter().filter(|n| n.addr().is_ipv6() == v6);
    let mut halves = [false; 2];
    for n in family {
        match n.prefix_len() {
            0 => return true,
            1 => {
                let top = match n.network() {
                    IpAddr::V4(a) => a.octets()[0],
                    IpAddr::V6(a) => a.octets()[0],
                };
                halves[usize::from(top >= 0x80)] = true;
            }
            _ => {}
        }
    }
    halves == [true; 2]
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|v| !v.is_empty())
}

fn net(value: &str) -> Option<IpNet> {
    value
        .parse()
        .ok()
        .or_else(|| value.parse::<IpAddr>().ok().map(IpNet::from))
}

fn key(value: &str) -> Option<[u8; 32]> {
    let bytes = Zeroizing::new(STANDARD.decode(value).ok()?);
    bytes.as_slice().try_into().ok()
}

fn parse_endpoint(value: &str) -> Option<Endpoint> {
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse().ok().filter(|p| *p != 0)?;
    let host = match host.strip_prefix('[') {
        Some(rest) => {
            let inner = rest.strip_suffix(']')?;
            inner.parse::<std::net::Ipv6Addr>().ok()?;
            inner
        }
        None => host,
    };
    let bare_v6 = host.contains(':') && !value.starts_with('[');
    if host.is_empty() || host.len() > 253 || bare_v6 || host.contains(char::is_whitespace) {
        return None;
    }
    Some(Endpoint {
        host: host.to_owned(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(interface: &str) -> Result<TunnelConfig, ConfError> {
        parse(&format!(
            "[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Address = 10.0.0.2/32
DNS = 10.0.0.1
{interface}
[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.1:51820
"
        ))
    }

    #[test]
    fn profiles_of_amnezia_are_refused() {
        for field in [
            "S1 = 86",
            "s2=15",
            "S4 = 7",
            "H1 = 1148675309",
            "H4 = 5-900",
        ] {
            let error = with(&format!("Jc = 4\n{field}")).unwrap_err();
            assert_eq!(error, ConfError::Amnezia, "{field}");
        }
    }

    #[test]
    fn amnezia_fields_that_change_nothing_are_accepted() {
        let usual = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4";
        assert!(with(usual).is_ok());
        assert!(with("").is_ok());
    }
}
