//! A stand-in for a game. It asks the lab server which address it sees and
//! prints `key=value` lines. The same file is copied to several folders, and
//! only some of the copies are excluded from the VPN.

use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const TCP_PORT: u16 = 7000;
const UDP_PORT: u16 = 7001;
const UDP_PORT_2: u16 = 7002;
/// Nothing listens here.
const CLOSED_PORT: u16 = 7009;
const CONTROL_PORT: u16 = 7999;
const TIMEOUT: Duration = Duration::from_secs(5);
const BULK: usize = 20_000_000;

const HELP: &str = "\
lab-game probe [server] [--bind IP]     one round of checks
lab-game name HOST                      find a server by name and connect
lab-game loop SECONDS [server]          one long session
lab-game launch EXE ARGS...             start another program and wait
lab-game control COMMAND [server]       command for the lab server";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["probe", ref rest @ ..] => probe(rest),
        ["name", host] => by_name(host),
        ["loop", seconds, ref rest @ ..] => session(seconds, rest),
        ["launch", exe, ref rest @ ..] => launch(exe, rest),
        ["control", command, ref rest @ ..] => control(command, rest),
        _ => {
            println!("{HELP}");
            Ok(())
        }
    };
    if let Err(e) = result {
        println!("error={e}");
        std::process::exit(1);
    }
}

fn server(rest: &[&str]) -> Result<IpAddr> {
    match rest.first() {
        Some(s) if !s.starts_with("--") => Ok(s.parse()?),
        _ => Ok("203.0.113.10".parse()?),
    }
}

fn any(v6: bool) -> IpAddr {
    if v6 {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    }
}

fn tcp(local: Option<IpAddr>, to: SocketAddr) -> std::io::Result<TcpStream> {
    let s = Socket::new(Domain::for_address(to), Type::STREAM, Some(Protocol::TCP))?;
    if let Some(ip) = local {
        s.bind(&SocketAddr::new(ip, 0).into())?;
    }
    s.connect_timeout(&to.into(), TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    Ok(s.into())
}

fn line(s: &mut TcpStream, command: &str) -> Result<String> {
    writeln!(s, "{command}")?;
    let mut answer = String::new();
    BufReader::new(s).read_line(&mut answer)?;
    if answer.is_empty() {
        return Err("closed".into());
    }
    Ok(answer.trim().to_owned())
}

fn udp(s: &UdpSocket, to: SocketAddr, message: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0; 65_535];
    // UDP may lose a packet, so one repetition is fair.
    for _ in 0..2 {
        s.send_to(message, to)?;
        if let Ok((len, _)) = s.recv_from(&mut buf) {
            buf.truncate(len);
            return Ok(buf);
        }
    }
    Err("no answer".into())
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

fn show(key: &str, r: Result<String>) {
    match r {
        Ok(v) => println!("{key}={v}"),
        Err(e) => println!("{key}=FAIL {e}"),
    }
}

fn probe(rest: &[&str]) -> Result<()> {
    let server = server(rest)?;
    let bind: Option<IpAddr> = match rest.iter().position(|a| *a == "--bind") {
        Some(i) => Some(rest.get(i + 1).ok_or("--bind needs an address")?.parse()?),
        None => None,
    };
    let at = |port| SocketAddr::new(server, port);

    show(
        "tcp",
        tcp(bind, at(TCP_PORT))
            .map_err(Into::into)
            .and_then(|mut s| line(&mut s, "hello")),
    );
    let local = SocketAddr::new(bind.unwrap_or_else(|| any(server.is_ipv6())), 0);
    let socket = UdpSocket::bind(local).and_then(|s| {
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        Ok(s)
    });
    let socket = match socket {
        Ok(s) => s,
        Err(e) => {
            println!("udp=FAIL {e}");
            return Ok(());
        }
    };
    show("udp", udp(&socket, at(UDP_PORT), b"hello").map(text));
    if bind.is_some() {
        return Ok(());
    }
    // The same public port for two destinations: endpoint-independent mapping.
    show("udp2", udp(&socket, at(UDP_PORT_2), b"hello").map(text));
    // The server answers from an address this socket has never written to.
    show("cone", udp(&socket, at(UDP_PORT), b"cone").map(text));
    show("fragments", big_udp(&socket, at(UDP_PORT)));
    show("bulk", bulk(at(TCP_PORT)));
    show("refused", refused(at(CLOSED_PORT)));
    if let IpAddr::V4(v4) = server {
        let mapped = v4.to_ipv6_mapped().into();
        show("dualstack_tcp", dual_tcp(SocketAddr::new(mapped, TCP_PORT)));
        show("dualstack_udp", dual_udp(SocketAddr::new(mapped, UDP_PORT)));
    }
    Ok(())
}

/// Most games know their servers by name.
fn by_name(host: &str) -> Result<()> {
    let found = (host, TCP_PORT).to_socket_addrs();
    let r = found.map_err(Into::into).and_then(|mut all| {
        let to = all.find(SocketAddr::is_ipv4).ok_or("no address")?;
        line(&mut tcp(None, to)?, "hello")
    });
    show("name", r);
    Ok(())
}

fn big_udp(s: &UdpSocket, to: SocketAddr) -> Result<String> {
    let mut message = b"echo ".to_vec();
    message.extend((0..4000u32).map(|i| (i % 251) as u8));
    let answer = udp(s, to, &message)?;
    if answer == message[5..] {
        Ok("ok".into())
    } else {
        Err(format!("damaged, {} bytes", answer.len()).into())
    }
}

fn bulk(to: SocketAddr) -> Result<String> {
    let mut s = tcp(None, to)?;
    writeln!(s, "bulk {BULK}")?;
    let started = Instant::now();
    let mut buf = vec![0; 256 * 1024];
    let mut total = 0;
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if (0..n).any(|i| buf[i] != ((total + i) % 251) as u8) {
            return Err("damaged data".into());
        }
        total += n;
    }
    if total != BULK {
        return Err(format!("only {total} bytes").into());
    }
    let mbit = total as f64 * 8.0 / 1e6 / started.elapsed().as_secs_f64();
    Ok(format!("ok {mbit:.0} Mbit/s"))
}

fn refused(to: SocketAddr) -> Result<String> {
    let started = Instant::now();
    // Windows itself repeats a refused attempt several times.
    let s = Socket::new(Domain::for_address(to), Type::STREAM, Some(Protocol::TCP))?;
    match s.connect_timeout(&to.into(), Duration::from_secs(20)) {
        Ok(()) => Err("connected to a closed port".into()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Ok(format!("ok {} ms", started.elapsed().as_millis()))
        }
        Err(e) => Err(e.into()),
    }
}

/// Java and .NET send IPv4 through sockets of this kind.
fn dual(kind: Type, protocol: Protocol) -> Result<Socket> {
    let s = Socket::new(Domain::IPV6, kind, Some(protocol))?;
    s.set_only_v6(false)?;
    s.bind(&SocketAddr::new(any(true), 0).into())?;
    Ok(s)
}

fn dual_tcp(to: SocketAddr) -> Result<String> {
    let s = dual(Type::STREAM, Protocol::TCP)?;
    s.connect_timeout(&to.into(), TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    line(&mut s.into(), "hello")
}

fn dual_udp(to: SocketAddr) -> Result<String> {
    let s: UdpSocket = dual(Type::DGRAM, Protocol::UDP)?.into();
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    udp(&s, to, b"hello").map(text)
}

/// Keeps one TCP connection and one UDP socket, like a match in progress.
fn session(seconds: &str, rest: &[&str]) -> Result<()> {
    let server = server(rest)?;
    let mut stream = tcp(None, SocketAddr::new(server, TCP_PORT))?;
    let socket = UdpSocket::bind(SocketAddr::new(any(server.is_ipv6()), 0))?;
    socket.set_read_timeout(Some(Duration::from_millis(800)))?;
    let to = SocketAddr::new(server, UDP_PORT);

    let end = Instant::now() + Duration::from_secs(seconds.parse()?);
    let mut buf = [0; 1500];
    let mut seen: Vec<String> = Vec::new();
    let mut lost = 0;
    let mut tcp_seen: Vec<String> = Vec::new();
    let mut tcp_ok = true;
    while Instant::now() < end {
        let tick = Instant::now();
        let _ = socket.send_to(b"hello", to);
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                let now = text(buf[..n].to_vec());
                if seen.last() != Some(&now) {
                    println!("udp={now}");
                    seen.push(now);
                }
            }
            Err(_) => lost += 1,
        }
        if tcp_ok {
            match line(&mut stream, "hold") {
                Ok(now) => {
                    if tcp_seen.last() != Some(&now) {
                        println!("tcp={now}");
                        tcp_seen.push(now);
                    }
                }
                Err(e) => {
                    println!("tcp=FAIL {e}");
                    tcp_ok = false;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(1).saturating_sub(tick.elapsed()));
    }
    println!("udp_addresses={}", seen.len());
    println!("udp_lost={lost}");
    println!("tcp_alive={tcp_ok}");
    Ok(())
}

fn launch(exe: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(exe).args(args).status()?;
    println!("child={status}");
    Ok(())
}

fn control(command: &str, rest: &[&str]) -> Result<()> {
    let mut s = tcp(None, SocketAddr::new(server(rest)?, CONTROL_PORT))?;
    writeln!(s, "{command}")?;
    let mut answer = String::new();
    s.read_to_string(&mut answer)?;
    print!("{answer}");
    Ok(())
}
