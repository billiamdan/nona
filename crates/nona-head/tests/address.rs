// SPDX-License-Identifier: MIT OR Apache-2.0

//! `nonad` listens at the address that its owner has stated, and at no other one (ADR-0056).

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read as _};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The program, in a folder of its own.
struct Head {
    program: Child,
    folder: PathBuf,
}

impl Drop for Head {
    fn drop(&mut self) {
        _ = self.program.kill();
        _ = self.program.wait();
        _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Head {
    /// Starts it with these words. Returns where it listens, or how it has ended and why.
    fn start(name: &str, words: &[&str]) -> (Self, Result<SocketAddr, (Option<i32>, String)>) {
        let folder = std::env::temp_dir().join(format!("nona-{name}-{}", std::process::id()));
        let program = Command::new(env!("CARGO_BIN_EXE_nonad"))
            .arg("--folder")
            .arg(&folder)
            .args(words)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("it runs");
        let mut head = Head { program, folder };
        let output = BufReader::new(head.program.stdout.take().expect("a pipe"));
        let mut lines = output.lines().map_while(Result::ok);
        let address = lines.find_map(|line| line.strip_prefix("Listening at ")?.parse().ok());
        let result = address.ok_or_else(|| {
            let code = head.program.wait().expect("it has ended").code();
            let mut why = String::new();
            let errors = head.program.stderr.as_mut().expect("a pipe");
            errors.read_to_string(&mut why).expect("a text");
            (code, why)
        });
        (head, result)
    }
}

/// Whether a Head answers there, and from there. What this sends is no handshake, and a Head says so
/// to everybody (`spec/02-session.md`, section 3.11).
fn answers(address: SocketAddr, patience: u64) -> bool {
    let question = b"\x44\x02\x12\x341234\xbb.well-known\x05edhoc\x11\x41\xff\xf5\x00";
    let somebody = UdpSocket::bind((HERE, 0)).expect("a port");
    let patience = Duration::from_millis(patience);
    somebody.set_read_timeout(Some(patience)).expect("a time");
    somebody.send_to(question, address).expect("it goes out");
    let mut answer = [0; 100];
    match somebody.recv_from(&mut answer) {
        Ok((size, from)) => {
            assert!(
                answer[..size].starts_with(b"\x64\x80\x12\x341234"),
                "4.00 (Bad Request)"
            );
            assert_eq!(from, address, "it answers from somewhere else");
            true
        }
        Err(_) => false,
    }
}

/// The addresses at which the system itself says that somebody has this UDP port.
fn addresses_with(port: u16) -> BTreeSet<Ipv4Addr> {
    if cfg!(target_os = "linux") {
        // Each line has a number, and then the address and the port in hexadecimal. The address stands
        // there as the processor has it in its memory.
        let table = std::fs::read_to_string("/proc/net/udp").expect("the system has a table");
        let ends = table.lines().skip(1).filter_map(|line| {
            let (ip, port) = line.split_whitespace().nth(1)?.split_once(':')?;
            let ip = u32::from_str_radix(ip, 16).ok()?;
            Some((ip, u16::from_str_radix(port, 16).ok()?))
        });
        let ours = ends.filter(|(_, other)| *other == port);
        ours.map(|(ip, _)| Ipv4Addr::from(ip.to_ne_bytes()))
            .collect()
    } else {
        // On macOS lsof has a line like n127.0.0.1:5683 for each, and a star for every address.
        let mut lsof = Command::new("lsof");
        let done = lsof.args(["-nP", "-Fn", &format!("-iUDP:{port}")]).output();
        let table = done.expect("the system has such a program").stdout;
        let table = String::from_utf8_lossy(&table).into_owned();
        let ends = table.lines().filter_map(|line| line.strip_prefix('n'));
        let ours = ends.filter_map(|line| line.strip_suffix(&format!(":{port}")));
        ours.map(|ip| ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED))
            .collect()
    }
}

#[test]
fn the_head_listens_at_the_stated_address_and_at_no_other_one() {
    let mut cases = vec![(HERE, vec![]), (HERE, vec!["--address", "127.0.0.1"])];
    if cfg!(target_os = "linux") {
        // There a computer has all addresses that begin with 127.
        cases.push((Ipv4Addr::new(127, 0, 0, 2), vec!["--address", "127.0.0.2"]));
    }
    for (stated, mut words) in cases {
        words.extend(["--port", "0"]);
        let (_head, address) = Head::start("one-address", &words);
        let address = address.expect("it listens");
        assert_eq!(address.ip(), stated);
        assert!(answers(address, 5000), "nobody answers at {address}");
        assert_eq!(addresses_with(address.port()), BTreeSet::from([stated]));
        if stated != HERE {
            let there = SocketAddr::from((HERE, address.port()));
            assert!(!answers(there, 200), "somebody answers at {there}");
        }
    }
    // The table does show it if somebody listens everywhere.
    let everywhere = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a port");
    let port = everywhere.local_addr().expect("an address").port();
    let all = BTreeSet::from([Ipv4Addr::UNSPECIFIED]);
    assert_eq!(addresses_with(port), all);
}

#[test]
fn a_wrong_address_is_refused_with_a_reason() {
    for (address, code, why) in [
        ("0.0.0.0", 2, "every address of this computer"),
        ("255.255.255.255", 2, "many computers at once"),
        ("224.0.0.1", 2, "many computers at once"),
        ("::1", 2, "only IPv4"),
        ("localhost", 2, "is no address"),
        // It is for documentation (RFC 5737), so this computer does not have it.
        ("192.0.2.7", 1, "does not have the address 192.0.2.7 now"),
    ] {
        let words = ["--address", address, "--port", "0"];
        let (_head, ended) = Head::start("wrong-address", &words);
        let (ended_with, said) = ended.expect_err("it must not listen");
        assert_eq!(ended_with, Some(code), "{address}: {said}");
        assert!(said.contains(why), "{address}: {said}");
    }
}
