// SPDX-License-Identifier: MIT OR Apache-2.0

//! Where `nonad` listens: at the one address that its owner has stated, and at no other one
//! (ADR-0056). And what there is to say if that does not work.
//!
//! A socket at one address gets nothing that was sent to a broadcast or a multicast address, and
//! whatever it sends leaves from there. So two rules of `spec/02-session.md` (sections 2.2 and 3.7)
//! hold by themselves. At 0.0.0.0 neither would.

use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

/// Once in so many milliseconds it looks whether the computer still has the address.
const BETWEEN_LOOKS: u64 = 5000;
/// Each kind of failure is said once in so many milliseconds. Once for good would not do: somebody who
/// forges a sender could use it up.
const BETWEEN_LINES: u64 = 3_600_000;
/// Sending waits for so long at most. If nobody answers at an address, Linux keeps the datagrams for it
/// for some seconds. Once it has a few hundred of them, sending waits. So somebody who forges senders
/// could stop the one thread that decides everything, and with it the whole Head.
const LONGEST_SEND: Duration = Duration::from_millis(1);
/// If even that was not enough, whatever else goes out in so many milliseconds is dropped at once. The
/// system rounds the wait up to a few milliseconds, and many of them would be a long time as well.
const PAUSE_WHEN_FULL: u64 = 50;

/// How people find out the right one. A program could be wrong about it: if the computer has a
/// tunnel, the system names the address of that.
const HOW_TO_FIND: &str = if cfg!(target_os = "macos") {
    "This shows the one that it has in the Wi-Fi: ipconfig getifaddr en0. If it shows nothing, try en1"
} else {
    "This shows all that it has: ip -4 address"
};

/// On macOS each app needs a permission for the local network, and without it a datagram still gets
/// in, but no answer gets out. The system says the same about a node that is off. After it has looked
/// for one in vain, it says "Host is down" for twenty seconds.
const PERMISSION: &str = "Either nobody is there now, or the network has only just come back, or macOS \
                          does not let this program into it. Wait a minute, and ask your nodes \
                          something. If none of them answers, open System Settings > Privacy & \
                          Security > Local Network, and switch on the app in which nonad runs";
const ONLY_HERE: &str = "nonad listens at 127.0.0.1, where it reaches only programs on this \
                         computer. Start it with --address if a node is on another one";

/// Whether this can be the address of a single computer. The broadcast address of a network looks
/// like any other, so this does not notice that one.
fn is_of_one(address: Ipv4Addr) -> bool {
    !address.is_unspecified() && !address.is_broadcast() && !address.is_multicast()
}

/// Whether a node can be there. Nobody can send from the address of many, so somebody has forged it,
/// and the answer would go to all of them.
pub(crate) fn can_be_a_node(from: SocketAddr) -> bool {
    matches!(from, SocketAddr::V4(from) if is_of_one(*from.ip()) && from.port() > 0)
}

/// The address that somebody has stated.
pub(crate) fn read_address(text: &str) -> Result<Ipv4Addr, String> {
    let Ok(address) = text.parse::<Ipv4Addr>() else {
        return Err(match text.parse::<Ipv6Addr>() {
            Ok(_) => format!("{text} is an address of IPv6, and Nona knows only IPv4 so far"),
            Err(_) => format!("{text} is no address. One looks like this: 192.0.2.7"),
        });
    };
    if is_of_one(address) {
        return Ok(address);
    }
    let all = match address.is_unspecified() {
        true => "every address of this computer",
        false => "many computers at once",
    };
    Err(format!(
        "{address} stands for {all}, and nonad listens at a single address. {HOW_TO_FIND}"
    ))
}

/// Whether this is the address of many after all. The system lets a program listen at the broadcast
/// address of a network. But nobody can send anything from there, not even to there.
fn can_send_from(address: Ipv4Addr) -> Result<(), io::Error> {
    // If the system has no other socket at the moment, that says nothing about the address. And
    // neither does any other error.
    let Ok(probe) = UdpSocket::bind((address, 0)) else {
        return Ok(());
    };
    match probe.local_addr().and_then(|own| probe.send_to(&[], own)) {
        Err(error)
            if [ErrorKind::PermissionDenied, ErrorKind::AddrNotAvailable]
                .contains(&error.kind()) =>
        {
            Err(error)
        }
        _ => Ok(()),
    }
}

/// Whether nobody seems to be there. macOS says "No route to host" then, and after that for some
/// seconds "Host is down", which has the number 64.
fn finds_nobody(error: &io::Error) -> bool {
    let is_down = cfg!(target_os = "macos") && error.raw_os_error() == Some(64);
    is_down || error.kind() == ErrorKind::HostUnreachable
}

/// Whether the computer is without its address, by what comes of listening there. `None` if that does
/// not show it: it can also be that no file can be opened at the moment.
fn is_away(probe: &io::Result<UdpSocket>) -> Option<bool> {
    match probe {
        Ok(_) => Some(false),
        Err(error) => (error.kind() == ErrorKind::AddrNotAvailable).then_some(true),
    }
}

/// The socket for datagrams.
#[derive(Debug)]
pub(crate) struct Network {
    udp: UdpSocket,
    address: SocketAddrV4,
    /// The computer does not have the address at the moment.
    is_away: bool,
    next_look: u64,
    /// The system had no room for a datagram, and nothing goes out before this time.
    full_until: u64,
    /// What has gone wrong so far, by the numbers of the system, and when that was said last. There is
    /// no number if nobody was there.
    told: Vec<(Option<i32>, u64)>,
}

impl Network {
    /// Listens at this address, and at no other one. With the port 0 the system chooses one.
    pub fn open(address: SocketAddrV4) -> Result<Self, String> {
        let (ip, port) = (*address.ip(), address.port());
        let udp = UdpSocket::bind(address).map_err(|error| match error.kind() {
            ErrorKind::AddrNotAvailable => {
                format!("this computer does not have the address {ip} now. {HOW_TO_FIND}")
            }
            _ => format!("the UDP port {port}: {error}"),
        })?;
        udp.set_write_timeout(Some(LONGEST_SEND))
            .map_err(|error| error.to_string())?;
        can_send_from(ip).map_err(|error| {
            format!(
                "nobody can send anything from {ip} ({error}). It seems to stand for every \
                 computer in a network. {HOW_TO_FIND}"
            )
        })?;
        let address = match udp.local_addr() {
            Ok(SocketAddr::V4(address)) => address,
            Ok(other) => return Err(format!("{other} is not the address {address}")),
            Err(error) => return Err(error.to_string()),
        };
        Ok(Network {
            udp,
            address,
            is_away: false,
            next_look: 0,
            full_until: 0,
            told: Vec::new(),
        })
    }

    /// Where it listens.
    pub fn address(&self) -> SocketAddrV4 {
        self.address
    }

    /// The same socket, for the thread that waits for datagrams.
    pub fn receiver(&self) -> io::Result<UdpSocket> {
        self.udp.try_clone()
    }

    /// Sends a datagram. If that does not work, this can return a line about it. A datagram can get
    /// lost on any way, so nothing else comes of it, and it goes out again.
    ///
    /// Each kind of failure has one line in an hour and no more. Otherwise a node that is off could
    /// fill the log, and so could somebody who forges senders.
    pub fn send(&mut self, now: u64, to: SocketAddr, datagram: &[u8]) -> Option<String> {
        if now < self.full_until {
            return None;
        }
        let error = self.udp.send_to(datagram, to).err()?;
        if error.kind() == ErrorKind::WouldBlock {
            self.full_until = now + PAUSE_WHEN_FULL;
        }
        let kind = error.raw_os_error().filter(|_| !finds_nobody(&error));
        let is_recent = |said: u64| now.saturating_sub(said) < BETWEEN_LINES;
        if self
            .told
            .iter()
            .any(|&(other, said)| other == kind && is_recent(said))
        {
            return None;
        }
        // Without the address nothing can go out. That has a line of its own.
        let line = self.looks();
        if line.is_some() || self.is_away {
            return line;
        }
        self.told.retain(|(other, _)| *other != kind);
        self.told.push((kind, now));
        let advice = if self.address.ip().is_loopback() && !to.ip().is_loopback() {
            format!(". {ONLY_HERE}")
        } else if cfg!(target_os = "macos") && finds_nobody(&error) {
            format!(". {PERMISSION}")
        } else {
            String::new()
        };
        Some(format!(
            "cannot send to {to}: {error}{advice}. Others with the same trouble are not named for an \
             hour"
        ))
    }

    /// Looks now and then whether the computer still has the address, and returns a line when that
    /// has changed. The socket stays what it is. It works again when the address is back.
    pub fn looks_now_and_then(&mut self, now: u64) -> Option<String> {
        if now < self.next_look {
            return None;
        }
        self.next_look = now + BETWEEN_LOOKS;
        self.looks()
    }

    /// For the tests: it looks as if the computer did not have its address any more, and the next look
    /// is due. 192.0.2.7 is for documentation (RFC 5737), so no computer has it.
    #[cfg(test)]
    pub fn loses_its_address(&mut self) {
        self.address.set_ip(Ipv4Addr::new(192, 0, 2, 7));
        self.next_look = 0;
    }

    fn looks(&mut self) -> Option<String> {
        let ip = self.address.ip();
        let is_away = is_away(&UdpSocket::bind((*ip, 0)))?;
        if std::mem::replace(&mut self.is_away, is_away) == is_away {
            return None;
        }
        Some(match is_away {
            true => format!(
                "this computer does not have the address {ip} any more, so no node reaches the \
                 Head. It goes on when the address is back. If the computer has another one now, \
                 start nonad again with that"
            ),
            false => format!("this computer has the address {ip} again"),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    use super::{BETWEEN_LINES, BETWEEN_LOOKS, Network, can_be_a_node, is_away, read_address};

    /// It is for documentation (RFC 5737), so no computer has it.
    const NOT_HERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    fn open(address: Ipv4Addr) -> Result<Network, String> {
        Network::open(SocketAddrV4::new(address, 0))
    }

    #[test]
    fn an_address_is_the_one_of_this_computer_or_it_is_refused() {
        assert_eq!(read_address("192.0.2.7"), Ok(NOT_HERE));
        for (wrong, why) in [
            ("0.0.0.0", "every address of this computer"),
            ("255.255.255.255", "many computers"),
            ("224.0.0.1", "many computers"),
            ("239.255.0.1", "many computers"),
            ("::1", "IPv6"),
            ("localhost", "no address"),
            ("127.0.0.1:5683", "no address"),
            ("127.1", "no address"),
            ("", "no address"),
        ] {
            let refused = read_address(wrong).unwrap_err();
            assert!(refused.contains(why), "{wrong}: {refused}");
        }
        let refused = open(NOT_HERE).unwrap_err();
        assert!(refused.contains("does not have the address 192.0.2.7"));
        // On Linux this is the broadcast address of the loopback interface, and a program can listen
        // there. On macOS nobody has it.
        let refused = open(Ipv4Addr::new(127, 255, 255, 255)).unwrap_err();
        let why = match cfg!(target_os = "linux") {
            true => "every computer in a network",
            false => "does not have the address",
        };
        assert!(refused.contains(why), "{refused}");
    }

    #[test]
    fn only_a_missing_address_counts_as_one() {
        let probe = |ip| UdpSocket::bind((ip, 0));
        assert_eq!(is_away(&probe(Ipv4Addr::LOCALHOST)), Some(false));
        assert_eq!(is_away(&probe(NOT_HERE)), Some(true));
        // The program has too many open files.
        let error = std::io::Error::from_raw_os_error(24);
        assert_eq!(is_away(&Err(error)), None);
    }

    #[test]
    fn nobody_gets_an_answer_at_the_address_of_many() {
        let from = |ip: [u8; 4], port| can_be_a_node(SocketAddr::from((ip, port)));
        assert!(from([127, 0, 0, 1], 1) && from([192, 0, 2, 7], 65_535));
        assert!(!from([192, 0, 2, 7], 0));
        for many in [[0; 4], [255; 4], [224, 0, 0, 1], [239, 1, 2, 3]] {
            assert!(!from(many, 5683), "{many:?}");
        }
    }

    #[test]
    fn a_failure_is_said_once_an_hour() {
        let mut network = open(Ipv4Addr::LOCALHOST).unwrap();
        let longest = network.udp.write_timeout().unwrap();
        assert!(longest.is_some_and(|longest| longest < Duration::from_millis(20)));
        let own = network.address().into();
        assert_eq!(network.send(0, own, b"it works"), None);
        // No datagram can be so long, and nobody sends to a broadcast address by mistake. So the
        // system refuses both, each with another number.
        let (too_long, everybody) = (vec![0; 70_000], SocketAddr::from(([255; 4], 9)));
        for (now, is_said) in [
            (7, true),
            (8, false),
            (6 + BETWEEN_LINES, false),
            (7 + BETWEEN_LINES, true),
            (8 + BETWEEN_LINES, false),
        ] {
            let first = network.send(now, own, &too_long);
            let second = network.send(now, everybody, b"x");
            assert_eq!([&first, &second].map(Option::is_some), [is_said; 2]);
            if let (Some(first), Some(second)) = (first, second) {
                assert!(first.starts_with("cannot send to 127.0.0.1:"), "{first}");
                // The other one is not on this computer, and that is the better reason.
                assert!(second.contains("--address") && !first.contains("--address"));
            }
            assert_eq!(network.told.len(), 2);
        }
        assert_eq!(network.send(9, own, b"it still works"), None);
    }

    #[test]
    fn what_has_no_room_is_dropped_at_once() {
        let mut network = open(Ipv4Addr::LOCALHOST).unwrap();
        let somebody = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let patience = Some(Duration::from_millis(100));
        somebody.set_read_timeout(patience).unwrap();
        let there = somebody.local_addr().unwrap();
        // So it looks as if the system had no room a moment ago.
        network.full_until = 50;
        for (now, datagram) in [(49, b"dropped"), (50, b"arrives")] {
            assert_eq!(network.send(now, there, datagram), None);
        }
        let mut buffer = [0; 20];
        let (size, _) = somebody.recv_from(&mut buffer).unwrap();
        assert_eq!(buffer[..size], *b"arrives");
    }

    #[test]
    fn it_says_when_the_address_goes_away_and_when_it_is_back() {
        let mut network = open(Ipv4Addr::LOCALHOST).unwrap();
        let too_long = vec![0; 70_000];
        let own = network.address();
        assert_eq!(network.looks_now_and_then(7), None);
        for round in 1..3 {
            network.loses_its_address();
            let now = round * 2 * BETWEEN_LOOKS;
            let line = match round {
                1 => network.looks_now_and_then(now),
                // Somebody can notice it earlier, because nothing goes out any more.
                _ => network.send(now, own.into(), &too_long),
            };
            assert!(line.unwrap().contains("192.0.2.7 any more"));
            assert_eq!(network.looks_now_and_then(now + BETWEEN_LOOKS), None);
            assert_eq!(network.send(now, own.into(), &too_long), None);
            network.address = own;
            assert_eq!(network.looks_now_and_then(now + BETWEEN_LOOKS + 1), None);
            let line = network.looks_now_and_then(now + 2 * BETWEEN_LOOKS);
            assert!(line.unwrap().contains("127.0.0.1 again"));
        }
        // It has said nothing about the datagram, because that was not the reason.
        assert!(network.told.is_empty());
    }
}
