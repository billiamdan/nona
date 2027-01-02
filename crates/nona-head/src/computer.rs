// SPDX-License-Identifier: MIT OR Apache-2.0

//! The computer on which the Head runs: its files, its network, its random numbers, and the people
//! who are connected.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::SocketAddr;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::SystemTime;

use nona_head::Surroundings;
use nona_local::Secret;
use nona_local::files::{Folder, Trouble};
use nona_local::random::Random;
use nona_local::talk::Reply;

use crate::network::Network;

/// The file with the log, and the one before it.
const LOG: &str = "log";
const OLD_LOG: &str = "log.old";
/// When the log has so many bytes, another one begins, and the one before the last is gone. So a
/// node that gives reason for one line after the other cannot fill the disk.
const LONGEST_LOG: u64 = 10 << 20;
/// Nobody gets to see more of a file at once than so many bytes at its end.
const MOST_SHOWN: u64 = 1 << 20;
/// So many lines can wait for the terminal. If there are more, the next ones are only in the log.
const MOST_COMPLAINTS: usize = 50;

pub(crate) struct Computer {
    files: Folder,
    random: Random,
    network: Network,
    log: File,
    /// How long it is, and how long it may be.
    log_size: u64,
    longest_log: u64,
    most_shown: u64,
    /// It has said in the terminal that something cannot be stored.
    has_complained: bool,
    /// The way to the terminal, as soon as the Head runs.
    terminal: Option<SyncSender<String>>,
    clients: HashMap<u64, SyncSender<Reply>>,
}

impl Computer {
    pub fn new(files: Folder, network: Network) -> Result<Self, String> {
        let log = files
            .append(LOG)
            .map_err(|error| format!("the log: {error}"))?;
        let random = Random::open();
        Ok(Computer {
            log_size: log.metadata().map_or(0, |it| it.len()),
            longest_log: LONGEST_LOG,
            most_shown: MOST_SHOWN,
            has_complained: false,
            terminal: None,
            log,
            random: random.map_err(|error| format!("the random numbers: {error}"))?,
            files,
            network,
            clients: HashMap::new(),
        })
    }

    /// Somebody waits for answers over the connection with this number.
    pub fn meets(&mut self, client: u64, answers: SyncSender<Reply>) {
        self.clients.insert(client, answers);
    }

    /// Nobody waits there any more.
    pub fn leaves(&mut self, client: u64) {
        self.clients.remove(&client);
    }

    /// From now on the Head runs. Somebody can stop the terminal, and then a program that writes there
    /// stands still. So a thread of its own does that now, and not the Head. Until here nobody would
    /// wait for that thread, and the reason for a failed start could get lost.
    pub fn runs(&mut self) {
        let (sender, lines) = sync_channel::<String>(MOST_COMPLAINTS);
        std::thread::spawn(move || lines.iter().for_each(|line| complain(&line)));
        self.terminal = Some(sender);
    }

    fn says_in_terminal(&self, line: String) {
        match &self.terminal {
            Some(terminal) => _ = terminal.try_send(line),
            None => complain(&line),
        }
    }

    /// Looks now and then whether it can still be reached.
    pub fn looks_after_network(&mut self) {
        let line = self.network.looks_now_and_then(nona_clock::now());
        self.says_about_network(line);
    }

    fn says_about_network(&mut self, line: Option<String>) {
        if let Some(line) = line {
            self.log(&line);
            self.says_in_terminal(line);
        }
    }
}

/// Says something to whoever has started the Head. It must not matter whether somebody listens.
pub(crate) fn complain(line: &str) {
    _ = writeln!(std::io::stderr(), "nonad: {line}");
}

impl Surroundings for Computer {
    fn random(&mut self, bytes: &mut [u8]) {
        self.random.fill(bytes);
    }

    fn read(&mut self, name: &str) -> Result<Option<Secret>, String> {
        self.files.read(name).map_err(|error| error.to_string())
    }

    fn names(&mut self, folder: &str) -> Result<Vec<String>, String> {
        self.files.names(folder).map_err(|error| error.to_string())
    }

    fn store(&mut self, name: &str, content: &[u8]) -> bool {
        let result = self.files.replace(name, content);
        self.certain(name, result)
    }

    fn erase(&mut self, name: &str) -> bool {
        let result = self.files.erase(name);
        self.certain(name, result)
    }

    fn send(&mut self, to: SocketAddr, datagram: &[u8]) {
        let line = self.network.send(nona_clock::now(), to, datagram);
        self.says_about_network(line);
    }

    fn tell(&mut self, client: u64, reply: Reply) -> bool {
        let Some(answers) = self.clients.get(&client) else {
            return false;
        };
        let is_last = reply.is_last();
        let is_there = answers.try_send(reply).is_ok();
        if is_last || !is_there {
            self.clients.remove(&client);
        }
        is_there
    }

    fn log(&mut self, line: &str) {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let seconds = since.map_or(0, |since| since.as_secs());
        let line = format!("{} {line}\n", time_of_day(seconds));
        if self.log_size >= self.longest_log {
            self.begins_new_log();
        }
        // Nothing relies on it. If the disk is full, the Head goes on all the same.
        if self.log_size < self.longest_log && self.log.write_all(line.as_bytes()).is_ok() {
            self.log_size += line.len() as u64;
        }
    }

    fn last_lines(&mut self, count: usize) -> Vec<String> {
        // The newest one first, until something is missing.
        let mut lines = Vec::new();
        for name in [LOG, OLD_LOG] {
            // If there is no such file, there are no lines in it.
            let (text, is_whole) = self.reads_end(name).unwrap_or((Vec::new(), true));
            let text = String::from_utf8_lossy(&text);
            let mut all: Vec<&str> = text.lines().rev().collect();
            if !is_whole {
                // The first line has lost its beginning.
                all.pop();
            }
            let wanted = count - lines.len();
            lines.extend(all.iter().take(wanted).map(|&line| line.to_owned()));
            if lines.len() == count {
                break;
            }
            if !is_whole {
                let file = self.files.path().join(name);
                lines.push(format!(
                    "Whatever was before that stands in {}",
                    file.display()
                ));
                break;
            }
        }
        lines.reverse();
        lines
    }
}

impl Computer {
    /// Whether a write has worked. If nobody knows, the program ends, because it must not go on
    /// with something that may be gone after the next loss of power.
    fn certain(&mut self, file: &str, result: Result<(), Trouble>) -> bool {
        match result {
            Ok(()) => true,
            Err(trouble @ Trouble::NothingChanged(_)) => {
                let line = format!("{file}: {trouble}");
                self.log(&line);
                // Once in the terminal, too. There can be one for every write.
                if !std::mem::replace(&mut self.has_complained, true) {
                    self.says_in_terminal(line);
                }
                false
            }
            Err(trouble @ Trouble::Uncertain(_)) => {
                complain(&format!(
                    "{file}: {trouble}. So it ends. Please start it again"
                ));
                std::process::exit(1);
            }
        }
    }

    /// If one of the two steps does not work, the next line tries it once more. Until then nothing
    /// is written, or a log could grow without end.
    fn begins_new_log(&mut self) {
        _ = self.files.rename(LOG, OLD_LOG);
        if let Ok(log) = self.files.append(LOG) {
            self.log_size = log.metadata().map_or(u64::MAX, |it| it.len());
            self.log = log;
        }
    }

    /// The end of a file, and whether that is all of it.
    fn reads_end(&self, name: &str) -> std::io::Result<(Vec<u8>, bool)> {
        let mut file = File::open(self.files.path().join(name))?;
        let begin = file.metadata()?.len().saturating_sub(self.most_shown);
        file.seek(SeekFrom::Start(begin))?;
        let mut text = Vec::new();
        file.read_to_end(&mut text)?;
        Ok((text, begin == 0))
    }
}

/// As ISO 8601 has it, in UTC. This is for people, and nothing is measured by it.
fn time_of_day(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Years that begin in March have the day of a leap year at their end. Counted from March of the
    // year 0, 400 of them always have the same number of days.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (year, month) = match month {
        0..=9 => (year + 400 * era, month + 3),
        _ => (year + 400 * era + 1, month - 9),
    };
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use nona_head::Surroundings as _;
    use nona_local::files::Folder;

    use super::{Computer, LOG, Network, OLD_LOG, time_of_day};

    #[test]
    fn the_log_does_not_grow_without_end() {
        let name = format!("nona-log-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let open = || {
            let network = Network::open(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut it = Computer::new(Folder::open(&path, &[]).unwrap(), network).unwrap();
            it.longest_log = 1000;
            it
        };
        let mut computer = open();
        assert!(computer.last_lines(3).is_empty());
        for number in 0..100 {
            if number == 77 {
                // The Head is started again in between.
                drop(computer);
                computer = open();
            }
            computer.log(&format!("line {number}"));
            let last = computer.last_lines(10);
            let first = 0.max(number - 9);
            let expected: Vec<_> = (first..=number).map(|it| format!("line {it}")).collect();
            let shown: Vec<_> = last
                .iter()
                .map(|it| it.split_once(' ').unwrap().1)
                .collect();
            assert_eq!(shown, expected);
        }
        // If somebody wants more than there is to see, they hear that, and nothing is missing in
        // between.
        computer.most_shown = 200;
        let shown = computer.last_lines(1000);
        assert!(shown[0].starts_with("Whatever was before that stands in "));
        let numbers = shown[1..].iter().map(|it| it.split_once(' ').unwrap().1);
        let count = shown.len() - 1;
        let expected: Vec<_> = (100 - count..100).map(|it| format!("line {it}")).collect();
        assert_eq!(numbers.collect::<Vec<_>>(), expected);
        assert!((3..10).contains(&count), "{count}");

        let size = |name: &str| std::fs::metadata(path.join(name)).unwrap().len();
        assert!(size(LOG) < 1100 && size(OLD_LOG) < 1100);
        // If the old one cannot go, nothing is written any more, and everything is in order again
        // as soon as it can.
        std::fs::remove_file(path.join(OLD_LOG)).unwrap();
        std::fs::create_dir(path.join(OLD_LOG)).unwrap();
        (0..100).for_each(|_| computer.log("too much"));
        assert!(size(LOG) < 1100);
        std::fs::remove_dir(path.join(OLD_LOG)).unwrap();
        computer.log("the first one");
        assert!(size(LOG) < 100 && size(OLD_LOG) < 1100);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// If nothing can go out, people have to find a line about it, or nobody would see why no node
    /// answers.
    #[test]
    fn a_failure_of_the_network_gets_into_the_log_and_the_terminal() {
        let name = format!("nona-network-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let here = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let network = Network::open(here).unwrap();
        let own = network.address().into();
        let mut computer = Computer::new(Folder::open(&path, &[]).unwrap(), network).unwrap();
        let (terminal, shown) = std::sync::mpsc::sync_channel(10);
        computer.terminal = Some(terminal);
        computer.send(own, b"it works");
        computer.looks_after_network();
        assert!(computer.last_lines(10).is_empty());
        computer.send(own, &[0; 70_000]);
        computer.network.loses_its_address();
        computer.looks_after_network();
        let lines = computer.last_lines(10);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("cannot send to 127.0.0.1:"), "{lines:?}");
        assert!(
            lines[1].contains("any more, so no node reaches"),
            "{lines:?}"
        );
        // The same lines, and only the time is missing.
        for line in lines {
            let shown = shown.try_recv().expect("it is in the terminal as well");
            assert!(line.ends_with(&shown), "{line}: {shown}");
        }
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_time_is_written_as_people_read_it() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_798_368_822, "2026-12-27T10:53:42Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(time_of_day(seconds), text);
        }
    }
}
