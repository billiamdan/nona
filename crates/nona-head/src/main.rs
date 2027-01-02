// SPDX-License-Identifier: MIT OR Apache-2.0

//! `nonad`, the Nona Head daemon: the input and output around [`nona_head::Head`].
//!
//! One thread decides everything. Others only wait: one for datagrams, one for connections of
//! `nona`, and one for each of these connections. There is nothing to do when the program ends,
//! however that happens, because it has to survive a loss of power anyway.

mod computer;
mod network;

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

use nona_head::Head;
use nona_local::Place;
use nona_local::files::Folder;
use nona_local::talk::{self, Ask, Reply, Why};

use computer::{Computer, complain};
use network::{Network, can_be_a_node, read_address};

const USAGE: &str = "\
Usage: nonad [--folder FOLDER] [--address ADDRESS] [--port PORT]

The Head of a Nona realm. It runs until you stop it, and you talk to it with nona.

  --folder FOLDER    where the realm is. Otherwise it is in NONA_FOLDER, or in ~/.nona
  --address ADDRESS  the address of this computer at which it listens, and it listens at no other
                     one. Otherwise 127.0.0.1, which only programs on this computer can reach
  --port PORT        the UDP port at which it listens. Otherwise 5683

  --version          shows the version and ends
  --help             shows this and ends

Use the same address and the same port each time, because the nodes look for their Head there.";

/// The port of CoAP (RFC 7252, section 6.1).
const PORT: u16 = 5683;
/// The longest datagram of Nona, and one byte more, so that a longer one is noticed.
const LONGEST: usize = 1153;
/// So many datagrams can wait. If there are more, the system drops the next ones.
const MOST_WAITING: usize = 256;
/// So many answers can wait for a connection that does not take them.
const MOST_ANSWERS: usize = 1000;
/// So many people and programs can be connected at the same time. Each of them keeps a thread and
/// an open file, and the Head needs some of these for its records.
const MOST_CONNECTIONS: usize = 100;
/// `nona` says what it wants right away.
const TIME_TO_ASK: Duration = Duration::from_secs(5);
/// Whoever waits for an answer can go away without a word. The Head looks after them once in this
/// time.
const BETWEEN_LOOKS: Duration = Duration::from_secs(1);
/// The clock of the threads stands still while a Mac sleeps. So no wait is longer than this.
const LONGEST_WAIT: u64 = 1000;
/// If a wait has taken so much longer, in milliseconds, the whole program stood still, because the
/// computer has slept, for example. Then the thread that takes datagrams needs a moment as well.
const PAUSE: u64 = 500;
const QUIET: Duration = Duration::from_millis(20);

/// Something for the thread that decides.
enum Event {
    Datagram(SocketAddr, Vec<u8>),
    /// Somebody wants something over the connection with this number.
    Asked(u64, Ask, SyncSender<Reply>),
    /// Nobody is at the other end of this connection any more.
    Left(u64),
}

/// One line that identifies this build, for logs and `--version`.
fn version_line() -> String {
    format!(
        "nonad {} (protocol version {})",
        env!("CARGO_PKG_VERSION"),
        nona_proto::PROTOCOL_VERSION
    )
}

/// What the command line says.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run {
        folder: Option<String>,
        address: SocketAddrV4,
    },
    Version,
    Help,
}

fn parse(words: Vec<String>) -> Result<Command, String> {
    let (mut folder, mut address, mut port) = (None, Ipv4Addr::LOCALHOST, PORT);
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let mut value = || words.next().ok_or(format!("{word} needs a value"));
        match &word[..] {
            "--folder" => folder = Some(value()?),
            "--address" => address = read_address(&value()?)?,
            "--port" => {
                let text = value()?;
                port = text.parse().map_err(|_| format!("{text} is no port"))?;
            }
            "--version" | "-V" => return Ok(Command::Version),
            "--help" | "-h" => return Ok(Command::Help),
            _ => return Err(format!("what is {word}?")),
        }
    }
    let address = SocketAddrV4::new(address, port);
    Ok(Command::Run { folder, address })
}

/// The Head goes on, whether or not somebody reads its output.
fn say(line: &str) {
    _ = writeln!(io::stdout(), "{line}");
}

fn main() -> ExitCode {
    let (folder, address) = match nona_local::words().and_then(parse) {
        Ok(Command::Run { folder, address }) => (folder, address),
        Ok(Command::Version) => {
            say(&version_line());
            return ExitCode::SUCCESS;
        }
        Ok(Command::Help) => {
            say(USAGE);
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            complain(&format!("{error}\n\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    let Err(error) = run(folder.as_deref(), address);
    complain(&error);
    ExitCode::FAILURE
}

/// Runs until something stops the program.
fn run(folder: Option<&str>, address: SocketAddrV4) -> Result<std::convert::Infallible, String> {
    let place = Place::find(folder)?;
    // This comes first. If this Head is running already, nobody else may touch its files.
    let files = Folder::open(&place.head(), &["nodes", "keys"])?;
    let network = Network::open(address)?;
    let address = network.address();
    let socket = listen(&place)?;

    let receiving = network.receiver().map_err(|error| error.to_string())?;
    let computer = Computer::new(files, network)?;
    let mut head = Head::start(computer, nona_clock::now(), address)?;
    head.around().runs();
    say(&version_line());
    say(&format!("This Head has the ID {}", head.id()));
    if !head.has_realm() {
        say("It has no realm. This makes one, or brings it back: nona init");
    }
    say(&format!("Listening at {address}"));

    let (events, arrives) = sync_channel(MOST_WAITING);
    let of_owner = events.clone();
    std::thread::spawn(move || take_datagrams(&receiving, &events));
    std::thread::spawn(move || take_connections(&socket, &of_owner));

    let mut known = nona_clock::now();
    let mut until = head.poll(known);
    loop {
        let left = until.map_or(LONGEST_WAIT, |until| {
            until.saturating_sub(nona_clock::now())
        });
        let wait = left.min(LONGEST_WAIT);
        let first = arrives.recv_timeout(Duration::from_millis(wait));
        if matches!(first, Err(RecvTimeoutError::Disconnected)) {
            return Err("nobody listens any more".into());
        }
        // Everything that has arrived comes before what is due, but not without end.
        let has_paused = nona_clock::now() > known + wait + PAUSE;
        let quiet = if has_paused { QUIET } else { Duration::ZERO };
        let mut events: Vec<Event> = first.into_iter().collect();
        while events.len() < MOST_WAITING
            && let Ok(event) = arrives.recv_timeout(quiet)
        {
            events.push(event);
        }
        for event in events {
            takes(&mut head, event);
        }
        known = nona_clock::now();
        head.around().looks_after_network();
        until = head.poll(known);
    }
}

fn takes(head: &mut Head<Computer>, event: Event) {
    let now = nona_clock::now();
    match event {
        Event::Datagram(from, datagram) => head.receive(now, from, &datagram),
        Event::Asked(client, ask, answers) => {
            head.around().meets(client, answers);
            head.asked(now, client, ask);
        }
        Event::Left(client) => {
            head.around().leaves(client);
            head.left(now, client);
        }
    }
}

/// The socket for `nona`. The folder around it lets nobody else in.
fn listen(place: &Place) -> Result<UnixListener, String> {
    let path = place.socket();
    // One that is there was left by a Head that has ended. This one has the folder for itself.
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(format!("{}: {error}", path.display()));
        }
        _ => {}
    }
    UnixListener::bind(&path).map_err(|error| {
        format!(
            "{}: {error}. A folder with a shorter name may help",
            path.display()
        )
    })
}

fn take_datagrams(udp: &UdpSocket, events: &SyncSender<Event>) {
    let mut buffer = [0; LONGEST];
    loop {
        match udp.recv_from(&mut buffer) {
            Ok((_, from)) if !can_be_a_node(from) => {}
            Ok((size, from)) => {
                let event = Event::Datagram(from, buffer[..size].to_vec());
                if events.send(event).is_err() {
                    return;
                }
            }
            // The system may say that an earlier datagram has found nobody. That proves nothing. If
            // something else is wrong, this must not keep a processor busy.
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn take_connections(socket: &UnixListener, events: &SyncSender<Event>) {
    let count = Arc::new(());
    for (client, connection) in (1..).zip(socket.incoming()) {
        let Ok(mut connection) = connection else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        // Each thread has one of these as long as it runs.
        if Arc::strong_count(&count) > MOST_CONNECTIONS {
            _ = talk::send(&mut connection, &Reply::Refused(Why::TooMany).write());
            continue;
        }
        let (events, place) = (events.clone(), count.clone());
        // If the system has no thread left, this connection ends here.
        _ = std::thread::Builder::new().spawn(move || {
            _ = serve(client, connection, &events);
            // The Head may still remember this one.
            _ = events.send(Event::Left(client));
            drop(place);
        });
    }
}

/// Hands over what somebody wants, and then every answer until the last one.
fn serve(client: u64, mut connection: UnixStream, events: &SyncSender<Event>) -> io::Result<()> {
    connection.set_read_timeout(Some(TIME_TO_ASK))?;
    let Some(message) = talk::receive(&mut connection)? else {
        return Ok(());
    };
    let Some(ask) = Ask::read(&message) else {
        let answer = Reply::Refused(Why::Misunderstood);
        return talk::send(&mut connection, &answer.write());
    };
    let (sender, answers) = sync_channel(MOST_ANSWERS);
    if events.send(Event::Asked(client, ask, sender)).is_err() {
        return Ok(());
    }
    connection.set_read_timeout(Some(Duration::from_millis(1)))?;
    loop {
        match answers.recv_timeout(BETWEEN_LOOKS) {
            Ok(answer) => {
                talk::send(&mut connection, &answer.write())?;
                if answer.is_last() {
                    return Ok(());
                }
            }
            // `nona` says nothing more. So if there is something to read, that is the end.
            Err(RecvTimeoutError::Timeout) => match connection.read(&mut [0]) {
                Err(error) if is_only_silence(&error) => {}
                _ => return Ok(()),
            },
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

/// The time for reading is over, and nothing is wrong.
fn is_only_silence(error: &io::Error) -> bool {
    use io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
    [WouldBlock, TimedOut, Interrupted].contains(&error.kind())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::{Command, PORT, parse, version_line};

    fn command(words: &[&str]) -> Result<Command, String> {
        parse(words.iter().map(|word| (*word).to_owned()).collect())
    }

    #[test]
    fn the_version_line_names_the_daemon_and_the_protocol() {
        let line = version_line();
        assert!(line.starts_with("nonad ") && line.contains("protocol version"));
    }

    #[test]
    fn the_command_line_says_where_and_at_which_address() {
        let run = |folder: Option<&str>, address, port| {
            Ok(Command::Run {
                folder: folder.map(String::from),
                address: SocketAddrV4::new(address, port),
            })
        };
        // Nobody else can reach it as long as nobody says so.
        assert_eq!(command(&[]), run(None, Ipv4Addr::LOCALHOST, PORT));
        let (stated, here) = (Ipv4Addr::new(192, 0, 2, 7), Ipv4Addr::LOCALHOST);
        assert_eq!(
            command(&["--port", "0", "--folder", "x"]),
            run(Some("x"), here, 0)
        );
        for words in [
            &["--address", "192.0.2.7", "--port", "1"][..],
            &["--port", "1", "--address", "192.0.2.7"],
        ] {
            assert_eq!(command(words), run(None, stated, 1));
        }
        assert_eq!(command(&["--folder", "x", "--help"]), Ok(Command::Help));
        assert_eq!(command(&["-V"]), Ok(Command::Version));
        for wrong in [
            &["--port"][..],
            &["--port", "70000"],
            &["--address"],
            &["--address", "0.0.0.0"],
            &["dance"],
        ] {
            assert!(command(wrong).is_err(), "{wrong:?}");
        }
    }

    /// Nobody who follows the guide should get stuck at a line that has another form by now.
    #[test]
    fn the_guide_starts_the_head_as_it_can_be_started() {
        let guide = include_str!("../../../docs/demo.md");
        let lines = guide
            .lines()
            .filter(|line| line.split(' ').next() == Some("nonad"));
        let lines: Vec<Vec<&str>> = lines
            .map(|line| line.split(' ').skip(1).collect())
            .collect();
        assert!(lines.len() > 1 && lines.iter().any(|words| words.contains(&"--address")));
        for words in lines {
            assert!(command(&words).is_ok(), "{words:?}");
        }
    }
}
