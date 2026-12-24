// SPDX-License-Identifier: MIT OR Apache-2.0

//! A node that talks over UDP, so that programs by other people can talk to it.
//! `firmware/core/tests/coap_outside.py` starts it. The C side has the same one,
//! `firmware/core/tests/coap_node.c`, whose first comment says how it is used and
//! what it offers.

use std::error::Error;
use std::fs::File;
use std::io::{BufRead as _, ErrorKind, Write as _};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use nona_coap::{BadBlock, Block, BlockSize, Body, Code, Datagram, Message, Part, Writer, option};
use nona_oscore::{Aead, Context, Hash, Parameters};
use nona_peer::{Due, Follow, Moment, Peer, Received, Ticket, Tokens};
use nona_testkit::unhex;

const MAX_TEXT: usize = 6000;
/// That the node wants when it sends the text.
const BLOCK_SIZE: usize = 512;
const PLACES: usize = 2;
const TEMPERATURE: u32 = 1;
const CHANGES_EVERY: Duration = Duration::from_millis(100);
const SLOW: Duration = Duration::from_millis(1500);
const URI_QUERY: u16 = 15;

type Failure = Box<dyn Error>;

/// Options with their values, in the order of their numbers.
type Values = Vec<(u16, Vec<u8>)>;

fn write(code: Code, options: &Values, payload: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0; MAX_TEXT + 200];
    let mut writer = Writer::new(&mut buffer, code);
    for (number, value) in options {
        writer.option(*number, value);
    }
    writer.payload(payload);
    writer.finish().expect("it fits").encoded().to_vec()
}

fn block_of(message: &Message<'_>, number: u16) -> Result<Option<Block>, BadBlock> {
    message.option(number).map(Block::read).transpose()
}

fn value_of(block: Block) -> Vec<u8> {
    block.value().as_slice().to_vec()
}

/// What the node offers.
struct Offers {
    temperature: u32,
    changes_at: Instant,
    count: u32,
    text: Vec<u8>,
    /// Of the text.
    version: u8,
    incoming: Vec<u8>,
    body: Body,
    slow: Option<(Instant, Ticket)>,
}

impl Offers {
    fn temperature(&self, can_be_followed: bool) -> Vec<u8> {
        let (whole, rest) = (self.temperature / 100, self.temperature % 100);
        let mut options = vec![(option::MAX_AGE, vec![5])];
        if can_be_followed {
            options.insert(0, (option::OBSERVE, Vec::new()));
        }
        let payload = format!("{whole}.{rest:02}");
        write(Code::CONTENT, &options, payload.as_bytes())
    }

    fn give_text(&self, request: &Message<'_>) -> Result<Vec<u8>, BadBlock> {
        let largest = BlockSize::new(BLOCK_SIZE).expect("a size");
        let part = Part::cut(self.text.len(), largest, block_of(request, option::BLOCK2)?)?;
        let mut options = vec![(option::ETAG, vec![self.version])];
        options.extend(part.block.map(|block| (option::BLOCK2, value_of(block))));
        let payload = &self.text[part.begin..part.begin + part.size];
        Ok(write(Code::CONTENT, &options, payload))
    }

    fn take_text(&mut self, request: &Message<'_>) -> Result<Vec<u8>, BadBlock> {
        let block = block_of(request, option::BLOCK1)?;
        let mark = request.option(option::REQUEST_TAG);
        let size = request.payload().len();
        let (begin, is_complete) = self.body.put(block, mark, size)?;
        self.incoming.truncate(begin);
        self.incoming.extend(request.payload());
        if is_complete {
            self.text = std::mem::take(&mut self.incoming);
            self.version = self.version.wrapping_add(1);
        }
        let options = block.map(|block| (option::BLOCK1, value_of(block)));
        let code = if is_complete {
            Code::CHANGED
        } else {
            Code::CONTINUE
        };
        Ok(write(code, &options.into_iter().collect(), b""))
    }
}

/// What the node wants from the other one at the moment.
struct Wish {
    method: Code,
    path: String,
    payload: Vec<u8>,
    kind: Kind,
    /// That the other application has asked for.
    echo: Option<Vec<u8>>,
}

enum Kind {
    Ask,
    Follow,
    /// The part that comes next, and what is there already.
    Load(Block, Body, Vec<u8>),
    Save(BlockSize, Option<Block>),
}

struct Node {
    peer: Peer<SocketAddr>,
    udp: UdpSocket,
    began: Instant,
    number_file: PathBuf,
    offers: Offers,
    wish: Option<Wish>,
    follows: Vec<Follow>,
}

/// Returns only when the number is on the disk.
fn store(path: &Path, number: u64) -> std::io::Result<()> {
    let new_path = path.with_extension("new");
    let mut file = File::create(&new_path)?;
    writeln!(file, "{number}")?;
    file.sync_all()?;
    std::fs::rename(&new_path, path)?;
    File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

/// The number in a file, or 0 if there is no such file.
fn load(path: &Path) -> Result<u64, Failure> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text.trim().parse()?),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

/// The standard library has no random numbers of its own, but its hash maps do.
fn random() -> u32 {
    use std::hash::{BuildHasher as _, RandomState};
    RandomState::new().hash_one(0) as u32
}

impl Node {
    fn moment(&self) -> Moment {
        let since = self.began.elapsed() + Duration::from_nanos(999_999);
        Moment {
            now: since.as_millis() as u64,
            random: random(),
        }
    }

    fn answer(&mut self, ticket: Ticket, answer: &[u8]) {
        let answer = Message::read(answer).expect("a message");
        // If a newer request has come in, nobody wants the answer any more.
        _ = self.peer.answer(ticket, 0, &answer);
    }

    fn serve(&mut self, ticket: Ticket, request: &Message<'_>) {
        let known = [option::URI_PATH, option::BLOCK1, option::BLOCK2];
        let mut segments = request.options().filter(|o| o.number == option::URI_PATH);
        let path = match (segments.next(), segments.next()) {
            (Some(path), None) => path.value,
            _ => b"",
        };
        let plain = |code: Code, payload: String| write(code, &Values::new(), payload.as_bytes());
        let empty = |code: Code| plain(code, String::new());
        let bad = |refusal: BadBlock| empty(refusal.answer());
        let answer = match (path, request.code()) {
            _ if request.options().unknown_critical(&known).is_some() => empty(Code::BAD_OPTION),
            (b"temperature", Code::GET) => {
                let first = self.offers.temperature(true);
                let first = Message::read(&first).expect("a message");
                if request.option(option::OBSERVE) == Some(b"")
                    && self.peer.answer(ticket, TEMPERATURE, &first).is_ok()
                {
                    return;
                }
                self.offers.temperature(false)
            }
            (b"count", Code::GET) => plain(Code::CONTENT, self.offers.count.to_string()),
            (b"count", Code::POST) => {
                self.offers.count += 1;
                plain(Code::CHANGED, self.offers.count.to_string())
            }
            (b"text", Code::GET) => self.offers.give_text(request).unwrap_or_else(bad),
            (b"text", Code::PUT) => self.offers.take_text(request).unwrap_or_else(bad),
            (b"slow", Code::GET) => {
                self.offers.slow = Some((Instant::now() + SLOW, ticket));
                return;
            }
            (b"temperature" | b"count" | b"text" | b"slow", _) => empty(Code::NOT_ALLOWED),
            _ => empty(Code::NOT_FOUND),
        };
        self.answer(ticket, &answer);
    }

    /// Asks for what is wanted, or for the next part of it.
    fn ask(&mut self) {
        let Some(wish) = &mut self.wish else { return };
        let mut options = Values::new();
        if matches!(wish.kind, Kind::Follow) {
            options.push((option::OBSERVE, Vec::new()));
        }
        let (path, query) = match wish.path.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (&wish.path[..], None),
        };
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            options.push((option::URI_PATH, segment.into()));
        }
        options.extend(query.map(|query| (URI_QUERY, query.into())));
        let mut payload = &wish.payload[..];
        match &mut wish.kind {
            Kind::Ask | Kind::Follow => {}
            Kind::Load(block, ..) => options.push((option::BLOCK2, value_of(*block))),
            Kind::Save(size, next) => {
                let part = Part::cut(payload.len(), *size, *next).expect("there is one more");
                payload = &payload[part.begin..part.begin + part.size];
                *next = part.block;
                options.extend(part.block.map(|block| (option::BLOCK1, value_of(block))));
            }
        }
        options.extend(wish.echo.clone().map(|echo| (option::ECHO, echo)));
        let request = write(wish.method, &options, payload);
        let request = Message::read(&request).expect("a message");
        if let Err(refusal) = self.peer.ask(&request) {
            println!("{refusal}");
            self.wish = None;
        }
    }

    /// Whether there is another part to be asked for or to be sent.
    fn goes_on(&mut self, message: &Message<'_>) -> Result<bool, BadBlock> {
        match self.wish.as_mut().map(|wish| &mut wish.kind) {
            Some(Kind::Save(_, next)) if message.code() == Code::CONTINUE => {
                let confirmed = block_of(message, option::BLOCK1)?.ok_or(BadBlock::OtherBlock)?;
                let sent = next.ok_or(BadBlock::OtherBlock)?;
                *next = Some(sent.after(confirmed)?);
                Ok(true)
            }
            Some(Kind::Load(next, body, text)) if message.code() == Code::CONTENT => {
                let block = block_of(message, option::BLOCK2)?;
                let mark = message.option(option::ETAG);
                let (begin, is_complete) = body.put(block, mark, message.payload().len())?;
                text.truncate(begin);
                text.extend(message.payload());
                match block {
                    Some(block) if !is_complete => *next = block.after(block)?,
                    _ => return Ok(false),
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// The answer to what the node wanted.
    fn hear(&mut self, prefix: &str, message: &Message<'_>) {
        let known = [option::BLOCK1, option::BLOCK2];
        if message.options().unknown_critical(&known).is_some() {
            println!("an unknown option");
            self.wish = None;
            return;
        }
        // Another implementation, or an application, may want a proof with a value of
        // its own.
        if let Some(wish) = &mut self.wish
            && let Some(echo) = message.option(option::ECHO)
            && message.code() == Code::UNAUTHORIZED
            && wish.echo.is_none()
        {
            wish.echo = Some(echo.into());
            return self.ask();
        }
        if let Some(wish) = &mut self.wish {
            wish.echo = None;
        }
        match self.goes_on(message) {
            Ok(true) => return self.ask(),
            Ok(false) => {}
            Err(refusal) => {
                println!("{refusal}");
                self.wish = None;
                return;
            }
        }
        match self.wish.take().map(|wish| wish.kind) {
            Some(Kind::Load(_, _, text)) if message.code() == Code::CONTENT => {
                println!("2.05 {}", String::from_utf8_lossy(&text));
            }
            _ => say(prefix, message),
        }
    }

    /// Does what a line says.
    fn obey(&mut self, line: &str) {
        let mut words = line.splitn(3, ' ');
        let (command, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        let rest = words.next().unwrap_or("");
        let size = |text: &str| text.parse().ok().and_then(BlockSize::new);
        let wish = |method, kind, payload: &str| Wish {
            method,
            path: path.into(),
            payload: payload.into(),
            kind,
            echo: None,
        };
        self.wish = match command {
            "get" => Some(wish(Code::GET, Kind::Ask, "")),
            "put" => Some(wish(Code::PUT, Kind::Ask, rest)),
            "post" => Some(wish(Code::POST, Kind::Ask, rest)),
            "follow" => Some(wish(Code::GET, Kind::Follow, "")),
            "load" => size(rest).map(|size| {
                let kind = Kind::Load(Block::first(size), Body::new(MAX_TEXT), Vec::new());
                wish(Code::GET, kind, "")
            }),
            "save" => {
                let (first, text) = rest.split_once(' ').unwrap_or((rest, ""));
                size(first).map(|size| wish(Code::PUT, Kind::Save(size, None), text))
            }
            "forget" => {
                for follow in &self.follows {
                    if follow.number().to_string() == path {
                        self.peer.forget(*follow);
                    }
                }
                return;
            }
            _ => None,
        }
        .filter(|wish| wish.path.len() < 64 && wish.payload.len() <= MAX_TEXT);
        match self.wish {
            Some(_) => self.ask(),
            None => println!("what is {line:?}?"),
        }
    }

    /// Does everything that is due, and returns the time until which there is nothing
    /// more.
    fn do_what_is_due(&mut self) -> Result<Option<u64>, Failure> {
        loop {
            let moment = self.moment();
            match self.peer.poll(moment) {
                // If nobody is there, the system may say so. That proves nothing.
                Due::Send(to, datagram) => _ = self.udp.send_to(datagram, to),
                Due::Store(key, number) => {
                    store(&self.number_file, number)?;
                    self.peer.stored(key, number);
                }
                Due::NoAnswer => {
                    println!("no-answer");
                    self.wish = None;
                }
                Due::Behind(_) => self.tell(),
                Due::Silent(follow) => println!("silent {}", follow.number()),
                Due::Wait(time) => return Ok(Some(time)),
                Due::Idle => return Ok(None),
            }
        }
    }

    fn tell(&mut self) {
        let state = self.offers.temperature(true);
        let state = Message::read(&state).expect("a message");
        _ = self.peer.tell(TEMPERATURE, &state);
    }

    fn receive(&mut self, from: SocketAddr, datagram: &[u8]) {
        let mut content = [0; Datagram::MAX_SIZE];
        let moment = self.moment();
        let Ok(received) = self.peer.receive(moment, from, datagram, &mut content) else {
            return;
        };
        match received {
            Received::Request(ticket, request) => self.serve(ticket, &request),
            Received::Answer(answer) => self.hear("", &answer),
            Received::Follow(follow, answer) => {
                self.follows.push(follow);
                self.hear(&format!("follow {} ", follow.number()), &answer);
            }
            Received::News(follow, state) => say(&format!("news {} ", follow.number()), &state),
            Received::End(follow, state) => say(&format!("end {} ", follow.number()), &state),
            Received::Restarted => {
                println!("restarted");
                self.wish = None;
            }
            Received::Nothing => {}
        }
    }

    /// What changes by itself.
    fn let_time_pass(&mut self) {
        let now = Instant::now();
        if now >= self.offers.changes_at {
            self.offers.changes_at = now + CHANGES_EVERY;
            self.offers.temperature += 1;
            self.tell();
        }
        if let Some((_, ticket)) = self.offers.slow.take_if(|(at, _)| now >= *at) {
            self.answer(ticket, &write(Code::CONTENT, &Values::new(), b"at last"));
        }
    }

    fn run(mut self, lines: Receiver<String>) -> Result<(), Failure> {
        let mut buffer = [0; Datagram::MAX_SIZE + 1];
        loop {
            self.let_time_pass();
            let due = self.do_what_is_due()?;
            // Lines come in from another thread, so it does not wait for long.
            let left = due.map_or(10, |due| due.saturating_sub(self.moment().now));
            let wait = Duration::from_millis(left.clamp(1, 10));
            self.udp.set_read_timeout(Some(wait))?;
            // One error says that there is nothing, and another one that an earlier
            // datagram has found nobody.
            while let Ok((size, from)) = self.udp.recv_from(&mut buffer) {
                self.receive(from, &buffer[..size]);
                self.do_what_is_due()?;
            }
            // One request at a time: the next line waits until this one is done.
            while self.wish.is_none() {
                match lines.try_recv() {
                    Ok(line) => self.obey(&line),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Ok(()),
                }
            }
        }
    }
}

fn say(prefix: &str, message: &Message<'_>) {
    let payload = String::from_utf8_lossy(message.payload());
    println!("{prefix}{} {payload}", message.code());
}

fn main() -> Result<(), Failure> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let (context, rest) = words.split_at_checked(4).unwrap_or_default();
    let ([secret, salt, sender, recipient], [number_file, tokens, port, other @ ..]) =
        (context, rest)
    else {
        Err("coap_node SECRET SALT SENDER_ID RECIPIENT_ID NUMBER_FILE known|any PORT [OTHER_PORT]")?
    };
    let tokens = match tokens.as_str() {
        "known" => Tokens::Known,
        "any" => Tokens::Any,
        _ => Err("the tokens of the other node are known, or they can be any")?,
    };
    let number_file = PathBuf::from(number_file);
    let context = Context::start(
        &Parameters {
            aead: Aead::AesCcm16_64_128,
            hash: Hash::Sha256,
            master_secret: &unhex(secret),
            master_salt: &unhex(salt),
            id_context: None,
            sender_id: &unhex(sender),
            recipient_id: &unhex(recipient),
        },
        load(&number_file)?,
    )?;
    let here = |port: u16| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let other = other.first().map(|port| port.parse().map(here));
    let udp = UdpSocket::bind(here(port.parse()?))?;
    println!("ready {}", udp.local_addr()?.port());

    let (sender, lines) = channel();
    std::thread::spawn(move || {
        let lines = std::io::stdin().lock().lines();
        lines
            .map_while(Result::ok)
            .try_for_each(|line| sender.send(line))
    });
    let node = Node {
        peer: Peer::new(context, other.transpose()?, random() as u16, PLACES, tokens),
        udp,
        began: Instant::now(),
        number_file,
        offers: Offers {
            temperature: 2100,
            changes_at: Instant::now(),
            count: 0,
            text: Vec::new(),
            version: 0,
            incoming: Vec::new(),
            body: Body::new(MAX_TEXT),
            slow: None,
        },
        wish: None,
        follows: Vec::new(),
    };
    node.run(lines)
}
