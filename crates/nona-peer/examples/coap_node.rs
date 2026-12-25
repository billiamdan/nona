// SPDX-License-Identifier: MIT OR Apache-2.0

//! A node that talks over UDP: to programs by other people, which
//! `firmware/core/tests/coap_outside.py` starts, and to another node of Nona, in the test
//! `nodes.rs` beside this folder. The C side has the same one,
//! `firmware/core/tests/coap_node.c`, whose first comment says how it is used and
//! what it offers.

use std::error::Error;
use std::fs::File;
use std::io::{BufRead as _, ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use nona_coap::{BadBlock, Block, BlockSize, Body, Code, Datagram, Message, Part, Writer, option};
use nona_handshake::{Addresses, Head, Key, Pair, Session, asks_for_handshake, head, node};
use nona_oscore::{Aead, Context, Hash, Parameters};
use nona_peer::{Due, Follow, Moment, Peer, Received, Ticket, Tokens};
use nona_testkit::{hex, unhex};

const MAX_TEXT: usize = 6000;
/// That the node wants when it sends the text.
const BLOCK_SIZE: usize = 512;
const PLACES: usize = 2;
const TEMPERATURE: u32 = 1;
const CHANGES_EVERY: Duration = Duration::from_millis(100);
const SLOW: Duration = Duration::from_millis(1500);
const URI_QUERY: u16 = 15;
/// Who the two nodes are after a handshake, as `credential` in `spec/02-session.cddl` has it:
/// `node` and `head`, whose first shared key has the name 0731.
const CREDENTIALS: [&[u8]; 2] = [
    b"\xa2\x02\x64node\x08\xa1\x01\xa2\x01\x04\x02\x42\x07\x31",
    b"\xa2\x02\x64head\x08\xa1\x01\xa2\x01\x04\x02\x42\x07\x31",
];
/// The number of the only node that the Head knows.
const NODE: u32 = 1;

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

/// What a line wants from the other node.
struct Wish {
    method: Code,
    path: String,
    payload: Vec<u8>,
    kind: Kind,
    /// That the other application has asked for.
    echo: Option<Vec<u8>>,
    /// It has to go out, or its next part.
    waits: bool,
}

enum Kind {
    Ask,
    Follow,
    /// The part that comes next, and what is there already.
    Load(Block, Body, Vec<u8>),
    Save(BlockSize, Option<Block>),
}

/// Where the key of the conversation comes from.
enum Source {
    /// Somebody has set it by hand.
    Hand,
    /// From a handshake that this node begins. The folder holds what has to survive a loss of
    /// power.
    Node(Box<nona_handshake::Node<SocketAddr>>, PathBuf),
    /// From one that it answers.
    Head(Box<Head<SocketAddr>>, PathBuf),
}

struct Node {
    /// `None` before the first handshake.
    peer: Option<Peer<SocketAddr>>,
    source: Source,
    /// Where the other node is, if that was said at the start.
    other: Option<SocketAddr>,
    udp: UdpSocket,
    began: Instant,
    /// A Head has none, because its sessions end with it.
    number_file: Option<PathBuf>,
    offers: Offers,
    wish: Option<Wish>,
    /// What only the handshake wants to ask. It is the next request, also between two parts of
    /// something large.
    check: Option<(Code, &'static str)>,
    /// The last request was one of those.
    is_checking: bool,
    /// Where the other node may be, as the storage has it, and when that was written.
    known: Addresses<SocketAddr>,
    known_at: Instant,
    follows: Vec<Follow>,
}

/// Returns only when the text is on the disk. After a loss of power there is either this or what
/// was there before.
fn store(path: &Path, text: &str) -> std::io::Result<()> {
    let new_path = path.with_added_extension("new");
    let mut file = File::create(&new_path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&new_path, path)?;
    // A name alone has a folder, too, but an empty one.
    let folder = path.parent().filter(|folder| *folder != Path::new(""));
    File::open(folder.unwrap_or(Path::new(".")))?.sync_all()
}

/// The number in a file, or 0 if there is no such file. If the line has no end, this may be only
/// the beginning of a higher number.
fn load(path: &Path) -> Result<u64, Failure> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text.strip_suffix('\n').ok_or("a number is cut")?.parse()?),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

/// What a node keeps in its folder: the shared keys, the older one first, and the two addresses
/// that it has learned. The stated one is not there, because the caller of this program states it.
/// If the node is the one that begins, it also has its session. These are a secret, a salt, two
/// IDs, and which one it is.
#[derive(Default)]
struct State {
    keys: Vec<Key>,
    session: Option<([Vec<u8>; 4], u64)>,
    known: Addresses<SocketAddr>,
}

impl State {
    fn load(folder: &Path) -> Result<Self, Failure> {
        let mut state = State::default();
        let text = std::fs::read_to_string(folder.join("state"))?;
        let lines = text.strip_suffix('\n').ok_or("the state is cut")?;
        for line in lines.split('\n') {
            match line.split(' ').collect::<Vec<_>>()[..] {
                ["key", name, secret] => {
                    let key = Key::new(&unhex(name), &unhex(secret));
                    state.keys.push(key.ok_or("not a key")?);
                }
                ["session", secret, salt, sender, recipient, count] => {
                    let parts = [secret, salt, sender, recipient].map(unhex);
                    state.session = Some((parts, count.parse()?));
                }
                ["seen", seen, other] => {
                    let some = |port| Ok::<_, Failure>((port != "0").then_some(local(port)?));
                    (state.known.seen, state.known.other) = (some(seen)?, some(other)?);
                }
                _ => Err("the state cannot be read")?,
            }
        }
        Ok(state)
    }

    /// Everything goes into one file, so that it changes at once.
    fn store(&self, folder: &Path) -> Result<(), Failure> {
        let mut text = String::new();
        for key in &self.keys {
            text += &format!("key {} {}\n", hex(key.name()), hex(key.secret()));
        }
        if let Some((parts, count)) = &self.session {
            let parts = parts.each_ref().map(|part| hex(part));
            text += &format!("session {} {count}\n", parts.join(" "));
        }
        if let Some(seen) = self.known.seen {
            let other = self.known.other.map_or(0, |other| other.port());
            text += &format!("seen {} {other}\n", seen.port());
        }
        Ok(store(&folder.join("state"), &text)?)
    }
}

/// The number of every session has a file of its own, so that none is taken for that of another.
/// The count is stored with the session and goes up with each one, so no two ever have the same.
/// That of [`nona_peer::Key`] would not do: it begins again with every start.
fn number_file(folder: &Path, count: u64) -> PathBuf {
    folder.join(format!("number-{count}"))
}

/// A conversation that begins learns what the storage holds. The last address comes last.
fn learn(peer: &mut Peer<SocketAddr>, known: Addresses<SocketAddr>) {
    let learned = [known.other, known.seen].into_iter().flatten();
    learned.for_each(|address| peer.came_from(address));
}

/// A port of this machine.
fn local(port: &str) -> Result<SocketAddr, Failure> {
    Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port.parse()?)))
}

/// Random bytes that nobody can predict. The private key of a handshake is made of them, so they
/// are written where they are wanted: a result would leave copies behind.
fn fill_with_secret_bytes(bytes: &mut [u8]) -> std::io::Result<()> {
    File::open("/dev/urandom")?.read_exact(bytes)
}

/// The standard library has no random numbers of its own, but its hash maps do.
fn random() -> u32 {
    use std::hash::{BuildHasher as _, RandomState};
    RandomState::new().hash_one(0) as u32
}

impl Node {
    fn moment(&self) -> Moment {
        Self::moment_of(self.began)
    }

    fn moment_of(began: Instant) -> Moment {
        let since = began.elapsed() + Duration::from_nanos(999_999);
        Moment {
            now: since.as_millis() as u64,
            random: random(),
        }
    }

    /// For what happens only in a session.
    fn peer(&mut self) -> &mut Peer<SocketAddr> {
        self.peer.as_mut().expect("there is a session")
    }

    fn answer(&mut self, ticket: Ticket, answer: &[u8]) {
        let answer = Message::read(answer).expect("a message");
        // If a newer request has come in, nobody wants the answer any more.
        _ = self.peer().answer(ticket, 0, &answer);
    }

    fn serve(&mut self, ticket: Ticket, request: &Message<'_>) {
        if let Source::Node(handshake, _) = &mut self.source
            && asks_for_handshake(request)
        {
            handshake.asked();
            return self.answer(ticket, &write(Code::CHANGED, &Values::new(), b""));
        }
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
                    && self.peer().answer(ticket, TEMPERATURE, &first).is_ok()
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

    /// Sends the next request as soon as none is open: first what the handshake wants to know, and
    /// then what a line wants, or its next part. During a handshake the lines have to wait, because
    /// the Head may end the session before the answer comes.
    fn ask_next(&mut self) {
        let is_asking = self.peer.as_ref().map(|peer| peer.health().is_asking);
        if is_asking != Some(false) {
            return; // or there is no session
        }
        if let Some((method, path)) = self.check.take() {
            self.is_checking = true;
            let path = path.split_terminator('/');
            let path = path.map(|segment| (option::URI_PATH, segment.into()));
            self.send_request(method, &path.collect(), b"");
        } else if self.can_ask() && self.wish.as_ref().is_some_and(|wish| wish.waits) {
            self.is_checking = false;
            self.ask();
        }
    }

    /// Whether it has gone out.
    fn send_request(&mut self, method: Code, options: &Values, payload: &[u8]) -> bool {
        let request = write(method, options, payload);
        let request = Message::read(&request).expect("a message");
        let result = self.peer().ask(&request);
        if let Err(refusal) = &result {
            println!("{refusal}");
        }
        result.is_ok()
    }

    /// Asks for what a line wants, or for the next part of it.
    fn ask(&mut self) {
        let Some(wish) = &mut self.wish else { return };
        wish.waits = false;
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
        let (method, payload) = (wish.method, payload.to_vec());
        if !self.send_request(method, &options, &payload) {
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

    /// The answer to the last request.
    fn hear(&mut self, prefix: &str, message: &Message<'_>) {
        if self.is_checking {
            return; // it is there, and that was the question
        }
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
            wish.waits = true;
            return;
        }
        if let Some(wish) = &mut self.wish {
            wish.echo = None;
        }
        let goes_on = self.goes_on(message);
        match (goes_on, &mut self.wish) {
            (Ok(true), Some(wish)) => {
                wish.waits = true;
                return;
            }
            (Ok(_), _) => {}
            (Err(refusal), _) => {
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
            waits: true,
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
            "forget" if !path.is_empty() => {
                for follow in &self.follows {
                    if follow.number().to_string() == path {
                        self.peer
                            .as_mut()
                            .expect("there is a session")
                            .forget(*follow);
                    }
                }
                return;
            }
            _ => None,
        }
        .filter(|wish| (1..64).contains(&wish.path.len()) && wish.payload.len() <= MAX_TEXT);
        if self.wish.is_none() {
            println!("what is {line:?}?");
        }
    }

    /// Whether there is a session in which the node may ask something now.
    fn can_ask(&self) -> bool {
        match &self.source {
            Source::Node(handshake, _) if !handshake.may_ask() => false,
            _ => self.peer.is_some(),
        }
    }

    /// The handshake has ended well. The conversation goes on with its key.
    fn use_session(&mut self, session: &Session<SocketAddr>) -> Result<(), Failure> {
        let context = Context::start(&session.parameters(), 0)?;
        self.check = None;
        match &mut self.peer {
            Some(peer) => peer.replace_key(context),
            None => {
                let first_id = random() as u16;
                let peer = Peer::new(context, self.other, first_id, PLACES, Tokens::Known);
                learn(self.peer.insert(peer), self.known);
            }
        }
        self.peer().came_from(session.address());
        println!("session");
        Ok(())
    }

    /// Does everything that is due, and returns the time until which there is nothing
    /// more.
    fn do_what_is_due(&mut self) -> Result<Option<u64>, Failure> {
        // The conversation comes first, because a new one has a number to store before it can
        // ask what the handshake wants to know. And it comes last, to send that.
        self.go_on()?;
        let one = self.keep_a_session()?;
        self.ask_next();
        let other = self.go_on()?;
        self.keep_address()?;
        Ok(one.into_iter().chain(other).min())
    }

    /// Stores where the other node is now, if that is somewhere else. Whoever passes on messages
    /// can change it with each of them, so this happens once in a minute at most.
    fn keep_address(&mut self) -> Result<(), Failure> {
        let known = self.known_now();
        if let Source::Node(_, folder) | Source::Head(_, folder) = &self.source
            && known != self.known
            && self.known_at.elapsed() >= Duration::from_secs(60)
        {
            let mut state = State::load(folder)?;
            state.known = known;
            state.store(folder)?;
            (self.known, self.known_at) = (known, Instant::now());
        }
        Ok(())
    }

    /// Where the other node may be: what the conversation has learned, if there is one.
    fn known_now(&self) -> Addresses<SocketAddr> {
        let health = self.peer.as_ref().map(Peer::health);
        match health.filter(|health| health.seen.is_some()) {
            Some(health) => Addresses {
                seen: health.seen,
                other: health.other,
                ..self.known
            },
            None => self.known,
        }
    }

    /// What is due for the handshake.
    fn keep_a_session(&mut self) -> Result<Option<u64>, Failure> {
        loop {
            let moment = self.moment();
            let health = self.peer.as_ref().map(Peer::health);
            match &mut self.source {
                Source::Hand => return Ok(None),
                Source::Node(handshake, folder) => match handshake.poll(moment, health.as_ref()) {
                    node::Due::Send(to, datagram) => _ = self.udp.send_to(datagram, to),
                    node::Due::Begin => {
                        let mut keys = State::load(folder)?.keys;
                        let key = keys.pop().ok_or("there is no shared key")?;
                        let present = health.map(|health| health.recipient_id);
                        let mut own_id = [0];
                        fill_with_secret_bytes(&mut own_id)?;
                        while Some(&own_id[..]) == present {
                            fill_with_secret_bytes(&mut own_id)?;
                        }
                        let mut random = [0; node::RANDOM_SIZE];
                        fill_with_secret_bytes(&mut random)?;
                        handshake.begin(key, &own_id, &mut random)?;
                    }
                    // A write that fails ends this program, so there is nothing to store again.
                    node::Due::Store => {}
                    // Any request will do, so if a line has one, that is it.
                    node::Due::Ask => {
                        let has_one = self.wish.as_ref().is_some_and(|wish| wish.waits);
                        self.check = (!has_one).then_some((Code::GET, ""));
                    }
                    node::Due::Wait(time) => return Ok(Some(time)),
                    node::Due::Idle => return Ok(None),
                },
                Source::Head(handshakes, folder) => {
                    if let Some(health) = &health {
                        handshakes.look_at(moment.now, NODE, health);
                    }
                    match handshakes.poll(moment.now) {
                        head::Due::Send(to, datagram) => _ = self.udp.send_to(datagram, to),
                        head::Due::Store(wanted) => {
                            let state = State {
                                keys: vec![wanted.newer.clone()],
                                session: None,
                                known: self.known,
                            };
                            state.store(folder)?;
                            let ticket = wanted.ticket;
                            _ = handshakes.stored(moment.now, NODE, ticket, true);
                        }
                        head::Due::Renew(_) => {
                            self.check = Some((Code::POST, ".well-known/edhoc"));
                        }
                        head::Due::Wait(time) => return Ok(Some(time)),
                        head::Due::Idle => return Ok(None),
                    }
                }
            }
        }
    }

    /// What is due for the conversation.
    fn go_on(&mut self) -> Result<Option<u64>, Failure> {
        loop {
            let moment = self.moment();
            let Some(peer) = &mut self.peer else {
                return Ok(None);
            };
            match peer.poll(moment) {
                // If nobody is there, the system may say so. That proves nothing.
                Due::Send(to, datagram) => _ = self.udp.send_to(datagram, to),
                Due::Store(key, number) => {
                    if let Some(file) = &self.number_file {
                        store(file, &format!("{number}\n"))?;
                    }
                    peer.stored(key, number);
                }
                Due::NoAnswer if self.is_checking => {}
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
        if let Some(peer) = &mut self.peer {
            _ = peer.tell(TEMPERATURE, &state);
        }
    }

    /// Something that belongs to no session.
    fn shake_hands(&mut self, from: SocketAddr, datagram: &[u8]) -> Result<(), Failure> {
        let (moment, known) = (self.moment(), self.known_now());
        match &mut self.source {
            Source::Hand => {}
            Source::Node(handshake, folder) => {
                if let Ok(node::Received::Finished(key, session)) =
                    handshake.receive(moment.now, from, datagram)
                {
                    let last = State::load(folder)?.session.map_or(0, |(_, count)| count);
                    let parameters = session.parameters();
                    let parts = [
                        parameters.master_secret,
                        parameters.master_salt,
                        parameters.sender_id,
                        parameters.recipient_id,
                    ];
                    // The address before that becomes the other one (section 2.2).
                    let there = session.address();
                    self.known = Addresses {
                        seen: Some(there),
                        other: known.seen.filter(|&seen| seen != there).or(known.other),
                        ..known
                    };
                    let state = State {
                        keys: vec![key],
                        session: Some((parts.map(Vec::from), last + 1)),
                        known: self.known,
                    };
                    state.store(folder)?;
                    self.number_file = Some(number_file(folder, last + 1));
                    handshake.stored(moment.now, true);
                    self.use_session(&session)?;
                }
            }
            Source::Head(handshakes, folder) => {
                let mut random = [0; head::RANDOM_SIZE];
                fill_with_secret_bytes(&mut random)?;
                if let Ok(head::Received::Store(wanted)) =
                    handshakes.receive(moment.now, from, datagram, &mut random)
                {
                    let keys = wanted.older.into_iter().chain([wanted.newer]);
                    let state = State {
                        keys: keys.cloned().collect(),
                        session: None,
                        known: self.known,
                    };
                    state.store(folder)?;
                    let ticket = wanted.ticket;
                    if let Some(session) = handshakes.stored(moment.now, NODE, ticket, true) {
                        self.use_session(&session)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn receive(&mut self, from: SocketAddr, datagram: &[u8]) -> Result<(), Failure> {
        let by_hand = matches!(self.source, Source::Hand);
        let peer = self.peer.as_mut();
        let Some(peer) = peer.filter(|peer| by_hand || peer.is_for(from, datagram)) else {
            return self.shake_hands(from, datagram);
        };
        let mut content = [0; Datagram::MAX_SIZE];
        let moment = Self::moment_of(self.began);
        let Ok(received) = peer.receive(moment, from, datagram, &mut content) else {
            return Ok(());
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
            Received::Restarted if self.is_checking => {}
            Received::Restarted => {
                println!("restarted");
                self.wish = None;
            }
            Received::Nothing => {}
        }
        Ok(())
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
        let mut next_line = None;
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
                self.receive(from, &buffer[..size])?;
                self.do_what_is_due()?;
            }
            // One request at a time: the next line waits until this one is done.
            while self.wish.is_none() {
                match next_line.take().map_or_else(|| lines.try_recv(), Ok) {
                    Ok(line) if self.can_ask() => self.obey(&line),
                    Ok(line) => {
                        next_line = Some(line);
                        break;
                    }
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

const USAGE: &str = "coap_node (SECRET SALT SENDER_ID RECIPIENT_ID NUMBER_FILE known|any | \
                     node|head FOLDER) PORT [OTHER_PORT]";

/// How the node begins: its session, where that comes from, the file for its numbers, and where the
/// other node may be.
type Beginning = (
    Option<Peer<SocketAddr>>,
    Source,
    Option<PathBuf>,
    Addresses<SocketAddr>,
);

fn begin(words: &[&str], other: Option<SocketAddr>) -> Result<Beginning, Failure> {
    let begin = |parameters: &Parameters<'_>, file: &Path, tokens| {
        let context = Context::start(parameters, load(file)?)?;
        Ok::<_, Failure>(Peer::new(context, other, random() as u16, PLACES, tokens))
    };
    let pair = Pair::new(CREDENTIALS[0], CREDENTIALS[1])?;
    match words {
        [role, folder] if ["node", "head"].contains(role) => {
            let folder = PathBuf::from(folder);
            let mut state = State::load(&folder)?;
            let known = Addresses {
                given: other,
                ..state.known
            };
            let newer = state.keys.pop().ok_or("there is no shared key")?;
            if *role == "node" {
                // The program ends as soon as a write has failed. When it is started again, the key
                // that it reads may be in the memory of the system only, and a node must not begin
                // with such a one. So it writes it once more.
                let file = folder.join("state");
                store(&file, &std::fs::read_to_string(&file)?)?;
                let handshake = nona_handshake::Node::new(pair, known, node::Settings::default());
                let go_on = |([secret, salt, sender, recipient], count): ([Vec<u8>; 4], u64)| {
                    let ids = [&recipient[..], &sender];
                    let session = Session::restore([&secret, &salt], ids, known.seen);
                    let session = session.ok_or("this is no session")?;
                    let file = number_file(&folder, count);
                    let mut peer = begin(&session.parameters(), &file, Tokens::Known)?;
                    learn(&mut peer, known);
                    Ok::<_, Failure>((peer, file))
                };
                // A node that cannot read its session, or its number, has none. Then it makes
                // another one (section 3.9).
                let session = state.session.map(go_on).transpose();
                let session = session.unwrap_or_else(|failure| {
                    println!("no-session {failure}");
                    None
                });
                let (peer, file) = session.unzip();
                return Ok((peer, Source::Node(Box::new(handshake), folder), file, known));
            }
            let mut handshakes = Head::new(2);
            handshakes.add(NODE, pair, state.keys.pop(), newer, known)?;
            Ok((
                None,
                Source::Head(Box::new(handshakes), folder),
                None,
                known,
            ))
        }
        [
            secret,
            salt,
            sender,
            recipient,
            file,
            tokens @ ("known" | "any"),
        ] if !file.is_empty() => {
            let parts = [secret, salt, sender, recipient].map(|part| unhex(part));
            let [secret, salt, sender, recipient] = &parts;
            let parameters = Parameters {
                aead: Aead::AesCcm16_64_128,
                hash: Hash::Sha256,
                master_secret: secret,
                master_salt: salt,
                id_context: None,
                sender_id: sender,
                recipient_id: recipient,
            };
            let tokens = match *tokens {
                "known" => Tokens::Known,
                _ => Tokens::Any,
            };
            let file = PathBuf::from(file);
            Ok((
                Some(begin(&parameters, &file, tokens)?),
                Source::Hand,
                Some(file),
                Addresses::default(),
            ))
        }
        _ => Err(USAGE)?,
    }
}

fn main() -> Result<(), Failure> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let is_by_hand = !matches!(words.first(), Some(&("node" | "head")));
    let (how, ports) = words
        .split_at_checked(if is_by_hand { 6 } else { 2 })
        .unwrap_or_default();
    let ports = ports.iter().map(|port| local(port));
    let ports = ports.collect::<Result<Vec<_>, _>>()?;
    let (here, other) = match ports[..] {
        [here] => (here, None),
        [here, other] => (here, Some(other)),
        _ => Err(USAGE)?,
    };
    // This comes first: if the same node is running already, nobody else may touch its files.
    let udp = UdpSocket::bind(here)?;
    let (peer, source, number_file, known) = begin(how, other)?;
    println!("ready {}", udp.local_addr()?.port());

    let (sender, lines) = channel();
    std::thread::spawn(move || {
        let lines = std::io::stdin().lock().lines();
        lines
            .map_while(Result::ok)
            .try_for_each(|line| sender.send(line))
    });
    let node = Node {
        peer,
        source,
        other,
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
        check: None,
        is_checking: false,
        known,
        known_at: Instant::now(),
        follows: Vec::new(),
    };
    node.run(lines)
}
