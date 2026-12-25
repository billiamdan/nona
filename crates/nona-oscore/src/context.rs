// SPDX-License-Identifier: MIT OR Apache-2.0

//! The security context, and what a node does with it.

#[cfg(kani)]
mod proofs;

use core::fmt;

use nona_cbor::Writer as CborWriter;
use nona_coap::{Code, Message, Options, Writer, option};
use nona_crypto::{Aead, Derivation, Hash, OpeningKey, SealingKey, Zeroizing};

use crate::Refusal;
use crate::bytes::{Few, Shortest};
use crate::header::{Header, MAX_NUMBER_SIZE};
use crate::state::{State, is_of_application};

/// Room for the nonce of any algorithm.
type Nonce = [u8; Aead::MAX_NONCE_SIZE];

/// The bytes of a nonce that are not for the ID: its length and the number.
const NOT_FOR_ID: usize = 1 + MAX_NUMBER_SIZE;
/// The longest ID that fits into the nonce of any algorithm.
const MAX_ID_SIZE: usize = Aead::MAX_NONCE_SIZE - NOT_FOR_ID;
const MAX_ID_CONTEXT_SIZE: usize = 32;

/// Room for the structures of `spec/02-session.cddl`, and to spare. They grow
/// with the IDs, which are bounded above.
const STRUCTURE_SIZE: usize = 64;
/// Room for the value of the OSCORE option: flags, number, the size of the ID
/// Context, the ID Context, the ID.
const HEADER_SIZE: usize = 1 + MAX_NUMBER_SIZE + 1 + MAX_ID_CONTEXT_SIZE + MAX_ID_SIZE;

/// What a context is made of.
#[derive(Clone, Copy)]
pub struct Parameters<'a> {
    /// The algorithm that protects the messages.
    pub aead: Aead,
    /// The hash function of the key derivation.
    pub hash: Hash,
    /// The secret that the two nodes share. At least as long as a key.
    pub master_secret: &'a [u8],
    /// May be empty.
    pub master_salt: &'a [u8],
    /// Nona has none. If there is one, it has at most 32 bytes.
    pub id_context: Option<&'a [u8]>,
    /// The ID under which this node sends.
    pub sender_id: &'a [u8],
    /// The ID of the other node, which must be a different one.
    pub recipient_id: &'a [u8],
}

/// Without the secret and the salt.
impl fmt::Debug for Parameters<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parameters")
            .field("aead", &self.aead)
            .field("hash", &self.hash)
            .field("id_context", &self.id_context)
            .field("sender_id", &self.sender_id)
            .field("recipient_id", &self.recipient_id)
            .finish_non_exhaustive()
    }
}

/// The security context that this node shares with one other node.
///
/// Under it both nodes can send requests, and both can answer them. It must
/// exist only once: two of them made from the same parameters would use the
/// same numbers twice. So it cannot be cloned.
pub struct Context {
    aead: Aead,
    sealing: SealingKey,
    opening: OpeningKey,
    common_iv: Zeroizing<Nonce>,
    sender_id: Few<MAX_ID_SIZE>,
    recipient_id: Few<MAX_ID_SIZE>,
    id_context: Option<Few<MAX_ID_CONTEXT_SIZE>>,
    state: State,
}

/// Without the keys and the Common IV.
impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("aead", &self.aead)
            .field("sender_id", &self.sender_id)
            .field("recipient_id", &self.recipient_id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// Starts, or starts again after a restart of the node.
    ///
    /// `stored` is the number that was stored last for this context, and 0 if
    /// the context is new. **If the stored number cannot be read, or if it comes
    /// from a backup or a snapshot, the context must not be used again.**
    /// Starting with 0 or any lower number would use numbers twice, which breaks
    /// the protection.
    pub fn start(parameters: &Parameters<'_>, stored: u64) -> Result<Self, Refusal> {
        let Parameters {
            aead,
            hash,
            master_secret,
            master_salt,
            id_context,
            sender_id,
            recipient_id,
        } = *parameters;
        let longest = aead.nonce_size().saturating_sub(NOT_FOR_ID);
        if master_secret.len() < aead.key_size()
            || sender_id == recipient_id
            || sender_id.len() > longest
            || recipient_id.len() > longest
            || id_context.is_some_and(|id_context| id_context.len() > MAX_ID_CONTEXT_SIZE)
        {
            return Err(Refusal::BadParameter);
        }
        let state = State::new(stored, aead.limits())?;

        let secret = Derivation::new(hash, master_salt, master_secret);
        let key = aead.key_size();
        let [mut sender, mut recipient, mut iv] = [[0; STRUCTURE_SIZE]; 3];
        let sender = info(aead, id_context, sender_id, "Key", key, &mut sender)?;
        let recipient = info(aead, id_context, recipient_id, "Key", key, &mut recipient)?;
        let iv = info(aead, id_context, b"", "IV", aead.nonce_size(), &mut iv)?;
        let mut common_iv = Zeroizing::new([0; Aead::MAX_NONCE_SIZE]);
        let nonce_part = common_iv
            .get_mut(..aead.nonce_size())
            .ok_or(Refusal::Failed)?;
        secret.bytes(iv, nonce_part).map_err(|_| Refusal::Failed)?;

        Ok(Context {
            aead,
            sealing: secret
                .sealing_key(aead, sender)
                .map_err(|_| Refusal::Failed)?,
            opening: secret
                .opening_key(aead, recipient)
                .map_err(|_| Refusal::Failed)?,
            common_iv,
            sender_id: Few::join(&[sender_id]).ok_or(Refusal::BadParameter)?,
            recipient_id: Few::join(&[recipient_id]).ok_or(Refusal::BadParameter)?,
            id_context: match id_context {
                Some(id_context) => Some(Few::join(&[id_context]).ok_or(Refusal::BadParameter)?),
                None => None,
            },
            state,
        })
    }

    /// Says which number to store so that `count` more messages can be
    /// protected, at least one.
    ///
    /// The caller stores it in memory that survives a loss of power, and calls
    /// [`stored`](Context::stored) when that is done. This has to happen once
    /// after every start, before anything else, and again whenever the numbers
    /// are used up and the answer to a call is [`Refusal::StoreFirst`]. Every
    /// message uses a number, answers and notifications included.
    ///
    /// **A lower number must never be written over a higher one.** The results
    /// of this call never go down, so it is enough to write them in the order in
    /// which they came.
    ///
    /// A larger `count` means fewer writes, and more numbers that are skipped
    /// at a restart. A key has about a million.
    pub fn reserve(&mut self, count: u32) -> Result<u64, Refusal> {
        self.state.reserve(count)
    }

    /// Learns that this number is stored **now**, not that it soon will be.
    pub fn stored(&mut self, number: u64) {
        self.state.stored(number);
    }

    /// How many messages can still be protected before another number has to be
    /// stored.
    pub fn left(&self) -> u64 {
        self.state.left()
    }

    /// Whether so many messages can be protected now. [`Refusal::WornOut`] means that the
    /// key has too few numbers left, and [`Refusal::StoreFirst`] that a higher one has to be
    /// stored before.
    pub fn has_numbers(&self, count: u64) -> Result<(), Refusal> {
        self.state.has(count)
    }

    /// Whether half of what the key can bear is used up: half of its numbers, or half of the
    /// messages that may turn out not to be authentic. It is time for another key then,
    /// while this one still works.
    pub fn is_half_worn(&self) -> bool {
        self.state.is_half_worn()
    }

    /// Whether all of it is used up. Then there can be no request any more, and no answer.
    pub fn is_worn_out(&self) -> bool {
        self.state.is_worn_out()
    }

    /// The ID under which this node sends.
    pub fn sender_id(&self) -> &[u8] {
        self.sender_id.as_slice()
    }

    /// The ID of the other node.
    pub fn recipient_id(&self) -> &[u8] {
        self.recipient_id.as_slice()
    }

    /// The last Echo value of fewer than 8 bytes that came in an answer, or nothing.
    /// It is the only one of that size that a request may contain. After a challenge
    /// every request has to.
    pub fn echo(&self) -> &[u8] {
        self.state.echo()
    }

    /// Protects a request. The result is written into `out`.
    ///
    /// `outer` are options that travel unprotected, for proxies: Uri-Host,
    /// Uri-Port and Proxy-Scheme. Nona uses none.
    ///
    /// There is room for one Echo option of at most 40 bytes. If it has fewer
    /// than 8, it may only bring back the last such value that came in an answer
    /// under this context. Anything else is [`Refusal::BadContent`].
    ///
    /// The [`Exchange`] belongs to the answer and has to be kept until it
    /// arrives, or as long as notifications are wanted.
    pub fn protect_request<'o>(
        &mut self,
        request: &Message<'_>,
        outer: Options<'_>,
        out: &'o mut [u8],
    ) -> Result<(Message<'o>, Exchange), Refusal> {
        let follow = single(request, option::OBSERVE)?;
        let echo = single(request, option::ECHO)?;
        let permitted = request.code().is_request()
            && may_be_encrypted(request)
            && matches!(follow, None | Some([] | [1]))
            && echo.is_none_or(|value| self.state.may_echo(value))
            && { outer }.all(|option| may_be_outside(option.number));
        if !permitted {
            return Err(Refusal::BadContent);
        }
        self.check_size(request.encoded().len().saturating_add(self.aead.tag_size()))?;
        let number = self.state.next_of_two()?;
        let kid = self.sender_id;
        let id_context = self.id_context;
        let message = self.seal(
            Envelope {
                code: if follow.is_some() {
                    Code::FETCH
                } else {
                    Code::POST
                },
                observe: follow,
                header: Header {
                    number: Some(number),
                    id_context: id_context.as_ref().map(Few::as_slice),
                    kid: Some(kid.as_slice()),
                },
                outer,
            },
            number,
            Asked { by: kid, number },
            request,
            out,
        )?;
        let exchange = Exchange {
            number,
            follows: follow == Some(&[]),
            latest: Latest::None,
        };
        Ok((message, exchange))
    }

    /// Whether a request states the other node of this context as its sender. This is how
    /// a node with several contexts finds the right one. It proves nothing.
    pub fn is_stated_in(&self, request: &Message<'_>) -> bool {
        self.unwrap_request(request).is_ok()
    }

    /// Checks a request from the other node, and writes its content into `out`.
    ///
    /// Only the code, the options and the payload of the result are authentic.
    /// Nothing that the received message has outside its protection is.
    ///
    /// A refused request changes nothing, with two exceptions: one that is not
    /// authentic is counted, and one with bad content has used up its number. So
    /// has one that is unproven.
    pub fn verify_request<'o>(
        &mut self,
        received: &Message<'_>,
        out: &'o mut [u8],
    ) -> Result<Received<'o>, Refusal> {
        let (number, sealed) = self.unwrap_request(received)?;
        self.check_size(sealed.len())?;
        self.state.may_accept(number)?;
        self.state.next_of_two()?;
        let asked = Asked {
            by: self.recipient_id,
            number,
        };
        let content = self.open(self.recipient_id, number, asked, sealed, out)?;
        self.state.accepted(number);

        let verdict = self.judge_request(number, content);
        if !matches!(verdict, Ok(Verdict::New { .. })) {
            content.fill(0);
        }
        match verdict? {
            Verdict::Unproven => Ok(Received::Unproven(Unproven { number })),
            Verdict::New { follows } => {
                let message = Message::read(content).map_err(|_| Refusal::BadContent)?;
                Ok(Received::Accepted(message, Origin { number, follows }))
            }
        }
    }

    /// Protects the answer to a request that was accepted, or a notification if
    /// the request asked to follow. The result is written into `out`.
    ///
    /// If an application puts an Echo option into it, the value has to have 8 to
    /// 40 bytes. Shorter ones are for [`challenge`](Context::challenge).
    pub fn protect_response<'o>(
        &mut self,
        origin: &Origin,
        response: &Message<'_>,
        out: &'o mut [u8],
    ) -> Result<Message<'o>, Refusal> {
        let notification = single(response, option::OBSERVE)?;
        let echo = single(response, option::ECHO)?;
        let permitted = response.code().is_response()
            && may_be_encrypted(response)
            && notification.is_none_or(|value| origin.follows && value.is_empty())
            && echo.is_none_or(is_of_application);
        if !permitted {
            return Err(Refusal::BadContent);
        }
        self.respond(origin.number, response, notification.is_some(), out)
    }

    /// Answers a request that is not certain to be new, with a challenge. A
    /// request that brings the value of the challenge back is certain.
    ///
    /// **Not more than one in ten seconds.** Every challenge uses up a number,
    /// and someone may be replaying thousands of old requests. A request that
    /// comes in between has to wait: keep what stands for it, and challenge it
    /// when the time is over. Of several, only the last one needs a challenge.
    pub fn challenge<'o>(
        &mut self,
        unproven: &Unproven,
        out: &'o mut [u8],
    ) -> Result<Message<'o>, Refusal> {
        let mut buffer = [0; 16];
        let mut writer = Writer::new(&mut buffer, Code::UNAUTHORIZED);
        writer.option(option::ECHO, self.state.challenge().as_slice());
        let response = writer.finish().map_err(|_| Refusal::Failed)?;
        self.respond(unproven.number, &response, false, out)
    }

    /// Checks an answer to a request that this node has sent, and writes its
    /// content into `out`.
    ///
    /// A refused message does not end the wait for the right one. If it is not
    /// authentic, it is counted.
    ///
    /// **If the answer is 4.01 with an Echo option of fewer than 8 bytes,** it is
    /// a challenge: the other node has been restarted and has not acted on the
    /// request since. Whether it did before, it cannot know. A request that does
    /// no harm when it is carried out twice can be sent again. Of any other, the
    /// outcome is unknown.
    ///
    /// From then on every request, whatever it asks for, has to contain that
    /// option, until one is answered with something else. Without it, it would
    /// be challenged as well.
    pub fn verify_response<'o>(
        &mut self,
        exchange: &mut Exchange,
        received: &Message<'_>,
        out: &'o mut [u8],
    ) -> Result<Message<'o>, Refusal> {
        let (header, sealed) = self.unwrap(received)?;
        self.is_for_this_context(&header)?;
        self.check_size(sealed.len())?;
        let this = header.number.map_or(Latest::Unnumbered, Latest::Number);
        if this <= exchange.latest {
            return Err(Refusal::NotNew);
        }
        self.state.may_open()?;
        let asked = Asked {
            by: self.sender_id,
            number: exchange.number,
        };
        // Without a number of its own it has the nonce of the request.
        let (id, number) = match header.number {
            Some(number) => (self.recipient_id, number),
            None => (self.sender_id, exchange.number),
        };
        let content = self.open(id, number, asked, sealed, out)?;

        let verdict = judge_response(content, exchange.follows);
        if verdict.is_err() {
            content.fill(0);
        }
        let is_notification = verdict?;
        exchange.latest = if is_notification { this } else { Latest::Done };
        if let Some(number) = header.number {
            self.state.answered(exchange.number, number);
        }
        let message = Message::read(content).map_err(|_| Refusal::BadContent)?;
        if let Some(value) = message.option(option::ECHO) {
            self.state.note_echo(value);
        }
        Ok(message)
    }

    /// `sealed` is the size of a ciphertext with its tag.
    fn check_size(&self, sealed: usize) -> Result<(), Refusal> {
        if sealed > self.aead.limits().size {
            return Err(Refusal::TooLong);
        }
        Ok(())
    }

    fn respond<'o>(
        &mut self,
        request: u64,
        response: &Message<'_>,
        is_notification: bool,
        out: &'o mut [u8],
    ) -> Result<Message<'o>, Refusal> {
        self.check_size(
            response
                .encoded()
                .len()
                .saturating_add(self.aead.tag_size()),
        )?;
        let number = self.state.next()?;
        // The three lowest bytes, by which others can order notifications.
        let observe = Shortest::integer(number & 0xff_ffff);
        self.seal(
            Envelope {
                code: if is_notification {
                    Code::CONTENT
                } else {
                    Code::CHANGED
                },
                observe: is_notification.then_some(observe.as_slice()),
                header: Header {
                    number: Some(number),
                    ..Header::default()
                },
                outer: Options::default(),
            },
            number,
            Asked {
                by: self.recipient_id,
                number: request,
            },
            response,
            out,
        )
    }

    /// Uses up `number`, which has to be the next one.
    fn seal<'o>(
        &mut self,
        envelope: Envelope<'_>,
        number: u64,
        asked: Asked,
        message: &Message<'_>,
        out: &'o mut [u8],
    ) -> Result<Message<'o>, Refusal> {
        let nonce = nonce(
            self.aead,
            &self.common_iv,
            self.sender_id.as_slice(),
            number,
        );
        let mut structure = [0; STRUCTURE_SIZE];
        let associated = associated_data(self.aead, asked, &mut structure)?;

        let mut writer = Writer::new(out, envelope.code);
        envelope.write_options(&mut writer)?;
        let plaintext = message.encoded();
        let size = plaintext.len().saturating_add(self.aead.tag_size());
        if let Some(sealed) = writer.payload_space(size) {
            self.state.use_next();
            self.sealing
                .seal(self.used_part(&nonce), associated, plaintext, sealed)
                .map_err(|_| Refusal::Failed)?;
        }
        Ok(writer.finish()?)
    }

    /// Takes a protected message apart into the value of its OSCORE option and
    /// its ciphertext.
    fn unwrap<'m>(&self, received: &Message<'m>) -> Result<(Header<'m>, &'m [u8]), Refusal> {
        let mut values = received
            .options()
            .filter(|option| option.number == option::OSCORE);
        let value = values.next().ok_or(Refusal::NotProtected)?.value;
        if values.next().is_some() || received.payload().len() <= self.aead.tag_size() {
            return Err(Refusal::Malformed);
        }
        Ok((Header::read(value)?, received.payload()))
    }

    /// Takes a request apart into its number and its ciphertext: the first three checks
    /// of `spec/02-session.md`, section 1.8.
    fn unwrap_request<'m>(&self, received: &Message<'m>) -> Result<(u64, &'m [u8]), Refusal> {
        let (header, sealed) = self.unwrap(received)?;
        let (Some(number), Some(_)) = (header.number, header.kid) else {
            return Err(Refusal::Malformed);
        };
        self.is_for_this_context(&header)?;
        Ok((number, sealed))
    }

    /// A message may leave out who sent it and in which ID Context, unless it is
    /// a request, which has to state its sender. What it states has to be right.
    fn is_for_this_context(&self, header: &Header<'_>) -> Result<(), Refusal> {
        let sender = header.kid.unwrap_or(self.recipient_id.as_slice());
        let id_context = self.id_context.as_ref().map(Few::as_slice);
        if sender == self.recipient_id.as_slice() && header.id_context.or(id_context) == id_context
        {
            Ok(())
        } else {
            Err(Refusal::UnknownContext)
        }
    }

    /// Decrypts into the beginning of `out` and returns that part.
    fn open<'o>(
        &mut self,
        id: Few<MAX_ID_SIZE>,
        number: u64,
        asked: Asked,
        sealed: &[u8],
        out: &'o mut [u8],
    ) -> Result<&'o mut [u8], Refusal> {
        let needed = sealed.len().saturating_sub(self.aead.tag_size());
        let content = out.get_mut(..needed).ok_or(Refusal::NoSpace { needed })?;
        let nonce = nonce(self.aead, &self.common_iv, id.as_slice(), number);
        let mut structure = [0; STRUCTURE_SIZE];
        let associated = associated_data(self.aead, asked, &mut structure)?;
        match self
            .opening
            .open(self.used_part(&nonce), associated, sealed, content)
        {
            Ok(()) => Ok(content),
            Err(nona_crypto::OpenError::NotAuthentic) => {
                self.state.failed();
                Err(Refusal::NotAuthentic)
            }
            Err(nona_crypto::OpenError::WrongSize) => Err(Refusal::Failed),
        }
    }

    /// The part of a nonce that the algorithm uses.
    fn used_part<'n>(&self, nonce: &'n Nonce) -> &'n [u8] {
        nonce.get(..self.aead.nonce_size()).unwrap_or(nonce)
    }

    fn judge_request(&mut self, number: u64, content: &[u8]) -> Result<Verdict, Refusal> {
        let message = Message::read(content).map_err(|_| Refusal::BadContent)?;
        if !message.code().is_request() || message.option(option::OSCORE).is_some() {
            return Err(Refusal::BadContent);
        }
        if !self.state.is_proven(number, message.option(option::ECHO)) {
            return Ok(Verdict::Unproven);
        }
        // An option of the wrong length counts as if it was not there, and an
        // integer may have leading zeros (RFC 7252, sections 5.4.3 and 3.2).
        let follows = message
            .option(option::OBSERVE)
            .is_some_and(|value| value.len() <= 3 && value.iter().all(|&byte| byte == 0));
        Ok(Verdict::New { follows })
    }
}

/// RFC 8613, section 5.2: the length of the ID, the ID and the number, each
/// filled up with zeros from the left, and combined with the Common IV. No other
/// ID and number have the same one.
fn nonce(aead: Aead, common_iv: &Nonce, id: &[u8], number: u64) -> Zeroizing<Nonce> {
    let mut nonce = Zeroizing::new(*common_iv);
    let number = number.to_be_bytes();
    let from_the_right = number
        .iter()
        .rev()
        .take(MAX_NUMBER_SIZE)
        .chain(id.iter().rev());
    let used = nonce.iter_mut().take(aead.nonce_size());
    for (to, from) in used.rev().zip(from_the_right) {
        *to ^= from;
    }
    if let (Some(first), Ok(size)) = (nonce.first_mut(), u8::try_from(id.len())) {
        *first ^= size;
    }
    nonce
}

enum Verdict {
    New { follows: bool },
    Unproven,
}

/// Returns whether it is a notification.
fn judge_response(content: &[u8], follows: bool) -> Result<bool, Refusal> {
    let message = Message::read(content).map_err(|_| Refusal::BadContent)?;
    let is_notification = message.option(option::OBSERVE).is_some();
    if !message.code().is_response()
        || message.option(option::OSCORE).is_some()
        || (is_notification && !follows)
    {
        return Err(Refusal::BadContent);
    }
    Ok(is_notification)
}

/// The options of class U in RFC 8613, section 4.1, except Observe, which is
/// treated separately.
fn may_be_encrypted(message: &Message<'_>) -> bool {
    !message.options().any(|option| {
        may_be_outside(option.number) || matches!(option.number, option::OSCORE | option::PROXY_URI)
    })
}

/// The value of an option that may be there once, or not at all.
fn single<'m>(message: &Message<'m>, number: u16) -> Result<Option<&'m [u8]>, Refusal> {
    let mut found = message
        .options()
        .filter(|option| option.number == number)
        .map(|option| option.value);
    let value = found.next();
    match found.next() {
        None => Ok(value),
        Some(_) => Err(Refusal::BadContent),
    }
}

fn may_be_outside(number: u16) -> bool {
    matches!(
        number,
        option::URI_HOST | option::URI_PORT | option::PROXY_SCHEME
    )
}

/// The part of a protected message that is not encrypted.
struct Envelope<'a> {
    code: Code,
    observe: Option<&'a [u8]>,
    header: Header<'a>,
    outer: Options<'a>,
}

impl Envelope<'_> {
    /// Writes the options in the order of their numbers.
    fn write_options(&self, writer: &mut Writer<'_>) -> Result<(), Refusal> {
        let between = |from: u16, to: u16, writer: &mut Writer<'_>| {
            for option in self.outer {
                if (from..to).contains(&option.number) {
                    writer.option(option.number, option.value);
                }
            }
        };
        between(0, option::OBSERVE, writer);
        if let Some(value) = self.observe {
            writer.option(option::OBSERVE, value);
        }
        between(option::OBSERVE, option::OSCORE, writer);
        let header = self.header.write::<HEADER_SIZE>()?;
        writer.option(option::OSCORE, header.as_slice());
        between(option::OSCORE, u16::MAX, writer);
        Ok(())
    }
}

/// Which request a message belongs to: the node that sent it, and its number.
/// A request belongs to itself.
#[derive(Clone, Copy)]
struct Asked {
    by: Few<MAX_ID_SIZE>,
    number: u64,
}

/// What a key or the Common IV is derived from: `info` in
/// `spec/02-session.cddl`.
fn info<'b>(
    aead: Aead,
    id_context: Option<&[u8]>,
    id: &[u8],
    kind: &str,
    size: usize,
    buffer: &'b mut [u8; STRUCTURE_SIZE],
) -> Result<&'b [u8], Refusal> {
    let mut writer = CborWriter::new(buffer);
    writer.array(5).bytes(id);
    match id_context {
        Some(id_context) => writer.bytes(id_context),
        None => writer.null(),
    };
    writer
        .int(aead.cose_number())
        .text(kind)
        .int(i64::try_from(size).map_err(|_| Refusal::Failed)?);
    Ok(writer.finish().map_err(|_| Refusal::Failed)?.encoded())
}

/// What is authenticated together with the ciphertext: `enc-structure` in
/// `spec/02-session.cddl`.
fn associated_data(
    aead: Aead,
    asked: Asked,
    buffer: &mut [u8; STRUCTURE_SIZE],
) -> Result<&[u8], Refusal> {
    let mut inner = [0; STRUCTURE_SIZE];
    let mut writer = CborWriter::new(&mut inner);
    writer
        .array(5)
        .int(1)
        .array(1)
        .int(aead.cose_number())
        .bytes(asked.by.as_slice())
        .bytes(Shortest::partial_iv(asked.number).as_slice())
        .bytes(b"");
    let inner = writer.finish().map_err(|_| Refusal::Failed)?;
    let mut writer = CborWriter::new(buffer);
    writer
        .array(3)
        .text("Encrypt0")
        .bytes(b"")
        .bytes(inner.encoded());
    Ok(writer.finish().map_err(|_| Refusal::Failed)?.encoded())
}

/// A request from the other node that passed every check.
#[derive(Debug)]
#[must_use = "it says whether the request may be acted upon"]
pub enum Received<'o> {
    /// It is new. The [`Origin`] belongs to the answer.
    Accepted(Message<'o>, Origin),
    /// It is authentic, but it could be from before the last start of this
    /// node. Its content is not given out. The only answer to it is
    /// [`Context::challenge`].
    Unproven(Unproven),
}

/// A request that this node has accepted and can answer. It belongs to the
/// [`Context`] that accepted it, and to its key. Under another key the same
/// number stands for another request, so it must not be used there.
#[derive(Debug)]
pub struct Origin {
    number: u64,
    /// It asked to follow a resource, so notifications are welcome.
    follows: bool,
}

impl Origin {
    /// The number of the request. No other request under this key has the same.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// Whether it asked to follow a resource.
    pub fn follows(&self) -> bool {
        self.follows
    }
}

/// A request that this node cannot act upon, only challenge. It belongs to the
/// [`Context`] that received it, and to its key.
#[derive(Debug)]
pub struct Unproven {
    number: u64,
}

impl Unproven {
    /// The number of the request. No other request under this key has the same.
    pub fn number(&self) -> u64 {
        self.number
    }
}

/// A request that this node has sent, waiting for its answer. It belongs to the
/// [`Context`] that protected it, and to its key. Under another key the answer to
/// another request would be taken for the answer to this one.
#[derive(Debug)]
pub struct Exchange {
    number: u64,
    /// It asked to follow a resource, so notifications are welcome.
    follows: bool,
    latest: Latest,
}

impl Exchange {
    /// The number of the request. No other request under this key has the same.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// Whether an answer can still be accepted. For a request that asked to
    /// follow a resource, this holds until an answer that is not a notification
    /// ends it.
    pub fn is_open(&self) -> bool {
        self.latest != Latest::Done
    }

    /// Whether all that has been accepted for this request is older than a message that was
    /// accepted for another one. Their numbers show that. A message without a number of its
    /// own counts as the newest.
    pub fn is_older_than(&self, message: &Message<'_>) -> bool {
        let header = message
            .option(option::OSCORE)
            .and_then(|value| Header::read(value).ok());
        let number = header.and_then(|header| header.number);
        number.is_none_or(|number| self.latest < Latest::Number(number))
    }
}

/// The latest answer that was accepted, in ascending order: an answer has to be
/// greater than the one before.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Latest {
    None,
    /// It had no number. It counts as the oldest.
    Unnumbered,
    Number(u64),
    /// No other can follow.
    Done,
}
