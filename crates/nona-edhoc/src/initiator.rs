// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node that begins.

#[cfg(kani)]
mod proofs;

use core::fmt;

use nona_cbor::Writer;
use nona_crypto::{Derivation, Digest, PrivateKey};

use crate::form::{Id, Message1, Plaintext2, check_rest, put_short, read_string, write_string};
use crate::form::{MOST_BESIDES_KEY, written};
use crate::schedule::{self, Associated, Label, Plaintext, Source};
use crate::{Credentials, Finished, MAX_KEY_SIZE, MAX_TAG_SIZE, Refusal, SharedKey, Suite};

/// Message 1 is on its way, and message 2 has to come.
pub struct Sent1 {
    suite: Suite,
    /// Gone as soon as there is a message 3.
    private: Option<PrivateKey>,
    message_1: Digest,
    own_id: Id,
}

impl Sent1 {
    /// Begins a handshake. `own_id` is the ID that this node wants to have after it.
    ///
    /// `random` has the size that the key exchange of the suite asks for. The bytes have to
    /// come from a cryptographic random number generator, and nobody may use them again.
    /// **They are the private key of this node,** so whoever owns them has to wipe them right
    /// after this call, for example with [`nona_crypto::wipe`].
    pub fn new<'o>(
        suite: Suite,
        own_id: &[u8],
        random: &[u8],
        out: &'o mut [u8],
    ) -> Result<(Self, &'o [u8]), Refusal> {
        let own_id = Id::new(own_id).ok_or(Refusal::BadParameter)?;
        let mut public = [0; MAX_KEY_SIZE];
        let public = public
            .get_mut(..suite.kem().public_size())
            .ok_or(Refusal::Failed)?;
        let private =
            PrivateKey::from_random(suite.kem(), random, public).map_err(|_| Refusal::Failed)?;
        let message = Message1::write(suite, public, &own_id, out)?;
        let state = Sent1 {
            suite,
            private: Some(private),
            message_1: suite.hash().of(&[message]),
            own_id,
        };
        Ok((state, message))
    }

    /// Takes message 2. It does not show yet who has sent it.
    ///
    /// This can be repeated, with the same message or with another one, until there is a
    /// message 3. After that it always fails.
    pub fn receive(&mut self, message_2: &[u8]) -> Result<Got2<'_>, Refusal> {
        let suite = self.suite;
        let private = self.private.as_ref().ok_or(Refusal::Failed)?;
        let size = suite.kem().ciphertext_size();
        let content = read_string(message_2, size.saturating_add(MOST_BESIDES_KEY))?;
        let (ciphertext, encrypted) = match content.split_at_checked(size) {
            Some((ciphertext, encrypted)) if !encrypted.is_empty() => (ciphertext, encrypted),
            _ => return Err(Refusal::Malformed),
        };
        let shared = private
            .decapsulate(ciphertext)
            .map_err(|_| Refusal::BadKey)?;
        let th_2 = schedule::transcript_2(suite, ciphertext, &self.message_1)?;
        let secret = schedule::first_secret(suite, &shared, &th_2);

        let mut buffer = Plaintext::new([0; MOST_BESIDES_KEY]);
        let label = Label::Keystream2;
        let plaintext = schedule::decrypt(&secret, label, &th_2, encrypted, &mut buffer)?;
        let message = Plaintext2::read(plaintext)?;
        let other_id = Id::new(message.id).filter(|id| *id != self.own_id);
        let other_id = other_id.ok_or(Refusal::BadId)?;
        message.is_acceptable()?;
        Ok(Got2 {
            th_3: schedule::transcript_3(suite, &th_2, plaintext)?,
            before: self,
            secret,
            other_id,
        })
    }
}

impl fmt::Debug for Sent1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sent1")
            .field("suite", &self.suite)
            .field("own_id", &self.own_id)
            .finish_non_exhaustive()
    }
}

/// Message 2 has arrived, and message 3 answers it.
///
/// This holds on to the [`Sent1`] before it, so that a handshake makes one message 3 and no
/// other. The key and the nonce of that message come from messages 1 and 2 and the shared
/// key. A second one, for example with other credentials, would have the same two, and that
/// breaks the cipher (RFC 9528, section 7).
pub struct Got2<'s> {
    before: &'s mut Sent1,
    th_3: Digest,
    /// PRK_3e2m.
    secret: Derivation,
    other_id: Id,
}

impl Got2<'_> {
    /// The ID that the other node wants to have, or that somebody claims it wants.
    pub fn other_id(&self) -> &[u8] {
        self.other_id.as_slice()
    }

    /// Makes message 3 with the shared key. If that fails, there is none, and the [`Sent1`]
    /// is as it was. It can take message 2 again, or another one.
    pub fn answer<'o>(
        self,
        shared: &SharedKey<'_>,
        credentials: &Credentials<'_>,
        out: &'o mut [u8],
    ) -> Result<(Sent3, &'o [u8]), Refusal> {
        let (suite, th_3) = (self.before.suite, &self.th_3);
        shared.is_usable()?;
        let secret = schedule::second_secret(suite, &self.secret, th_3, shared.secret)?;
        let associated = Associated::with_message_3(shared.name, th_3, credentials)?;

        // This node has nothing else to say, so only the tag is protected.
        let nothing: &[u8] = &[];
        let mut tag = [0; MAX_TAG_SIZE];
        let tag = tag
            .get_mut(..suite.aead().tag_size())
            .ok_or(Refusal::Failed)?;
        Source::of_message_3(suite, &secret, th_3).seal(&associated, nothing, tag)?;

        let mut buffer = Plaintext::new([0; MOST_BESIDES_KEY]);
        let mut writer = Writer::new(buffer.as_mut_slice());
        put_short(&mut writer, shared.name);
        writer.bytes(tag);
        let size = written(writer)?.len();
        let text = buffer.get_mut(..size).ok_or(Refusal::Failed)?;
        schedule::apply_keystream(&self.secret, Label::Keystream3, th_3, text)?;
        let state = Sent3 {
            suite,
            th_4: schedule::transcript_4(suite, th_3, shared.name, nothing, credentials)?,
            secret,
            own_id: self.before.own_id,
            other_id: self.other_id,
            failures: 0,
        };
        // This is the last step that can fail, so either there is a message 3 now, or the node
        // can still make one.
        let message = write_string(text, out)?;
        self.before.private = None;
        Ok((state, message))
    }
}

impl fmt::Debug for Got2<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Got2")
            .field("suite", &self.before.suite)
            .field("own_id", &self.before.own_id)
            .field("other_id", &self.other_id)
            .finish_non_exhaustive()
    }
}

/// Message 3 is on its way, and message 4 has to come. Until then nothing that has come out
/// of the handshake may be stored.
pub struct Sent3 {
    suite: Suite,
    th_4: Digest,
    /// PRK_4e3m.
    secret: Derivation,
    own_id: Id,
    other_id: Id,
    /// How many messages were not authentic.
    failures: u32,
}

impl Sent3 {
    /// Takes message 4. It proves that the other node has the shared key, too, and has
    /// accepted message 3.
    pub fn receive(&mut self, message_4: &[u8]) -> Result<Finished, Refusal> {
        let suite = self.suite;
        let sealed = read_string(message_4, MOST_BESIDES_KEY)?;
        if self.failures >= suite.aead().limits().failures {
            return Err(Refusal::WornOut);
        }
        let associated = Associated::with_message_4(&self.th_4)?;
        let mut buffer = Plaintext::new([0; MOST_BESIDES_KEY]);
        let opened = Source::of_message_4(suite, &self.secret, &self.th_4).open(
            &associated,
            sealed,
            &mut buffer,
        );
        if opened == Err(Refusal::NotAuthentic) {
            self.failures = self.failures.saturating_add(1);
        }
        check_rest(opened?)?;
        Ok(Finished::new(
            schedule::last_secret(suite, &self.secret, &self.th_4)?,
            self.own_id,
            self.other_id,
        ))
    }
}

impl fmt::Debug for Sent3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sent3")
            .field("suite", &self.suite)
            .field("own_id", &self.own_id)
            .field("other_id", &self.other_id)
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}
