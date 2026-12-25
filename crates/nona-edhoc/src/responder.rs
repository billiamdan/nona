// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node that answers.

#[cfg(kani)]
mod proofs;

use core::fmt;

use nona_cbor::Writer;
use nona_crypto::{Derivation, Digest, PublicKey};

use crate::form::{self, Id, MOST_BESIDES_KEY, Message1, put_short, read_string, write_string};
use crate::schedule::{self, Associated, Label, Plaintext, Source};
use crate::{Credentials, Finished, MAX_TAG_SIZE, Refusal, SharedKey, Suite};

/// Message 1 has arrived, and message 2 answers it.
pub struct Got1 {
    suite: Suite,
    public: PublicKey,
    message_1: Digest,
    other_id: Id,
}

impl Got1 {
    /// Takes message 1. Anybody can have sent it.
    pub fn new(suite: Suite, message_1: &[u8]) -> Result<Self, Refusal> {
        let message = Message1::read(suite, message_1)?;
        let public = PublicKey::check(suite.kem(), message.public).map_err(|_| Refusal::BadKey)?;
        let other_id = Id::new(message.id).ok_or(Refusal::BadId)?;
        message.is_acceptable()?;
        Ok(Got1 {
            suite,
            public,
            message_1: suite.hash().of(&[message_1]),
            other_id,
        })
    }

    /// The ID that the other node wants to have.
    pub fn other_id(&self) -> &[u8] {
        self.other_id.as_slice()
    }

    /// Makes message 2. `own_id` is the ID that this node wants to have. It must be another
    /// one than that of the other node. If this fails, begin with message 1 again.
    ///
    /// The random bytes are the private key of this node. What is said about them at
    /// [`Sent1::new`](crate::Sent1::new) holds here, too.
    pub fn answer<'o>(
        self,
        own_id: &[u8],
        random: &[u8],
        out: &'o mut [u8],
    ) -> Result<(Sent2, &'o [u8]), Refusal> {
        let suite = self.suite;
        let own_id = Id::new(own_id).filter(|id| *id != self.other_id);
        let own_id = own_id.ok_or(Refusal::BadParameter)?;

        let mut content = [0; Suite::MAX_MESSAGE_SIZE];
        let size = suite.kem().ciphertext_size();
        let (ciphertext, rest) = content.split_at_mut_checked(size).ok_or(Refusal::Failed)?;
        let shared = self
            .public
            .encapsulate(random, ciphertext)
            .map_err(|_| Refusal::Failed)?;
        let th_2 = schedule::transcript_2(suite, ciphertext, &self.message_1)?;
        let secret = schedule::first_secret(suite, &shared, &th_2);

        let mut writer = Writer::new(rest);
        put_short(&mut writer, own_id.as_slice());
        let plaintext = form::written(writer)?;
        let th_3 = schedule::transcript_3(suite, &th_2, plaintext)?;
        let end = size.saturating_add(plaintext.len());
        let text = content.get_mut(size..end).ok_or(Refusal::Failed)?;
        schedule::apply_keystream(&secret, Label::Keystream2, &th_2, text)?;
        let message = write_string(content.get(..end).ok_or(Refusal::Failed)?, out)?;

        let state = Sent2 {
            suite,
            th_3,
            secret,
            own_id,
            other_id: self.other_id,
            failures: 0,
        };
        Ok((state, message))
    }
}

impl fmt::Debug for Got1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Got1")
            .field("suite", &self.suite)
            .field("other_id", &self.other_id)
            .finish_non_exhaustive()
    }
}

/// Message 2 is on its way, and message 3 has to come.
pub struct Sent2 {
    suite: Suite,
    th_3: Digest,
    /// PRK_3e2m.
    secret: Derivation,
    own_id: Id,
    other_id: Id,
    /// How many times a message was not authentic under a key.
    failures: u32,
}

/// Message 3 has been decrypted. It is not certain yet who has sent it.
pub struct Message3 {
    plaintext: Plaintext,
    size: usize,
}

impl Message3 {
    /// What the other node calls the key that it has used.
    pub fn name(&self) -> &[u8] {
        self.parts().map_or(&[], |(name, _)| name)
    }

    /// The name, and the part with the tag.
    fn parts(&self) -> Result<(&[u8], &[u8]), Refusal> {
        let plaintext = self.plaintext.get(..self.size).unwrap_or(&[]);
        form::read_plaintext_3(plaintext)
    }
}

impl fmt::Debug for Message3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message3")
            .field("name", &self.name())
            .finish_non_exhaustive()
    }
}

impl Sent2 {
    /// The ID that this node has asked for. The other one names the handshake by it.
    pub fn own_id(&self) -> &[u8] {
        self.own_id.as_slice()
    }

    /// Reads message 3 as far as that is possible without the shared key.
    pub fn read(&self, message_3: &[u8]) -> Result<Message3, Refusal> {
        let encrypted = read_string(message_3, MOST_BESIDES_KEY)?;
        let mut plaintext = Plaintext::new([0; MOST_BESIDES_KEY]);
        let label = Label::Keystream3;
        schedule::decrypt(&self.secret, label, &self.th_3, encrypted, &mut plaintext)?;
        let message = Message3 {
            plaintext,
            size: encrypted.len(),
        };
        message.parts()?;
        Ok(message)
    }

    /// Checks message 3 with one of the keys that this node has. After
    /// [`Refusal::UnknownKey`] and [`Refusal::NotAuthentic`] another one can still be right.
    ///
    /// The same message can be accepted again, for example because its answer could not go
    /// out. That answer is the same every time.
    pub fn accept(
        &mut self,
        message: &Message3,
        shared: &SharedKey<'_>,
        credentials: &Credentials<'_>,
    ) -> Result<Got3, Refusal> {
        shared.is_usable()?;
        let (suite, th_3) = (self.suite, &self.th_3);
        let (name, sealed) = message.parts()?;
        if name != shared.name {
            return Err(Refusal::UnknownKey);
        }
        if self.failures >= suite.aead().limits().failures {
            return Err(Refusal::WornOut);
        }
        let secret = schedule::second_secret(suite, &self.secret, th_3, shared.secret)?;
        let associated = Associated::with_message_3(name, th_3, credentials)?;
        let mut buffer = Plaintext::new([0; MOST_BESIDES_KEY]);
        let opened =
            Source::of_message_3(suite, &secret, th_3).open(&associated, sealed, &mut buffer);
        if opened == Err(Refusal::NotAuthentic) {
            self.failures = self.failures.saturating_add(1);
        }
        let plaintext = opened?;
        form::check_rest(plaintext)?;
        Ok(Got3 {
            suite,
            th_4: schedule::transcript_4(suite, th_3, name, plaintext, credentials)?,
            secret,
            own_id: self.own_id,
            other_id: self.other_id,
        })
    }
}

impl fmt::Debug for Sent2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sent2")
            .field("suite", &self.suite)
            .field("own_id", &self.own_id)
            .field("other_id", &self.other_id)
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

/// Message 3 has been accepted. The other node is the one that has the shared key, and message
/// 4 answers it.
pub struct Got3 {
    suite: Suite,
    th_4: Digest,
    /// PRK_4e3m.
    secret: Derivation,
    own_id: Id,
    other_id: Id,
}

impl Got3 {
    /// Makes message 4. If this fails, the [`Sent2`] before it can accept message 3 again.
    pub fn answer(self, out: &mut [u8]) -> Result<(Finished, &[u8]), Refusal> {
        let suite = self.suite;
        let associated = Associated::with_message_4(&self.th_4)?;
        let mut tag = [0; MAX_TAG_SIZE];
        let tag = tag
            .get_mut(..suite.aead().tag_size())
            .ok_or(Refusal::Failed)?;
        // Message 3 can be accepted twice, and then the key and the nonce are the same ones. So
        // nothing may stand in here that is up to this node or to chance.
        Source::of_message_4(suite, &self.secret, &self.th_4).seal(&associated, &[], tag)?;
        let secret = schedule::last_secret(suite, &self.secret, &self.th_4)?;
        let finished = Finished::new(secret, self.own_id, self.other_id);
        Ok((finished, write_string(tag, out)?))
    }
}

impl fmt::Debug for Got3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Got3")
            .field("suite", &self.suite)
            .field("own_id", &self.own_id)
            .field("other_id", &self.other_id)
            .finish_non_exhaustive()
    }
}
