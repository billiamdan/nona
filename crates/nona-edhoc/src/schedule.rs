// SPDX-License-Identifier: MIT OR Apache-2.0

//! What is derived and hashed, and how the parts of the messages are protected: RFC 9528,
//! section 4, and the sections 4 and 5 of the draft.

#[cfg(kani)]
pub(crate) mod proofs;

use nona_cbor::Writer;
use nona_crypto::{Aead, Derivation, Digest, OpenError, SharedSecret, Zeroizing};

use crate::form::{MOST_BESIDES_KEY, put_short, written};
use crate::{Credentials, MAX_DIGEST_SIZE, MAX_KEY_SIZE, Refusal, Suite};

/// Room for what stands encrypted or protected in a message.
pub(crate) type Plaintext = Zeroizing<[u8; MOST_BESIDES_KEY]>;

/// Room for a digest, a public key or a ciphertext as an item.
const HASHED_SIZE: usize = 3 + if MAX_KEY_SIZE > MAX_DIGEST_SIZE {
    MAX_KEY_SIZE
} else {
    MAX_DIGEST_SIZE
};
/// Room for what a secret is derived from: a label, a digest and a size.
const INFO_SIZE: usize = 64;
/// Room for what is authenticated together with message 3: the name of a key, a digest and
/// two credentials.
const ASSOCIATED_SIZE: usize = MOST_BESIDES_KEY + HASHED_SIZE + 2 * Credentials::MAX_SIZE;
/// The same as an item in an array, with a word next to it.
const STRUCTURE_SIZE: usize = 16 + ASSOCIATED_SIZE;

/// The labels of RFC 9528, figure 6, and of the draft, figure 2.
#[derive(Clone, Copy)]
pub(crate) enum Label {
    Keystream2 = 0,
    Key3 = 3,
    Iv3 = 4,
    Salt4 = 5,
    Out = 7,
    Key4 = 8,
    Iv4 = 9,
    Exporter = 10,
    Keystream3 = 12,
}

/// What a secret is derived from: `kdf-info` in `spec/02-session.cddl`.
fn info<'b>(
    label: i64,
    context: &[u8],
    size: usize,
    buffer: &'b mut [u8; INFO_SIZE],
) -> Result<&'b [u8], Refusal> {
    let mut writer = Writer::new(buffer);
    let size = i64::try_from(size).map_err(|_| Refusal::BadParameter)?;
    writer.int(label).bytes(context).int(size);
    written(writer)
}

/// Fills `output` with bytes for this purpose.
pub(crate) fn expand(
    secret: &Derivation,
    label: i64,
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Refusal> {
    let mut buffer = [0; INFO_SIZE];
    let info = info(label, context, output.len(), &mut buffer)?;
    secret
        .bytes(info, output)
        .map_err(|_| Refusal::BadParameter)
}

/// Another secret for this purpose.
fn next(
    suite: Suite,
    secret: &Derivation,
    label: Label,
    context: &[u8],
) -> Result<Derivation, Refusal> {
    let mut buffer = [0; INFO_SIZE];
    let info = info(label as i64, context, suite.hash().size(), &mut buffer)?;
    secret.next(info).map_err(|_| Refusal::Failed)
}

/// TH_2: both public keys, the first one as a part of message 1.
pub(crate) fn transcript_2(
    suite: Suite,
    ciphertext: &[u8],
    message_1: &Digest,
) -> Result<Digest, Refusal> {
    let [mut one, mut other] = [[0; HASHED_SIZE]; 2];
    let parts = [
        string(ciphertext, &mut one)?,
        string(message_1.as_slice(), &mut other)?,
    ];
    Ok(suite.hash().of(&parts))
}

/// TH_3: all of that, and what message 2 says.
pub(crate) fn transcript_3(
    suite: Suite,
    before: &Digest,
    plaintext_2: &[u8],
) -> Result<Digest, Refusal> {
    let mut buffer = [0; HASHED_SIZE];
    let before = string(before.as_slice(), &mut buffer)?;
    Ok(suite.hash().of(&[before, plaintext_2]))
}

/// TH_4: all of that, what message 3 says, and who the two nodes are.
pub(crate) fn transcript_4(
    suite: Suite,
    before: &Digest,
    name: &[u8],
    plaintext_3: &[u8],
    credentials: &Credentials<'_>,
) -> Result<Digest, Refusal> {
    let mut before_buffer = [0; HASHED_SIZE];
    let mut name_buffer = [0; MOST_BESIDES_KEY];
    let parts = [
        string(before.as_slice(), &mut before_buffer)?,
        short(name, &mut name_buffer)?,
        plaintext_3,
        credentials.initiator().encoded(),
        credentials.responder().encoded(),
    ];
    Ok(suite.hash().of(&parts))
}

fn string<'b>(content: &[u8], buffer: &'b mut [u8]) -> Result<&'b [u8], Refusal> {
    let mut writer = Writer::new(buffer);
    writer.bytes(content);
    written(writer)
}

fn short<'b>(content: &[u8], buffer: &'b mut [u8]) -> Result<&'b [u8], Refusal> {
    let mut writer = Writer::new(buffer);
    put_short(&mut writer, content);
    written(writer)
}

/// PRK_2e, which is PRK_3e2m as well: the result of the key exchange, bound to TH_2.
pub(crate) fn first_secret(suite: Suite, shared: &SharedSecret, th_2: &Digest) -> Derivation {
    shared.derivation(suite.hash(), th_2.as_slice())
}

/// PRK_4e3m: the shared key is in it from here on.
pub(crate) fn second_secret(
    suite: Suite,
    first: &Derivation,
    th_3: &Digest,
    shared_key: &[u8],
) -> Result<Derivation, Refusal> {
    let mut salt = Zeroizing::new([0; MAX_DIGEST_SIZE]);
    let salt = salt.get_mut(..suite.hash().size()).ok_or(Refusal::Failed)?;
    expand(first, Label::Salt4 as i64, th_3.as_slice(), salt)?;
    Ok(Derivation::new(suite.hash(), salt, shared_key))
}

/// PRK_exporter, by way of PRK_out.
pub(crate) fn last_secret(
    suite: Suite,
    second: &Derivation,
    th_4: &Digest,
) -> Result<Derivation, Refusal> {
    let out = next(suite, second, Label::Out, th_4.as_slice())?;
    next(suite, &out, Label::Exporter, &[])
}

/// Encrypts or decrypts by combining the text with as many secret bytes. That does not make
/// a change noticeable. The next digest does.
pub(crate) fn apply_keystream(
    secret: &Derivation,
    label: Label,
    transcript: &Digest,
    text: &mut [u8],
) -> Result<(), Refusal> {
    let mut keystream = Plaintext::new([0; MOST_BESIDES_KEY]);
    let keystream = keystream.get_mut(..text.len()).ok_or(Refusal::TooLong)?;
    expand(secret, label as i64, transcript.as_slice(), keystream)?;
    for (to, from) in text.iter_mut().zip(keystream) {
        *to ^= *from;
    }
    Ok(())
}

/// Decrypts into the beginning of `buffer` and returns that part.
pub(crate) fn decrypt<'b>(
    secret: &Derivation,
    label: Label,
    transcript: &Digest,
    ciphertext: &[u8],
    buffer: &'b mut Plaintext,
) -> Result<&'b [u8], Refusal> {
    let plaintext = buffer.get_mut(..ciphertext.len()).ok_or(Refusal::TooLong)?;
    plaintext.copy_from_slice(ciphertext);
    apply_keystream(secret, label, transcript, plaintext)?;
    Ok(plaintext)
}

/// Where the key and the nonce of a message with a tag come from. They serve this message and
/// no other one.
pub(crate) struct Source<'a> {
    aead: Aead,
    secret: &'a Derivation,
    transcript: &'a Digest,
    key: Label,
    nonce: Label,
}

impl<'a> Source<'a> {
    pub(crate) fn of_message_3(suite: Suite, secret: &'a Derivation, th_3: &'a Digest) -> Self {
        Source {
            aead: suite.aead(),
            secret,
            transcript: th_3,
            key: Label::Key3,
            nonce: Label::Iv3,
        }
    }

    pub(crate) fn of_message_4(suite: Suite, secret: &'a Derivation, th_4: &'a Digest) -> Self {
        Source {
            aead: suite.aead(),
            secret,
            transcript: th_4,
            key: Label::Key4,
            nonce: Label::Iv4,
        }
    }

    fn key_info<'b>(&self, buffer: &'b mut [u8; INFO_SIZE]) -> Result<&'b [u8], Refusal> {
        let context = self.transcript.as_slice();
        info(self.key as i64, context, self.aead.key_size(), buffer)
    }

    fn nonce(&self) -> Result<Nonce, Refusal> {
        let mut bytes = Zeroizing::new([0; Aead::MAX_NONCE_SIZE]);
        let size = self.aead.nonce_size();
        let used = bytes.get_mut(..size).ok_or(Refusal::Failed)?;
        let context = self.transcript.as_slice();
        expand(self.secret, self.nonce as i64, context, used)?;
        Ok(Nonce { bytes, size })
    }

    /// `sealed` has to have the size of the plaintext and a tag.
    pub(crate) fn seal(
        &self,
        associated: &Associated,
        plaintext: &[u8],
        sealed: &mut [u8],
    ) -> Result<(), Refusal> {
        let mut buffer = [0; INFO_SIZE];
        let info = self.key_info(&mut buffer)?;
        let key = self.secret.sealing_key(self.aead, info);
        let nonce = self.nonce()?;
        key.and_then(|key| key.seal(nonce.as_slice(), associated.as_slice(), plaintext, sealed))
            .map_err(|_| Refusal::Failed)
    }

    /// Decrypts into the beginning of `buffer` and returns that part.
    pub(crate) fn open<'b>(
        &self,
        associated: &Associated,
        sealed: &[u8],
        buffer: &'b mut Plaintext,
    ) -> Result<&'b [u8], Refusal> {
        let size = sealed.len().saturating_sub(self.aead.tag_size());
        let plaintext = buffer.get_mut(..size).ok_or(Refusal::TooLong)?;
        let mut info_buffer = [0; INFO_SIZE];
        let info = self.key_info(&mut info_buffer)?;
        let key = self.secret.opening_key(self.aead, info);
        let key = key.map_err(|_| Refusal::Failed)?;
        let nonce = self.nonce()?;
        match key.open(nonce.as_slice(), associated.as_slice(), sealed, plaintext) {
            Ok(()) => Ok(plaintext),
            Err(OpenError::NotAuthentic) => Err(Refusal::NotAuthentic),
            Err(OpenError::WrongSize) => Err(Refusal::Failed),
        }
    }
}

struct Nonce {
    bytes: Zeroizing<[u8; Aead::MAX_NONCE_SIZE]>,
    size: usize,
}

impl Nonce {
    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.size).unwrap_or(&[])
    }
}

/// What is authenticated together with a message: `enc-structure-3` and `enc-structure-4`
/// in `spec/02-session.cddl`.
pub(crate) struct Associated {
    bytes: [u8; STRUCTURE_SIZE],
    size: usize,
}

impl Associated {
    /// The name of the key stands here as in the message. The draft can be read in another
    /// way, too, but its test vectors cannot.
    pub(crate) fn with_message_3(
        name: &[u8],
        th_3: &Digest,
        credentials: &Credentials<'_>,
    ) -> Result<Self, Refusal> {
        let mut buffer = [0; ASSOCIATED_SIZE];
        let mut writer = Writer::new(&mut buffer);
        put_short(&mut writer, name);
        writer
            .bytes(th_3.as_slice())
            .item(credentials.initiator())
            .item(credentials.responder());
        Self::around(written(writer)?)
    }

    pub(crate) fn with_message_4(th_4: &Digest) -> Result<Self, Refusal> {
        Self::around(th_4.as_slice())
    }

    fn around(external: &[u8]) -> Result<Self, Refusal> {
        let mut bytes = [0; STRUCTURE_SIZE];
        let mut writer = Writer::new(&mut bytes);
        writer.array(3).text("Encrypt0").bytes(b"").bytes(external);
        let size = written(writer)?.len();
        Ok(Associated { bytes, size })
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.size).unwrap_or(&[])
    }
}
