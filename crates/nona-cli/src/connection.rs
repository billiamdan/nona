// SPDX-License-Identifier: MIT OR Apache-2.0

//! The connection to `nonad`.

use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use nona_capability::Descriptor;
use nona_local::Place;
use nona_local::talk::{self, Ask, NodeView, Reply, Want, Why};

use crate::words;

/// The Head takes ten seconds at most for a command, and seldom more than ten to find out what has
/// come of it. But if the node acknowledges that question and does not answer yet, the Head waits for
/// 15 more, and once more after a challenge. That can make 50.
const PATIENCE: Duration = Duration::from_secs(60);

/// Why something has not come to an end.
pub struct Failure {
    pub text: String,
    /// The connection has ended before there was an answer. So the Head can have done something.
    pub nobody_knows: bool,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(text: T) -> Self {
        let (text, nobody_knows) = (text.into(), false);
        Failure { text, nobody_knows }
    }
}

/// Whether something is another way when the Head has done this.
fn has_effect(ask: &Ask) -> bool {
    match ask {
        Ask::Want { want, .. } => !matches!(want, Want::Read(_)),
        Ask::Join { .. } | Ask::Admit { .. } | Ask::Approve { .. } | Ask::Withdraw(_) => true,
        Ask::Who | Ask::Nodes | Ask::Node(_) | Ask::Follow { .. } | Ask::Log(_) => false,
    }
}

/// Something that the owner wants, on its way to the Head and back.
pub struct Answers {
    stream: UnixStream,
    has_effect: bool,
}

impl Answers {
    /// Says to the Head what the owner wants.
    pub fn to(place: &Place, ask: &Ask) -> Result<Self, String> {
        let path = place.socket();
        let mut stream = UnixStream::connect(&path).map_err(|error| match error.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                let folder = place.folder().display();
                format!("nonad does not run for the realm in {folder}")
            }
            // So the library says that the path is too long for a socket.
            ErrorKind::InvalidInput => "the name of the folder is too long for a realm".into(),
            _ => format!("{}: {error}", path.display()),
        })?;
        // Whoever follows something wants to wait. Everything else has an answer long before this.
        let patience = match ask {
            Ask::Follow { .. } => None,
            _ => Some(PATIENCE),
        };
        stream
            .set_read_timeout(patience)
            .and_then(|()| talk::send(&mut stream, &ask.write()))
            .map_err(|error| format!("nonad: {error}"))?;
        let has_effect = has_effect(ask);
        Ok(Answers { stream, has_effect })
    }

    /// The next answer. If the Head does not do it, that is a failure.
    pub fn next(&mut self) -> Result<Reply, Failure> {
        let text = match talk::receive(&mut self.stream) {
            Ok(Some(message)) => {
                return match Reply::read(&message).unwrap_or(Reply::Refused(Why::Misunderstood)) {
                    Reply::Refused(why) => Err(words::why(&why).into()),
                    reply => Ok(reply),
                };
            }
            Ok(None) => "the connection to nonad has ended".into(),
            Err(error) => match error.kind() {
                ErrorKind::WouldBlock | ErrorKind::TimedOut => {
                    "nonad does not answer. Has somebody suspended it?".into()
                }
                _ => format!("nonad: {error}"),
            },
        };
        let nobody_knows = self.has_effect;
        Err(Failure { text, nobody_knows })
    }
}

/// Asks something that has a single answer.
pub fn ask(place: &Place, ask: &Ask) -> Result<Reply, Failure> {
    Answers::to(place, ask)?.next()
}

/// What the Head knows about the node with this name.
pub fn node(place: &Place, name: &str) -> Result<NodeView, Failure> {
    match ask(place, &Ask::Node(name.into()))? {
        Reply::Node(view) => Ok(*view),
        _ => Err(words::why(&Why::Misunderstood).into()),
    }
}

/// The Head has checked it before.
pub fn descriptor(encoded: &[u8]) -> Result<Descriptor<'_>, String> {
    Descriptor::read(encoded).map_err(|refusal| format!("the descriptor is {refusal}"))
}
