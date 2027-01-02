// SPDX-License-Identifier: MIT OR Apache-2.0

//! The Head: who belongs to its realm, and what it does with every datagram and with everything
//! that the owner wants.

use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV4};

use nona_capability::Descriptor;
use nona_credential::{
    Credential, Draft, DraftHolder, Holder, Id, Key as PublicKey, MAX_SIZE, Refusal, Root, Signer,
    Trust, session_credential,
};
use nona_handshake::head::{Due, RANDOM_SIZE, Received, Ticket};
use nona_handshake::{Key, Pair};
use nona_local::Secret;
use nona_local::talk::{Admission, Ask, HeadView, Reply, Standing, Why};
use nona_local::text::is_name;

use crate::node::{Node, sooner};
use crate::records::{Identity, Membership, Registered, Shared, Withdrawn, file_of};
use crate::surroundings::Surroundings;

/// Places for handshakes. There should be twice as many as there are nodes, so that all can come
/// back at the same time (`spec/02-session.md`, section 3.8). So this is good for 128 nodes.
const PLACES: usize = 256;
/// A connection does not take any number of answers at once.
const LINES_AT_ONCE: usize = 100;

/// The Head of a realm. It does no input or output by itself, and has no clock.
///
/// Give it everything that has arrived, and only then ask it with [`Head::poll`] what is due. After
/// a pause the answer to something that it would give up can be there already
/// (`spec/02-session.md`, section 2.4).
pub struct Head<S> {
    around: S,
    identity: Identity,
    membership: Option<Membership>,
    withdrawn: Withdrawn,
    handshakes: nona_handshake::Head<SocketAddr>,
    nodes: Vec<Node>,
    /// The nodes whose files could not be read at the start: the ID, and why.
    left_out: Vec<(String, String)>,
    /// How many nodes there have been since the start. It gives each a number for the handshakes.
    count: u32,
    /// Where it listens, for its new nodes.
    address: SocketAddrV4,
    /// What [`Head::poll`] has said last.
    until: Option<u64>,
}

/// The credential that a Head has, if the root has signed it.
fn credential_in(membership: &Membership) -> Result<Credential<'_>, Refusal> {
    let trust = Trust {
        root: Root::read(&membership.root)?,
        // There is no other Head yet from which it could have heard of a higher epoch.
        epoch: 0,
        withdrawn: &[],
        time: None,
    };
    trust.check_head(&membership.credential)
}

/// What the credential has to be like if this Head is to use it as its own.
fn check_own(identity: &Identity, membership: &Membership) -> Result<u32, Refusal> {
    let own = credential_in(membership)?;
    // It says who it is for, and that has to be this Head, with exactly these keys.
    let Holder::Head { keys, .. } = own.holder() else {
        return Err(Refusal::Role);
    };
    let keys: Vec<_> = keys.clone().map(|key| key.encoded().to_vec()).collect();
    if own.id() != identity.id() || keys != [identity.record_key.clone()] {
        return Err(Refusal::BadKey);
    }
    Ok(own.epoch())
}

/// Checks the credential of a node, with everything that the Head knows now. All of them were
/// signed by this Head.
fn check_node(
    membership: &Membership,
    withdrawn: &Withdrawn,
    credential: &[u8],
) -> Result<Id, Refusal> {
    let mut trust = Trust {
        root: Root::read(&membership.root)?,
        epoch: 0,
        withdrawn: &withdrawn.0,
        time: None,
    };
    trust.epoch = trust.check_head(&membership.credential)?.epoch();
    Ok(trust
        .check_admitted(&membership.credential, credential)?
        .id())
}

/// The small credentials with which the two make their handshakes. Both make the same.
fn pair(head: &Id, node: &Id, first_name: &[u8]) -> Result<Pair, String> {
    let mut space = [[0; nona_credential::SESSION_CREDENTIAL_SIZE]; 2];
    let [one, other] = &mut space;
    let node = session_credential(node, first_name, one).map_err(|it| it.to_string())?;
    let head = session_credential(head, first_name, other).map_err(|it| it.to_string())?;
    Pair::new(node, head).map_err(|it| it.to_string())
}

/// The ID that somebody has written in hexadecimal, as `nona nodes` shows it.
fn id_of(text: &str) -> Option<Id> {
    let is_id = text.len() == 64 && text.bytes().all(|it| it.is_ascii_hexdigit());
    let digits = is_id.then(|| text.as_bytes().chunks(2))?;
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    let bytes: Option<Vec<u8>> = digits.map(byte).collect();
    Some(Id::from_bytes(bytes?.try_into().ok()?))
}

impl<S: Surroundings> Head<S> {
    /// Starts it with what its files hold. The first time it makes its keys. A new node gets this
    /// address, and looks for its Head there.
    ///
    /// What it has read from its cache could be gone after the next loss of power. So it writes
    /// once more what must never go back: who it is, its credential, and who is withdrawn
    /// (`spec/01-credentials.md`, section 4.3).
    pub fn start(mut around: S, now: u64, address: SocketAddrV4) -> Result<Self, String> {
        // Nothing that the Head could make by itself takes the place of what is lost here.
        const LOST: &str = "Without a copy from before, only a new realm in another folder \
                            helps, and every node has to be reset";
        // But the owner's program has the credential of the Head as well.
        const BACK: &str = "Erase head/realm, and not owner/realm, which has the root key. Then \
                            start nonad again and say nona init, which brings it back";
        let damaged =
            |file: &str, advice: &str| format!("the file head/{file} is damaged. {advice}");
        let gone = |file: &str| format!("the file head/{file} is gone. {LOST}");
        let read = |around: &mut S, file: &str| {
            let content = around.read(file);
            content.map_err(|error| format!("the file head/{file} cannot be read: {error}"))
        };
        let membership = match read(&mut around, Membership::FILE)? {
            Some(it) => Some(Membership::read(&it).ok_or_else(|| damaged(Membership::FILE, BACK))?),
            None => None,
        };
        // A Head that has been in a realm must not begin as a new one if a file is lost.
        let is_new = membership.is_none() && around.names(Registered::FOLDER)?.is_empty();
        let withdrawn = match read(&mut around, Withdrawn::FILE)? {
            Some(it) => Withdrawn::read(&it).ok_or_else(|| damaged(Withdrawn::FILE, LOST))?,
            None if is_new => Withdrawn::default(),
            // Every node that was withdrawn would be back.
            None => return Err(gone(Withdrawn::FILE)),
        };
        let identity = match read(&mut around, Identity::FILE)? {
            Some(it) => Identity::read(&it).ok_or_else(|| damaged(Identity::FILE, LOST))?,
            None if is_new => Identity::make(|bytes| around.random(bytes)),
            // With other keys it would be another Head.
            None => return Err(gone(Identity::FILE)),
        };
        if let Some(membership) = &membership
            && check_own(&identity, membership).is_err()
        {
            // A file can look whole and have a wrong bit all the same.
            let is_damaged = credential_in(membership).is_err();
            return Err(match is_damaged {
                true => damaged(Membership::FILE, BACK),
                // The credential is in order, but it is about other keys than those of this Head.
                // It can be the one of another Head, or the keys are not what they were.
                false => format!(
                    "the files head/realm and head/identity do not belong together. {BACK}. If \
                     that does not work, {}",
                    damaged(Identity::FILE, LOST)
                ),
            });
        }

        let mut all = vec![(Identity::FILE, identity.write())];
        if let Some(membership) = &membership {
            all.push((Withdrawn::FILE, withdrawn.write()));
            all.push((Membership::FILE, membership.write()));
        }
        for (file, content) in all {
            if !around.store(file, &content) {
                return Err(format!("the file head/{file} cannot be written"));
            }
        }

        let mut head = Head {
            around,
            identity,
            membership,
            withdrawn,
            handshakes: nona_handshake::Head::new(PLACES),
            nodes: Vec::new(),
            left_out: Vec::new(),
            count: 0,
            address,
            until: Some(now),
        };
        head.around.log("the Head has started");
        if !is_new && !head.has_realm() {
            let line = "the credential of the Head is gone, and nona init brings it back. Until \
                        then nobody reaches the nodes";
            head.around.log(line);
        }
        head.erases_old_keys()?;
        if head.has_realm() {
            head.brings_all_back(now)?;
        }
        Ok(head)
    }

    /// Adds all nodes from the storage. One file must not keep the Head from the other nodes.
    fn brings_all_back(&mut self, now: u64) -> Result<(), String> {
        for id in self.around.names(Registered::FOLDER)? {
            if let Err(error) = self.brings_back(now, &id) {
                if self.withdrawn.0.iter().any(|it| it.to_string() == id) {
                    // There is nothing left that the owner could do about it.
                    continue;
                }
                let line = format!("the node {id} is left out: {error}");
                self.around.log(&line);
                self.left_out.push((id, error));
            }
        }
        self.tells_apart();
        Ok(())
    }

    /// Two nodes have one name if one of them was left out when the other one was admitted. Nobody
    /// knows then which of them is meant, so each gets a part of its ID, for good.
    fn tells_apart(&mut self) {
        let mut count = BTreeMap::<String, usize>::new();
        for node in self.nodes.iter().filter(|node| !node.is_withdrawn) {
            *count.entry(node.registered.name.clone()).or_default() += 1;
        }
        for node in self.nodes.iter_mut().filter(|node| !node.is_withdrawn) {
            let name = node.registered.name.clone();
            if count[&name] > 1 {
                node.registered.name = format!("{name}-{}", &node.id.to_string()[..8]);
                _ = node.store(&mut self.around, &node.registered);
                let line = format!("{name} is called {} now", node.registered.name);
                self.around.log(&line);
            }
        }
    }

    /// The Head keeps no key with a withdrawn node. The power can have failed before they were
    /// erased.
    fn erases_old_keys(&mut self) -> Result<(), String> {
        for name in self.around.names(Shared::FOLDER)? {
            let mut withdrawn = self.withdrawn.0.iter();
            if withdrawn.any(|id| id.to_string() == name)
                && !self.around.erase(&format!("{}/{name}", Shared::FOLDER))
            {
                self.around
                    .log("the keys of a withdrawn node cannot be erased");
            }
        }
        Ok(())
    }

    /// Adds a node from the storage.
    fn brings_back(&mut self, now: u64, name: &str) -> Result<(), String> {
        let file = format!("{}/{name}", Registered::FOLDER);
        let content = self.around.read(&file)?.ok_or("its file is gone")?;
        let registered = Registered::read(&content).ok_or("its file is damaged")?;
        // Both of them are read again without another look, the one that waits when it is approved.
        let waiting = match &registered.standing {
            Standing::SetAside(shown) => Some(shown),
            _ => None,
        };
        let mut all = std::iter::once(&registered.descriptor).chain(waiting);
        if all.any(|it| Descriptor::read(it).is_err()) {
            return Err("its descriptor is damaged".into());
        }
        let membership = self.membership.as_ref().ok_or("the Head has no realm")?;
        // Whether it is withdrawn comes later. Here it is about who this is.
        let nobody = Withdrawn::default();
        let id = check_node(membership, &nobody, &registered.credential)
            .map_err(|refusal| refusal.to_string())?;
        if id.to_string() != name {
            return Err("its file belongs to another node".into());
        }

        if self.withdrawn.0.contains(&id) {
            let number = self.next_number();
            let mut node = Node::new(number, id, registered, None, now);
            (node.is_out, node.is_withdrawn) = (true, true);
            self.nodes.push(node);
            return Ok(());
        }
        // If there are none, the power has failed while the node was being admitted, and the owner
        // admits it once more. If they are damaged, nobody reaches the node. But the owner sees it,
        // and can withdraw it.
        let content = self.around.read(&file_of(Shared::FOLDER, &id))?;
        let shared = content.as_ref().and_then(|content| Shared::read(content));
        if content.is_some() && shared.is_none() {
            let line = format!(
                "{}: the keys that it shares with the Head are damaged",
                registered.name
            );
            self.around.log(&line);
        }
        self.adds(now, id, registered, shared)
    }

    fn next_number(&mut self) -> u32 {
        self.count += 1;
        self.count
    }

    /// From now on the node can make a handshake, if it shares a key with the Head.
    fn adds(
        &mut self,
        now: u64,
        id: Id,
        registered: Registered,
        shared: Option<Shared>,
    ) -> Result<(), String> {
        let number = self.next_number();
        if let Some(shared) = &shared {
            let pair = pair(&self.identity.id(), &id, &shared.first_name)?;
            let (older, newer) = (shared.older.clone(), shared.newer.clone());
            let added = self
                .handshakes
                .add(number, pair, older, newer, shared.known);
            added.map_err(|refusal| refusal.to_string())?;
        }
        let node = Node::new(number, id, registered, shared, now);
        self.nodes.push(node);
        Ok(())
    }

    /// The name of the Head.
    pub fn id(&self) -> Id {
        self.identity.id()
    }

    /// Whether it belongs to a realm.
    pub fn has_realm(&self) -> bool {
        self.membership.is_some()
    }

    /// What it needs from outside.
    pub fn around(&mut self) -> &mut S {
        &mut self.around
    }

    // What arrives

    /// Takes a datagram from this address. The reply to it goes out with the next call.
    pub fn receive(&mut self, now: u64, from: SocketAddr, datagram: &[u8]) {
        self.replies(now);
        let mut nodes = self.nodes.iter_mut();
        if let Some(node) = nodes.find(|node| node.is_for(from, datagram)) {
            return node.receive(now, &mut self.around, from, datagram);
        }
        // It belongs to no session.
        let mut random = [0; RANDOM_SIZE];
        self.around.random(&mut random);
        let received = self.handshakes.receive(now, from, datagram, &mut random);
        if let Ok(Received::Store(store)) = received {
            let (number, ticket) = (store.node, store.ticket);
            let (older, newer) = (store.older.cloned(), store.newer.clone());
            let node = self.nodes.iter_mut().find(|node| node.number == number);
            if node.is_some_and(|node| !node.may_shake_hands(now)) {
                self.handshakes.stored(now, number, ticket, false);
                return;
            }
            self.stores(now, number, ticket, (older, newer), Some(from));
        }
    }

    /// Stores the shared keys of a node. After a handshake, `from` is where its last message came
    /// from. The node gets its answer only when this has worked.
    fn stores(
        &mut self,
        now: u64,
        number: u32,
        ticket: Ticket,
        (older, newer): (Option<Key>, Key),
        from: Option<SocketAddr>,
    ) {
        let Some(node) = self.nodes.iter_mut().find(|node| node.number == number) else {
            return;
        };
        let Some(before) = &node.shared else {
            return;
        };
        let mut known = node.addresses();
        if from.is_some() && from != known.seen {
            known.other = known.seen.or(known.other);
            known.seen = from;
        }
        let shared = Shared {
            first_name: before.first_name,
            is_first: false,
            older,
            newer,
            known,
        };
        let file = file_of(Shared::FOLDER, &node.id);
        let is_stored = self.around.store(&file, &shared.write());
        if is_stored {
            node.shared = Some(shared);
        }
        let session = self.handshakes.stored(now, number, ticket, is_stored);
        if let Some(session) = session {
            node.has_session(now, &mut self.around, &session);
        }
    }

    /// Does everything that is due, and returns the time until which there is nothing more, unless
    /// something else happens.
    pub fn poll(&mut self, now: u64) -> Option<u64> {
        loop {
            // The handshakes come first. The last message of one has to be there before anything
            // under the new session, or the node does not know that yet, and all of it goes out
            // again.
            self.shake_hands(now);
            let mut until = None;
            for node in self.nodes.iter_mut().filter(|node| !node.is_out) {
                if let Some(health) = node.health() {
                    self.handshakes.look_at(now, node.number, &health);
                }
                if self.handshakes.doubts(node.number) {
                    node.is_called();
                }
                until = sooner(until, node.go_on(now, &mut self.around));
                if let Some(health) = node.health() {
                    self.handshakes.look_at(now, node.number, &health);
                }
            }
            // And they come last, because of what has just been learned about the sessions.
            let (next, has_wish) = self.shake_hands(now);
            if !has_wish {
                self.until = sooner(until, next);
                return self.until;
            }
        }
    }

    /// The replies to what came before go out. But if the time for something else has come, that
    /// waits until everything is taken in that has arrived.
    fn replies(&mut self, now: u64) {
        if self.until.is_none_or(|until| now < until) {
            self.poll(now);
        }
    }

    /// Does what is due for the handshakes. Returns when there is more, and whether a node has to
    /// be asked for a new session.
    fn shake_hands(&mut self, now: u64) -> (Option<u64>, bool) {
        let mut has_wish = false;
        loop {
            match self.handshakes.poll(now) {
                Due::Send(to, datagram) => self.around.send(to, datagram),
                // The old key of a node goes, because the node has shown that it has the new one.
                Due::Store(store) => {
                    let (number, ticket) = (store.node, store.ticket);
                    let keys = (store.older.cloned(), store.newer.clone());
                    self.stores(now, number, ticket, keys, None);
                }
                Due::Renew(number) => {
                    let mut nodes = self.nodes.iter_mut();
                    if let Some(node) = nodes.find(|node| node.number == number) {
                        node.needs_renewal();
                        has_wish = true;
                    }
                }
                Due::Wait(time) => return (Some(time), has_wish),
                Due::Idle => return (None, has_wish),
            }
        }
    }

    // What the owner wants

    /// The owner wants something. The answers go to this connection.
    pub fn asked(&mut self, now: u64, client: u64, ask: Ask) {
        self.replies(now);
        let result = match ask {
            Ask::Who => {
                let membership = self.membership.as_ref();
                Ok(Reply::Head(HeadView {
                    key: self.identity.session_key.clone(),
                    record_key: self.identity.record_key.clone(),
                    membership: membership.map(|it| (it.root.clone(), it.credential.clone())),
                }))
            }
            Ask::Join { root, credential } => self.joins(now, Membership { root, credential }),
            Ask::Admit {
                name,
                tags,
                key,
                descriptor,
            } => self.admits(now, name, tags, &key, descriptor),
            Ask::Nodes if !self.has_realm() => Err(Why::NoRealm),
            Ask::Nodes => {
                for node in &self.nodes {
                    let view = Reply::Node(Box::new(node.view(now)));
                    self.around.tell(client, view);
                }
                for (id, why) in &self.left_out {
                    let left_out = Reply::LeftOut(id.clone(), why.clone());
                    self.around.tell(client, left_out);
                }
                Ok(Reply::Done)
            }
            Ask::Node(name) => match self.find(&name) {
                Ok(at) => {
                    let view = Reply::Node(Box::new(self.nodes[at].view(now)));
                    self.around.tell(client, view);
                    Ok(Reply::Done)
                }
                Err(why) => Err(why),
            },
            Ask::Want {
                node,
                hash,
                since,
                want,
            } => match self.find(&node) {
                Ok(at) => {
                    let node = &mut self.nodes[at];
                    // Nobody can have wanted it in the future.
                    let times = (now, since.min(now));
                    return node.is_wanted(times, &mut self.around, client, &hash, want);
                }
                Err(why) => Err(why),
            },
            Ask::Follow { node, number } => {
                let watched = self.find(&node).and_then(|at| {
                    self.nodes[at].is_watched(now, &mut self.around, client, number)
                });
                match watched {
                    Ok(()) => return,
                    Err(why) => Err(why),
                }
            }
            Ask::Approve { node, hash } => self
                .find(&node)
                .and_then(|at| self.nodes[at].is_approved(now, &mut self.around, &hash))
                .map(|()| Reply::Done),
            Ask::Withdraw(name) => match (self.find(&name), id_of(&name)) {
                (Ok(at), _) => {
                    let id = self.nodes[at].id;
                    return self.withdraws(now, client, id, Some(at));
                }
                (Err(_), Some(id)) if id == self.identity.id() => Err(Why::KnownKey),
                // Nothing else may be known of a node that was left out.
                (Err(_), Some(id)) => {
                    let at = self.nodes.iter().position(|node| node.id == id);
                    return self.withdraws(now, client, id, at);
                }
                (Err(why), None) => Err(why),
            },
            Ask::Log(count) => {
                let lines = self.around.last_lines(count as usize);
                for some in lines.chunks(LINES_AT_ONCE) {
                    self.around.tell(client, Reply::Lines(some.to_vec()));
                }
                Ok(Reply::Done)
            }
        };
        self.around
            .tell(client, result.unwrap_or_else(Reply::Refused));
    }

    /// Nobody waits for an answer over this connection any more.
    pub fn left(&mut self, now: u64, client: u64) {
        for node in &mut self.nodes {
            node.is_left(now, &mut self.around, client);
        }
    }

    /// The node with this name. A name is free again when its node is withdrawn, so that one counts
    /// only if there is no other.
    fn find(&self, name: &str) -> Result<usize, Why> {
        let is_called = |node: &Node| node.registered.name == name;
        let mut all = self.nodes.iter();
        let present = all.position(|node| is_called(node) && !node.is_withdrawn);
        let last = || self.nodes.iter().rposition(is_called);
        present.or_else(last).ok_or(Why::NoNode)
    }

    /// The owner has made a realm, and its root has signed a credential for this Head.
    fn joins(&mut self, now: u64, new: Membership) -> Result<Reply, Why> {
        match &self.membership {
            // The answer got lost.
            Some(membership) if *membership == new => return Ok(Reply::Done),
            Some(_) => return Err(Why::HasRealm),
            None => {}
        }
        let checked = check_own(&self.identity, &new);
        checked.map_err(|refusal| Why::Credential(refusal.name().into()))?;
        // First the set of withdrawn nodes, although it is empty. So if there is a realm and no
        // such file, somebody has lost it.
        if !self.around.store(Withdrawn::FILE, &self.withdrawn.write())
            || !self.around.store(Membership::FILE, &new.write())
        {
            return Err(Why::NotStored);
        }
        self.membership = Some(new);
        self.around.log("the Head belongs to a realm now");
        // There are some only if its credential was lost.
        if let Err(error) = self.brings_all_back(now) {
            self.around.log(&format!("no node is back: {error}"));
        }
        Ok(Reply::Done)
    }

    /// Admits a node (`spec/01-credentials.md`, section 3.3). Whoever has asked for that has seen
    /// the device and what it offers.
    fn admits(
        &mut self,
        now: u64,
        name: String,
        tags: Vec<String>,
        key: &[u8],
        descriptor: Vec<u8>,
    ) -> Result<Reply, Why> {
        let refused = |refusal: Refusal| Why::Credential(refusal.name().into());
        let membership = self.membership.clone().ok_or(Why::NoRealm)?;
        // If it does not accept its own credential, nobody else would accept what it signs.
        check_own(&self.identity, &membership).map_err(refused)?;

        let key = PublicKey::read(key).map_err(refused)?;
        let root = Root::read(&membership.root).map_err(refused)?;
        let is_of_head = [&self.identity.session_key, &self.identity.record_key];
        if root.keys().any(|other| other == key) || is_of_head.contains(&&key.encoded().to_vec()) {
            return Err(Why::KnownKey);
        }
        let id = key.id();
        if self.withdrawn.0.contains(&id) {
            return Err(Why::Withdrawn);
        }
        // Until its first handshake a node may not have got anything, because the power has failed
        // or the pipe has broken. After that it is in order, and this must not touch its keys.
        let known = self.nodes.iter().position(|node| node.id == id);
        if known.is_some_and(|at| {
            let shared = self.nodes[at].shared.as_ref();
            shared.is_some_and(|shared| !shared.is_first)
        }) {
            return Err(Why::KnownNode);
        }
        if !is_name(&name) {
            return Err(Why::NoName);
        }
        if self.find(&name).is_ok_and(|at| {
            let node = &self.nodes[at];
            node.id != id && !node.is_withdrawn
        }) {
            return Err(Why::NameTaken);
        }
        if let Err(refusal) = Descriptor::read(&descriptor) {
            return Err(Why::Descriptor(refusal.name().into()));
        }

        let credential = self.signs(&membership, &key, &tags).map_err(refused)?;
        // Like any reader, before it goes out. And it has to be for this node.
        let checked = check_node(&membership, &self.withdrawn, &credential).map_err(refused)?;
        if checked != id {
            return Err(Why::Credential(Refusal::Failed.name().into()));
        }

        let registered = Registered {
            name,
            tags,
            credential: credential.clone(),
            descriptor,
            standing: Standing::InUse,
        };
        // First the registry, and only then anything goes out. Otherwise a loss of power could
        // leave a credential in the world that nobody can withdraw.
        let file = file_of(Registered::FOLDER, &id);
        if !self.around.store(&file, &registered.write()) {
            return Err(Why::NotStored);
        }
        // Its entry could not be read before, and now there is another one.
        self.left_out.retain(|(other, _)| *other != id.to_string());
        // If it is admitted once more, it gets the same key once more. The node may have stored
        // that the last time, and only its answer got lost.
        let around = &mut self.around;
        let before = known.and_then(|at| self.nodes[at].shared.clone());
        let shared =
            before.unwrap_or_else(|| Shared::make(&mut |bytes: &mut [u8]| around.random(bytes)));
        let is_stored = self
            .around
            .store(&file_of(Shared::FOLDER, &id), &shared.write());
        if let Some(at) = known {
            let mut before = self.nodes.remove(at);
            self.handshakes.remove(before.number);
            before.ends_everything(now, &mut self.around, &Why::AdmittedAgain);
        }
        let admission = Admission {
            root: membership.root,
            head: membership.credential,
            credential,
            key_name: shared.first_name,
            key: Secret::from(shared.newer.secret()),
            address: self.address,
        };
        let line = format!("{}: admitted, with the ID {id}", registered.name);
        // Without its keys it stands in the registry, and the owner admits it once more.
        let shared = is_stored.then_some(shared);
        let added = self.adds(now, id, registered, shared);
        if !is_stored || added.is_err() {
            return Err(Why::NotStored);
        }
        self.around.log(&line);
        Ok(Reply::Admitted(admission))
    }

    fn signs(
        &mut self,
        membership: &Membership,
        key: &PublicKey<'_>,
        tags: &[String],
    ) -> Result<Vec<u8>, Refusal> {
        let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
        let draft = Draft {
            realm: Root::read(&membership.root)?.realm(),
            key,
            tags: &tags,
            holder: DraftHolder::Extension {
                signer: self.identity.id(),
            },
        };
        let mut random = [0; 32];
        self.around.random(&mut random);
        let signing = self.identity.signing()?;
        let signer = Signer {
            key: &signing,
            random: &random,
        };
        let mut space = [0; MAX_SIZE];
        Ok(draft.sign(&[signer], &mut space)?.to_vec())
    }

    /// Withdraws a node, for good (`spec/01-credentials.md`, section 5.1). The order is the point:
    /// no request goes to the node any more, then it is stored, then people hear of it, and then
    /// the keys go. If the power fails in between, the next start goes on.
    ///
    /// There is no place `at` for a node that was left out.
    fn withdraws(&mut self, now: u64, client: u64, id: Id, at: Option<usize>) {
        let mut name = id.to_string();
        if let Some(at) = at {
            let node = &mut self.nodes[at];
            name.clone_from(&node.registered.name);
            self.handshakes.remove(node.number);
            node.stops();
        }

        // What stands there already was written by this Head, at its start or since.
        let is_stored = self.withdrawn.0.contains(&id) || {
            let mut withdrawn = self.withdrawn.clone();
            withdrawn.0.push(id);
            let is_stored = self.around.store(Withdrawn::FILE, &withdrawn.write());
            if is_stored {
                self.withdrawn = withdrawn;
            }
            is_stored
        };
        let (line, reply, why) = match is_stored {
            true => ("withdrawn", Reply::Done, Why::Withdrawn),
            false => (
                "it cannot be stored that it is withdrawn",
                Reply::Refused(Why::NotWithdrawn),
                Why::NotWithdrawn,
            ),
        };
        self.around.log(&format!("{name}: {line}"));
        self.around.tell(client, reply);
        if let Some(at) = at {
            let node = &mut self.nodes[at];
            node.is_withdrawn |= is_stored;
            node.ends_everything(now, &mut self.around, &why);
        }
        if !is_stored {
            return;
        }

        self.left_out.retain(|(other, _)| *other != id.to_string());
        if let Some(at) = at {
            self.nodes[at].shared = None;
        }
        if !self.around.erase(&file_of(Shared::FOLDER, &id)) {
            // The next start tries it again. No handshake with them succeeds any more.
            self.around
                .log(&format!("{name}: its shared keys cannot be erased"));
        }
    }
}
