// SPDX-License-Identifier: MIT OR Apache-2.0

//! `nona`, the command line for a Nona realm.
//!
//! The command line is the first human interface (ADR-0024). It is the owner's program: it alone
//! has the root key. For everything that concerns a node it asks the Head, `nonad`, whose gate
//! decides. It makes words out of the numbers that come back.

mod connection;
mod owner;
mod pipe;
mod words;

use std::io::{BufRead as _, Write as _};
use std::process::ExitCode;

use nona_capability::Request;
use nona_credential::{Key, MOST_TAGS, is_tag};
use nona_local::Place;
use nona_local::random::Random;
use nona_local::talk::{Ask, NodeView, Outcome, Reply, Standing, Want, Why};
use nona_local::text::is_name;

use connection::{Answers, Failure, ask, descriptor, node};
use owner::{Owner, Realm};
use pipe::Newcomer;
use words::for_terminal;

const USAGE: &str = "\
Usage: nona [--folder FOLDER] COMMAND

  init                        makes a realm, and makes the Head there its first one
  admit [--yes] NAME [--tag TAG]... PROGRAM [WORD]...
                              admits the node that this program is
  nodes                       shows all nodes
  show NODE                   shows what a node offers, and how it is
  read NODE WHAT              asks a node how something is
  write NODE WHAT VALUE...    sets something, for example: write lamp switch on
  invoke NODE WHAT [VALUE]... lets a node do something, for example: invoke lamp toggle
  follow NODE [WHAT]          shows what changes, until you stop it
  approve NODE                shows what a node offers now, and approves it
  withdraw NODE               throws a node out of the realm, for good. Its ID will do as well
  log [COUNT]                 shows the last 20 lines of the log, or so many

  A command is good for ten seconds. If you press Ctrl-C before it goes out, it does not.
  WHAT is the number of a capability, or its name if the node has only one of them.
  --yes takes your agreement for granted. It also goes behind init, approve and withdraw.
  The realm is in FOLDER, or in NONA_FOLDER, or in ~/.nona.

It ends with 0 if it is done, 1 if nothing has come of it, 2 if it does not understand you,
and 3 if nobody knows whether a command was carried out.";

/// How it can end, apart from success and a command that nobody understands.
const NOTHING: u8 = 1;
const NOBODY_KNOWS: u8 = 3;

/// One line that identifies this build.
fn version_line() -> String {
    format!(
        "nona {} (protocol version {})",
        env!("CARGO_PKG_VERSION"),
        nona_proto::PROTOCOL_VERSION
    )
}

/// What the owner wants.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Init,
    Admit {
        name: String,
        tags: Vec<String>,
        program: Vec<String>,
    },
    Nodes,
    Show(String),
    Read(String, String),
    Write(String, String, Vec<String>),
    Invoke(String, String, Vec<String>),
    Follow(String, Option<String>),
    Approve(String),
    Withdraw(String),
    Log(u32),
    Version,
    Help,
}

/// The command line, once it makes sense.
#[derive(Debug, PartialEq, Eq)]
struct Line {
    folder: Option<String>,
    /// The owner agrees to whatever would be asked.
    yes: bool,
    command: Command,
}

fn parse(words: &[String]) -> Result<Line, String> {
    let mut words = words.iter().cloned().peekable();
    let mut folder = None;
    if words.next_if(|word| word == "--folder").is_some() {
        folder = Some(words.next().ok_or("--folder needs a folder")?);
    }
    let Some(command) = words.next() else {
        return Ok(Line {
            folder,
            yes: false,
            command: Command::Help,
        });
    };
    let mut yes = false;
    let command = if command == "admit" {
        // Behind the name of the program everything belongs to that, whatever it looks like.
        let (mut name, mut tags) = (None, Vec::new());
        let program = loop {
            let word = words
                .next()
                .ok_or("say how to call the node, and which program it is")?;
            match &word[..] {
                "--yes" => yes = true,
                "--tag" => tags.push(words.next().ok_or("--tag needs a tag")?),
                _ if word.starts_with("--") => return Err(format!("what is {word}?")),
                _ if name.is_none() => name = Some(word),
                _ => break std::iter::once(word).chain(words).collect(),
            }
        };
        let name = name.unwrap_or_default();
        Command::Admit {
            name,
            tags,
            program,
        }
    } else {
        if words
            .peek()
            .is_some_and(|word| ["--help", "-h"].contains(&&word[..]))
            || command == "help"
        {
            let (yes, command) = (false, Command::Help);
            return Ok(Line {
                folder,
                yes,
                command,
            });
        }
        let can_agree = ["init", "approve", "withdraw"].contains(&&command[..]);
        let mut rest: Vec<String> = Vec::new();
        for word in words {
            match can_agree && word == "--yes" {
                true => yes = true,
                false => rest.push(word),
            }
        }
        understand(&command, rest)?
    };
    Ok(Line {
        folder,
        yes,
        command,
    })
}

fn understand(command: &str, mut rest: Vec<String>) -> Result<Command, String> {
    let more = |least: usize| rest.len() >= least;
    let is_complete = match command {
        "show" | "approve" | "withdraw" => rest.len() == 1,
        "read" => rest.len() == 2,
        "write" => more(3),
        "invoke" => more(2),
        "follow" => more(1) && !more(3),
        "log" => !more(2),
        _ => rest.is_empty(),
    };
    let known = [
        "init",
        "nodes",
        "show",
        "read",
        "write",
        "invoke",
        "follow",
        "approve",
        "withdraw",
        "log",
        "--version",
        "-V",
        "--help",
        "-h",
        "help",
    ];
    if !known.contains(&command) {
        return Err(format!("what is {command}?"));
    }
    if rest.first().is_some_and(|word| word == "--folder") {
        return Err(format!("--folder stands in front of {command}"));
    }
    if !is_complete {
        return Err(format!("{command} does not go with these words"));
    }
    let values = rest.split_off(rest.len().min(2));
    let mut words = rest.into_iter();
    let mut next = || words.next().unwrap_or_default();
    Ok(match command {
        "init" => Command::Init,
        "nodes" => Command::Nodes,
        "show" => Command::Show(next()),
        "read" => Command::Read(next(), next()),
        "write" => Command::Write(next(), next(), values),
        "invoke" => Command::Invoke(next(), next(), values),
        "follow" => Command::Follow(next(), words.next()),
        "approve" => Command::Approve(next()),
        "withdraw" => Command::Withdraw(next()),
        "log" => {
            let count = words.next().unwrap_or("20".into());
            let count = count.parse();
            Command::Log(count.map_err(|_| "log needs a whole number of lines")?)
        }
        "--version" | "-V" => Command::Version,
        _ => Command::Help,
    })
}

fn main() -> ExitCode {
    // Whoever has given a command has given it now.
    let since = nona_clock::now();
    let line = match nona_local::words().and_then(|words| parse(&words)) {
        Ok(line) => line,
        Err(error) => {
            complain(&format!("{error}\n\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    match run(line, since) {
        Ok(code) => code,
        Err(failure) if failure.nobody_knows => nobody_knows(&failure.text),
        Err(failure) => {
            complain(&failure.text);
            ExitCode::from(NOTHING)
        }
    }
}

/// Shows a line. If nobody reads the output any more, that is no reason to leave something undone.
fn say(line: &str) {
    _ = writeln!(std::io::stdout(), "{line}");
}

/// Says what is wrong. If nobody reads that, there is still the number with which this ends.
fn complain(line: &str) {
    _ = writeln!(std::io::stderr(), "nona: {line}");
}

/// Whether the owner agrees. Anything but a yes is a no.
fn agrees(question: &str, yes: bool) -> Result<(), String> {
    if yes {
        return Ok(());
    }
    let mut output = std::io::stdout();
    _ = write!(output, "{question} [y/N] ").and_then(|()| output.flush());
    let mut answer = String::new();
    _ = std::io::stdin().lock().read_line(&mut answer);
    match &answer.trim().to_lowercase()[..] {
        "y" | "yes" => Ok(()),
        _ => Err("nothing has changed".into()),
    }
}

fn misunderstood() -> Failure {
    words::why(&Why::Misunderstood).into()
}

fn run(line: Line, since: u64) -> Result<ExitCode, Failure> {
    let Line {
        folder,
        yes,
        command,
    } = line;
    let place = || Place::find(folder.as_deref());
    match command {
        Command::Version => say(&version_line()),
        Command::Help => say(USAGE),
        Command::Init => init(&place()?, yes)?,
        Command::Admit {
            name,
            tags,
            program,
        } => admit(&place()?, yes, name, tags, &program)?,
        Command::Nodes => nodes(&place()?)?,
        Command::Show(name) => show(&place()?, &name)?,
        Command::Read(name, what) => return read(&place()?, &name, &what, since),
        Command::Write(name, what, values) => {
            return command_to(&place()?, &name, &what, &values, false, since);
        }
        Command::Invoke(name, what, values) => {
            return command_to(&place()?, &name, &what, &values, true, since);
        }
        Command::Follow(name, what) => follow(&place()?, &name, what.as_deref())?,
        Command::Approve(name) => approve(&place()?, yes, name)?,
        Command::Withdraw(name) => withdraw(&place()?, yes, name)?,
        Command::Log(count) => {
            let mut answers = Answers::to(&place()?, &Ask::Log(count))?;
            loop {
                match answers.next()? {
                    Reply::Lines(lines) => lines.iter().for_each(|line| say(&for_terminal(line))),
                    Reply::Done => break,
                    _ => return Err(misunderstood()),
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Makes a realm with its root key, and signs the credential of its first Head.
///
/// Whatever interrupts this, it can be done again: the realm and the credential are stored before
/// anybody gets something.
fn init(place: &Place, yes: bool) -> Result<(), Failure> {
    let owner = Owner::open(place)?;
    let Reply::Head(head) = ask(place, &Ask::Who)? else {
        return Err(misunderstood());
    };
    let id = Key::read(&head.key).map_err(|refusal| refusal.to_string())?;
    let id = id.id();
    let mut random = Random::open().map_err(|error| error.to_string())?;
    let mut realm = match owner.read()? {
        Some(realm) => realm,
        None if head.membership.is_some() => {
            return Err("this Head belongs to a realm whose root key is not here".into());
        }
        None => {
            say(&format!("The Head there has the ID {id}."));
            say("Please compare it with the one that nonad shows.");
            agrees("Make a new realm, with this Head as its first one?", yes)?;
            Realm::make(&mut random).map_err(|refusal| refusal.to_string())?
        }
    };
    if realm.heads.is_empty() {
        let keys = [&head.key[..], &head.record_key];
        let added = realm.adds("head", keys, &mut random);
        added.map_err(|refusal| refusal.to_string())?;
    }
    // Before the credential goes out, and also if the Head was in there already. Somebody can have
    // interrupted this the last time before it was on the disk.
    owner.store(&realm)?;
    let known = realm.heads.iter().find(|known| known.id == id);
    let known = known.ok_or(
        "this realm has another Head, and a second one is not possible yet. If you do not have that \
         one any more, make a new realm in another folder",
    )?;
    let join = Ask::Join {
        root: realm.root.clone(),
        credential: known.credential.clone(),
    };
    ask(place, &join)?;
    let name = realm.id().map_err(|refusal| refusal.to_string())?;
    say(&format!("The realm has the ID {name}. Its Head is ready."));
    say(&format!(
        "\nITS ROOT KEY LIES IN A FILE: {}\n\
         Whoever reads that file owns the realm. That is good enough to try things out. No realm\n\
         that is to last may begin like this.",
        owner.file().display()
    ));
    Ok(())
}

/// Admits the simulated node through a pipe.
fn admit(
    place: &Place,
    yes: bool,
    name: String,
    tags: Vec<String>,
    program: &[String],
) -> Result<(), Failure> {
    // Before the owner looks at anything: is there a Head that can admit it?
    match ask(place, &Ask::Who)? {
        Reply::Head(head) if head.membership.is_some() => {}
        _ => return Err(words::why(&Why::NoRealm).into()),
    }
    if !is_name(&name) {
        return Err(words::why(&Why::NoName).into());
    }
    let is_right = |tag: &String| is_tag(tag.as_bytes());
    let is_once = |(at, tag)| !tags[..at].contains(tag);
    if tags.len() > MOST_TAGS || !tags.iter().all(is_right) || !tags.iter().enumerate().all(is_once)
    {
        return Err(
            "a node can have eight tags, each of them once. A tag has 1 to 32 characters from a \
             to z, 0 to 9 and -, and does not begin with a hyphen"
                .into(),
        );
    }
    say("This is a stand-in for the demo, and NOT the ceremony by which real nodes will join.\n");
    let node = Newcomer::start(program)?;
    let id = Key::read(&node.key).map_err(|refusal| refusal.to_string())?;
    let offer = descriptor(&node.descriptor)?;
    say(&format!("The node has the ID {}", id.id()));
    say(&format!("It says that it is: {}", words::facts(&offer)));
    say("It offers:");
    words::offer(&offer).iter().for_each(|line| say(line));
    let question = format!("Admit it as {}?", for_terminal(&name));
    agrees(&question, yes)?;
    let admit = Ask::Admit {
        name: name.clone(),
        tags,
        key: node.key.clone(),
        descriptor: node.descriptor.clone(),
    };
    // The key that the two share passes through here once, and is wiped with this.
    let Reply::Admitted(admission) = ask(place, &admit)? else {
        return Err(misunderstood());
    };
    node.joins(&admission)?;
    say(&format!(
        "\n{} is admitted. It looks for its Head at {}.",
        for_terminal(&name),
        admission.address
    ));
    Ok(())
}

fn standing(view: &NodeView) -> String {
    match (&view.standing, view.heard) {
        (Standing::Withdrawn, _) => "withdrawn".into(),
        (Standing::OutForNow, _) => {
            "OUT FOR NOW: the Head could not store that it is withdrawn. Withdraw it once more"
                .into()
        }
        (Standing::SetAside(_), _) => {
            "SET ASIDE: it offers something else, and waits for your approval".into()
        }
        (Standing::Approved, _) => "set aside, until it shows what you have approved".into(),
        (Standing::Unusable(name), _) => {
            let why = words::why(&Why::Descriptor(name.clone()));
            format!("SET ASIDE: {why}")
        }
        (Standing::WithoutKeys, _) => {
            format!("CANNOT BE REACHED: {}", words::why(&Why::NoKeys))
        }
        (Standing::InUse, None) => "not connected".into(),
        (Standing::InUse, Some(heard)) => {
            let how = match view.is_silent {
                true => "DID NOT ANSWER the last time",
                false => "connected",
            };
            format!("{how}, heard {}", words::ago(heard))
        }
    }
}

/// Every node, and the ID of each that the Head could not read, with the reason.
type AllNodes = (Vec<NodeView>, Vec<(String, String)>);

fn all_nodes(place: &Place) -> Result<AllNodes, Failure> {
    let mut answers = Answers::to(place, &Ask::Nodes)?;
    let (mut all, mut left_out) = (Vec::new(), Vec::new());
    loop {
        match answers.next()? {
            Reply::Node(view) => all.push(*view),
            Reply::LeftOut(id, why) => left_out.push((id, why)),
            Reply::Done => return Ok((all, left_out)),
            _ => return Err(misunderstood()),
        }
    }
}

fn nodes(place: &Place) -> Result<(), Failure> {
    let (mut all, left_out) = all_nodes(place)?;
    all.sort_by(|one, other| one.name.cmp(&other.name));
    if all.is_empty() && left_out.is_empty() {
        say("There is no node yet.");
    }
    for view in all {
        say(&format!(
            "{:<16} {}…  {}",
            for_terminal(&view.name),
            words::hex(&view.id[..4]),
            standing(&view)
        ));
    }
    for (id, why) in left_out {
        let (id, why) = (for_terminal(&id), for_terminal(&why));
        say(&format!(
            "LEFT OUT: the Head cannot use what it has stored about the node with the ID\n\
             {id} ({why}).\n\
             This throws it out of the realm: nona withdraw ID"
        ));
    }
    Ok(())
}

fn show(place: &Place, name: &str) -> Result<(), Failure> {
    let view = node(place, name)?;
    let offer = descriptor(&view.descriptor)?;
    say(&for_terminal(&view.name));
    say(&format!("  ID      {}", words::hex(&view.id)));
    if !view.tags.is_empty() {
        say(&format!(
            "  tags    {}",
            for_terminal(&view.tags.join(", "))
        ));
    }
    say(&format!("  is      {}", words::facts(&offer)));
    say(&format!("  state   {}", standing(&view)));
    say("  offers");
    for (number, capability) in offer.capabilities() {
        say(&format!("{number:>5}  {}", words::capability(&capability)));
        let known = view.states.iter().find(|(other, _)| *other == number);
        if let Some((_, state)) = known {
            say(&format!("       now: {}", words::state(&capability, state)));
        }
    }
    Ok(())
}

/// Asks the node, and not the memory of the Head: news can be old.
fn read(place: &Place, name: &str, what: &str, since: u64) -> Result<ExitCode, Failure> {
    let view = node(place, name)?;
    let offer = descriptor(&view.descriptor)?;
    let (number, capability) = words::find(&offer, what)?;
    let want = Ask::Want {
        node: name.into(),
        hash: *offer.hash(),
        since,
        want: Want::Read(number),
    };
    match ask(place, &want)? {
        Reply::State(_, state) => {
            say(&words::state(&capability, &state));
            Ok(ExitCode::SUCCESS)
        }
        Reply::NoState(_, cause) => Err(words::cause(&cause).into()),
        _ => Err(misunderstood()),
    }
}

fn nobody_knows(why: &str) -> ExitCode {
    complain(&format!("NOBODY KNOWS whether it was carried out: {why}"));
    ExitCode::from(NOBODY_KNOWS)
}

/// Writes a property or invokes an action, and says what has come of it.
fn command_to(
    place: &Place,
    name: &str,
    what: &str,
    values: &[String],
    is_action: bool,
    since: u64,
) -> Result<ExitCode, Failure> {
    let view = node(place, name)?;
    let offer = descriptor(&view.descriptor)?;
    let (number, capability) = words::find(&offer, what)?;
    // Whether this is possible at all is a better answer than one about the values.
    let wanted = match &capability.kind {
        nona_capability::Kind::Property(property) if !is_action => property.values,
        nona_capability::Kind::Action(action) if is_action => action.arguments,
        _ => return Err(words::why(&Why::NotOffered("method".into())).into()),
    };
    let values = words::read_values(&wanted, values)?;
    {
        // The Head decides. But what the descriptor rules out can be said right here.
        let them: Vec<_> = values.iter().map(|value| value.value()).collect();
        let request = match is_action {
            true => Request::Invoke(number, &them),
            false => Request::Write(number, &them),
        };
        let checked = offer.check(&request);
        checked.map_err(|refusal| words::why(&Why::NotOffered(refusal.name().into())))?;
    }
    let want = match is_action {
        true => Want::Invoke(number, values),
        false => Want::Write(number, values),
    };
    let mut answers = Answers::to(
        place,
        &Ask::Want {
            node: name.into(),
            hash: *offer.hash(),
            since,
            want,
        },
    )?;
    // Until there is an answer, nobody knows what comes of it, also if the Head ends in between.
    let mut code = None;
    loop {
        let answer = match answers.next() {
            Ok(answer) => answer,
            // What has come of it can have been said before.
            Err(failure) => return code.ok_or(failure),
        };
        match answer {
            Reply::Outcome(Outcome::Done(results)) => {
                code = Some(ExitCode::SUCCESS);
                say(&match results.is_empty() {
                    true => "done".into(),
                    false => format!("done: {}", words::results(&capability, &results)),
                });
            }
            Reply::Outcome(Outcome::Nothing(cause)) => {
                complain(&format!("nothing has come of it: {}", words::cause(&cause)));
                code = Some(ExitCode::from(NOTHING));
            }
            Reply::Outcome(Outcome::Unknown(cause)) => {
                code = Some(nobody_knows(&words::cause(&cause)));
            }
            // That comes only if nobody knows.
            Reply::State(number, state) => {
                if let Some(about) = offer.capability(number) {
                    let now = words::state(&about, &state);
                    say(&format!("{} is now: {now}", words::name_of(about.what)));
                }
            }
            Reply::NoState(_, cause) => {
                let cause = words::cause(&cause);
                complain(&format!("how it is now, nobody knows either: {cause}"));
            }
            Reply::Done => return code.ok_or_else(misunderstood),
            _ => return Err(misunderstood()),
        }
    }
}

fn follow(place: &Place, name: &str, what: Option<&str>) -> Result<(), Failure> {
    let view = node(place, name)?;
    let offer = descriptor(&view.descriptor)?;
    let number = what.map(|what| words::find(&offer, what)).transpose()?;
    let follow = Ask::Follow {
        node: name.into(),
        number: number.map(|(number, _)| number),
    };
    if view.standing == Standing::InUse {
        if view.heard.is_none() || view.is_silent {
            let (name, how) = (for_terminal(name), standing(&view));
            complain(&format!(
                "{name}: {how}. This goes on as soon as the node says something"
            ));
        }
        // The Head begins with what it knows, and says nothing about the rest.
        let is_unknown = |other| view.states.iter().all(|(known, _)| *known != other);
        for (other, it) in offer.capabilities() {
            let is_wanted = number.is_none_or(|(number, _)| number == other);
            if is_wanted && it.report().is_some() && is_unknown(other) {
                say(&format!("{}: not known yet", words::name_of(it.what)));
            }
        }
    }
    let mut answers = Answers::to(place, &follow)?;
    loop {
        let (number, state) = match answers.next()? {
            Reply::State(number, state) => (number, Ok(state)),
            Reply::NoState(number, cause) => (number, Err(cause)),
            _ => return Err(misunderstood()),
        };
        let Some(capability) = offer.capability(number) else {
            continue;
        };
        let now = match &state {
            Ok(state) => words::state(&capability, state),
            Err(cause) => format!("not known now: {}", words::cause(cause)),
        };
        let line = format!("{}: {now}", words::name_of(capability.what));
        if writeln!(std::io::stdout(), "{line}").is_err() {
            // This goes on for as long as somebody reads it.
            return Ok(());
        }
    }
}

fn approve(place: &Place, yes: bool, name: String) -> Result<(), Failure> {
    let view = node(place, &name)?;
    let shown = match &view.standing {
        Standing::SetAside(shown) => shown,
        other => {
            let why = match other {
                Standing::Withdrawn => Why::Withdrawn,
                Standing::Unusable(name) => Why::Descriptor(name.clone()),
                Standing::WithoutKeys => Why::NoKeys,
                _ => Why::NothingWaits,
            };
            return Err(words::why(&why).into());
        }
    };
    let (old, new) = (descriptor(&view.descriptor)?, descriptor(shown)?);
    say(&format!(
        "{} offers something else now:",
        for_terminal(&name)
    ));
    words::differences(&old, &new)
        .iter()
        .for_each(|line| say(line));
    agrees("Approve this?", yes)?;
    // The approval is for what was shown here, and for nothing else.
    let hash = *new.hash();
    ask(place, &Ask::Approve { node: name, hash })?;
    say(
        "Approved. If the node runs, the Head looks at it within ten seconds. Then it works again.",
    );
    Ok(())
}

fn withdraw(place: &Place, yes: bool, name: String) -> Result<(), Failure> {
    let shown = for_terminal(&name);
    let id = match words::unhex(&name) {
        // The Head may know nothing else of it. But one digit can be wrong as well.
        Some(id) if id.len() == 32 => {
            let (all, left_out) = all_nodes(place)?;
            let name = words::hex(&id);
            let is_left_out = left_out.iter().any(|(other, _)| *other == name);
            if !is_left_out && !all.iter().any(|view| view.id[..] == id[..]) {
                say("The Head does not know a node with this ID.");
            }
            name
        }
        _ => {
            let id = words::hex(&node(place, &name)?.id);
            say(&format!("{shown} has the ID {id}"));
            id
        }
    };
    agrees(
        &format!("Withdraw {shown}? That is for good, and the node has to be reset to come back."),
        yes,
    )?;
    // The yes is for the node with this ID, whoever has its name by now.
    ask(place, &Ask::Withdraw(id))?;
    say(&format!("{shown} is withdrawn."));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Command, Line, parse, version_line};

    fn line(words: &[&str]) -> Result<Line, String> {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        parse(&words)
    }

    fn command(words: &[&str]) -> Command {
        line(words).expect("it makes sense").command
    }

    #[test]
    fn no_argument_asks_for_help() {
        assert_eq!(command(&[]), Command::Help);
        for words in [&["--help"][..], &["help", "init"], &["init", "--help"]] {
            assert_eq!(command(words), Command::Help);
        }
        assert_eq!(command(&["--version"]), Command::Version);
    }

    #[test]
    fn the_version_line_names_the_tool_and_the_protocol() {
        let line = version_line();
        assert!(line.starts_with("nona ") && line.contains("protocol version"));
    }

    #[test]
    fn a_command_is_read_with_everything_behind_it() {
        let text = |word: &str| word.to_owned();
        let read = Command::Read(text("lamp"), text("temperature"));
        assert_eq!(command(&["read", "lamp", "temperature"]), read);
        // A value may look like an option.
        let write = Command::Write(text("lamp"), text("5"), vec![text("-3.5"), text("--yes")]);
        assert_eq!(command(&["write", "lamp", "5", "-3.5", "--yes"]), write);
        let invoke = Command::Invoke(text("lamp"), text("toggle"), vec![]);
        assert_eq!(command(&["invoke", "lamp", "toggle"]), invoke);
        assert_eq!(
            command(&["follow", "lamp"]),
            Command::Follow(text("lamp"), None)
        );
        assert_eq!(command(&["log"]), Command::Log(20));
        assert_eq!(command(&["log", "3"]), Command::Log(3));
        let other = line(&["--folder", "x", "withdraw", "lamp", "--yes"]).unwrap();
        assert_eq!(other.folder.as_deref(), Some("x"));
        assert!(other.yes && other.command == Command::Withdraw(text("lamp")));
    }

    #[test]
    fn what_stands_behind_the_program_of_a_node_belongs_to_that() {
        let words = [
            "admit", "lamp", "--tag", "kitchen", "--yes", "./node", "x", "--yes",
        ];
        let admit = line(&words).unwrap();
        assert!(admit.yes);
        let expected = Command::Admit {
            name: "lamp".into(),
            tags: vec!["kitchen".into()],
            program: ["./node", "x", "--yes"].map(String::from).to_vec(),
        };
        assert_eq!(admit.command, expected);
        assert!(!line(&["admit", "lamp", "./node", "--yes"]).unwrap().yes);
    }

    /// Nobody who follows the guide should get stuck at a command that has another form by now.
    #[test]
    fn the_guide_has_only_commands_that_exist() {
        let guide = include_str!("../../../docs/demo.md");
        let commands = guide.lines().filter_map(|line| line.strip_prefix("nona "));
        let mut count = 0;
        for command in commands {
            let words: Vec<&str> = command.split(' ').map(|it| it.trim_matches('"')).collect();
            assert!(line(&words).is_ok(), "{command}");
            count += 1;
        }
        assert!(count >= 10, "{count} commands");
    }

    #[test]
    fn whatever_makes_no_sense_is_refused() {
        for wrong in [
            &["dance"][..],
            &["read", "lamp"],
            &["read", "lamp", "1", "2"],
            &["write", "lamp", "switch"],
            &["nodes", "all"],
            &["log", "many"],
            &["follow"],
            &["admit", "lamp"],
            &["admit", "lamp", "--now", "./node"],
            &["--folder"],
            &["nodes", "--folder", "x"],
            &["init", "now"],
            &["log", "-5"],
        ] {
            assert!(line(wrong).is_err(), "{wrong:?}");
        }
    }
}
