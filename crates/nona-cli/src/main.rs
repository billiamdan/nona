// SPDX-License-Identifier: MIT OR Apache-2.0

//! `nona`, the command line for a Nona realm.
//!
//! The command line is the first human interface (ADR-0024). It will create
//! a realm, enrol nodes over a USB cable (ADR-0021), list nodes and their
//! capabilities and send commands through a Head's gate.
//!
//! Nothing is implemented yet beyond `--version` and `--help`.

use std::process::ExitCode;

const USAGE: &str = "\
Usage: nona [--version | --help]

Commands arrive with Phase 0 of docs/roadmap.md.";

/// One line that identifies this build.
fn version_line() -> String {
    format!(
        "nona {} (protocol version {})",
        env!("CARGO_PKG_VERSION"),
        nona_proto::PROTOCOL_VERSION
    )
}

/// What the command line was asked to do.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    Version,
    Help,
    Unknown(String),
}

/// Reads the first argument after the program name.
fn parse(mut args: impl Iterator<Item = String>) -> Request {
    match args.next().as_deref() {
        None | Some("--help" | "-h" | "help") => Request::Help,
        Some("--version" | "-V" | "version") => Request::Version,
        Some(other) => Request::Unknown(other.to_owned()),
    }
}

fn main() -> ExitCode {
    match parse(std::env::args().skip(1)) {
        Request::Version => {
            println!("{}", version_line());
            ExitCode::SUCCESS
        }
        Request::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Request::Unknown(word) => {
            eprintln!("nona: unknown command '{word}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Request, parse, version_line};

    fn request(args: &[&str]) -> Request {
        parse(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn no_argument_asks_for_help() {
        assert_eq!(request(&[]), Request::Help);
    }

    #[test]
    fn version_flag_is_recognised() {
        assert_eq!(request(&["--version"]), Request::Version);
        assert_eq!(request(&["-V"]), Request::Version);
    }

    #[test]
    fn anything_else_is_reported_as_unknown() {
        assert_eq!(request(&["dance"]), Request::Unknown("dance".to_owned()));
    }

    #[test]
    fn version_line_names_the_tool_and_the_protocol() {
        let line = version_line();
        assert!(line.starts_with("nona "));
        assert!(line.contains("protocol version"));
    }
}
