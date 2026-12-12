// SPDX-License-Identifier: MIT OR Apache-2.0

//! `nonad`, the Nona Head daemon.
//!
//! A Head holds the trusted core of a realm at one site: sessions with
//! Extension nodes, the registry, the policy gate, rules and schedules,
//! leases, the signed event log and the egress gate. Models, speech and
//! bridges run as separate processes that reach nodes only through it.
//! The planned parts are listed in `docs/architecture.md`.
//!
//! Nothing is implemented yet. The first slice is Phase 0 of
//! `docs/roadmap.md`.

/// One line that identifies this build, for logs and `--version`.
fn version_line() -> String {
    format!(
        "nonad {} (protocol version {})",
        env!("CARGO_PKG_VERSION"),
        nona_proto::PROTOCOL_VERSION
    )
}

fn main() {
    println!("{}", version_line());
    println!("Nothing is implemented yet. See docs/roadmap.md, Phase 0.");
}

#[cfg(test)]
mod tests {
    use super::version_line;

    #[test]
    fn version_line_names_the_daemon_and_the_protocol() {
        let line = version_line();
        assert!(line.starts_with("nonad "));
        assert!(line.contains("protocol version"));
    }
}
