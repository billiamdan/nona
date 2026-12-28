// SPDX-License-Identifier: MIT OR Apache-2.0

//! `nonad`, the Nona Head daemon, without its input and output.
//!
//! A Head holds the trusted core of a realm at one site. This is as much of it as Phase 0 of
//! `docs/roadmap.md` needs: a registry of its nodes, their sessions, a first gate, and a log. The
//! parts that come later are in `docs/architecture.md`, section 17.
//!
//! [`Head`] decides everything, and does nothing by itself: it is told what time it is, what has
//! arrived and what the owner wants, and gets what it needs through [`Surroundings`]. The program
//! in `main.rs` puts the two together with a computer.

mod anew;
mod gate;
mod head;
mod node;
mod records;
mod surroundings;
mod wish;
mod words;

pub use head::Head;
pub use surroundings::Surroundings;
