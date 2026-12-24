//! Platform-independent logic: exclusion rules, per-process verdicts, game
//! profiles and WireGuard configuration parsing.

pub mod games;
pub mod paths;
pub mod process;
pub mod profile;
pub mod rules;
pub mod wgconf;

pub use process::{ProcessKey, ProcessTable};
pub use rules::{ExclusionGroup, ExeRule, GroupSource, Matcher, Policy, Role, Verdict};
