//! Caps on what Volgenic's server relays to the vault (#9837, security audit run 2, leads 7 to 9).
//!
//! The host daemon passes the server's vault requests on to this socket, and marks each one
//! `"relayed": true` (`protocol::Envelope`). A server that was broken into could ask for every
//! leasable secret, a code for every site or a delete of everything at once, where a person's
//! agents use a few things at a time. So the vault itself counts what is relayed over the last
//! hour, and past a cap it refuses, with no prompt: "steal everything" becomes "use a few things,
//! visibly", in `vault status` and the audit log. The person's own requests (the command line,
//! the Mac app, the host's own calls) carry no mark and are never counted or capped.
//!
//! The caps sit far above a busy hour of an agent fleet's work. `totp` and `lease` are also
//! capped by how many different secrets they reach in the hour, which is what a harvest needs and
//! normal work doesn't: agents ask for the same few codes and builds lease the same app secrets
//! over and over. `add_sealed` is capped high because a password import from the person's
//! browser arrives as one relayed `add_sealed` per login when the vault is on another machine.
//!
//! Two more limits hold relayed changes only (`vault`): relayed adds and renames may fill the
//! vault to `RELAYED_FILL_LIMIT`, so the person's own changes (payments, wallets, adds) always
//! have room, and a relayed delete or replace first keeps the backup that still holds the value
//! (`backup::Holds`), so nothing relayed can flush a secret out of every backup.
//!
//! Decisions only, over plain values: the daemon keeps a `RelayBook`, saves it to `relayed.json`
//! after each relayed request (so a restart doesn't reset the counts) and shows its `report`.

use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::backup;

/// The window every cap counts over: the last hour.
pub const WINDOW_SECS: u64 = 3600;

/// How far relayed adds and renames may fill the vault, measured as its backup's plaintext:
/// three quarters of `backup::MAX_VAULT_PLAINTEXT`, which leaves 4 MiB for the person's own
/// changes however much the server adds.
pub const RELAYED_FILL_LIMIT: usize = backup::MAX_VAULT_PLAINTEXT / 4 * 3;

/// How many refusals `vault status` lists, and for how long.
const KEEP_REFUSALS: usize = 20;
const REFUSALS_FOR_SECS: u64 = 7 * 24 * 3600;

/// The relayed operations that are capped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Lease,
    Totp,
    Delete,
    Rename,
    AddSealed,
}

/// An operation's caps over `WINDOW_SECS`.
#[derive(Clone, Copy, Debug)]
pub struct Cap {
    /// Requests.
    pub requests: usize,
    /// Different secrets reached, when the operation reads values.
    pub secrets: Option<usize>,
}

impl Op {
    pub const ALL: [Op; 5] = [Op::Lease, Op::Totp, Op::Delete, Op::Rename, Op::AddSealed];

    pub fn label(self) -> &'static str {
        match self {
            Op::Lease => "lease",
            Op::Totp => "totp",
            Op::Delete => "delete",
            Op::Rename => "rename",
            Op::AddSealed => "add_sealed",
        }
    }

    /// What a busy hour looks like, and the cap well above it:
    /// - `lease`: one per build or deploy job, each naming that app's secrets; a fleet building
    ///   all day runs tens of jobs an hour over a few apps.
    /// - `totp`: one per sign-in an agent makes, a few sites an hour, some asked twice.
    /// - `delete`, `rename`: the person tidying the vault in Volgenic, and sign-outs.
    /// - `add_sealed`: one per login of a password import (hundreds), or a sign-in.
    pub fn cap(self) -> Cap {
        match self {
            Op::Lease => Cap { requests: 120, secrets: Some(100) },
            Op::Totp => Cap { requests: 120, secrets: Some(30) },
            Op::Delete => Cap { requests: 60, secrets: None },
            Op::Rename => Cap { requests: 60, secrets: None },
            Op::AddSealed => Cap { requests: 2000, secrets: None },
        }
    }
}

/// One relayed request let through: when, and the secrets it reached (ids, or the name asked
/// for when the vault holds none), for the operations capped by secrets only.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Use {
    op: Op,
    at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    secrets: Vec<String>,
}

/// One relayed request refused by a cap.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Refusal {
    pub op: Op,
    pub at: u64,
    /// Which cap, and from when the count goes down. Never a secret's name.
    pub why: String,
}

/// The relayed requests of the last hour and the recent refusals.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RelayBook {
    #[serde(default)]
    uses: VecDeque<Use>,
    #[serde(default)]
    refusals: VecDeque<Refusal>,
}

/// What `vault status` shows: each capped operation's last hour, and the recent refusals.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RelayedStatus {
    pub ops: Vec<RelayedOpStatus>,
    pub refusals: Vec<RelayedRefusal>,
    /// Backups kept for relayed deletes and replaces (`backup::Holds`), and until when the
    /// newest is kept.
    #[serde(default)]
    pub held_backups: usize,
    #[serde(default)]
    pub held_until: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayedOpStatus {
    pub op: Op,
    pub last_hour: usize,
    pub cap: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_last_hour: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_cap: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayedRefusal {
    pub at: String,
    pub op: Op,
    pub why: String,
}

impl RelayBook {
    /// The saved book, or an empty one when there is none or it can't be read.
    pub fn from_json(bytes: &[u8]) -> RelayBook {
        serde_json::from_slice(bytes).unwrap_or_default()
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| b"{}".to_vec())
    }

    /// Whether a use at `at` still counts at `now`. One from the future (the clock went back) counts
    /// until the clock passes it, unless it is more than a window ahead.
    fn counts(at: u64, now: u64) -> bool {
        at.saturating_add(WINDOW_SECS) > now && at <= now.saturating_add(WINDOW_SECS)
    }

    fn trim(&mut self, now: u64) {
        self.uses.retain(|u| Self::counts(u.at, now));
        self.refusals.retain(|r| r.at.saturating_add(REFUSALS_FOR_SECS) > now && r.at <= now.saturating_add(WINDOW_SECS));
        while self.refusals.len() > KEEP_REFUSALS {
            self.refusals.pop_front();
        }
    }

    fn window(&self, op: Op, now: u64) -> impl Iterator<Item = &Use> {
        self.uses.iter().filter(move |u| u.op == op && Self::counts(u.at, now))
    }

    /// Whether one more relayed `op` reaching `secrets` fits under its caps at `now`, or which cap
    /// it would pass and from when the count goes down.
    pub fn check(&self, op: Op, secrets: &[String], now: u64) -> Result<(), String> {
        let cap = op.cap();
        let in_window: Vec<&Use> = self.window(op, now).collect();
        let eases = || {
            let oldest = in_window.iter().map(|u| u.at).min().unwrap_or(now);
            crate::rfc3339_of(oldest.saturating_add(WINDOW_SECS))
        };
        if in_window.len() >= cap.requests {
            return Err(format!(
                "Volgenic's server may relay at most {} {} requests an hour to this vault, and it has; the count goes down from {}",
                cap.requests,
                op.label(),
                eases()
            ));
        }
        if let Some(most) = cap.secrets {
            let mut reached: BTreeSet<&str> = in_window.iter().flat_map(|u| u.secrets.iter().map(String::as_str)).collect();
            reached.extend(secrets.iter().map(String::as_str));
            if reached.len() > most {
                return Err(format!(
                    "Volgenic's server may reach at most {most} different secrets an hour with {} on this vault, and this request would pass that; the count goes down from {}",
                    op.label(),
                    eases()
                ));
            }
        }
        Ok(())
    }

    /// Counts a relayed request let through.
    pub fn note_use(&mut self, op: Op, secrets: &[String], now: u64) {
        self.trim(now);
        let secrets = if op.cap().secrets.is_some() { secrets.to_vec() } else { Vec::new() };
        self.uses.push_back(Use { op, at: now, secrets });
    }

    /// Keeps a refusal for `vault status`.
    pub fn note_refusal(&mut self, op: Op, why: &str, now: u64) {
        self.trim(now);
        self.refusals.push_back(Refusal { op, at: now, why: why.to_string() });
        self.trim(now);
    }

    /// `vault status`'s view at `now`. Holds are filled in by the daemon.
    pub fn report(&self, now: u64) -> RelayedStatus {
        let ops = Op::ALL
            .into_iter()
            .map(|op| {
                let cap = op.cap();
                let in_window: Vec<&Use> = self.window(op, now).collect();
                let secrets = cap.secrets.map(|_| {
                    in_window.iter().flat_map(|u| u.secrets.iter()).collect::<BTreeSet<_>>().len()
                });
                RelayedOpStatus {
                    op,
                    last_hour: in_window.len(),
                    cap: cap.requests,
                    secrets_last_hour: secrets,
                    secrets_cap: cap.secrets,
                    last_at: in_window.iter().map(|u| u.at).max().map(crate::rfc3339_of),
                }
            })
            .collect();
        let refusals = self
            .refusals
            .iter()
            .rev()
            .filter(|r| r.at.saturating_add(REFUSALS_FOR_SECS) > now)
            .map(|r| RelayedRefusal { at: crate::rfc3339_of(r.at), op: r.op, why: r.why.clone() })
            .collect();
        RelayedStatus { ops, refusals, held_backups: 0, held_until: None }
    }
}
