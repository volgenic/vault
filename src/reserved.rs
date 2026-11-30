//! The names trusted callers resolve by name, and what each may hold (#9836). Pure, no I/O.
//!
//! The host's model gateway sends a call through `stream` by a secret's name, with no host and no
//! kind: `claude.<plan>` (a Claude plan), `codex.<account>`, `grok.<plan>` and
//! `google_ai.<plan>` (the logins the vault renews), `openrouter` and `openai` (a person's model
//! API keys) and `mcp.<server>` (an MCP server's bearer). Those names are fixed in volgenic/host
//! (`vault_refs.mjs`, `vault_plans.mjs` and the login modules), so whatever holds the name gets
//! the agents' model and MCP traffic, and for an API key the traffic goes to its rule's host.
//!
//! A relayed `rename` or `delete` frees a name, and anyone can seal to the intake key, so without
//! this a hub could put an API key of its own, for a host of its own, under `claude.main` or
//! `openrouter`, and every agent's prompts would go there (audit run 2, lead 1). So whatever the
//! caller (`add`, `add_sealed`, `import_plan`, `import_login`, `generate_login`, `wallet create`
//! or a `rename` onto the name), a reserved name only ever holds its own kind, and the model keys
//! only a rule for their provider's own host. A name can still be renamed or deleted (core and
//! the host do both, for MCP servers and sign-ins), and a freed one can be filled again, but only
//! with something that sends its traffic where the gateway expects. Records stored before this
//! check are left as they are.
//!
//! What this doesn't stop (open, needs an approval the vault doesn't have yet): a hub that deletes
//! `openrouter` or `openai` (or a plan or login) and seals **its own** credential for the same
//! provider under the freed name. The traffic still goes only to the provider, but billed to and
//! logged in the hub's account there: OpenAI keeps stored Responses in its owner's dashboard
//! logs, and OpenRouter has opt-in prompt logging, so that account could read agents' prompts.

use crate::error::VaultError;
use crate::model::Kind;
use crate::rules::ProxyRule;

/// What a reserved name may hold.
#[derive(Clone, Copy, Debug)]
enum Holds {
    /// A secret of this kind (the kinds with fixed hosts, or an MCP server's API key, whose host
    /// is the server's own).
    Kind(Kind),
    /// An API key whose rule sends it only to this host, on port 443.
    ApiKeyFor(&'static str),
}

/// The reserved names: an exact name, or a prefix ending in `.` for every name under it.
const RESERVED: &[(&str, Holds)] = &[
    ("claude.", Holds::Kind(Kind::ClaudePlan)),
    ("codex.", Holds::Kind(Kind::CodexLogin)),
    ("grok.", Holds::Kind(Kind::GrokLogin)),
    ("google_ai.", Holds::Kind(Kind::GoogleAiLogin)),
    ("mcp.", Holds::Kind(Kind::ApiKey)),
    ("openrouter", Holds::ApiKeyFor("openrouter.ai")),
    ("openai", Holds::ApiKeyFor("api.openai.com")),
];

fn reserved(name: &str) -> Option<(&'static str, Holds)> {
    RESERVED.iter().copied().find(|(claim, _)| match claim.strip_suffix('.') {
        Some(_) => name.len() > claim.len() && name.starts_with(claim),
        None => name == *claim,
    })
}

/// Whether a secret of `kind` (an API key with `rule`) may be stored under `name`.
pub fn check(name: &str, kind: Kind, rule: Option<&ProxyRule>) -> Result<(), VaultError> {
    let Some((claim, holds)) = reserved(name) else { return Ok(()) };
    let shown = if claim.ends_with('.') { format!("a name starting {claim:?}") } else { format!("{claim:?}") };
    match holds {
        Holds::Kind(wanted) if kind == wanted => Ok(()),
        Holds::Kind(wanted) => Err(VaultError::InvalidSecret(format!(
            "{shown} is a name the host's model gateway uses, and holds only a {}, not kind {}",
            wanted.label(),
            kind.label()
        ))),
        Holds::ApiKeyFor(host) => match rule {
            Some(rule) if kind == Kind::ApiKey && rule.host == host && rule.port == 443 => Ok(()),
            _ => Err(VaultError::InvalidSecret(format!(
                "{shown} is a name the host's model gateway uses, and holds only an API key for {host} (port 443)"
            ))),
        },
    }
}
