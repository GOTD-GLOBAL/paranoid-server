//! Group membership chain (ADR-0029, docs/protocol/groups.md): the signed
//! changes, their transition rules and the group frame transcript. Shared by
//! the client core, which builds and checks them, and the server, which
//! orders them and refuses what does not follow.
use crate::{digest, transcript, verify};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub type Result<T> = std::result::Result<T, &'static str>;

pub const CHANGE_DOMAIN: &str = "paranoid-group-change-v1";
pub const FRAME_DOMAIN: &str = "paranoid-group-message-v1";
pub const MAX_MEMBERS: usize = 100;
pub const MAX_GROUPS: usize = 32;
/// A call group (ADR-0046) has at most this many members, the participants
/// of a group call, and an account is a member of at most this many at once.
pub const MAX_CALL_MEMBERS: usize = 16;
pub const MAX_CALL_GROUPS: usize = 4;
/// A group upload: the byte `3` and the frame's JSON.
pub const MAX_FRAME: usize = 16384;

pub fn identity_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn realm_ok(s: &str) -> bool {
    s.starts_with("https://") && s.len() <= 512
}

pub fn canonical_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id && u.get_version_num() == 4)
}

/// The phones a group's keys go to at one moment: a digest over the latest
/// change and every member's current transport account, `None` for a member
/// without a working phone on the server. `members` is sorted by identity.
/// A sender names the roster it encrypted for in every frame; the server
/// stores a first upload only while that is still the roster.
pub fn roster_digest(head: &str, members: &[(String, Option<String>)]) -> String {
    let mut text = String::from(head);
    for (identity, account) in members {
        text.push('\n');
        text.push_str(identity);
        text.push('=');
        text.push_str(account.as_deref().unwrap_or("-"));
    }
    digest(text.as_bytes())
}

/// What a group frame's device-auth signature covers; `inner` is the Megolm
/// message.
pub fn frame_bytes(
    group: &str,
    head: &str,
    roster: &str,
    sender: &str,
    id: &str,
    session: &str,
    inner: &[u8],
) -> Vec<u8> {
    transcript(&[
        FRAME_DOMAIN,
        group,
        head,
        roster,
        sender,
        id,
        session,
        &digest(inner),
    ])
}

// ---------------------------------------------------------------------------
// Membership state and changes
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum History {
    Shown,
    Hidden,
}
impl History {
    pub fn name(self) -> &'static str {
        match self {
            History::Shown => "shown",
            History::Hidden => "hidden",
        }
    }
}

/// A member: a nickname identity on a server. Only the group's own realm is
/// accepted for now; the realm is there so guests need no new format.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub identity: String,
    pub realm: String,
}

/// The whole state a change results in.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct GroupState {
    /// Sorted by identity, no duplicates, 1..=100.
    pub members: Vec<Member>,
    pub admin: String,
    pub history: History,
    /// A call group: it exists for one call (ADR-0046). Absent in the JSON
    /// of any other group, so their changes keep the bytes they had.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub call: bool,
}
impl GroupState {
    pub fn validate(&self) -> Result<()> {
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            return Err("group_size");
        }
        let realm = &self.members[0].realm;
        for (i, m) in self.members.iter().enumerate() {
            if !identity_ok(&m.identity) || !realm_ok(&m.realm) || &m.realm != realm {
                return Err("invalid_group_state");
            }
            if i > 0 && self.members[i - 1].identity >= m.identity {
                return Err("invalid_group_state");
            }
        }
        if !self.is_member(&self.admin) {
            return Err("invalid_group_state");
        }
        // A call group hides its history and holds a call's participants.
        if self.call && (self.history != History::Hidden || self.members.len() > MAX_CALL_MEMBERS) {
            return Err("invalid_group_state");
        }
        Ok(())
    }
    pub fn realm(&self) -> &str {
        &self.members[0].realm
    }
    pub fn is_member(&self, identity: &str) -> bool {
        self.members
            .binary_search_by(|m| m.identity.as_str().cmp(identity))
            .is_ok()
    }
    pub fn identities(&self) -> BTreeSet<&str> {
        self.members.iter().map(|m| m.identity.as_str()).collect()
    }
    /// The canonical bytes of the state inside a change transcript.
    fn canonical(&self) -> String {
        let mut out = String::new();
        for m in &self.members {
            out.push_str(&m.identity);
            out.push('@');
            out.push_str(&m.realm);
            out.push('\n');
        }
        let call = if self.call { "|call" } else { "" };
        format!("{}|{}|{}{}", out, self.admin, self.history.name(), call)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Create,
    Add,
    Remove,
    Leave,
    HandOver,
    History,
    /// Restates the state with the administrator's new phone's keys
    /// (ADR-0029, Membership 6).
    Checkpoint,
}
impl Op {
    pub fn name(self) -> &'static str {
        match self {
            Op::Create => "create",
            Op::Add => "add",
            Op::Remove => "remove",
            Op::Leave => "leave",
            Op::HandOver => "hand_over",
            Op::History => "history",
            Op::Checkpoint => "checkpoint",
        }
    }
    /// Create, hand-over and checkpoint name who holds authority; they carry
    /// the signer's directory entry and form the authority path.
    pub fn is_authority(self) -> bool {
        matches!(self, Op::Create | Op::HandOver | Op::Checkpoint)
    }
}

/// One signed change of the membership chain.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub v: u8,
    pub op: Op,
    /// The group ID; empty in the create change, whose hash is the ID.
    #[serde(default)]
    pub group: String,
    /// The hash of the change before; empty in the create change.
    #[serde(default)]
    pub prev: String,
    /// 32 random bytes in hex, only in the create change.
    #[serde(default)]
    pub nonce: String,
    pub state: GroupState,
    pub signer: String,
    /// The signer's device-auth key.
    pub auth: String,
    /// The signer's directory entry, exactly as the server returned it; only
    /// on the authority path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<Value>,
    pub signature: String,
}

/// What the caller learned about a directory entry: whose it is, which
/// device-auth key it binds, and whether the registry names that key today.
pub struct EntryCheck {
    pub identity: String,
    pub auth: String,
    /// False when the entry verifies but the nickname has since moved to a
    /// newer phone, so the registry no longer names this key.
    pub current: bool,
}

impl Change {
    fn bytes(&self) -> Result<Vec<u8>> {
        let entry = match &self.entry {
            Some(e) => digest(&serde_json::to_vec(e).map_err(|_| "state_error")?),
            None => String::new(),
        };
        Ok(transcript(&[
            CHANGE_DOMAIN,
            &self.v.to_string(),
            self.op.name(),
            &self.group,
            &self.prev,
            &self.nonce,
            &self.state.canonical(),
            &self.signer,
            &self.auth,
            &entry,
        ]))
    }
    /// The change's hash; for a create change also the group ID.
    pub fn hash(&self) -> Result<String> {
        Ok(digest(&self.bytes()?))
    }
    pub fn group_id(&self) -> Result<String> {
        if self.op == Op::Create {
            self.hash()
        } else {
            Ok(self.group.clone())
        }
    }
    /// Builds and signs a change. `auth_secret` is the device-auth secret.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        op: Op,
        group: &str,
        prev: &str,
        nonce: &str,
        state: GroupState,
        signer: &str,
        auth_secret: &str,
        entry: Option<Value>,
    ) -> Result<Self> {
        let secret =
            vodozemac::Ed25519SecretKey::from_base64(auth_secret).map_err(|_| "invalid_state")?;
        let mut change = Change {
            v: 1,
            op,
            group: group.into(),
            prev: prev.into(),
            nonce: nonce.into(),
            state,
            signer: signer.into(),
            auth: secret.public_key().to_base64(),
            entry,
            signature: String::new(),
        };
        change.shape()?;
        change.signature = secret.sign(&change.bytes()?).to_base64();
        Ok(change)
    }
    /// Field rules that hold whatever came before.
    pub fn shape(&self) -> Result<()> {
        if self.v != 1 || !identity_ok(&self.signer) {
            return Err("invalid_group_change");
        }
        self.state.validate()?;
        if self.op.is_authority() != self.entry.is_some() {
            return Err("invalid_group_change");
        }
        if self.op == Op::Create {
            if !self.group.is_empty()
                || !self.prev.is_empty()
                || !crate::hex32(&self.nonce)
                || self.state.admin != self.signer
            {
                return Err("invalid_group_change");
            }
        } else if !crate::hex32(&self.group) || !crate::hex32(&self.prev) || !self.nonce.is_empty()
        {
            return Err("invalid_group_change");
        }
        Ok(())
    }
    pub fn check_signature(&self) -> Result<()> {
        verify(&self.auth, &self.bytes()?, &self.signature).map_err(|_| "invalid_group_signature")
    }
}

/// Whether `next` may follow a change whose resulting state is `prev`,
/// signature aside (ADR-0029, Membership 2).
pub fn transition(prev: &GroupState, next: &Change) -> Result<()> {
    next.shape()?;
    let (before, after) = (prev.identities(), next.state.identities());
    let s = &next.state;
    if !prev.is_member(&next.signer) || s.realm() != prev.realm() || s.call != prev.call {
        return Err("group_change_refused");
    }
    // A call group changes only by the administrator adding or removing a
    // member and by a member's own leave (ADR-0046, A call group 3).
    if prev.call && !matches!(next.op, Op::Add | Op::Remove | Op::Leave) {
        return Err("group_change_refused");
    }
    let admin_signs = next.signer == prev.admin;
    let ok = match next.op {
        Op::Create => false,
        Op::Add => {
            admin_signs
                && before.is_subset(&after)
                && after.len() > before.len()
                && s.admin == prev.admin
                && s.history == prev.history
        }
        Op::Remove => {
            admin_signs
                && after.is_subset(&before)
                && after.len() < before.len()
                && s.admin == prev.admin
                && s.history == prev.history
        }
        Op::Leave => {
            !admin_signs
                && before.len() == after.len() + 1
                && after.is_subset(&before)
                && !after.contains(next.signer.as_str())
                && s.admin == prev.admin
                && s.history == prev.history
        }
        Op::HandOver => {
            admin_signs && before == after && s.admin != prev.admin && s.history == prev.history
        }
        Op::History => {
            admin_signs && before == after && s.admin == prev.admin && s.history != prev.history
        }
        Op::Checkpoint => admin_signs && before == after && s.admin == prev.admin,
    };
    if ok {
        Ok(())
    } else {
        Err("group_change_refused")
    }
}
