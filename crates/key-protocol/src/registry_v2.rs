//! Records of the nickname registry v2 (ADR-0027): derivation of their
//! addresses and strict parsing of their bytes. The layout is the one
//! `solana/registry-v2` writes; `solana/runtime-tests` checks both against
//! each other.
//!
//! Parsing proves only that the bytes are a well-formed record for the
//! expected address. The caller must separately establish that the account
//! is owned by the registry program, is not executable and was read at
//! finalized commitment from the pinned cluster.
use crate::identity_v3::{canonical_name, owner_key, program_address};

pub const NAME_SEED: &[u8] = b"paranoid-name-v2";
pub const MASTER_SEED: &[u8] = b"paranoid-master-v2";
pub const NAME_SIZE: usize = 160;
pub const MASTER_SIZE: usize = 48;
/// Seconds between a request for a new master key and the earliest moment
/// it can take effect.
pub const DELAY: i64 = 7 * 24 * 60 * 60;

const NAME_MAGIC: &[u8; 8] = b"PNDNAME2";
const MASTER_MAGIC: &[u8; 8] = b"PNDMSTR2";

/// A request for a new master key that has not taken effect yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub master: [u8; 32],
    /// Unix time of the request, from the cluster clock.
    pub since: i64,
}

impl Pending {
    /// The earliest Unix time at which the request can be finished.
    pub fn effective(&self) -> i64 {
        self.since.saturating_add(DELAY)
    }
}

/// The record of one nickname.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRecord {
    pub name: String,
    /// The key derived from the recovery words.
    pub master: [u8; 32],
    /// The key of the nickname's senior device.
    pub device: [u8; 32],
    /// Starts at 1 and grows whenever `master` or `device` changes.
    pub generation: u64,
    pub pending: Option<Pending>,
}

/// State of a master index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexState {
    /// The master key owns the nickname.
    Active,
    /// The master key is requested for the nickname and waits out the delay.
    Reserved,
}

/// The index from a master key to its nickname's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterIndex {
    pub state: IndexState,
    /// Address of the name record.
    pub record: [u8; 32],
}

/// Address and bump of the record of `name` under `program`.
pub fn name_address(program: &[u8; 32], name: &str) -> crate::Result<([u8; 32], u8)> {
    canonical_name(name)?;
    program_address(&[NAME_SEED, name.as_bytes()], program)
}

/// Address and bump of the index of `master` under `program`.
pub fn master_address(program: &[u8; 32], master: &[u8; 32]) -> crate::Result<([u8; 32], u8)> {
    program_address(&[MASTER_SEED, master], program)
}

fn key(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

impl NameRecord {
    /// Parses the account data found at the record address of `name` under
    /// `program`. Every byte is checked: a record this accepts is exactly
    /// what the program can have written for that name.
    pub fn parse(program: &[u8; 32], name: &str, data: &[u8]) -> crate::Result<Self> {
        let (_, bump) = name_address(program, name)?;
        if data.len() != NAME_SIZE || data[..8] != *NAME_MAGIC || data[8] != 1 || data[9] != bump {
            return Err("record_mismatch");
        }
        let n = name.as_bytes();
        if usize::from(data[10]) != n.len()
            || data[11..11 + n.len()] != *n
            || data[11 + n.len()..35].iter().any(|b| *b != 0)
            || data[147..].iter().any(|b| *b != 0)
        {
            return Err("record_mismatch");
        }
        let master = key(&data[35..67]);
        let device = key(&data[67..99]);
        let generation = u64::from_le_bytes(data[99..107].try_into().expect("8 bytes"));
        let pending_master = key(&data[107..139]);
        let since = i64::from_le_bytes(data[139..147].try_into().expect("8 bytes"));
        owner_key(&master).map_err(|_| "record_mismatch")?;
        owner_key(&device).map_err(|_| "record_mismatch")?;
        if generation == 0 || master == device {
            return Err("record_mismatch");
        }
        let pending = match (pending_master == [0u8; 32], since) {
            (true, 0) => None,
            (false, since) if since > 0 && pending_master != master && pending_master != device => {
                owner_key(&pending_master).map_err(|_| "record_mismatch")?;
                Some(Pending {
                    master: pending_master,
                    since,
                })
            }
            _ => return Err("record_mismatch"),
        };
        Ok(Self {
            name: name.into(),
            master,
            device,
            generation,
            pending,
        })
    }
}

impl MasterIndex {
    /// Parses the account data found at the index address of `master` under
    /// `program`.
    pub fn parse(program: &[u8; 32], master: &[u8; 32], data: &[u8]) -> crate::Result<Self> {
        let (_, bump) = master_address(program, master)?;
        if data.len() != MASTER_SIZE
            || data[..8] != *MASTER_MAGIC
            || data[8] != 1
            || data[9] != bump
            || data[43..].iter().any(|b| *b != 0)
        {
            return Err("record_mismatch");
        }
        let state = match data[10] {
            1 => IndexState::Active,
            2 => IndexState::Reserved,
            _ => return Err("record_mismatch"),
        };
        Ok(Self {
            state,
            record: key(&data[11..43]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_v3::base58_decode32;

    fn program() -> [u8; 32] {
        base58_decode32("C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas").unwrap()
    }
    fn point(seed: u8) -> [u8; 32] {
        vodozemac::Ed25519SecretKey::from_slice(&[seed; 32])
            .public_key()
            .as_bytes()
            .to_owned()
    }
    fn record(name: &str) -> Vec<u8> {
        let (_, bump) = name_address(&program(), name).unwrap();
        let mut d = vec![0u8; NAME_SIZE];
        d[..8].copy_from_slice(NAME_MAGIC);
        d[8] = 1;
        d[9] = bump;
        d[10] = name.len() as u8;
        d[11..11 + name.len()].copy_from_slice(name.as_bytes());
        d[35..67].copy_from_slice(&point(1));
        d[67..99].copy_from_slice(&point(2));
        d[99..107].copy_from_slice(&1u64.to_le_bytes());
        d
    }

    #[test]
    fn a_fresh_record_parses() {
        let r = NameRecord::parse(&program(), "alice", &record("alice")).unwrap();
        assert_eq!(r.name, "alice");
        assert_eq!(r.master, point(1));
        assert_eq!(r.device, point(2));
        assert_eq!(r.generation, 1);
        assert_eq!(r.pending, None);
    }

    #[test]
    fn a_pending_request_parses_with_its_effective_time() {
        let mut d = record("alice");
        d[107..139].copy_from_slice(&point(3));
        d[139..147].copy_from_slice(&1_800_000_000i64.to_le_bytes());
        let r = NameRecord::parse(&program(), "alice", &d).unwrap();
        let p = r.pending.unwrap();
        assert_eq!(p.master, point(3));
        assert_eq!(p.effective(), 1_800_000_000 + DELAY);
    }

    #[test]
    fn every_deviation_is_refused() {
        let good = record("alice");
        let p = program();
        assert!(NameRecord::parse(&p, "alice", &good[..159]).is_err());
        assert!(NameRecord::parse(&p, "bob", &good).is_err());
        assert!(NameRecord::parse(&p, "Alice", &good).is_err());
        for (index, value, why) in [
            (0usize, b'X', "magic"),
            (8, 2, "version"),
            (9, good[9].wrapping_sub(1), "bump"),
            (10, 4, "name length"),
            (16, b'x', "name padding"),
            (35, good[35] ^ 1, "master not a valid key or changed"),
            (99, 0, "generation zero"),
            (147, 1, "tail padding"),
            (159, 1, "last byte"),
        ] {
            let mut d = good.clone();
            d[index] = value;
            let parsed = NameRecord::parse(&p, "alice", &d);
            if index == 35 {
                // A changed master is either invalid or simply another key.
                assert!(parsed.map_or(true, |r| r.master != point(1)), "{why}");
            } else {
                assert!(parsed.is_err(), "{why}");
            }
        }
        // Master equal to device.
        let mut d = good.clone();
        d.copy_within(35..67, 67);
        assert!(NameRecord::parse(&p, "alice", &d).is_err());
        // Pending master without a time, and a time without a pending master.
        let mut d = good.clone();
        d[107..139].copy_from_slice(&point(3));
        assert!(NameRecord::parse(&p, "alice", &d).is_err());
        let mut d = good.clone();
        d[139..147].copy_from_slice(&5i64.to_le_bytes());
        assert!(NameRecord::parse(&p, "alice", &d).is_err());
        // Pending master equal to the current master.
        let mut d = good.clone();
        d.copy_within(35..67, 107);
        d[139..147].copy_from_slice(&5i64.to_le_bytes());
        assert!(NameRecord::parse(&p, "alice", &d).is_err());
        // A key that is not a point of prime order.
        let mut d = good;
        d[67..99].copy_from_slice(&[0u8; 32]);
        assert!(NameRecord::parse(&p, "alice", &d).is_err());
    }

    #[test]
    fn master_index_parses_both_states_and_refuses_others() {
        let p = program();
        let m = point(1);
        let (record, _) = name_address(&p, "alice").unwrap();
        let (_, bump) = master_address(&p, &m).unwrap();
        let mut d = vec![0u8; MASTER_SIZE];
        d[..8].copy_from_slice(MASTER_MAGIC);
        d[8] = 1;
        d[9] = bump;
        d[10] = 1;
        d[11..43].copy_from_slice(&record);
        let i = MasterIndex::parse(&p, &m, &d).unwrap();
        assert_eq!((i.state, i.record), (IndexState::Active, record));
        d[10] = 2;
        assert_eq!(
            MasterIndex::parse(&p, &m, &d).unwrap().state,
            IndexState::Reserved
        );
        d[10] = 0;
        assert!(MasterIndex::parse(&p, &m, &d).is_err());
        d[10] = 1;
        d[47] = 1;
        assert!(MasterIndex::parse(&p, &m, &d).is_err());
    }
}
