//! The profile of a nickname (ADR-0034): the record of the profile program,
//! its address, strict parsing of its bytes and the one message that changes
//! it. The layout is the one `solana/profile` writes; `solana/runtime-tests`
//! checks both against each other.
//!
//! Parsing proves only that the bytes are a well-formed profile for the
//! expected address. The caller must separately establish that the account
//! is owned by the profile program, is not executable and was read at
//! finalized commitment from the pinned cluster.
use crate::identity_v3::program_address;
use crate::registry_tx::{compile, readonly, signer, writable, SYSTEM};
use crate::registry_v2::name_address;

pub const PROFILE_SEED: &[u8] = b"paranoid-profile-v1";
pub const PROFILE_SIZE: usize = 128;
const PROFILE_MAGIC: &[u8; 8] = b"PNDPROF1";

/// The profile of one nickname.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Digest of the photo's manifest; `None` when the photo was removed.
    pub avatar: Option<[u8; 32]>,
    /// 1 at creation, one more with every change.
    pub serial: u64,
}

/// Address and bump of the profile of the name record `record` under the
/// profile program `program`.
pub fn profile_address(program: &[u8; 32], record: &[u8; 32]) -> crate::Result<([u8; 32], u8)> {
    program_address(&[PROFILE_SEED, record], program)
}

impl Profile {
    /// Parses the account data found at the profile address of the name
    /// record `record` under the profile program `program`. The bytes after
    /// the serial are a reserve for later fields and are not read.
    pub fn parse(program: &[u8; 32], record: &[u8; 32], data: &[u8]) -> crate::Result<Self> {
        let (_, bump) = profile_address(program, record)?;
        if data.len() != PROFILE_SIZE
            || data[..8] != *PROFILE_MAGIC
            || data[8] != 1
            || data[9] != bump
            || data[10..42] != *record
        {
            return Err("profile_mismatch");
        }
        let avatar: [u8; 32] = data[42..74].try_into().expect("32 bytes");
        let serial = u64::from_le_bytes(data[74..82].try_into().expect("8 bytes"));
        // The program creates a record with a photo at serial 1, so a record
        // without one has been changed at least once.
        if serial == 0 || (serial == 1 && avatar == [0u8; 32]) {
            return Err("profile_mismatch");
        }
        Ok(Self {
            avatar: (avatar != [0u8; 32]).then_some(avatar),
            serial,
        })
    }
}

/// `SetProfile`: the device key of `name` sets the photo's manifest digest
/// (`None` removes the photo). `serial` is the value the record gets: 1 when
/// there is no profile yet, otherwise the current serial plus one. The exact
/// bytes of a legacy Solana message with this one instruction of the profile
/// program `program`; `registry` is the registry program that holds `name`.
#[allow(clippy::too_many_arguments)]
pub fn set_profile(
    program: &[u8; 32],
    registry: &[u8; 32],
    payer: &[u8; 32],
    device: &[u8; 32],
    name: &str,
    avatar: Option<&[u8; 32]>,
    serial: u64,
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    if serial == 0 || avatar == Some(&[0u8; 32]) || (serial == 1 && avatar.is_none()) {
        return Err("invalid_profile");
    }
    let (record, _) = name_address(registry, name)?;
    let (profile, _) = profile_address(program, &record)?;
    let mut data = vec![1];
    data.extend_from_slice(avatar.unwrap_or(&[0u8; 32]));
    data.extend_from_slice(&serial.to_le_bytes());
    compile(
        payer,
        program,
        &[
            signer(payer, true),
            signer(device, false),
            readonly(&record),
            writable(&profile),
            readonly(&SYSTEM),
        ],
        &data,
        blockhash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_tx::signers;

    const PROGRAM: [u8; 32] = [7u8; 32];
    const RECORD: [u8; 32] = [5u8; 32];

    fn record(avatar: [u8; 32], serial: u64) -> Vec<u8> {
        let (_, bump) = profile_address(&PROGRAM, &RECORD).unwrap();
        let mut d = vec![0u8; PROFILE_SIZE];
        d[..8].copy_from_slice(PROFILE_MAGIC);
        d[8] = 1;
        d[9] = bump;
        d[10..42].copy_from_slice(&RECORD);
        d[42..74].copy_from_slice(&avatar);
        d[74..82].copy_from_slice(&serial.to_le_bytes());
        d
    }

    #[test]
    fn a_profile_parses_with_and_without_a_photo() {
        let p = Profile::parse(&PROGRAM, &RECORD, &record([3u8; 32], 1)).unwrap();
        assert_eq!((p.avatar, p.serial), (Some([3u8; 32]), 1));
        let p = Profile::parse(&PROGRAM, &RECORD, &record([0u8; 32], 2)).unwrap();
        assert_eq!((p.avatar, p.serial), (None, 2));
        let p = Profile::parse(&PROGRAM, &RECORD, &record([4u8; 32], u64::MAX)).unwrap();
        assert_eq!(p.serial, u64::MAX);
    }

    #[test]
    fn the_reserve_is_not_read() {
        let mut d = record([3u8; 32], 5);
        d[82..].fill(0xaa);
        let p = Profile::parse(&PROGRAM, &RECORD, &d).unwrap();
        assert_eq!((p.avatar, p.serial), (Some([3u8; 32]), 5));
    }

    #[test]
    fn every_deviation_is_refused() {
        let good = record([3u8; 32], 2);
        assert!(Profile::parse(&PROGRAM, &RECORD, &good[..127]).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(Profile::parse(&PROGRAM, &RECORD, &long).is_err());
        // The profile of another name record, and under another program.
        assert!(Profile::parse(&PROGRAM, &[6u8; 32], &good).is_err());
        for (index, value, why) in [
            (0usize, b'X', "magic"),
            (8, 2, "version"),
            (9, good[9].wrapping_sub(1), "bump"),
            (10, 6, "name record"),
        ] {
            let mut d = good.clone();
            d[index] = value;
            assert!(Profile::parse(&PROGRAM, &RECORD, &d).is_err(), "{why}");
        }
        assert!(Profile::parse(&PROGRAM, &RECORD, &record([3u8; 32], 0)).is_err());
        assert!(Profile::parse(&PROGRAM, &RECORD, &record([0u8; 32], 1)).is_err());
    }

    #[test]
    fn the_message_has_the_expected_shape() {
        let (registry, payer, device) = ([8u8; 32], [1u8; 32], [2u8; 32]);
        let m = set_profile(
            &PROGRAM,
            &registry,
            &payer,
            &device,
            "alice",
            Some(&[3u8; 32]),
            4,
            &[9u8; 32],
        )
        .unwrap();
        // Two signers, one read-only; the name record, the system program
        // and the profile program read-only; six keys.
        assert_eq!(m[..4], [2, 1, 3, 6]);
        assert_eq!(signers(&m).unwrap(), vec![payer, device]);
        let (name, _) = name_address(&registry, "alice").unwrap();
        let (profile, _) = profile_address(&PROGRAM, &name).unwrap();
        assert_eq!(m[4 + 2 * 32..4 + 3 * 32], profile);
        assert_eq!(m[4 + 6 * 32..4 + 7 * 32], [9u8; 32]);
        let tail = &m[4 + 7 * 32..];
        // One instruction, five accounts, 41 bytes of data.
        assert_eq!((tail[0], tail[2], tail[8]), (1, 5, 41));
        assert_eq!(tail[9], 1);
        assert_eq!(tail[10..42], [3u8; 32]);
        assert_eq!(tail[42..], 4u64.to_le_bytes());
        // A removal carries the zero digest.
        let m = set_profile(
            &PROGRAM, &registry, &payer, &device, "alice", None, 5, &[9u8; 32],
        )
        .unwrap();
        assert_eq!(m[4 + 7 * 32 + 10..4 + 7 * 32 + 42], [0u8; 32]);
    }

    #[test]
    fn a_message_the_program_would_refuse_is_not_built() {
        let build = |name: &str, avatar: Option<&[u8; 32]>, serial| {
            set_profile(
                &PROGRAM, &[8u8; 32], &[1u8; 32], &[2u8; 32], name, avatar, serial, &[9u8; 32],
            )
        };
        assert!(build("alice", Some(&[3u8; 32]), 1).is_ok());
        assert!(build("Alice", Some(&[3u8; 32]), 1).is_err());
        assert!(build("alice", Some(&[3u8; 32]), 0).is_err());
        assert!(build("alice", Some(&[0u8; 32]), 2).is_err());
        assert!(build("alice", None, 1).is_err());
    }
}
