//! Transaction messages of the nickname registry v2 (ADR-0027).
//!
//! Each function returns the exact bytes of a legacy Solana message with one
//! instruction of the registry program. Whoever signs (a phone, the
//! registrar) builds the message here from its own inputs and signs only
//! that; nobody signs bytes supplied by another party.
//! `solana/runtime-tests` executes every message against the program.
use crate::identity_v3::canonical_name;
use crate::registry_v2::{master_address, name_address};

pub(crate) const SYSTEM: [u8; 32] = [0u8; 32];

#[derive(Clone, Copy)]
pub(crate) struct Meta {
    key: [u8; 32],
    signer: bool,
    writable: bool,
}

pub(crate) fn signer(key: &[u8; 32], writable: bool) -> Meta {
    Meta {
        key: *key,
        signer: true,
        writable,
    }
}
pub(crate) fn writable(key: &[u8; 32]) -> Meta {
    Meta {
        key: *key,
        signer: false,
        writable: true,
    }
}
pub(crate) fn readonly(key: &[u8; 32]) -> Meta {
    Meta {
        key: *key,
        signer: false,
        writable: false,
    }
}

/// Compiles one instruction into a legacy message. `payer` pays the fee and
/// signs first. Keys are ordered as Solana requires: writable signers,
/// read-only signers, writable others, read-only others; inside a group by
/// key bytes, the payer always first.
pub(crate) fn compile(
    payer: &[u8; 32],
    program: &[u8; 32],
    accounts: &[Meta],
    data: &[u8],
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let mut keys: Vec<Meta> = vec![signer(payer, true)];
    for m in accounts.iter().chain([readonly(program)].iter()) {
        match keys.iter_mut().find(|k| k.key == m.key) {
            Some(k) => {
                k.signer |= m.signer;
                k.writable |= m.writable;
            }
            None => keys.push(*m),
        }
    }
    // The program must not also be an account that signs or is written.
    if keys
        .iter()
        .any(|k| k.key == *program && (k.signer || k.writable))
    {
        return Err("invalid_accounts");
    }
    let group = |k: &Meta| match (k.signer, k.writable) {
        (true, true) => 0,
        (true, false) => 1,
        (false, true) => 2,
        (false, false) => 3,
    };
    keys[1..].sort_by_key(|k| (group(k), k.key));
    let count = |g: u8| keys.iter().filter(|k| group(k) == g).count() as u8;
    if keys.len() > 32 || data.len() > 127 {
        return Err("invalid_accounts");
    }
    let index = |key: &[u8; 32]| keys.iter().position(|k| k.key == *key).expect("present") as u8;
    let mut m = vec![count(0) + count(1), count(1), count(3), keys.len() as u8];
    for k in &keys {
        m.extend_from_slice(&k.key);
    }
    m.extend_from_slice(blockhash);
    m.extend_from_slice(&[1, index(program), accounts.len() as u8]);
    m.extend(accounts.iter().map(|a| index(&a.key)));
    m.push(data.len() as u8);
    m.extend_from_slice(data);
    Ok(m)
}

/// The keys that must sign `message`, in the order their signatures go into
/// the transaction.
pub fn signers(message: &[u8]) -> crate::Result<Vec<[u8; 32]>> {
    let n = usize::from(*message.first().ok_or("invalid_message")?);
    let total = usize::from(*message.get(3).ok_or("invalid_message")?);
    if n == 0 || n > total || message.len() < 4 + 32 * total {
        return Err("invalid_message");
    }
    Ok((0..n)
        .map(|i| {
            message[4 + 32 * i..36 + 32 * i]
                .try_into()
                .expect("32 bytes")
        })
        .collect())
}

/// The wire transaction: `signatures` in the order of [`signers`], then the
/// message.
pub fn transaction(message: &[u8], signatures: &[[u8; 64]]) -> crate::Result<Vec<u8>> {
    if signers(message)?.len() != signatures.len() {
        return Err("invalid_signatures");
    }
    let mut t = vec![signatures.len() as u8];
    for s in signatures {
        t.extend_from_slice(s);
    }
    t.extend_from_slice(message);
    Ok(t)
}

/// `Register`: the registrar pays and approves, the master key owns.
pub fn register(
    program: &[u8; 32],
    registrar: &[u8; 32],
    master: &[u8; 32],
    name: &str,
    device: &[u8; 32],
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    canonical_name(name)?;
    let (record, _) = name_address(program, name)?;
    let (index, _) = master_address(program, master)?;
    let mut data = vec![1, name.len() as u8];
    data.extend_from_slice(name.as_bytes());
    data.extend_from_slice(device);
    compile(
        registrar,
        program,
        &[
            signer(registrar, true),
            signer(master, false),
            writable(&record),
            writable(&index),
            readonly(&SYSTEM),
        ],
        &data,
        blockhash,
    )
}

/// `Recover`: the master key names a new device. `pending` is the requested
/// new master of a pending request, whose reservation is closed; its rent
/// goes to `payer`.
pub fn recover(
    program: &[u8; 32],
    payer: &[u8; 32],
    master: &[u8; 32],
    name: &str,
    device: &[u8; 32],
    pending: Option<&[u8; 32]>,
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let (record, _) = name_address(program, name)?;
    let mut accounts = vec![signer(master, false), writable(&record)];
    if let Some(new_master) = pending {
        accounts.push(writable(&master_address(program, new_master)?.0));
        accounts.push(writable(payer));
    }
    let mut data = vec![2];
    data.extend_from_slice(device);
    compile(payer, program, &accounts, &data, blockhash)
}

/// `RequestMaster`: the device key asks for `new_master`, which also signs.
pub fn request_master(
    program: &[u8; 32],
    payer: &[u8; 32],
    device: &[u8; 32],
    new_master: &[u8; 32],
    name: &str,
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let (record, _) = name_address(program, name)?;
    let (index, _) = master_address(program, new_master)?;
    compile(
        payer,
        program,
        &[
            signer(payer, true),
            signer(device, false),
            signer(new_master, false),
            writable(&record),
            writable(&index),
            readonly(&SYSTEM),
        ],
        &[3],
        blockhash,
    )
}

/// `Cancel`: the master key drops the pending request for `new_master`; the
/// reservation's rent goes to `payer`.
pub fn cancel(
    program: &[u8; 32],
    payer: &[u8; 32],
    master: &[u8; 32],
    new_master: &[u8; 32],
    name: &str,
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let (record, _) = name_address(program, name)?;
    let (index, _) = master_address(program, new_master)?;
    compile(
        payer,
        program,
        &[
            signer(master, false),
            writable(&record),
            writable(&index),
            writable(payer),
        ],
        &[4],
        blockhash,
    )
}

/// `FinishMaster`: anyone finishes a request whose delay has passed.
pub fn finish_master(
    program: &[u8; 32],
    payer: &[u8; 32],
    old_master: &[u8; 32],
    new_master: &[u8; 32],
    name: &str,
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let (record, _) = name_address(program, name)?;
    compile(
        payer,
        program,
        &[
            signer(payer, true),
            writable(&record),
            writable(&master_address(program, old_master)?.0),
            writable(&master_address(program, new_master)?.0),
        ],
        &[5],
        blockhash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_message_has_the_expected_shape() {
        let (program, registrar, master, device) = ([7u8; 32], [1u8; 32], [2u8; 32], [3u8; 32]);
        let m = register(&program, &registrar, &master, "alice", &device, &[9u8; 32]).unwrap();
        // Two signers, one of them read-only; system and the program read-only.
        assert_eq!(m[..4], [2, 1, 2, 6]);
        assert_eq!(signers(&m).unwrap(), vec![registrar, master]);
        assert_eq!(m[4 + 6 * 32..4 + 7 * 32], [9u8; 32]);
        let tail = &m[4 + 7 * 32..];
        assert_eq!(tail[0], 1);
        assert_eq!(tail[2], 5);
        assert_eq!(tail[8], 39);
        assert_eq!(tail[9..11], [1, 5]);
        assert_eq!(&tail[11..16], b"alice");
        assert_eq!(tail[16..], device);
        assert!(register(&program, &registrar, &master, "Alice", &device, &[9u8; 32]).is_err());
    }

    #[test]
    fn a_payer_that_is_also_an_account_appears_once() {
        let (program, payer, master, new_master) = ([7u8; 32], [1u8; 32], [2u8; 32], [4u8; 32]);
        let m = cancel(&program, &payer, &master, &new_master, "alice", &[0u8; 32]).unwrap();
        assert_eq!(m[..4], [2, 1, 1, 5]);
        assert_eq!(signers(&m).unwrap(), vec![payer, master]);
        let sigs = [[0u8; 64]; 2];
        let t = transaction(&m, &sigs).unwrap();
        assert_eq!(t.len(), 1 + 128 + m.len());
        assert!(transaction(&m, &sigs[..1]).is_err());
    }
}
