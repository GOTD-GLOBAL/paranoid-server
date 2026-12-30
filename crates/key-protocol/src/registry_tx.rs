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
    let reserved = match pending {
        Some(new_master) => Some(master_address(program, new_master)?.0),
        None => None,
    };
    recover_at(
        program,
        payer,
        master,
        &record,
        device,
        reserved.as_ref(),
        blockhash,
    )
}

/// `recover` by the addresses of its accounts: the name record, and the
/// reserved index of a pending request.
fn recover_at(
    program: &[u8; 32],
    payer: &[u8; 32],
    master: &[u8; 32],
    record: &[u8; 32],
    device: &[u8; 32],
    reserved: Option<&[u8; 32]>,
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let mut accounts = vec![signer(master, false), writable(record)];
    if let Some(index) = reserved {
        accounts.push(writable(index));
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
    finish_at(
        program,
        payer,
        &name_address(program, name)?.0,
        &master_address(program, old_master)?.0,
        &master_address(program, new_master)?.0,
        blockhash,
    )
}

/// `finish_master` by the addresses of its accounts: the name record, and
/// the indexes of the old and the new master.
fn finish_at(
    program: &[u8; 32],
    payer: &[u8; 32],
    record: &[u8; 32],
    old_index: &[u8; 32],
    new_index: &[u8; 32],
    blockhash: &[u8; 32],
) -> crate::Result<Vec<u8>> {
    let accounts = [
        signer(payer, true),
        writable(record),
        writable(old_index),
        writable(new_index),
    ];
    compile(payer, program, &accounts, &[5], blockhash)
}

/// A step of a nickname's record, as the transaction that made it says. Each
/// one but the registration raises the record's generation by one, and
/// nothing else does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordStep {
    /// `Register`: the nickname began, with this device key; or the same
    /// registration repeated, which changes nothing.
    Registered([u8; 32]),
    /// `Recover`: the recovery words named this device key, which may be
    /// the one the record had.
    Recovered([u8; 32]),
    /// `FinishMaster`: new recovery words, with the device key as it was.
    NewWords,
}

/// Who pays for the wire transaction `bytes`, legacy or versioned, and the
/// signature that names it, with the message it is over. The signature is
/// the caller's to check: with a valid one the message is that transaction's.
pub fn named_by(bytes: &[u8]) -> Option<([u8; 32], [u8; 64], &[u8])> {
    let count = usize::from(*bytes.first()?);
    let signature = bytes.get(1..65).filter(|_| count > 0)?;
    let message = bytes.get(1 + 64 * count..)?;
    // A versioned message has a byte of its own before the header; the
    // number of keys, never above 127 in a packet, takes one byte.
    let keys = 4 + usize::from(message.first()? >> 7);
    let payer = message.get(keys..keys + 32)?;
    Some((payer.try_into().ok()?, signature.try_into().ok()?, message))
}

/// The step of the nickname `name` that `message` asks for. `None` for
/// everything that is not exactly a message of [`register`], [`recover`] or
/// [`finish_master`] for that name, as this library builds it: what is read
/// from the bytes is built again and compared. Whether the transaction was
/// executed, and its signatures, are the caller's to check.
pub fn step_of(
    program: &[u8; 32],
    registrar: &[u8; 32],
    name: &str,
    message: &[u8],
) -> Option<RecordStep> {
    signers(message).ok()?;
    let total = usize::from(message[3]);
    let key = |i: usize| -> Option<[u8; 32]> {
        (i < total).then(|| {
            message[4 + 32 * i..36 + 32 * i]
                .try_into()
                .expect("32 bytes")
        })
    };
    let mut rest = message.get(4 + 32 * total..)?;
    let mut take = |n: usize| -> Option<&[u8]> {
        let (head, tail) = rest.split_at_checked(n)?;
        rest = tail;
        Some(head)
    };
    let blockhash: [u8; 32] = take(32)?.try_into().ok()?;
    // One instruction, and which program it is of: compared below, like
    // everything else that is not read here.
    let accounts = usize::from(take(3)?[2]);
    let accounts: Vec<[u8; 32]> = take(accounts)?
        .iter()
        .map(|i| key(usize::from(*i)))
        .collect::<Option<_>>()?;
    let length = usize::from(take(1)?[0]);
    let data = take(length)?;
    let (record, _) = name_address(program, name).ok()?;
    let (step, built) = match (data.first()?, accounts.as_slice()) {
        (1, [_, master, ..]) => {
            let device: [u8; 32] = data.get(data.len().checked_sub(32)?..)?.try_into().ok()?;
            let built = register(program, registrar, master, name, &device, &blockhash);
            (RecordStep::Registered(device), built)
        }
        (2, [master, _, rest @ ..]) => {
            let device: [u8; 32] = data.get(1..)?.try_into().ok()?;
            let built = recover_at(
                program,
                &key(0)?,
                master,
                &record,
                &device,
                rest.first(),
                &blockhash,
            );
            (RecordStep::Recovered(device), built)
        }
        (5, [_, _, old, new]) => {
            let built = finish_at(program, &key(0)?, &record, old, new, &blockhash);
            (RecordStep::NewWords, built)
        }
        _ => return None,
    };
    (built.ok()? == message).then_some(step)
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

    #[test]
    fn a_transaction_tells_the_device_key_it_gave_the_nickname() {
        let (program, registrar, master) = ([7u8; 32], [1u8; 32], [2u8; 32]);
        let (device, payer, hash) = ([3u8; 32], [5u8; 32], [9u8; 32]);
        let wire = |message: &[u8]| {
            let signatures = vec![[6u8; 64]; signers(message).unwrap().len()];
            transaction(message, &signatures).unwrap()
        };
        let told = |name: &str, message: &[u8]| step_of(&program, &registrar, name, message);
        let begun = register(&program, &registrar, &master, "alice", &device, &hash).unwrap();
        assert_eq!(told("alice", &begun), Some(RecordStep::Registered(device)));
        let sent = wire(&begun);
        assert_eq!(told("alice2", &begun), None);
        assert_eq!(
            named_by(&sent),
            Some((registrar, [6; 64], begun.as_slice()))
        );
        let versioned = [&[0x80], begun.as_slice()].concat();
        let bytes = [&sent[..129], versioned.as_slice()].concat();
        assert_eq!(
            named_by(&bytes),
            Some((registrar, [6; 64], versioned.as_slice()))
        );
        assert_eq!(named_by(&sent[..140]), None);
        assert_eq!(named_by(&[0; 200]), None);
        assert_eq!(told("bob", &begun), None);
        // Of another registrar, or of another program.
        assert!(step_of(&program, &payer, "alice", &begun).is_none());
        assert!(step_of(&payer, &registrar, "alice", &begun).is_none());

        for pending in [None, Some(&[4u8; 32])] {
            for payer in [&payer, &master] {
                let moved =
                    recover(&program, payer, &master, "alice", &device, pending, &hash).unwrap();
                assert_eq!(told("alice", &moved), Some(RecordStep::Recovered(device)));
                assert_eq!(told("bob", &moved), None);
                // Nothing more and nothing less than that message.
                let mut longer = moved.clone();
                longer.push(0);
                assert_eq!(told("alice", &longer), None);
                for end in 0..moved.len() {
                    assert_eq!(told("alice", &moved[..end]), None);
                }
            }
        }
        let other = [4u8; 32];
        let words = finish_master(&program, &payer, &master, &other, "alice", &hash).unwrap();
        assert_eq!(told("alice", &words), Some(RecordStep::NewWords));
        assert_eq!(told("bob", &words), None);
        // What leaves the generation as it is.
        for message in [
            request_master(&program, &payer, &device, &other, "alice", &hash),
            cancel(&program, &payer, &master, &other, "alice", &hash),
        ] {
            assert_eq!(told("alice", &message.unwrap()), None);
        }
    }
}
