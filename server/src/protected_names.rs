//! Nicknames the registrar refuses (ADR-0026): the list in
//! `server/protected-names.txt` and the rule that compares a requested name
//! with it.
use std::collections::HashSet;
use std::sync::OnceLock;

const LIST: &str = include_str!("../protected-names.txt");

fn list() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        LIST.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

/// The letters a character of a requested name may stand for: itself, or,
/// for the digits people write in place of letters, those letters. `1` stands
/// for both `i` and `l`, each time on its own.
fn stands_for(c: u8, letter: u8) -> bool {
    c == letter
        || matches!(
            (c, letter),
            (b'0', b'o')
                | (b'1', b'i')
                | (b'1', b'l')
                | (b'3', b'e')
                | (b'4', b'a')
                | (b'5', b's')
                | (b'7', b't')
        )
}

/// Whether the registrar refuses `name`, a canonical nickname. The name is
/// compared without `_` and with any number of its trailing digits dropped,
/// because a trailing digit can be a letter ("met4") or a mere suffix
/// ("meta2026"); what remains must match a listed name letter by letter.
pub fn protected(name: &str) -> bool {
    let plain: Vec<u8> = name.bytes().filter(|c| *c != b'_').collect();
    let digits = plain
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .count();
    (plain.len() - digits..=plain.len()).any(|end| {
        let form = &plain[..end];
        list().iter().any(|listed| {
            listed.len() == form.len()
                && form
                    .iter()
                    .zip(listed.bytes())
                    .all(|(c, letter)| stands_for(*c, letter))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_well_formed() {
        assert!(list().len() > 100);
        for name in list() {
            assert!(
                name.len() >= 3 && name.chars().all(|c| c.is_ascii_lowercase()),
                "{name}: lowercase letters only, at least three"
            );
            assert!(protected(name), "{name} must refuse itself");
        }
    }

    #[test]
    fn listed_names_and_their_disguises_are_refused() {
        for name in [
            "apple",
            "app1e",
            "a_p_p_l_e",
            "apple_2026",
            "apple1",
            "4pple",
            "admin",
            "adm1n",
            "5upport",
            "durov",
            "dur0v_",
            "paranoid_support",
            "paranoid_team",
            "parano1dteam_2026",
            "met4",
            "tesl4",
            "solan4",
            "appl3",
            "meta2026",
            "googl3_1",
            // One name with `1` for an `i` and for an `l`.
            "b1l1gates",
            "b111gates",
            "parano1dg1obal",
            "e1onmusk_1",
        ] {
            assert!(protected(name), "{name}");
        }
    }

    #[test]
    fn ordinary_names_are_free() {
        for name in [
            "alice",
            "pineapple",
            "mira_2026",
            "bob",
            "applesauce",
            "tester",
            "adam1n",
        ] {
            assert!(!protected(name), "{name}");
        }
    }
}
