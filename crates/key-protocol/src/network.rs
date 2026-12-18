//! The Solana networks that hold the nickname registry.
//!
//! Every pin of one network lives in one [`Network`] value: the cluster's
//! genesis hash, the registry program, its upgrade authority, its registrar,
//! the exact program binary and the public RPC endpoint. A server chooses its
//! network at start (`PARANOID_NETWORK`); an app build has exactly one,
//! [`APP`]: Mainnet with the `mainnet` feature, which every build that
//! leaves the repository has.

/// Solana's upgradeable BPF loader, the owner of every registry program.
pub const LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

/// The deployment of the registry v2 program (ADR-0027) on a network.
#[derive(Debug, PartialEq, Eq)]
pub struct RegistryV2 {
    /// The registry v2 program.
    pub program: &'static str,
    /// The loader PDA of `program` that holds its binary.
    pub programdata: &'static str,
    /// The program's upgrade authority.
    pub authority: &'static str,
    /// The only key whose approval the program accepts for a registration,
    /// compiled into the binary.
    pub registrar: &'static str,
    /// Exact size of the program binary. On chain an upgraded program's data
    /// account may be longer: the binary is then followed by zero bytes only.
    pub sbf_size: usize,
    /// SHA-256 of the program binary (without that padding), lowercase hex.
    pub sbf_sha256: &'static str,
}

impl RegistryV2 {
    /// Whether `binary` is exactly the pinned program binary of this
    /// deployment: its size and its SHA-256.
    pub fn is_binary(&self, binary: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let digest: String = Sha256::digest(binary)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        binary.len() == self.sbf_size && digest == self.sbf_sha256
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Network {
    /// Value of `PARANOID_NETWORK` and of `network` in stored phone state.
    pub name: &'static str,
    /// Genesis hash of the cluster.
    pub genesis: &'static str,
    /// Public RPC endpoint phones read from and servers default to.
    pub rpc: &'static str,
    /// The registry v2 deployment, where there is one.
    pub v2: Option<RegistryV2>,
}

/// Solana Devnet: tests, CI and the permanent test accounts. Devnet can be
/// reset by its operators, and its nicknames are test data.
pub const DEVNET: Network = Network {
    name: "devnet",
    genesis: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    rpc: "https://api.devnet.solana.com",
    v2: Some(RegistryV2 {
        program: "6GzGpqHJ56CNiKSd3VH3SmBghQazwGnCoZcg878bG9dC",
        programdata: "GhvZqpEZDXMjUz7wk3VDBtiJhLatLNRoQf3ycrhVXiAW",
        authority: "5X4WTgTmB4YFjbHEiZw4VHC3BweG5R8HaHMwK8FQ9vWp",
        registrar: "7u242ug2X3SJhKs5nuhAqrUz4a9LwM4iZL27nGDBdwng",
        sbf_size: 87_632,
        sbf_sha256: "b1aebbfa709fbfb1a10fc454c2ca4355877d387982d72fe899c9fd17a8a174d0",
    }),
};

/// The first registry program on Devnet. Nothing reads it any more; an app
/// recognises by it the nickname a test build stored before registry v2.
pub const DEVNET_PROGRAM_V1: &str = "C8e5quz3JqepRZ4Mgj4L6PctGfdFpEo52t66WPBpgvas";

/// Solana Mainnet: the nicknames people keep (ADR-0026). The binary is the
/// `mainnet` build of `solana/registry-v2`.
pub const MAINNET: Network = Network {
    name: "mainnet",
    genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    rpc: "https://api.mainnet-beta.solana.com",
    v2: Some(RegistryV2 {
        program: "4BQETct7DY1b7NYdBtpdEFQfVXXgdKtn6RVF31SZQzFK",
        programdata: "BdRwiJtk4ZqHcoAc5oAwtTpEeM8rpzP5VfurrFHxFVMe",
        authority: "HZkAACCU6CRLxzWAQ2VHqnSj9Mqz7u2rQ6nWA6WgfDSZ",
        registrar: "C6jzchyUAUFLdhj6Qd5GnXzHp25QJ178Nt6KKE9BqCvK",
        sbf_size: 87_632,
        sbf_sha256: "f8081e34e1c56201dd8268513b565e2dff509add4ce44a2a73db7b8c0231ccfe",
    }),
};

/// A made-up cluster for tests against a stand-in chain (feature
/// `test-network`). It exists on no real RPC: its genesis is not a cluster's.
/// The registrar is the public test key of seed `[9; 32]`, also compiled into
/// the registry program's `test-registrar` build; the program "binary" is the
/// 32 bytes `paranoid test registry v2 binary`.
#[cfg(feature = "test-network")]
pub const TEST: Network = Network {
    name: "test",
    genesis: "G3WNWu1r6MN4ECMx3fYEvwBxVcR7Kt4fnuHGgz2irsHw",
    rpc: "https://test.invalid",
    v2: Some(RegistryV2 {
        program: "xhnrHEjUYuY4yeLs4Hv62gH9wzDViuw8U3FxDXqGZhk",
        programdata: "9AHqdEHSMj9UHWfBWnmcy6GpVgwAE8cKSvRVRCYiad1h",
        authority: "9qpcv7VK6t8W9t3pHeNWLzyc9sTuErb4rEmbwcyz7aj5",
        registrar: "J2xccRtuG43drESLYznHhLhQkLTdfepcKYbiQ9BsJVaf",
        sbf_size: 32,
        sbf_sha256: "fdd2c7a90f20595af8265c26d79087cf19c611c702349c2563bb9e4ad682eaa6",
    }),
};

/// Every network a server may be started on.
#[cfg(not(feature = "test-network"))]
pub const ALL: &[&Network] = &[&MAINNET, &DEVNET];
#[cfg(feature = "test-network")]
pub const ALL: &[&Network] = &[&MAINNET, &DEVNET, &TEST];

/// Public RPC endpoints of `network` read besides its `rpc` (ADR-0045):
/// free endpoints of other operators that need no key. Readings of the
/// registry's accounts are accepted when two endpoints agree on them.
pub fn mirrors(network: &Network) -> &'static [&'static str] {
    if network.name == MAINNET.name {
        &[
            "https://solana-rpc.publicnode.com",
            "https://solana.api.pocket.network",
            "https://solana-mainnet.gateway.tatum.io",
            "https://moltnode.ag/solana",
        ]
    } else {
        &[]
    }
}

/// One instance of the project's registry service (ADR-0053): its HTTPS
/// origin and the SHA-256 of its TLS key's SubjectPublicKeyInfo, lowercase
/// hex.
#[derive(Debug, PartialEq, Eq)]
pub struct RegistryService {
    pub url: &'static str,
    pub pin: &'static str,
}

/// The instances of the project's registry service for `network`
/// (ADR-0053). Together they are one voice: a reading they show is taken
/// when one public endpoint of [`mirrors`] or `rpc` shows the same.
pub fn services(network: &Network) -> &'static [RegistryService] {
    if network.name == MAINNET.name {
        &[
            RegistryService {
                url: "https://registry1.paranoid.global:38445",
                pin: "2abf1bbec93e1a7ea6c9c5fa41372664b6c656179dd22301b298a80019da8499",
            },
            RegistryService {
                url: "https://registry2.paranoid.global:38445",
                pin: "9975e73204965ef9de0e666ed55d67dad5af8274a02be1bf2c3f6a945c253e6f",
            },
        ]
    } else {
        &[]
    }
}

/// The network of this app build: Mainnet with the `mainnet` feature, which
/// the Android and iOS builds set. Without it the library is built for the
/// repository's own tests, against Devnet or the stand-in chain.
#[cfg(feature = "mainnet")]
pub const APP: &Network = &MAINNET;
#[cfg(not(any(feature = "mainnet", feature = "test-network")))]
pub const APP: &Network = &DEVNET;
#[cfg(all(feature = "test-network", not(feature = "mainnet")))]
pub const APP: &Network = &TEST;
#[cfg(all(feature = "mainnet", feature = "test-network"))]
compile_error!("a build for Mainnet is never a build against the stand-in chain");

/// The network called `name` (`PARANOID_NETWORK`), if it exists.
pub fn named(name: &str) -> Option<&'static Network> {
    ALL.iter().copied().find(|n| n.name == name)
}

/// The deployment of the profile program (ADR-0034) on a network. Nothing in
/// a nickname's sign-in depends on it: a phone that cannot check it shows no
/// photos.
#[derive(Debug, PartialEq, Eq)]
pub struct ProfileProgram {
    /// The profile program.
    pub program: &'static str,
    /// The loader PDA of `program` that holds its binary.
    pub programdata: &'static str,
    /// The program's upgrade authority.
    pub authority: &'static str,
    /// Exact size and SHA-256 of the program binary, as for the registry.
    pub sbf_size: usize,
    pub sbf_sha256: &'static str,
}

/// The profile program on Solana Devnet: the `devnet` build of
/// `solana/profile` (SBPF v3), which trusts the Devnet registry.
pub const DEVNET_PROFILE: ProfileProgram = ProfileProgram {
    program: "7wRtawUrXsCWMkSCXjqSJ6mhV8Jwmui2R2v4pg2CTLqW",
    programdata: "HZZiwMWTz4xLqjxKYG6qjC1aktDw34AFiu84EpQbiRoz",
    authority: "B6eR3LbttpbrBzQrHThPoy2tuLYAyQXKPfmBnG6mvDRg",
    sbf_size: 64_552,
    sbf_sha256: "5a934650b806cd909116dc88cf3aaacb6b8b45a612f2830bb18498b4eedfb825",
};

/// The profile program on Solana Mainnet: the `mainnet` build of
/// `solana/profile` (SBPF v3), which trusts the Mainnet registry. Its binary
/// is checked against the mainnet build.
pub const MAINNET_PROFILE: ProfileProgram = ProfileProgram {
    program: "SrPGzSVv26yuhRAMYs5eJdkvab1q4XwqvzfVF1RnjtV",
    programdata: "HkqXKiaVbyENYBV6uKBUyK56RhT7Zhhs5z2mbVfWuNeF",
    authority: "Eq3ecFVAkJ7AwgiyM1Bm2BVQq1VLD55bQJ6SL2vjt81p",
    sbf_size: 64_552,
    sbf_sha256: "88ec731019cae208218a4c73844bde2d109261e9bd661a2f9d968f1859f7b5d3",
};

/// The profile program of the made-up test network (feature
/// `test-network`): it exists only in the stand-in chain of the tests, and
/// its "binary" is the 32 bytes `paranoid test profile v1 program`.
#[cfg(feature = "test-network")]
pub const TEST_PROFILE: ProfileProgram = ProfileProgram {
    program: "7Z8ftDAzMvoyXnGEJye8DurzgQQXLAbYCaeeesM7UKHa",
    programdata: "3rKtgVqCF4J45uycKiwUKKT59S4Ab9CPdEB7bo9AEcuU",
    authority: "7d3y2WdzxE7CfsWjkGy3WndkvZcj1EHMkzKJiFPiDecH",
    sbf_size: 32,
    sbf_sha256: "149f58741a29d1d798f2c525a97064a53f5255682d3577ca29db4b8c796d3f6b",
};

/// The profile program `network` uses: its deployment on Mainnet and on
/// Devnet, and the test network's stand-in.
pub fn profile(network: &Network) -> Option<&'static ProfileProgram> {
    #[cfg(feature = "test-network")]
    if network.name == TEST.name {
        return Some(&TEST_PROFILE);
    }
    if network.name == MAINNET.name {
        return Some(&MAINNET_PROFILE);
    }
    (network.name == DEVNET.name).then_some(&DEVNET_PROFILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_v3::{base58_decode32, base58_encode, program_address};

    #[test]
    fn programdata_is_the_loader_pda_of_each_program() {
        for n in ALL {
            assert!(n.rpc.starts_with("https://"), "{}", n.name);
            for mirror in mirrors(n) {
                assert!(mirror.starts_with("https://"), "{} {mirror}", n.name);
                assert_ne!(*mirror, n.rpc, "{}", n.name);
            }
            for service in services(n) {
                assert!(service.url.starts_with("https://"), "{}", n.name);
                assert_eq!(service.pin.len(), 64, "{}", n.name);
                assert!(service
                    .pin
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
            }
            base58_decode32(n.genesis).unwrap();
            if let Some(v2) = &n.v2 {
                let (pd, _) = program_address(
                    &[&base58_decode32(v2.program).unwrap()],
                    &base58_decode32(LOADER).unwrap(),
                )
                .unwrap();
                assert_eq!(base58_encode(&pd), v2.programdata, "{} v2", n.name);
                assert_eq!(v2.sbf_sha256.len(), 64, "{} v2", n.name);
                for key in [v2.authority, v2.registrar] {
                    base58_decode32(key).unwrap();
                }
            }
        }
    }

    #[test]
    fn a_binary_is_the_pinned_one_only_by_size_and_hash_together() {
        let binary = b"some program binary";
        let pins = |sbf_size, sbf_sha256| RegistryV2 {
            program: "",
            programdata: "",
            authority: "",
            registrar: "",
            sbf_size,
            sbf_sha256,
        };
        const HASH: &str = "07d6e0cde31a0ba7b5dc5e2cf5a8f7a81ab4ad1c5a1a6cf6a5b7ce4e2b9bfa4a";
        let hash = {
            use sha2::{Digest, Sha256};
            let digest: String = Sha256::digest(binary)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Box::leak(digest.into_boxed_str()) as &'static str
        };
        assert!(pins(binary.len(), hash).is_binary(binary));
        assert!(!pins(binary.len() + 1, hash).is_binary(binary));
        assert!(!pins(binary.len(), HASH).is_binary(binary));
        assert!(!pins(binary.len(), hash).is_binary(&binary[1..]));
    }

    #[test]
    fn no_two_networks_share_a_cluster_a_program_or_a_key() {
        let mut seen = std::collections::HashSet::new();
        for n in ALL {
            let v2 = n.v2.as_ref().unwrap();
            for pin in [n.name, n.genesis, v2.program, v2.authority, v2.registrar] {
                assert!(seen.insert(pin), "{pin} is in two networks");
            }
        }
    }

    #[test]
    fn the_profile_program_is_pinned_where_it_is_deployed() {
        assert_eq!(profile(&MAINNET), Some(&MAINNET_PROFILE));
        assert_eq!(profile(&DEVNET), Some(&DEVNET_PROFILE));
        for p in [&MAINNET_PROFILE, &DEVNET_PROFILE] {
            let (pd, _) = program_address(
                &[&base58_decode32(p.program).unwrap()],
                &base58_decode32(LOADER).unwrap(),
            )
            .unwrap();
            assert_eq!(base58_encode(&pd), p.programdata);
            base58_decode32(p.authority).unwrap();
            assert_eq!(p.sbf_sha256.len(), 64);
            // It shares no key with the registry of any network.
            for n in ALL {
                let v2 = n.v2.as_ref().unwrap();
                for key in [p.program, p.authority] {
                    assert!(![v2.program, v2.authority, v2.registrar].contains(&key));
                }
            }
        }
        // The two deployments share no key either.
        for key in [MAINNET_PROFILE.program, MAINNET_PROFILE.authority] {
            assert!(![DEVNET_PROFILE.program, DEVNET_PROFILE.authority].contains(&key));
        }
    }

    #[test]
    fn names_are_unique_and_found() {
        for n in ALL {
            assert_eq!(named(n.name), Some(*n));
        }
        assert_eq!(named("mainnet"), Some(&MAINNET));
        assert_eq!(named("mainnet-beta"), None);
        assert_eq!(named(""), None);
    }
}
