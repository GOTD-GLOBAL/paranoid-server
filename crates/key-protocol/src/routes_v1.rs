//! ADR-0055: the routes of a server, signed by its routes key.
//!
//! A server's name is its realm and pin; a route is an address and a port
//! that lead to it. The server signs the list of its routes with an Ed25519
//! key of its own, apart from its TLS key, and gives the list to its
//! members. A route is an IP literal and a port, nothing else: no name, no
//! path, no other pin.
use crate::{transcript, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use vodozemac::Ed25519SecretKey;

const DOMAIN: &str = "paranoid-routes-v1";
/// The most routes a list holds.
pub const MAX_ROUTES: usize = 8;
/// The highest version and expiry a list may name: integers a JSON number
/// carries exactly in every app.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;

/// A signed list of routes, as the server gives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteList {
    pub realm: String,
    /// SHA-256 of the server's TLS key, 64 lowercase hex digits.
    pub pin: String,
    /// Raised with every new list, from 1.
    pub version: u64,
    /// Unix seconds after which the list is old (it is still tried).
    pub expires: u64,
    /// `<ipv4>:<port>` or `[<ipv6>]:<port>`, in the order the phone tries
    /// them.
    pub routes: Vec<String>,
    /// The routes key, unpadded base64 of 32 bytes.
    pub key: String,
    /// The routes key's signature over the transcript.
    pub signature: String,
}

/// Whether `route` is one route in its canonical form: an IP literal and a
/// port, as Rust writes them (`192.0.2.4:443`, `[2001:db8::1]:443`); no name,
/// no port 0, no address that names no single host.
pub fn valid_route(route: &str) -> bool {
    let Ok(address) = route.parse::<SocketAddr>() else {
        return false;
    };
    if address.to_string() != route || address.port() == 0 {
        return false;
    }
    match address {
        SocketAddr::V4(v4) => {
            let ip = v4.ip();
            !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local())
        }
        SocketAddr::V6(v6) => {
            let ip = v6.ip();
            // A scope or flow names something only this phone knows, and a
            // link-local address needs one; an IPv4-mapped address is
            // written as IPv4.
            v6.scope_id() == 0
                && v6.flowinfo() == 0
                && !(ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || ip.to_ipv4_mapped().is_some())
        }
    }
}

/// The IP address of a valid route.
pub fn route_ip(route: &str) -> Option<IpAddr> {
    valid_route(route).then(|| route.parse::<SocketAddr>().ok().map(|a| a.ip()))?
}

/// Whether `routes` is a list a server may sign: 1 to `MAX_ROUTES` valid
/// routes, none twice.
pub fn valid_routes(routes: &[String]) -> bool {
    (1..=MAX_ROUTES).contains(&routes.len())
        && routes.iter().all(|r| valid_route(r))
        && routes
            .iter()
            .enumerate()
            .all(|(i, r)| !routes[..i].contains(r))
}

fn bytes(realm: &str, pin: &str, version: u64, expires: u64, routes: &[String]) -> Vec<u8> {
    let (version, expires, n) = (
        version.to_string(),
        expires.to_string(),
        routes.len().to_string(),
    );
    let mut fields: Vec<&str> = vec![DOMAIN, realm, pin, &version, &expires, &n];
    fields.extend(routes.iter().map(String::as_str));
    transcript(&fields)
}

fn shape(realm: &str, pin: &str, version: u64, expires: u64, routes: &[String]) -> Result<()> {
    if !realm.starts_with("https://")
        || realm.len() > 512
        || !crate::hex32(pin)
        || !(1..=MAX_NUMBER).contains(&version)
        || !(1..=MAX_NUMBER).contains(&expires)
        || !valid_routes(routes)
    {
        return Err("routes_invalid");
    }
    Ok(())
}

/// A server's routes key.
pub struct RoutesKey(Ed25519SecretKey);

impl RoutesKey {
    /// A new key, from the system's randomness.
    pub fn generate() -> Self {
        Self(Ed25519SecretKey::new())
    }

    /// The key kept as unpadded base64 of its 32 secret bytes.
    pub fn from_base64(secret: &str) -> Result<Self> {
        Ed25519SecretKey::from_base64(secret)
            .map(Self)
            .map_err(|_| "routes_key_invalid")
    }

    pub fn to_base64(&self) -> String {
        self.0.to_base64()
    }

    /// The public half, unpadded base64.
    pub fn public(&self) -> String {
        self.0.public_key().to_base64()
    }

    /// Sign the list `routes` of the server `realm` with pin `pin`.
    pub fn sign(
        &self,
        realm: &str,
        pin: &str,
        version: u64,
        expires: u64,
        routes: Vec<String>,
    ) -> Result<RouteList> {
        shape(realm, pin, version, expires, &routes)?;
        let signature = self
            .0
            .sign(&bytes(realm, pin, version, expires, &routes))
            .to_base64();
        Ok(RouteList {
            realm: realm.to_owned(),
            pin: pin.to_owned(),
            version,
            expires,
            routes,
            key: self.public(),
            signature,
        })
    }
}

impl RouteList {
    /// Whether the list is well formed, names the server `realm` with pin
    /// `pin`, and its own key signed it. Which key a phone trusts is the
    /// phone's to decide (`key`).
    pub fn verify(&self, realm: &str, pin: &str) -> Result<()> {
        shape(
            &self.realm,
            &self.pin,
            self.version,
            self.expires,
            &self.routes,
        )?;
        if self.realm != realm || self.pin != pin {
            return Err("routes_other_server");
        }
        crate::verify(
            &self.key,
            &bytes(
                &self.realm,
                &self.pin,
                self.version,
                self.expires,
                &self.routes,
            ),
            &self.signature,
        )
        .map_err(|_| "routes_signature")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "https://203.0.113.7:38444";
    const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn routes(list: &[&str]) -> Vec<String> {
        list.iter().map(|r| (*r).to_owned()).collect()
    }

    #[test]
    fn a_route_is_a_canonical_ip_literal_and_a_port() {
        for good in [
            "203.0.113.7:38444",
            "203.0.113.7:443",
            "[2001:db8::1]:443",
            "127.0.0.1:38444",
        ] {
            assert!(valid_route(good), "{good}");
        }
        for bad in [
            "",
            "203.0.113.7",
            "203.0.113.7:0",
            "203.0.113.7:65536",
            "0.0.0.0:443",
            "255.255.255.255:443",
            "224.0.0.1:443",
            "[::]:443",
            "[ff02::1]:443",
            "[::ffff:203.0.113.7]:443",
            "[2001:DB8::1]:443",
            "[2001:db8:0::1]:443",
            "[fe80::1%2]:443",
            "[fe80::1]:443",
            "169.254.1.1:443",
            "2001:db8::1:443",
            "203.0.113.007:443",
            "203.0.113.7:0443",
            " 203.0.113.7:443",
            "example.com:443",
            "https://203.0.113.7:443",
            "203.0.113.7:443/x",
        ] {
            assert!(!valid_route(bad), "{bad}");
        }
        assert!(!valid_routes(&[]));
        assert!(!valid_routes(&routes(&["192.0.2.4:1", "192.0.2.4:1"])));
        let nine: Vec<String> = (1..=9).map(|i| format!("192.0.2.{i}:443")).collect();
        assert!(!valid_routes(&nine));
        assert!(valid_routes(&nine[..8]));
    }

    #[test]
    fn a_signed_list_verifies_for_its_server_only() {
        let key = RoutesKey::generate();
        let list = key
            .sign(
                REALM,
                PIN,
                3,
                1_900_000_000,
                routes(&["198.51.100.2:443", "203.0.113.7:38444"]),
            )
            .unwrap();
        assert_eq!(list.key, key.public());
        list.verify(REALM, PIN).unwrap();
        assert_eq!(
            list.verify("https://203.0.113.8:38444", PIN),
            Err("routes_other_server")
        );
        assert_eq!(
            list.verify(REALM, &"b".repeat(64)),
            Err("routes_other_server")
        );
        // Every signed field is bound.
        let mut changed = list.clone();
        changed.version = 4;
        assert_eq!(changed.verify(REALM, PIN), Err("routes_signature"));
        let mut changed = list.clone();
        changed.expires += 1;
        assert_eq!(changed.verify(REALM, PIN), Err("routes_signature"));
        let mut changed = list.clone();
        changed.routes.reverse();
        assert_eq!(changed.verify(REALM, PIN), Err("routes_signature"));
        let mut changed = list.clone();
        changed.routes.pop();
        assert_eq!(changed.verify(REALM, PIN), Err("routes_signature"));
        let mut changed = list.clone();
        changed.key = RoutesKey::generate().public();
        assert_eq!(changed.verify(REALM, PIN), Err("routes_signature"));
        // A list that is not well formed is not signed, nor taken.
        assert!(key
            .sign(REALM, PIN, 0, 1, routes(&["192.0.2.4:1"]))
            .is_err());
        assert!(key
            .sign(REALM, PIN, 1, 1, routes(&["example.com:1"]))
            .is_err());
        assert!(key
            .sign(REALM, PIN, MAX_NUMBER + 1, 1, routes(&["192.0.2.4:1"]))
            .is_err());
        let mut changed = list.clone();
        changed.routes.push("nowhere".into());
        assert_eq!(changed.verify(REALM, PIN), Err("routes_invalid"));
        // The key kept as text is the same key.
        let again = RoutesKey::from_base64(&key.to_base64()).unwrap();
        assert_eq!(again.public(), key.public());
    }

    #[test]
    fn the_transcript_is_length_prefixed_in_order() {
        let got = bytes(REALM, PIN, 1, 2, &routes(&["192.0.2.4:5"]));
        let want = transcript(&[DOMAIN, REALM, PIN, "1", "2", "1", "192.0.2.4:5"]);
        assert_eq!(got, want);
    }
}
