//! Two bounded stores of the login path, whose work does not grow with the
//! number of people a host serves: the challenges that wait for their
//! commit, and the requests the server has sent to the registry's RPC.
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};

/// Values that wait under an identifier for at most `lifetime`, at most
/// `limit` of them.
///
/// Issuing one takes away the expired ones first. They are found in the
/// order they were issued, so issuing looks at the expired entries and at
/// one more, never at every entry that still waits.
///
/// A value may name the address that asked for it: one address holds at
/// most its share of the places, so that it cannot keep everybody else from
/// getting one.
pub(crate) struct Pending<T> {
    values: HashMap<String, (T, Instant, Option<IpAddr>)>,
    /// How many waiting values each address asked for.
    owners: HashMap<IpAddr, usize>,
    /// Every waiting value by the time it was issued.
    issued: BTreeSet<(Instant, String)>,
    limit: usize,
    lifetime: Duration,
    /// Entries `expire` has looked at since the store was made.
    #[cfg(test)]
    inspected: usize,
}

impl<T> Pending<T> {
    pub(crate) fn new(limit: usize, lifetime: Duration) -> Self {
        Self {
            values: HashMap::new(),
            owners: HashMap::new(),
            issued: BTreeSet::new(),
            limit,
            lifetime,
            #[cfg(test)]
            inspected: 0,
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some((at, _)) = self.issued.first() {
            #[cfg(test)]
            {
                self.inspected += 1;
            }
            if now.saturating_duration_since(*at) < self.lifetime {
                break;
            }
            if let Some((_, id)) = self.issued.pop_first() {
                if let Some((_, _, owner)) = self.values.remove(&id) {
                    self.release(owner);
                }
            }
        }
    }

    fn release(&mut self, owner: Option<IpAddr>) {
        if let Some(owner) = owner {
            if let Some(held) = self.owners.get_mut(&owner) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    self.owners.remove(&owner);
                }
            }
        }
    }

    /// Keeps `value` under `id` from `now` on; `false`, and nothing kept,
    /// when as many as the limit still wait.
    #[cfg(test)]
    pub(crate) fn insert(&mut self, id: String, value: T, now: Instant) -> bool {
        self.insert_for(id, value, now, None, usize::MAX)
    }

    /// As `insert`, for a value that `owner` asked for: also `false`, and
    /// nothing kept, when that address already has `share` values waiting.
    pub(crate) fn insert_for(
        &mut self,
        id: String,
        value: T,
        now: Instant,
        owner: Option<IpAddr>,
        share: usize,
    ) -> bool {
        self.expire(now);
        if self.values.len() >= self.limit
            || owner.is_some_and(|owner| self.owners.get(&owner).copied().unwrap_or(0) >= share)
        {
            return false;
        }
        if let Some((_, earlier, before)) = self.values.insert(id.clone(), (value, now, owner)) {
            self.issued.remove(&(earlier, id.clone()));
            self.release(before);
        }
        if let Some(owner) = owner {
            *self.owners.entry(owner).or_insert(0) += 1;
        }
        self.issued.insert((now, id));
        true
    }

    /// The value under `id`, unless it has waited for `lifetime`.
    pub(crate) fn get(&self, id: &str, now: Instant) -> Option<&T> {
        let (value, at, _) = self.values.get(id)?;
        (now.saturating_duration_since(*at) < self.lifetime).then_some(value)
    }

    /// Takes the value under `id` out, whatever its age.
    pub(crate) fn remove(&mut self, id: &str) -> Option<T> {
        let (value, at, owner) = self.values.remove(id)?;
        self.issued.remove(&(at, id.to_owned()));
        self.release(owner);
        Some(value)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        debug_assert_eq!(self.values.len(), self.issued.len());
        self.values.len()
    }
}

/// The requests sent to one RPC endpoint in the last `interval`, all of them
/// and by method: what the endpoint counts against the server's address. A
/// sliding window, so that the end of one interval and the start of the next
/// cannot hold twice a ceiling together. In memory, lost at restart.
pub(crate) struct Dispatches {
    interval: Duration,
    all: VecDeque<Instant>,
    methods: HashMap<String, VecDeque<Instant>>,
}

impl Dispatches {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            all: VecDeque::new(),
            methods: HashMap::new(),
        }
    }

    /// Counts a request of `method` that is sent at `now`, unless the
    /// interval already holds `of_method` requests of that method or
    /// `of_all` requests: then nothing is counted, and the answer is how
    /// long until the request may be sent.
    pub(crate) fn take(
        &mut self,
        method: &str,
        of_method: usize,
        of_all: usize,
        now: Instant,
    ) -> Result<(), Duration> {
        let interval = self.interval;
        let prune = |sent: &mut VecDeque<Instant>| {
            while sent
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) >= interval)
            {
                sent.pop_front();
            }
        };
        let until = |sent: &VecDeque<Instant>, ceiling: usize| {
            // The request may go when the oldest of the last `ceiling` has
            // left the interval.
            let oldest = sent[sent.len() - ceiling.max(1)];
            interval.saturating_sub(now.saturating_duration_since(oldest))
        };
        prune(&mut self.all);
        if self.all.len() >= of_all.max(1) {
            return Err(until(&self.all, of_all));
        }
        if let Some(sent) = self.methods.get_mut(method) {
            prune(sent);
            if sent.len() >= of_method.max(1) {
                return Err(until(sent, of_method));
            }
        }
        self.all.push_back(now);
        self.methods
            .entry(method.to_owned())
            .or_default()
            .push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIFETIME: Duration = Duration::from_secs(60);

    #[test]
    fn one_address_holds_only_its_share_of_the_places() {
        let flooder: IpAddr = [203, 0, 113, 1].into();
        let other: IpAddr = [203, 0, 113, 2].into();
        let mut pending = Pending::new(16, LIFETIME);
        let start = Instant::now();
        let kept = (0..100)
            .filter(|n| pending.insert_for(format!("f{n}"), (), start, Some(flooder), 4))
            .count();
        assert_eq!(kept, 4);
        // The places it could not take are there for everybody else.
        assert!(pending.insert_for("o".into(), (), start, Some(other), 4));
        assert!(pending.insert_for("n".into(), (), start, None, 4));
        // A place it gives back, by use or by time, it may take again.
        assert!(pending.remove("f0").is_some());
        assert!(pending.insert_for("again".into(), (), start, Some(flooder), 4));
        assert!(!pending.insert_for("more".into(), (), start, Some(flooder), 4));
        let later = start + LIFETIME;
        assert!(pending.insert_for("later".into(), (), later, Some(flooder), 4));
        assert_eq!(pending.owners.get(&flooder), Some(&1));
        assert_eq!(pending.owners.len(), 1);
    }

    #[test]
    fn the_limit_holds_and_expiry_gives_the_places_back() {
        let t = Instant::now();
        let mut pending = Pending::new(64, LIFETIME);
        for n in 0..64 {
            assert!(pending.insert(n.to_string(), n, t), "{n}");
        }
        // The sixty-fifth is refused and displaces nobody.
        assert!(!pending.insert("one more".into(), 64, t + Duration::from_secs(59)));
        assert_eq!(pending.len(), 64);
        assert_eq!(pending.get("0", t + Duration::from_secs(59)), Some(&0));
        // A value that waited its time is no longer given, also before
        // anything took it away.
        assert_eq!(pending.get("0", t + LIFETIME), None);
        assert!(pending.insert("one more".into(), 64, t + LIFETIME));
        assert_eq!(pending.len(), 1);
        // A value taken out frees its place at once.
        let mut pending = Pending::new(2, LIFETIME);
        assert!(pending.insert("a".into(), 1, t) && pending.insert("b".into(), 2, t));
        assert_eq!(pending.remove("a"), Some(1));
        assert_eq!(pending.remove("a"), None);
        assert!(pending.insert("c".into(), 3, t));
        assert!(!pending.insert("d".into(), 4, t));
        assert_eq!(pending.len(), 2);
    }

    #[test]
    fn issuing_looks_at_the_expired_entries_and_one_more_however_many_wait() {
        let t = Instant::now();
        for people in [64usize, 960, 20_000] {
            let mut pending = Pending::new(people, LIFETIME);
            // Everybody asks within the same minute, a millisecond apart.
            for n in 0..people {
                assert!(pending.insert(n.to_string(), (), t + Duration::from_millis(n as u64)));
            }
            // One look at the oldest entry for each of them, not at all of
            // the entries that wait.
            assert!(
                pending.inspected <= people,
                "{people}: {}",
                pending.inspected
            );
            // Half of them have expired: the next issue takes exactly those
            // away and stops at the first that still waits.
            let before = pending.inspected;
            let half = people / 2;
            let now = t + LIFETIME + Duration::from_millis(half as u64 - 1);
            assert!(pending.insert("late".into(), (), now));
            assert_eq!(pending.inspected - before, half + 1, "{people}");
            assert_eq!(pending.len(), people - half + 1);
        }
    }

    #[test]
    fn requests_hold_their_ceilings_in_every_interval_also_across_its_boundaries() {
        let t = Instant::now();
        let interval = Duration::from_secs(10);
        let holds = |sent: &[Duration], ceiling: usize| {
            // Whichever request an interval starts with, it holds the ceiling.
            sent.iter().enumerate().all(|(first, at)| {
                sent[first..]
                    .iter()
                    .take_while(|later| **later - *at < interval)
                    .count()
                    <= ceiling
            })
        };
        use crate::identity_v3::{feed_share, FEED_RECORDS, FEED_REQUESTS, LOGIN_REQUESTS};
        const ACCOUNTS: &str = "getMultipleAccounts";
        const GENESIS: &str = "getGenesisHash";
        // Logins ask for both of their methods every 50 ms for three
        // minutes under their ceilings (8 or 20 of a method); the feed asks
        // for its four every 100 ms under its own, each counted apart.
        for burst in [8usize, 20] {
            let mut dispatches = Dispatches::new(interval);
            let mut sent: HashMap<&str, Vec<Duration>> = HashMap::new();
            let mut logins: Vec<Duration> = Vec::new();
            let mut all = Vec::new();
            for n in 0..3600u64 {
                let at = Duration::from_millis(50 * n);
                let mut ask = |share: &str, method: &'static str, of_method, of_all| {
                    let counted = format!("{share} {method}");
                    let went = dispatches.take(&counted, of_method, of_all, t + at).is_ok();
                    if went {
                        sent.entry(method).or_default().push(at);
                        all.push(at);
                    }
                    went
                };
                ask("login", ACCOUNTS, burst, LOGIN_REQUESTS);
                if ask("login", GENESIS, burst, LOGIN_REQUESTS) {
                    logins.push(at);
                }
                if n % 2 == 0 {
                    for method in [
                        ACCOUNTS,
                        GENESIS,
                        "getSignaturesForAddress",
                        "getTransaction",
                    ] {
                        ask(
                            "feed",
                            method,
                            feed_share(method, FEED_RECORDS),
                            FEED_REQUESTS.1,
                        );
                    }
                }
            }
            // What a public endpoint gives one address: 40 of a method and
            // 100 in all.
            for (method, sent) in &sent {
                assert!(holds(sent, 40), "{method} with {burst}");
            }
            assert!(holds(&all, LOGIN_REQUESTS), "all with {burst}");
            // Logins alone never pass their own ceiling of a method, and
            // the feed at its most leaves them some of it.
            assert!(holds(&logins, burst));
            assert!(logins.len() >= 5 * 17, "{}", logins.len());
            // And the ceilings are used, not just kept.
            assert!(all.len() >= 80 * 17, "{}", all.len());
        }
        // One method at a time, so that the ceiling of all does not hide its
        // own: the feed alone keeps to its share of the method and uses it,
        // and with logins at their most the two stay within the 40.
        for (method, share) in [
            (ACCOUNTS, 20),
            (GENESIS, 20),
            ("getSignaturesForAddress", 30),
            ("getTransaction", 30),
        ] {
            let mut dispatches = Dispatches::new(interval);
            let (mut feed, mut both) = (Vec::new(), Vec::new());
            for n in 0..3600u64 {
                let at = Duration::from_millis(50 * n);
                let counted = format!("feed {method}");
                let (of_method, of_all) = (feed_share(method, FEED_RECORDS), FEED_REQUESTS.1);
                if dispatches.take(&counted, of_method, of_all, t + at).is_ok() {
                    feed.push(at);
                    both.push(at);
                }
                let counted = format!("login {method}");
                if share == 20
                    && dispatches
                        .take(&counted, 20, LOGIN_REQUESTS, t + at)
                        .is_ok()
                {
                    both.push(at);
                }
            }
            assert!(holds(&feed, share), "{method}");
            assert!(feed.len() >= share * 17, "{method}: {}", feed.len());
            assert!(holds(&both, 40), "{method}");
        }
    }

    #[test]
    fn a_refused_request_is_told_when_it_may_go_and_takes_nothing() {
        let t = Instant::now();
        let mut dispatches = Dispatches::new(Duration::from_secs(10));
        for n in 0..3 {
            let now = t + Duration::from_secs(n);
            assert_eq!(dispatches.take("accounts", 3, 10, now), Ok(()));
        }
        // The fourth of the method waits until the first has left the interval.
        let now = t + Duration::from_secs(4);
        assert_eq!(
            dispatches.take("accounts", 3, 10, now),
            Err(Duration::from_secs(6))
        );
        // Another method is not held up, and a higher ceiling lets it through.
        assert_eq!(dispatches.take("genesis", 3, 10, now), Ok(()));
        assert_eq!(dispatches.take("accounts", 30, 10, now), Ok(()));
        // The ceiling on all requests: five were sent, the first at `t`.
        assert_eq!(
            dispatches.take("genesis", 3, 5, now),
            Err(Duration::from_secs(6))
        );
        // Three of the method are still in the interval a second later.
        assert_eq!(
            dispatches.take("accounts", 3, 10, t + Duration::from_secs(10)),
            Err(Duration::from_secs(1))
        );
        assert_eq!(
            dispatches.take("accounts", 3, 10, t + Duration::from_secs(11)),
            Ok(())
        );
    }
}
