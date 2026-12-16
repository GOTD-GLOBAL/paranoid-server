//! The phones that wait in a long poll, and what wakes each of them.
//!
//! A long poll is woken when something is stored for its account, or when
//! the account's sessions end. Nobody else's long poll is touched: a wake
//! makes a long poll ask the database, so waking everyone for every message
//! costs the people connected times the messages sent.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::Notify;

#[derive(Default)]
pub(crate) struct Waiters {
    waiting: Mutex<HashMap<String, Arc<Notify>>>,
    /// For tests (`Timing::looks`): `wake <account>` is noted here the
    /// moment a long poll is woken, before it has done anything.
    notes: Option<&'static Mutex<Vec<String>>>,
}

impl Waiters {
    /// Waiters whose wakes are noted in `notes`, if a test asked.
    pub(crate) fn noting(notes: Option<&'static Mutex<Vec<String>>>) -> Self {
        Self {
            waiting: Mutex::default(),
            notes,
        }
    }

    /// The place of `account`'s long poll among at most `limit`, with what
    /// wakes it; `None` when the account already waits or the places are
    /// taken. The place is given back with `leave`.
    pub(crate) fn enter(&self, account: &str, limit: usize) -> Option<Arc<Notify>> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting.len() >= limit || waiting.contains_key(account) {
            return None;
        }
        let woken = Arc::new(Notify::new());
        waiting.insert(account.to_owned(), woken.clone());
        Some(woken)
    }

    pub(crate) fn leave(&self, account: &str) {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(account);
    }

    /// Whether a phone of `account` waits in a long poll.
    pub(crate) fn waits(&self, account: &str) -> bool {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(account)
    }

    /// Wakes the long poll of `account`, if there is one, and says whether
    /// there was. A wake that comes while the long poll is asking the
    /// database is kept for its next wait, so none is lost between a look at
    /// the inbox and the wait after it.
    pub(crate) fn wake(&self, account: &str) -> bool {
        let woken = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(account)
            .cloned();
        let Some(woken) = woken else {
            return false;
        };
        if let Some(notes) = self.notes {
            notes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("wake {account}"));
        }
        woken.notify_one();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn woken(notify: &Notify) -> bool {
        tokio::time::timeout(Duration::from_millis(20), notify.notified())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn a_wake_reaches_its_account_and_nobody_else() {
        let waiters = Waiters::default();
        let bob = waiters.enter("bob", 8).unwrap();
        let carol = waiters.enter("carol", 8).unwrap();
        assert!(waiters.wake("bob"));
        // Somebody who does not wait is woken by nothing and wakes nobody.
        assert!(!waiters.wake("dave"));
        assert!(woken(&bob).await);
        assert!(!woken(&carol).await);
        // One wake is one look at the inbox.
        assert!(!woken(&bob).await);
    }

    #[tokio::test]
    async fn a_wake_before_the_wait_is_kept_and_several_are_one() {
        let waiters = Waiters::default();
        let bob = waiters.enter("bob", 8).unwrap();
        // Two messages arrive while the long poll is asking the database.
        waiters.wake("bob");
        waiters.wake("bob");
        assert!(woken(&bob).await);
        assert!(!woken(&bob).await);
    }

    #[test]
    fn one_place_for_an_account_and_no_more_places_than_the_limit() {
        let waiters = Waiters::default();
        assert!(waiters.enter("bob", 2).is_some());
        assert!(waiters.enter("bob", 2).is_none());
        assert!(waiters.enter("carol", 2).is_some());
        assert!(waiters.enter("dave", 2).is_none());
        assert!(waiters.waits("bob") && !waiters.waits("dave"));
        waiters.leave("bob");
        assert!(!waiters.waits("bob"));
        assert!(waiters.enter("dave", 2).is_some());
        // A long poll that comes back after it left gets a fresh wake.
        waiters.wake("bob");
        let bob = waiters.enter("bob", 3).unwrap();
        let ready = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(woken(&bob));
        assert!(!ready);
    }
}
