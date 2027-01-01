//! One deploy of a site at a time.
//!
//! Two deploys of one site share a checkout or a staging folder, and a failing
//! one puts its pre-deploy copy back over what the other has just deployed. A
//! person is told to try again; a push waits, because nobody is there to repeat
//! it. The turn is held by the panel, not the agent, because it has to cover the
//! copy taken before the deploy and the restore after it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as TurnLock, OwnedMutexGuard};
use uuid::Uuid;

#[derive(Default)]
struct Site {
    turn: Arc<TurnLock<()>>,
    queued: Arc<AtomicBool>,
}

#[derive(Clone, Default)]
pub struct DeployTurns(Arc<Mutex<HashMap<Uuid, Site>>>);

/// Held for as long as the deploy works on the site.
pub type Turn = OwnedMutexGuard<()>;

/// A push waiting for its turn. There is at most one per site.
pub struct Queued {
    turn: Arc<TurnLock<()>>,
    queued: Arc<AtomicBool>,
}

impl Queued {
    pub async fn turn(self) -> Turn {
        self.turn.clone().lock_owned().await
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.queued.store(false, Ordering::SeqCst);
    }
}

impl DeployTurns {
    /// A deploy asked for by a person: now, or not at all.
    pub fn now(&self, site: Uuid) -> Option<Turn> {
        let mut sites = self.0.lock().unwrap_or_else(|e| e.into_inner());
        sites.entry(site).or_default().turn.clone().try_lock_owned().ok()
    }

    /// A deploy asked for by a push. `None` when one is already waiting: it has
    /// not fetched the repository yet, so it will bring this commit too.
    pub fn queue(&self, site: Uuid) -> Option<Queued> {
        let mut sites = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = sites.entry(site).or_default();
        if entry.queued.swap(true, Ordering::SeqCst) {
            return None;
        }
        Some(Queued { turn: entry.turn.clone(), queued: entry.queued.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_manual_deploy_of_a_site_is_refused() {
        let turns = DeployTurns::default();
        let (site, other) = (Uuid::new_v4(), Uuid::new_v4());
        let running = turns.now(site).unwrap();
        assert!(turns.now(site).is_none());
        assert!(turns.now(other).is_some(), "another site is not held up");
        drop(running);
        assert!(turns.now(site).is_some());
    }

    #[tokio::test]
    async fn one_push_waits_and_later_ones_ride_with_it() {
        let turns = DeployTurns::default();
        let site = Uuid::new_v4();
        let running = turns.now(site).unwrap();

        let first = turns.queue(site).unwrap();
        assert!(turns.queue(site).is_none());
        let waiting = tokio::spawn(first.turn());
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished(), "the push does not start under a running deploy");

        drop(running);
        let held = waiting.await.unwrap();
        assert!(turns.now(site).is_none());
        assert!(turns.queue(site).is_some(), "a push during the queued deploy waits in turn");
        drop(held);
    }

    #[test]
    fn an_abandoned_push_frees_its_place() {
        let turns = DeployTurns::default();
        let site = Uuid::new_v4();
        drop(turns.queue(site).unwrap());
        assert!(turns.queue(site).is_some());
    }
}
