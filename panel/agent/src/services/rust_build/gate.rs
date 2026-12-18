//! Short-lived, one-use continuations: the panel rechecks policy after the
//! checkout and again before activation. Never hold a DB connection while
//! compiling, and never activate if the panel disappears during compilation.
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tokio::sync::oneshot;
use uuid::Uuid;

type Reply = oneshot::Sender<Value>;
static WAITING: LazyLock<Mutex<HashMap<Uuid, oneshot::Sender<Reply>>>> =
    LazyLock::new(Mutex::default);

#[derive(Clone, Default)]
pub(crate) struct Gate(Arc<Mutex<Option<Reply>>>);

struct Ticket(Uuid);
impl Drop for Ticket {
    fn drop(&mut self) {
        WAITING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

impl Gate {
    pub(crate) fn start(reply: Reply) -> Self {
        Self(Arc::new(Mutex::new(Some(reply))))
    }

    pub(crate) fn resume(ticket: Uuid, reply: Reply) -> bool {
        let next = WAITING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ticket);
        next.is_some_and(|sender| sender.send(reply).is_ok())
    }

    pub(crate) fn respond(&self, value: Value) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some_and(|sender| sender.send(value).is_ok())
    }

    pub(super) async fn confirm(&self, step: &str) -> Result<(), String> {
        let ticket = Ticket(Uuid::new_v4());
        let (tx, rx) = oneshot::channel();
        WAITING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ticket.0, tx);
        if !self.respond(json!({"confirm":step,"ticket":ticket.0.to_string()})) {
            return Err("Build authorization disconnected".into());
        }
        let reply = tokio::time::timeout(Duration::from_secs(15), rx)
            .await
            .map_err(|_| "Build authorization expired")?
            .map_err(|_| "Build refused")?;
        if reply.is_closed() {
            return Err("Build authorization disconnected".into());
        }
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(reply);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn checkpoints_cannot_be_replayed_or_skipped() {
        let (tx, rx) = oneshot::channel();
        let gate = Gate::start(tx);
        let job = tokio::spawn(async move {
            gate.confirm("compile").await.unwrap();
            gate.confirm("activate").await
        });
        let request = rx.await.unwrap();
        let ticket = Uuid::parse_str(request["ticket"].as_str().unwrap()).unwrap();
        let (tx, rx) = oneshot::channel();
        assert!(Gate::resume(ticket, tx));
        assert!(!Gate::resume(ticket, oneshot::channel().0));
        let next = rx.await.unwrap();
        assert_eq!(next["confirm"], "activate");
        assert_ne!(next["ticket"], request["ticket"]);
        let ticket = Uuid::parse_str(next["ticket"].as_str().unwrap()).unwrap();
        let (tx, rx) = oneshot::channel();
        drop(rx);
        assert!(Gate::resume(ticket, tx));
        assert!(job.await.unwrap().is_err());
    }
}
