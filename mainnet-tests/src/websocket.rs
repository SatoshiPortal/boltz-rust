//! Boltz's websocket, watched through the library's client next to the status
//! requests that drive a run. It only listens: nothing it hears changes what
//! a swap does.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use boltz_client::boltz::{BoltzApiClientV2, BoltzWsApi, BoltzWsConfig};
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;

use crate::shared::{clock, Env, Tracked};

const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// How long the websocket may trail the status requests at the end of a run.
const CATCH_UP: Duration = Duration::from_secs(30);
const SHUTDOWN_WAIT: Duration = Duration::from_secs(30);
/// How soon a request after the shutdown has to fail.
const REFUSAL_WAIT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(500);

/// Statuses a swap ends in, or that leave it to a transaction of ours.
pub(crate) const FINAL: [&str; 8] = [
    "transaction.claimed",
    "invoice.settled",
    "invoice.expired",
    "swap.expired",
    "transaction.refunded",
    "transaction.failed",
    "invoice.failedToPay",
    "transaction.lockupFailed",
];

#[derive(Default)]
struct Heard {
    statuses: HashMap<String, Vec<String>>,
    /// Ids of updates for swaps this client never subscribed to.
    strangers: Vec<String>,
    lagged: u64,
}

pub(crate) struct Observer {
    ws: Arc<BoltzWsApi>,
    running: JoinHandle<()>,
    listening: JoinHandle<()>,
    subscribed: Arc<Mutex<HashSet<String>>>,
    heard: Arc<Mutex<Heard>>,
    failures: HashMap<String, Vec<String>>,
}

impl Observer {
    /// Opens the websocket and listens to every update it hands out.
    pub(crate) async fn start(boltz: &BoltzApiClientV2) -> Self {
        let ws = Arc::new(boltz.ws(BoltzWsConfig::default()));
        let subscribed = Arc::new(Mutex::new(HashSet::new()));
        let heard = Arc::new(Mutex::new(Heard::default()));
        let listening = tokio::spawn(listen(ws.updates(), subscribed.clone(), heard.clone()));
        let running = tokio::spawn(ws.clone().run_ws_loop());
        let observer = Self {
            ws,
            running,
            listening,
            subscribed,
            heard,
            failures: HashMap::new(),
        };
        if !observer.connected_within(CONNECT_WAIT).await {
            println!("[{}] Websocket: not connected yet", clock());
        }
        observer
    }

    /// Subscribes to the updates of `ids`. A failure is noted against the
    /// swap and does not stop it.
    pub(crate) async fn subscribe(&mut self, ids: &[String]) {
        for id in ids {
            lock(&self.subscribed).insert(id.clone());
            if let Err(error) = self.ws.subscribe_swap(id).await {
                self.failures
                    .entry(id.clone())
                    .or_default()
                    .push(format!("subscribing failed: {}", error.message()));
            }
        }
        println!(
            "[{}] Websocket: subscribed to {} swap(s), {} failed",
            clock(),
            ids.len(),
            self.failures.len()
        );
    }

    async fn connected_within(&self, limit: Duration) -> bool {
        let started = Instant::now();
        loop {
            if self.ws.is_connected().await {
                return true;
            }
            if started.elapsed() >= limit {
                return false;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    fn missing(&self, expected: &HashMap<String, Vec<String>>) -> HashMap<String, Vec<String>> {
        missing_statuses(expected, &lock(&self.heard).statuses)
    }

    /// Checks what the websocket delivered against `expected`, the final
    /// statuses the status requests saw per swap, then shuts it down. Returns
    /// what went wrong per swap id, and what went wrong for all of them.
    async fn finish(
        mut self,
        expected: &HashMap<String, Vec<String>>,
    ) -> (HashMap<String, Vec<String>>, Vec<String>) {
        let started = Instant::now();
        while !self.missing(expected).is_empty() && started.elapsed() < CATCH_UP {
            tokio::time::sleep(POLL).await;
        }
        for (id, statuses) in self.missing(expected) {
            self.failures.entry(id).or_default().push(format!(
                "never delivered {}, which the status requests saw",
                statuses.join(", ")
            ));
        }
        let mut general = Vec::new();
        {
            let heard = lock(&self.heard);
            if !heard.strangers.is_empty() {
                general.push(format!(
                    "delivered updates of swaps never subscribed to: {}",
                    heard.strangers.join(", ")
                ));
            }
            if heard.lagged > 0 {
                general.push(format!("{} update(s) were lost to lag", heard.lagged));
            }
        }
        general.extend(self.shut_down().await);
        self.listening.abort();
        (self.failures, general)
    }

    /// Stops the client, and checks that its loop ends, that it no longer
    /// counts as connected, and that it refuses requests and a new loop.
    async fn shut_down(&mut self) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.connected_within(CONNECT_WAIT).await {
            problems.push("not connected before the shutdown".to_string());
        }
        if tokio::time::timeout(SHUTDOWN_WAIT, self.ws.shutdown())
            .await
            .is_err()
        {
            problems.push(format!(
                "shutdown() did not return within {}s",
                SHUTDOWN_WAIT.as_secs()
            ));
        }
        match tokio::time::timeout(SHUTDOWN_WAIT, &mut self.running).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => problems.push(format!("run_ws_loop failed: {error}")),
            Err(_) => problems.push(format!(
                "run_ws_loop still runs {}s after the shutdown",
                SHUTDOWN_WAIT.as_secs()
            )),
        }
        match tokio::time::timeout(REFUSAL_WAIT, self.ws.is_connected()).await {
            Ok(false) => {}
            Ok(true) => {
                problems.push("is_connected() is still true after the shutdown".to_string())
            }
            Err(_) => problems.push(format!(
                "is_connected() did not answer within {}s after the shutdown",
                REFUSAL_WAIT.as_secs()
            )),
        }
        let id = lock(&self.subscribed).iter().next().cloned();
        if let Some(id) = id {
            match tokio::time::timeout(REFUSAL_WAIT, self.ws.subscribe_swap(&id)).await {
                Ok(Err(_)) => {}
                Ok(Ok(())) => {
                    problems.push("a subscription after the shutdown succeeded".to_string())
                }
                Err(_) => problems.push(format!(
                    "a subscription after the shutdown did not fail within {}s",
                    REFUSAL_WAIT.as_secs()
                )),
            }
        }
        if tokio::time::timeout(REFUSAL_WAIT, self.ws.clone().run_ws_loop())
            .await
            .is_err()
        {
            problems.push("run_ws_loop started again after the shutdown".to_string());
        }
        problems
    }
}

async fn listen(
    mut updates: tokio::sync::broadcast::Receiver<boltz_client::boltz::SwapStatus>,
    subscribed: Arc<Mutex<HashSet<String>>>,
    heard: Arc<Mutex<Heard>>,
) {
    loop {
        match updates.recv().await {
            Ok(update) => {
                let known = lock(&subscribed).contains(&update.id);
                let mut heard = lock(&heard);
                if known {
                    heard
                        .statuses
                        .entry(update.id)
                        .or_default()
                        .push(update.status);
                } else {
                    heard.strangers.push(update.id);
                }
            }
            Err(RecvError::Lagged(missed)) => lock(&heard).lagged += missed,
            Err(RecvError::Closed) => return,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What the websocket has to have delivered for `record`: the final statuses
/// the status requests saw or, for a swap they saw none of, the last status
/// they saw. `None` when they saw no status at all.
pub(crate) fn expected_statuses(record: &impl Tracked) -> Option<Vec<String>> {
    let finals: Vec<String> = record
        .timeline()
        .iter()
        .filter(|(event, _)| FINAL.contains(&event.as_str()))
        .map(|(event, _)| event.clone())
        .collect();
    if !finals.is_empty() {
        return Some(finals);
    }
    let last = record.last_status();
    (!last.is_empty()).then(|| vec![last.to_string()])
}

/// What `expected` holds per swap that `heard` lacks.
fn missing_statuses(
    expected: &HashMap<String, Vec<String>>,
    heard: &HashMap<String, Vec<String>>,
) -> HashMap<String, Vec<String>> {
    expected
        .iter()
        .filter_map(|(id, statuses)| {
            let delivered = heard.get(id);
            let missing: Vec<String> = statuses
                .iter()
                .filter(|status| delivered.is_none_or(|delivered| !delivered.contains(status)))
                .cloned()
                .collect();
            (!missing.is_empty()).then(|| (id.clone(), missing))
        })
        .collect()
}

/// Ends the observation of a run whose swaps are `records`: every final
/// status the status requests saw has to have come over the websocket too.
/// A failure is noted in the record of each swap it concerns.
pub(crate) async fn conclude<R: Tracked>(
    env: &Env,
    observer: Observer,
    records: Vec<R>,
) -> Result<()> {
    let expected: HashMap<String, Vec<String>> = records
        .iter()
        .filter_map(|record| Some((record.id().to_string(), expected_statuses(record)?)))
        .collect();
    let (mut failures, general) = observer.finish(&expected).await;
    for problem in &general {
        println!("[{}] Websocket: FAILED: {problem}", clock());
    }
    let mut failed = 0;
    for mut record in records {
        let mut problems = failures.remove(record.id()).unwrap_or_default();
        problems.extend(general.iter().cloned());
        let seen = expected.get(record.id());
        if seen.is_none() {
            problems.push(
                "NOT PROVEN: the status requests saw no status to hold the websocket to"
                    .to_string(),
            );
        }
        if let (Some(seen), true) = (seen, problems.is_empty()) {
            let kind = match seen.iter().any(|status| FINAL.contains(&status.as_str())) {
                true => "final status(es)",
                false => "last status (the swap has no final one)",
            };
            println!(
                "[{}] {} {} | Websocket: delivered the {kind} the status requests saw: {}",
                clock(),
                record.id(),
                record.label(),
                seen.join(", ")
            );
            continue;
        }
        failed += 1;
        for problem in problems {
            record.problem(format!("Websocket: {problem}"));
        }
        record.keep(env);
    }
    ensure!(
        failed == 0,
        "The websocket check failed for {failed} swap(s)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(id, statuses)| {
                (
                    id.to_string(),
                    statuses.iter().map(|status| status.to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn a_final_status_the_websocket_did_not_deliver_is_missing() {
        let expected = map(&[
            ("a", &["invoice.settled"]),
            ("b", &["transaction.claimed"]),
            ("c", &[]),
        ]);
        let heard = map(&[(
            "a",
            &["swap.created", "transaction.mempool", "invoice.settled"],
        )]);
        assert_eq!(
            missing_statuses(&expected, &heard),
            map(&[("b", &["transaction.claimed"])])
        );
        let heard = map(&[("a", &["invoice.settled"]), ("b", &["transaction.claimed"])]);
        assert!(missing_statuses(&expected, &heard).is_empty());
    }

    #[test]
    fn final_statuses_are_expected_else_the_last_one() {
        struct Timeline(Vec<(String, u64)>, String);
        impl Tracked for Timeline {
            fn id(&self) -> &str {
                "t"
            }
            fn label(&self) -> String {
                String::new()
            }
            fn save(&self, _env: &Env) -> Result<()> {
                Ok(())
            }
            fn timeline(&self) -> &[(String, u64)] {
                &self.0
            }
            fn timeline_mut(&mut self) -> &mut Vec<(String, u64)> {
                &mut self.0
            }
            fn problems_mut(&mut self) -> &mut Vec<String> {
                unreachable!()
            }
            fn error_mut(&mut self) -> &mut Option<String> {
                unreachable!()
            }
            fn last_status(&self) -> &str {
                &self.1
            }
            fn last_status_mut(&mut self) -> &mut String {
                unreachable!()
            }
            fn end(&self) -> Option<&crate::shared::End> {
                None
            }
            fn end_mut(&mut self) -> &mut Option<crate::shared::End> {
                unreachable!()
            }
        }
        let events = |events: &[&str]| {
            events
                .iter()
                .map(|event| (event.to_string(), 100))
                .collect::<Vec<_>>()
        };
        let settled = Timeline(
            events(&["created", "transaction.mempool", "invoice.settled"]),
            "invoice.settled".to_string(),
        );
        assert_eq!(
            expected_statuses(&settled),
            Some(vec!["invoice.settled".to_string()])
        );
        let open = Timeline(
            events(&["created", "direct_verified"]),
            "swap.created".to_string(),
        );
        assert_eq!(
            expected_statuses(&open),
            Some(vec!["swap.created".to_string()])
        );
        let unseen = Timeline(events(&["created"]), String::new());
        assert_eq!(expected_statuses(&unseen), None);
    }
}
