//! Asynchronous TCP bridge server accepting authenticated `tyyoj-judge`
//! connections, dispatching submission jobs, and broadcasting problem updates.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, broadcast, mpsc, oneshot};
use tracing::{error, info};
use tyyoj_shared::bridge::{
    BridgeMessage, SubmissionJob, SubmissionResult, decode_packet, encode_packet,
    read_packet_from_slice,
};
use tyyoj_shared::safety::sha256_hex;

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum InitialPacket {
    Tagged(Box<BridgeMessage>),
    Plain {
        name: String,
        key: String,
        #[serde(default)]
        problems: Vec<String>,
    },
}

pub struct DispatchItem {
    pub job: SubmissionJob,
    pub reply_tx: oneshot::Sender<SubmissionResult>,
    pub progress_tx: Option<mpsc::UnboundedSender<BridgeMessage>>,
}

static JUDGE_DISPATCHER: tokio::sync::OnceCell<JudgeDispatcher> =
    tokio::sync::OnceCell::const_new();

pub fn set_judge_dispatcher(dispatcher: JudgeDispatcher) {
    let _ = JUDGE_DISPATCHER.set(dispatcher);
}

pub fn get_judge_dispatcher() -> Option<&'static JudgeDispatcher> {
    JUDGE_DISPATCHER.get()
}

/// Resolves an explicit bridge authentication secret from `TYYOJ_BRIDGE_AUTH_KEY` or `BRIDGE_HMAC_SECRET`.
fn resolve_env_bridge_key() -> Option<String> {
    let non_empty = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    non_empty("TYYOJ_BRIDGE_AUTH_KEY")
        .or_else(|| non_empty("TYYOJ_BRIDGE_SECRET"))
        .or_else(|| non_empty("BRIDGE_HMAC_SECRET"))
}

/// Returns `true` if `key` matches one of the hardcoded dev/test fallback bridge keys.
fn is_default_bridge_fallback(key: &str) -> bool {
    matches!(key.trim(), "judge-secret-key-tyyoj" | "tyyoj-default-key")
}

/// Verifies a judge handshake credential against database provisioning (`auth_key_hash` / `auth_key`)
/// or explicit environment key, rejecting dev fallback defaults when `is_prod` is `true`.
fn verify_bridge_credentials(
    presented_key: &str,
    db_row: Option<(&str, &str)>,
    env_key: Option<&str>,
    is_prod: bool,
) -> bool {
    if presented_key.trim().is_empty() {
        return false;
    }

    if let Some((db_key, hash)) = db_row {
        if !hash.trim().is_empty() {
            let presented_hash = sha256_hex(presented_key.as_bytes());
            return crate::security::constant_time_eq(&presented_hash, hash.trim());
        }

        if is_prod {
            if is_default_bridge_fallback(presented_key) {
                return false;
            }
            let db_ok = !db_key.trim().is_empty()
                && !is_default_bridge_fallback(db_key)
                && crate::security::constant_time_eq(presented_key, db_key);
            let env_ok = env_key.is_some_and(|ek| {
                !is_default_bridge_fallback(ek)
                    && crate::security::constant_time_eq(presented_key, ek)
            });
            return db_ok || env_ok;
        }

        let env_ok = env_key.is_some_and(|ek| crate::security::constant_time_eq(presented_key, ek));
        return crate::security::constant_time_eq(presented_key, db_key)
            || env_ok
            || is_default_bridge_fallback(presented_key);
    }

    if is_prod {
        if is_default_bridge_fallback(presented_key) {
            return false;
        }
        return env_key.is_some_and(|ek| {
            !is_default_bridge_fallback(ek) && crate::security::constant_time_eq(presented_key, ek)
        });
    }

    env_key.is_some_and(|ek| crate::security::constant_time_eq(presented_key, ek))
        || is_default_bridge_fallback(presented_key)
}

struct CounterGuard {
    counter: Arc<AtomicUsize>,
    armed: bool,
}

impl CounterGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self {
            counter,
            armed: true,
        }
    }

    fn release(&mut self) {
        if self.armed {
            self.armed = false;
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Tracks live per-judge connection counts and latest disconnect timestamps in memory.
#[derive(Default)]
pub struct JudgePresenceTracker {
    active_counts: HashMap<String, usize>,
    last_disconnected_at: HashMap<String, DateTime<Utc>>,
}

impl JudgePresenceTracker {
    fn mark_connected(&mut self, judge_name: &str) {
        let cnt = self
            .active_counts
            .entry(judge_name.to_string())
            .or_insert(0);
        *cnt += 1;
        self.last_disconnected_at.remove(judge_name);
    }

    fn mark_disconnected(&mut self, judge_name: &str) {
        if let Some(cnt) = self.active_counts.get_mut(judge_name) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.active_counts.remove(judge_name);
                self.last_disconnected_at
                    .insert(judge_name.to_string(), Utc::now());
            }
        }
    }
}

struct NamedJudgeGuard {
    judge_name: String,
    presence: Arc<StdMutex<JudgePresenceTracker>>,
}

impl NamedJudgeGuard {
    fn acquire(judge_name: &str, presence: Arc<StdMutex<JudgePresenceTracker>>) -> Self {
        if let Ok(mut guard) = presence.lock() {
            guard.mark_connected(judge_name);
        }
        Self {
            judge_name: judge_name.to_string(),
            presence,
        }
    }
}

impl Drop for NamedJudgeGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.presence.lock() {
            guard.mark_disconnected(&self.judge_name);
        }
    }
}

#[derive(Clone)]
pub struct JudgeDispatcher {
    tx: mpsc::Sender<DispatchItem>,
    updates_tx: broadcast::Sender<tyyoj_shared::ProblemUid>,
    disconnect_tx: broadcast::Sender<String>,
    connected_judges: Arc<AtomicUsize>,
    idle_judges: Arc<AtomicUsize>,
    judge_ready_notify: Arc<Notify>,
    completed_submissions: Arc<Mutex<HashSet<i32>>>,
    presence: Arc<StdMutex<JudgePresenceTracker>>,
}

impl JudgeDispatcher {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tx: mpsc::Sender<DispatchItem>,
        updates_tx: broadcast::Sender<tyyoj_shared::ProblemUid>,
        disconnect_tx: broadcast::Sender<String>,
        connected_judges: Arc<AtomicUsize>,
        idle_judges: Arc<AtomicUsize>,
        judge_ready_notify: Arc<Notify>,
        completed_submissions: Arc<Mutex<HashSet<i32>>>,
        presence: Arc<StdMutex<JudgePresenceTracker>>,
    ) -> Self {
        Self {
            tx,
            updates_tx,
            disconnect_tx,
            connected_judges,
            idle_judges,
            judge_ready_notify,
            completed_submissions,
            presence,
        }
    }

    /// Returns `true` if `judge_name` currently holds at least one authenticated bridge socket.
    pub fn is_judge_online(&self, judge_name: &str) -> bool {
        self.presence
            .lock()
            .map(|g| g.active_counts.get(judge_name).copied().unwrap_or(0) > 0)
            .unwrap_or(false)
    }

    /// Returns the timestamp when `judge_name` most recently dropped to zero connections.
    pub fn last_disconnected_at(&self, judge_name: &str) -> Option<DateTime<Utc>> {
        self.presence
            .lock()
            .ok()
            .and_then(|g| g.last_disconnected_at.get(judge_name).copied())
    }

    pub fn notify_problem_updated(&self, uid: &str) {
        if let Ok(uid) = uid.to_owned().try_into() {
            let _ = self.updates_tx.send(uid);
        }
    }

    /// Signals any active TCP bridge connections for `judge_name` to terminate cleanly.
    pub fn disconnect_judge(&self, judge_name: &str) {
        let _ = self.disconnect_tx.send(judge_name.to_string());
    }

    /// Returns the count of currently authenticated TCP bridge judge connections.
    pub fn connected_judges(&self) -> usize {
        self.connected_judges.load(Ordering::SeqCst)
    }

    /// Returns the number of idle judge worker slots ready to immediately pick up a job.
    pub fn idle_judges(&self) -> usize {
        self.idle_judges.load(Ordering::SeqCst)
    }

    /// Clears `submission_id` from any in-memory completed-submission tracking before rejudge.
    pub async fn clear_submission_dedupe(&self, submission_id: i32) {
        let mut guard = self.completed_submissions.lock().await;
        guard.remove(&submission_id);
    }

    /// Waits briefly until a judge connects or finishes an active job.
    pub async fn wait_judge_ready(&self, timeout: std::time::Duration) {
        let _ = tokio::time::timeout(timeout, self.judge_ready_notify.notified()).await;
    }

    /// Dispatches a grading job to an available judge and streams intermediate
    /// progress packets (`grading-begin`, `test-case-status`, `batch-end`, `grading-end`)
    /// over `progress_tx` until `job_result` completes.
    pub async fn dispatch_with_progress(
        &self,
        job: SubmissionJob,
        timeout_dur: std::time::Duration,
        progress_tx: mpsc::UnboundedSender<BridgeMessage>,
    ) -> Result<SubmissionResult, String> {
        let sub_id = job.submission_id;
        {
            let mut guard = self.completed_submissions.lock().await;
            guard.remove(&sub_id);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let item = DispatchItem {
            job,
            reply_tx,
            progress_tx: Some(progress_tx),
        };

        if let Err(e) = self.tx.send(item).await {
            return Err(format!("Failed to enqueue job to judge dispatcher: {}", e));
        }

        match tokio::time::timeout(timeout_dur, reply_rx).await {
            Ok(Ok(res)) => {
                let mut guard = self.completed_submissions.lock().await;
                guard.insert(sub_id);
                Ok(res)
            }
            Ok(Err(_)) => Err("Judge connection closed before returning result".into()),
            Err(_) => Err("Judge timed out evaluating submission".into()),
        }
    }
}

pub struct BridgeServer {
    listener: TcpListener,
    bound_addr: SocketAddr,
    pool: PgPool,
    events_tx: broadcast::Sender<String>,
    jobs_rx: mpsc::Receiver<DispatchItem>,
    updates_tx: broadcast::Sender<tyyoj_shared::ProblemUid>,
    disconnect_tx: broadcast::Sender<String>,
    connected_judges: Arc<AtomicUsize>,
    idle_judges: Arc<AtomicUsize>,
    judge_ready_notify: Arc<Notify>,
    completed_submissions: Arc<Mutex<HashSet<i32>>>,
    presence: Arc<StdMutex<JudgePresenceTracker>>,
}

impl BridgeServer {
    pub async fn bind(
        addr: &str,
        pool: PgPool,
    ) -> std::io::Result<(Self, broadcast::Receiver<String>, JudgeDispatcher)> {
        let listener = TcpListener::bind(addr).await?;
        let bound_addr = listener.local_addr()?;
        let (events_tx, events_rx) = broadcast::channel(100);
        let (jobs_tx, jobs_rx) = mpsc::channel(256);
        let (updates_tx, _) = broadcast::channel(100);
        let (disconnect_tx, _) = broadcast::channel(64);
        let connected_judges = Arc::new(AtomicUsize::new(0));
        let idle_judges = Arc::new(AtomicUsize::new(0));
        let judge_ready_notify = Arc::new(Notify::new());
        let completed_submissions = Arc::new(Mutex::new(HashSet::new()));
        let presence = Arc::new(StdMutex::new(JudgePresenceTracker::default()));
        let dispatcher = JudgeDispatcher::new(
            jobs_tx,
            updates_tx.clone(),
            disconnect_tx.clone(),
            connected_judges.clone(),
            idle_judges.clone(),
            judge_ready_notify.clone(),
            completed_submissions.clone(),
            presence.clone(),
        );

        Ok((
            Self {
                listener,
                bound_addr,
                pool,
                events_tx,
                jobs_rx,
                updates_tx,
                disconnect_tx,
                connected_judges,
                idle_judges,
                judge_ready_notify,
                completed_submissions,
                presence,
            },
            events_rx,
            dispatcher,
        ))
    }

    pub async fn run(self) {
        info!(
            "TYYOJ TCP Bridge listening for judges on {}",
            self.bound_addr
        );
        let events_tx = Arc::new(self.events_tx);
        let jobs_rx = Arc::new(tokio::sync::Mutex::new(self.jobs_rx));
        let updates_tx = self.updates_tx.clone();
        let disconnect_tx = self.disconnect_tx.clone();
        let connected_judges = self.connected_judges.clone();
        let idle_judges = self.idle_judges.clone();
        let judge_ready_notify = self.judge_ready_notify.clone();
        let _completed_submissions = self.completed_submissions.clone();
        let presence = self.presence.clone();
        let pool = self.pool;
        let is_prod = crate::api::v2_routes::current_tyyoj_env() == "production";

        while let Ok((mut socket, peer)) = self.listener.accept().await {
            let events_tx = events_tx.clone();
            let jobs_rx = jobs_rx.clone();
            let mut updates_rx = updates_tx.subscribe();
            let mut disconnect_rx = disconnect_tx.subscribe();
            let connected_judges = connected_judges.clone();
            let idle_judges = idle_judges.clone();
            let judge_ready_notify = judge_ready_notify.clone();
            let presence = presence.clone();
            let pool = pool.clone();

            tokio::spawn(async move {
                info!("Judge connected from {}", peer);
                let mut buf = vec![0u8; 65536];
                let mut authenticated = false;
                let mut judge_name = String::new();

                // 1. Handshake
                match socket.read(&mut buf).await {
                    Ok(n) if n > 0 => {
                        if let Ok(Some((_len, payload))) = read_packet_from_slice(&buf[..n])
                            && let Ok(initial) = decode_packet::<InitialPacket>(&payload)
                        {
                            let (name, key, supported_languages) = match initial {
                                InitialPacket::Tagged(msg) => match *msg {
                                    BridgeMessage::Handshake {
                                        name,
                                        key,
                                        supported_languages,
                                        ..
                                    } => (name, key, supported_languages),
                                    _ => ("unknown".into(), "".into(), Vec::new()),
                                },
                                InitialPacket::Plain {
                                    name,
                                    key,
                                    problems,
                                } => {
                                    info!(
                                        "Legacy plain bridge handshake from '{}' ({} advertised problems)",
                                        name,
                                        problems.len()
                                    );
                                    (name, key, Vec::new())
                                }
                            };

                            judge_name = name.clone();
                            let env_key = resolve_env_bridge_key();
                            let db_row = sqlx::query(
                                    "SELECT is_blocked, auth_key, COALESCE(auth_key_hash, '') AS auth_key_hash FROM judge_judge WHERE name = $1",
                                )
                                .bind(&judge_name)
                                .fetch_optional(&pool)
                                .await
                                .ok()
                                .flatten();

                            let (is_blocked, key_valid) = if let Some(row) = db_row {
                                let blocked: bool = row.get("is_blocked");
                                let db_key: String = row.get("auth_key");
                                let hash: String = row.get("auth_key_hash");
                                let valid = verify_bridge_credentials(
                                    &key,
                                    Some((&db_key, &hash)),
                                    env_key.as_deref(),
                                    is_prod,
                                );
                                (blocked, valid)
                            } else {
                                let valid = verify_bridge_credentials(
                                    &key,
                                    None,
                                    env_key.as_deref(),
                                    is_prod,
                                );
                                (false, valid)
                            };

                            if is_blocked || !key_valid {
                                tracing::warn!(
                                    "Rejected judge {} due to blocked status or invalid handshake key",
                                    judge_name
                                );
                                let resp = BridgeMessage::HandshakeResponse {
                                    status: "ERROR".into(),
                                    message: if is_blocked {
                                        "Judge is blocked".into()
                                    } else {
                                        "Invalid bridge credentials".into()
                                    },
                                };
                                if let Ok(pkt) = encode_packet(&resp) {
                                    let _ = socket.write_all(&pkt).await;
                                }
                                return;
                            }
                            info!(
                                "Judge authenticated: {} (languages: {:?})",
                                judge_name, supported_languages
                            );
                            let resp = BridgeMessage::HandshakeResponse {
                                status: "OK".into(),
                                message: format!("Welcome judge {}", judge_name),
                            };
                            if let Ok(pkt) = encode_packet(&resp) {
                                let _ = socket.write_all(&pkt).await;
                            }
                            let _ = events_tx.send(format!("judge_connected:{}", judge_name));
                            authenticated = true;
                        }
                    }
                    _ => {
                        error!("Failed to receive handshake from {}", peer);
                        return;
                    }
                }

                if !authenticated {
                    return;
                }

                let _named_guard = NamedJudgeGuard::acquire(&judge_name, presence.clone());
                let _conn_guard = CounterGuard::acquire(connected_judges.clone());
                crate::utils::redis_cache::notify_job_queue();

                // 2. Dispatch loop: listen for jobs and execute on this judge
                let mut stream_buf = Vec::new();
                let mut temp_buf = [0u8; 65536];

                loop {
                    let mut idle_guard = CounterGuard::acquire(idle_judges.clone());
                    judge_ready_notify.notify_waiters();
                    let mut rx_guard = tokio::select! {
                        guard = jobs_rx.lock() => guard,
                        Ok(prob_code) = updates_rx.recv() => {
                            let upd = BridgeMessage::ProblemUpdated { problem_uid: prob_code };
                            if let Ok(pkt) = encode_packet(&upd) {
                                let _ = socket.write_all(&pkt).await;
                            }
                            continue;
                        }
                        Ok(target_name) = disconnect_rx.recv() => {
                            if target_name == judge_name {
                                info!("Disconnecting queued judge {} due to administrative key rotation or block", judge_name);
                                break;
                            }
                            continue;
                        }
                        res = socket.read(&mut temp_buf) => {
                            match res {
                                Ok(0) | Err(_) => break,
                                Ok(_) => continue,
                            }
                        }
                    };

                    tokio::select! {
                        Some(item) = rx_guard.recv() => {
                            drop(rx_guard);
                            idle_guard.release();
                            let DispatchItem { job, reply_tx, progress_tx } = item;
                            let sub_id_for_err = job.submission_id;
                            let job_msg = BridgeMessage::DispatchJob(job);
                            if let Ok(pkt) = encode_packet(&job_msg)
                                && let Err(e) = socket.write_all(&pkt).await {
                                    error!("Failed to send job to judge {}: {}", judge_name, e);
                                    let _ = reply_tx.send(SubmissionResult {
                                        submission_id: sub_id_for_err,
                                        verdict: "IE".into(),
                                        points: 0.0,
                                        time_taken_ms: 0,
                                        memory_taken_kb: 0,
                                        testcases: Vec::new(),
                                        compile_error: Some("Failed to transmit job to judge".into()),
                                        judge_name: judge_name.clone(),
                                        grading_phase: "full".into(),
                                        pretest_passed: None,
                                    });
                                    break;
                                }

                            // Await intermediate progress packets and final result packet from judge
                            let mut got_result = false;
                            let mut tx_opt = Some(reply_tx);
                            while !got_result {
                                match socket.read(&mut temp_buf).await {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        stream_buf.extend_from_slice(&temp_buf[..n]);
                                        while let Ok(Some((consumed, payload))) = read_packet_from_slice(&stream_buf) {
                                            stream_buf.drain(..consumed);
                                            match decode_packet::<BridgeMessage>(&payload) {
                                                Ok(BridgeMessage::JobResult(res)) => {
                                                    if let Some(tx) = tx_opt.take() {
                                                        let _ = tx.send(res);
                                                    }
                                                    got_result = true;
                                                    break;
                                                }
                                                Ok(progress_msg) => {
                                                    if let Some(ref ptx) = progress_tx {
                                                        let _ = ptx.send(progress_msg);
                                                    }
                                                }
                                                Err(_) => {}
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        error!("Error reading job result from judge {}: {}", judge_name, e);
                                        break;
                                    }
                                }
                            }

                            if !got_result {
                                error!("Judge {} disconnected before completing job", judge_name);
                                break;
                            }
                        }
                        Ok(prob_code) = updates_rx.recv() => {
                            drop(rx_guard);
                            let upd = BridgeMessage::ProblemUpdated { problem_uid: prob_code };
                            if let Ok(pkt) = encode_packet(&upd) {
                                let _ = socket.write_all(&pkt).await;
                            }
                        }
                        Ok(target_name) = disconnect_rx.recv() => {
                            drop(rx_guard);
                            if target_name == judge_name {
                                info!("Disconnecting judge {} due to administrative key rotation or block", judge_name);
                                break;
                            }
                        }
                        res = socket.read(&mut temp_buf) => {
                            drop(rx_guard);
                            match res {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                    }
                }

                info!("Judge {} disconnected from {}", judge_name, peer);
                if authenticated && !judge_name.is_empty() {
                    let _ = events_tx.send(format!("judge_disconnected:{}", judge_name));
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_auth_rejects_default_fallbacks_in_production() {
        assert!(!verify_bridge_credentials(
            "judge-secret-key-tyyoj",
            Some(("judge-secret-key-tyyoj", "")),
            None,
            true
        ));
        assert!(!verify_bridge_credentials(
            "tyyoj-default-key",
            None,
            Some("tyyoj-default-key"),
            true
        ));
        assert!(verify_bridge_credentials(
            "prod-bridge-secret-999",
            Some(("judge-secret-key-tyyoj", "")),
            Some("prod-bridge-secret-999"),
            true
        ));
        let hashed = sha256_hex(b"provisioned-key-123");
        assert!(verify_bridge_credentials(
            "provisioned-key-123",
            Some(("masked", &hashed)),
            None,
            true
        ));
        assert!(!verify_bridge_credentials(
            "wrong-key",
            Some(("masked", &hashed)),
            Some("wrong-key"),
            true
        ));
    }

    #[test]
    fn bridge_auth_preserves_dev_and_test_fallbacks() {
        assert!(verify_bridge_credentials(
            "judge-secret-key-tyyoj",
            Some(("judge-secret-key-tyyoj", "")),
            None,
            false
        ));
        assert!(verify_bridge_credentials(
            "tyyoj-default-key",
            None,
            None,
            false
        ));
        assert!(!verify_bridge_credentials("", None, None, false));
    }
}
