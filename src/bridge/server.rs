//! Asynchronous TCP bridge server accepting authenticated `tyyoj-judge`
//! connections, dispatching submission jobs, and broadcasting problem updates.

use sqlx::{PgPool, Row};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{error, info};
use tyyoj_shared::bridge::{
    decode_packet, encode_packet, read_packet_from_slice, BridgeMessage, SubmissionJob,
    SubmissionResult,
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
}

static JUDGE_DISPATCHER: tokio::sync::OnceCell<JudgeDispatcher> = tokio::sync::OnceCell::const_new();

pub fn set_judge_dispatcher(dispatcher: JudgeDispatcher) {
    let _ = JUDGE_DISPATCHER.set(dispatcher);
}

pub fn get_judge_dispatcher() -> Option<&'static JudgeDispatcher> {
    JUDGE_DISPATCHER.get()
}

#[derive(Clone)]
pub struct JudgeDispatcher {
    tx: mpsc::Sender<DispatchItem>,
    updates_tx: broadcast::Sender<String>,
    disconnect_tx: broadcast::Sender<String>,
}

impl JudgeDispatcher {
    pub fn new(
        tx: mpsc::Sender<DispatchItem>,
        updates_tx: broadcast::Sender<String>,
        disconnect_tx: broadcast::Sender<String>,
    ) -> Self {
        Self {
            tx,
            updates_tx,
            disconnect_tx,
        }
    }

    pub fn notify_problem_updated(&self, problem_code: &str) {
        let _ = self.updates_tx.send(problem_code.to_string());
    }

    /// Signals any active TCP bridge connections for `judge_name` to terminate cleanly.
    pub fn disconnect_judge(&self, judge_name: &str) {
        let _ = self.disconnect_tx.send(judge_name.to_string());
    }

    pub async fn dispatch(
        &self,
        job: SubmissionJob,
        timeout_dur: std::time::Duration,
    ) -> Result<SubmissionResult, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let item = DispatchItem { job, reply_tx };

        if let Err(e) = self.tx.send(item).await {
            return Err(format!("Failed to enqueue job to judge dispatcher: {}", e));
        }

        match tokio::time::timeout(timeout_dur, reply_rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => Err("Judge connection closed before returning result".into()),
            Err(_) => Err("Judge timed out evaluating submission".into()),
        }
    }
}

pub struct BridgeServer {
    listener: TcpListener,
    pool: PgPool,
    events_tx: broadcast::Sender<String>,
    jobs_rx: mpsc::Receiver<DispatchItem>,
    updates_tx: broadcast::Sender<String>,
    disconnect_tx: broadcast::Sender<String>,
}

impl BridgeServer {
    pub async fn bind(
        addr: &str,
        pool: PgPool,
    ) -> std::io::Result<(Self, broadcast::Receiver<String>, JudgeDispatcher)> {
        let listener = TcpListener::bind(addr).await?;
        let (events_tx, events_rx) = broadcast::channel(100);
        let (jobs_tx, jobs_rx) = mpsc::channel(100);
        let (updates_tx, _) = broadcast::channel(100);
        let (disconnect_tx, _) = broadcast::channel(64);
        let dispatcher = JudgeDispatcher::new(jobs_tx, updates_tx.clone(), disconnect_tx.clone());

        Ok((
            Self {
                listener,
                pool,
                events_tx,
                jobs_rx,
                updates_tx,
                disconnect_tx,
            },
            events_rx,
            dispatcher,
        ))
    }

    pub async fn run(self) {
        info!("TYYOJ TCP Bridge listening for judges on 0.0.0.0:9999");
        let events_tx = Arc::new(self.events_tx);
        let jobs_rx = Arc::new(tokio::sync::Mutex::new(self.jobs_rx));
        let updates_tx = self.updates_tx.clone();
        let disconnect_tx = self.disconnect_tx.clone();
        let pool = self.pool;

        while let Ok((mut socket, peer)) = self.listener.accept().await {
            let events_tx = events_tx.clone();
            let jobs_rx = jobs_rx.clone();
            let mut updates_rx = updates_tx.subscribe();
            let mut disconnect_rx = disconnect_tx.subscribe();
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
                            && let Ok(initial) = decode_packet::<InitialPacket>(&payload) {
                                let (name, key) = match initial {
                                    InitialPacket::Tagged(msg) => match *msg {
                                        BridgeMessage::Handshake { name, key, .. } => (name, key),
                                        _ => ("unknown".into(), "".into()),
                                    },
                                    InitialPacket::Plain { name, key, problems } => {
                                        info!("Legacy plain bridge handshake from '{}' ({} advertised problems)", name, problems.len());
                                        (name, key)
                                    }
                                };

                                judge_name = name.clone();
                                let expected_key = std::env::var("TYYOJ_BRIDGE_AUTH_KEY")
                                    .unwrap_or_else(|_| "tyyoj-default-key".to_string());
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
                                    let valid = if !hash.trim().is_empty() {
                                        let presented_hash = sha256_hex(key.as_bytes());
                                        crate::security::constant_time_eq(
                                            &presented_hash,
                                            hash.trim(),
                                        )
                                    } else {
                                        crate::security::constant_time_eq(&key, &db_key)
                                            || crate::security::constant_time_eq(&key, &expected_key)
                                            || crate::security::constant_time_eq(
                                                &key,
                                                "judge-secret-key-tyyoj",
                                            )
                                            || crate::security::constant_time_eq(
                                                &key,
                                                "tyyoj-default-key",
                                            )
                                    };
                                    (blocked, valid)
                                } else {
                                    let fallback_ok = crate::security::constant_time_eq(
                                        &key,
                                        &expected_key,
                                    ) || crate::security::constant_time_eq(
                                        &key,
                                        "judge-secret-key-tyyoj",
                                    ) || crate::security::constant_time_eq(
                                        &key,
                                        "tyyoj-default-key",
                                    );
                                    (false, fallback_ok)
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
                                info!("Judge authenticated: {}", judge_name);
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

                // 2. Dispatch loop: listen for jobs and execute on this judge
                let mut stream_buf = Vec::new();
                let mut temp_buf = [0u8; 65536];

                loop {
                    let mut rx_guard = jobs_rx.lock().await;

                    tokio::select! {
                        Some(item) = rx_guard.recv() => {
                            drop(rx_guard);
                            let DispatchItem { job, reply_tx } = item;
                            let job_msg = BridgeMessage::DispatchJob(job);
                            if let Ok(pkt) = encode_packet(&job_msg)
                                && let Err(e) = socket.write_all(&pkt).await {
                                    error!("Failed to send job to judge {}: {}", judge_name, e);
                                    let _ = reply_tx.send(SubmissionResult {
                                        submission_id: 0,
                                        verdict: "IE".into(),
                                        points: 0.0,
                                        time_taken_ms: 0,
                                        memory_taken_kb: 0,
                                        testcases: Vec::new(),
                                        compile_error: Some("Failed to transmit job to judge".into()),
                                    });
                                    break;
                                }

                            // Await result packet from judge
                            let mut got_result = false;
                            let mut tx_opt = Some(reply_tx);
                            while !got_result {
                                match socket.read(&mut temp_buf).await {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        stream_buf.extend_from_slice(&temp_buf[..n]);
                                        while let Ok(Some((consumed, payload))) = read_packet_from_slice(&stream_buf) {
                                            stream_buf.drain(..consumed);
                                            if let Ok(BridgeMessage::JobResult(res)) = decode_packet::<BridgeMessage>(&payload) {
                                                if let Some(tx) = tx_opt.take() {
                                                    let _ = tx.send(res);
                                                }
                                                got_result = true;
                                                break;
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
                            let upd = BridgeMessage::ProblemUpdated { problem_code: prob_code };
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
