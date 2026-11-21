use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tracing::{error, info};
use tyyoj_shared::bridge::{decode_packet, encode_packet, read_packet_from_slice};

#[derive(Debug, Serialize, Deserialize)]
pub struct BridgeHandshake {
    pub name: String,
    pub key: String,
    pub problems: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BridgeResponse {
    pub status: String,
    pub message: String,
}

pub struct BridgeServer {
    listener: TcpListener,
    tx: broadcast::Sender<String>,
}

impl BridgeServer {
    pub async fn bind(addr: &str) -> std::io::Result<(Self, broadcast::Receiver<String>)> {
        let listener = TcpListener::bind(addr).await?;
        let (tx, rx) = broadcast::channel(100);
        Ok((Self { listener, tx }, rx))
    }

    pub async fn run(self) {
        info!("TYYOJ TCP Bridge listening for judges on 0.0.0.0:9999");
        let tx = Arc::new(self.tx);

        while let Ok((mut socket, peer)) = self.listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                info!("Judge connected from {}", peer);
                let mut buf = vec![0u8; 65536];

                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(Some((_len, payload))) = read_packet_from_slice(&buf[..n]) {
                                if let Ok(handshake) = decode_packet::<BridgeHandshake>(&payload) {
                                    info!("Judge authenticated: {} (key: {})", handshake.name, handshake.key);
                                    let resp = BridgeResponse {
                                        status: "OK".into(),
                                        message: format!("Welcome judge {}", handshake.name),
                                    };
                                    if let Ok(pkt) = encode_packet(&resp) {
                                        let _ = socket.write_all(&pkt).await;
                                    }
                                    let _ = tx.send(format!("judge_connected:{}", handshake.name));
                                }
                            }
                        }
                        Err(e) => {
                            error!("Bridge connection error with {}: {}", peer, e);
                            break;
                        }
                    }
                }
                info!("Judge disconnected: {}", peer);
            });
        }
    }
}
