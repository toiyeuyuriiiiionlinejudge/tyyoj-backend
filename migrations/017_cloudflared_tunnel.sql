-- Migration: 017_cloudflared_tunnel.sql
-- Description: Singleton Cloudflare Tunnel configuration table for Web UI orchestration.

CREATE TABLE IF NOT EXISTS cloudflared_config (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    auth_mode VARCHAR(16) NOT NULL DEFAULT 'token' CHECK (auth_mode IN ('token', 'credentials')),
    tunnel_token_encrypted TEXT NOT NULL DEFAULT '',
    credentials_json_encrypted TEXT NOT NULL DEFAULT '',
    tunnel_id VARCHAR(128) NOT NULL DEFAULT '',
    protocol VARCHAR(16) NOT NULL DEFAULT 'auto' CHECK (protocol IN ('auto', 'quic', 'http2')),
    edge_ip_version VARCHAR(8) NOT NULL DEFAULT 'auto' CHECK (edge_ip_version IN ('auto', '4', '6')),
    ha_connections SMALLINT NOT NULL DEFAULT 4 CHECK (ha_connections BETWEEN 1 AND 8),
    loglevel VARCHAR(16) NOT NULL DEFAULT 'info' CHECK (loglevel IN ('debug', 'info', 'warn', 'error', 'fatal')),
    transport_loglevel VARCHAR(16) NOT NULL DEFAULT 'warn' CHECK (transport_loglevel IN ('debug', 'info', 'warn', 'error', 'fatal')),
    metrics_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    metrics_port INTEGER NOT NULL DEFAULT 2000 CHECK (metrics_port BETWEEN 1024 AND 65535),
    no_autoupdate BOOLEAN NOT NULL DEFAULT TRUE,
    grace_period_seconds INTEGER NOT NULL DEFAULT 30 CHECK (grace_period_seconds BETWEEN 1 AND 300),
    retries INTEGER NOT NULL DEFAULT 5 CHECK (retries BETWEEN 0 AND 100),
    warp_routing_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    connect_timeout_seconds INTEGER NOT NULL DEFAULT 30 CHECK (connect_timeout_seconds BETWEEN 1 AND 300),
    tls_timeout_seconds INTEGER NOT NULL DEFAULT 10 CHECK (tls_timeout_seconds BETWEEN 1 AND 120),
    tcp_keepalive_seconds INTEGER NOT NULL DEFAULT 30 CHECK (tcp_keepalive_seconds BETWEEN 1 AND 600),
    keepalive_connections INTEGER NOT NULL DEFAULT 100 CHECK (keepalive_connections BETWEEN 1 AND 10000),
    keepalive_timeout_seconds INTEGER NOT NULL DEFAULT 90 CHECK (keepalive_timeout_seconds BETWEEN 1 AND 600),
    no_tls_verify BOOLEAN NOT NULL DEFAULT FALSE,
    origin_server_name VARCHAR(255) NOT NULL DEFAULT '',
    http_host_header VARCHAR(255) NOT NULL DEFAULT '',
    disable_chunked_encoding BOOLEAN NOT NULL DEFAULT FALSE,
    proxy_address VARCHAR(64) NOT NULL DEFAULT '127.0.0.1',
    ingress_rules JSONB NOT NULL DEFAULT '[{"hostname":"","path":"","service":"http://tyyoj-nginx:7729"}]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO cloudflared_config (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;
