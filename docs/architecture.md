# TYYOJ System Architecture Specification

## 1. High-Level Ingress and Routing Topology (Port 80)

```
                            [ Client Browser ]
                                    │
                         Port 80 (HTTP / WebSocket)
                                    ▼
                    ┌───────────────────────────────┐
                    │      Nginx Reverse Proxy      │
                    │         (tyyoj-infra)         │
                    └───────┬───────┬───────┬───────┘
                            │       │       │
            ┌───────────────┘       │       └───────────────┐
      /api/ │             /socket.io/│                 /     │
            ▼                       ▼                       ▼
    ┌───────────────┐       ┌───────────────┐       ┌───────────────┐
    │ tyyoj-backend │       │tyyoj-realtime │       │tyyoj-frontend │
    │  (Axum/Rust)  │       │  (Socket.IO)  │       │ (React/Vite)  │
    └───────┬───────┘       └───────┬───────┘       └───────────────┘
            │                       │
      TCP   │ :9999                 │ AMQP / Redis
     Bridge │                       ▼
            │               ┌───────────────┐
            │               │ RabbitMQ /    │
            │               │ Redis Cluster │
            ▼               └───────────────┘
    ┌───────────────┐
    │  tyyoj-judge  │
    │ (Linux ptrace │
    │   Sandbox)    │
    └───────────────┘
```

## 2. Ingress Port 80 Mapping
- `/` -> `tyyoj-frontend` (Static SPA index.html + hashed assets)
- `/api/...` -> `tyyoj-backend` (REST API v2, Auth, Admin, Webhooks)
- `/socket.io/...` -> `tyyoj-realtime` (Live submission updates, scoreboards)
- `/camo/...` -> `tyyoj-media` (SSL image proxy)
- `/static/...` & `/media/...` -> Local asset volumes
