# TYYOJ System Architecture Specification

## 1. High-Level Ingress and Routing Topology (Port 7729)

```
                            [ Client Browser / Cloudflared ]
                                           │
                               Port 7729 (HTTP / WebSocket)
                                           ▼
                           ┌───────────────────────────────┐
                           │      Nginx Reverse Proxy      │
                           │         (tyyoj-infra)         │
                           └───────┬───────┬───────┬───────┘
                                   │       │       │
                     /api/         │/socket.io/    │ / & /docs/
                   ┌───────────────┘       │       └───────────────┐
                   ▼                       ▼                       ▼
           ┌───────────────┐       ┌───────────────┐       ┌───────────────┐
           │ tyyoj-backend │       │tyyoj-realtime │       │tyyoj-frontend │
           │  (Axum/Rust)  │       │  (Socket.IO)  │       │  + tyyoj-docs │
           └───────┬───────┘       └───────┬───────┘       └───────────────┘
                   │                       │
             TCP   │ :9999                 │ Redis-First
            Bridge │                       ▼
                   │               ┌───────────────┐
                   │               │   Redis 7.4   │
                   ▼               │  Cache / RL   │
           ┌───────────────┐       └───────────────┘
           │  tyyoj-judge  │
           │ (Linux ptrace │
           │   Sandbox)    │
           └───────────────┘
```

## 2. Ingress Port 7729 Mapping
- `/` -> `tyyoj-frontend` (Static SPA `index.html` + hashed zero-CDN assets + `/logo.webp`)
- `/docs/` -> `tyyoj-docs` (Bilingual offline Docsify portal)
- `/api/...` & `/avatars/...` -> `tyyoj-backend` (REST API v2, Auth, Admin, WebP Avatars, Cloudflared, Chunk Uploads)
- `/socket.io/...` -> `tyyoj-realtime` (Live submission updates, scoreboards)
- `/api/media/...` & `/camo/...` -> `tyyoj-media` (Offline KaTeX SVG renderer + HMAC Camo SSL image proxy)
- `/static/...` & `/media/...` -> Cached static & asset routes
