# Local Development Setup

This guide gets contributors running **SoVaEye** locally from source in under five minutes.

---

## Prerequisites

- **Node.js `>= 22.0.0`** (verify with `node -v`; required for built-in `node:sqlite` and `node:test`)
- **npm** (or **Bun**) and **Git**
- Linux, macOS, or Windows via WSL2

---

## Quick Start

```bash
# 1. Clone and enter the repository
git clone https://github.com/mhusokhanfar/SoVaEye.git
cd SoVaEye

# 2. Install dependencies
npm install

# 3. Copy the zero-secret environment template
cp .env.example .env

# 4. Start the full-stack server on http://localhost:3000
npm run dev
```

In development mode (`NODE_ENV=development`), `server.ts` mounts Express API routes alongside Vite middleware on port `3000` and creates a local SQLite WAL database under `data/sovaeye.sqlite` (gitignored).

---

## Useful Development Environment Variables

| Variable | Dev Default | Purpose |
| :--- | :--- | :--- |
| `PORT` | `3000` | HTTP listen port |
| `NODE_ENV` | `development` | Set to `production` to test strict startup fail-closed gates |
| `SOVAEYE_DB_PATH` | `./data/sovaeye.sqlite` | Path to local SQLite WAL database |
| `SOVAEYE_BACKUP_DIR` | `./data/backups` | Local backup storage directory |
| `SOVAEYE_PROVIDER_SECRET_KEY` | Optional in dev | 64-hex (32-byte) AES-256-GCM key (`openssl rand -hex 32`) — mandatory in production |
| `SOVAEYE_BOOTSTRAP_TOKEN` | Optional in dev | One-time Super Admin bootstrap secret — mandatory for first boot in production |
| `SOVAEYE_TRUST_PROXY` | `false` | Set to `loopback` when testing behind local Nginx/Apache TLS proxy |

---

## Testing Production Mode Locally

To test fail-closed production behavior without touching your dev database:

```bash
npm run build
NODE_ENV=production \
PORT=3100 \
SOVAEYE_DB_PATH=/tmp/sovaeye-prod-test/sovaeye.sqlite \
SOVAEYE_BACKUP_DIR=/tmp/sovaeye-prod-test/backups \
SOVAEYE_PROVIDER_SECRET_KEY=$(openssl rand -hex 32) \
SOVAEYE_BOOTSTRAP_TOKEN=local-test-bootstrap-token-123456 \
SOVAEYE_TRUST_PROXY=loopback \
./node_modules/.bin/tsx server.ts
```

Remove `SOVAEYE_BOOTSTRAP_TOKEN` after completing Super Admin bootstrap and restart to verify steady-state production behavior.
