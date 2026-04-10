# 🛡️ NIDS — Network Intrusion Detection System

A full-stack, production-grade NIDS built with Node.js, Python (ML), React, and PostgreSQL.

---

## Architecture

```
Network Traffic (Simulated)
         │
         ▼
┌─────────────────────┐
│  Node.js Backend    │  ← Express REST API  (port 3001)
│  (server.js)        │  ← WebSocket server  (ws://3001/ws)
│                     │  ← Traffic Simulator (auto-sends packets)
└────────┬────────────┘
         │  POST /predict  (HTTP)
         ▼
┌─────────────────────┐
│  Python ML Model    │  ← Flask API          (port 5000)
│  (app.py)           │  ← Random Forest      (NSL-KDD trained)
│                     │  ← joblib .pkl files
└────────┬────────────┘
         │  INSERT  (pg driver)
         ▼
┌─────────────────────┐
│  PostgreSQL         │  ← intrusion_logs table
│  (nids_db)          │  ← Indexes on timestamp, prediction
└────────┬────────────┘
         │  REST API + WebSocket
         ▼
┌─────────────────────┐
│  React Dashboard    │  ← Vite dev server    (port 5173)
│  (frontend/)        │  ← Live alerts via WS
│                     │  ← Charts (Recharts)
└─────────────────────┘
```

### Communication Flow

| From | To | Protocol | Description |
|------|----|----------|-------------|
| Simulator / Client | Node.js | HTTP POST `/api/analyze` | Send raw traffic features |
| Node.js | Python Flask | HTTP POST `/predict` | Get ML prediction |
| Python Flask | Node.js | JSON response | `{prediction, attack_type, confidence}` |
| Node.js | PostgreSQL | TCP (pg driver) | Persist log entry |
| Node.js | React | WebSocket | Broadcast `ATTACK_DETECTED` / `NORMAL_TRAFFIC` |
| React | Node.js | HTTP GET `/api/logs` `/api/logs/stats` | Fetch historical data |

---

## Folder Structure

```
nids/
├── backend/
│   ├── server.js               # Express + HTTP server bootstrap
│   ├── .env                    # Environment config
│   ├── package.json
│   ├── db/
│   │   ├── index.js            # pg Pool, schema init, CRUD queries
│   │   └── setup.sql           # One-time DB setup script
│   ├── routes/
│   │   ├── analyze.js          # POST /api/analyze  POST /api/analyze/batch
│   │   └── logs.js             # GET /api/logs  GET /api/logs/stats
│   ├── ws/
│   │   └── socket.js           # WebSocket server + broadcast helper
│   └── simulator/
│       └── trafficSimulator.js # Generates NSL-KDD style packets
│
├── ml-model/
│   ├── train.py                # Full training pipeline (NSL-KDD)
│   ├── app.py                  # Flask prediction API
│   ├── requirements.txt
│   ├── data/                   # Place KDDTrain+.txt here
│   └── model/                  # Auto-created after training
│       ├── rf_model.pkl
│       ├── scaler.pkl
│       ├── encoders.pkl
│       ├── feature_cols.json
│       └── metrics.json
│
└── frontend/
    ├── index.html
    ├── vite.config.js
    ├── package.json
    ├── .env
    └── src/
        ├── main.jsx
        ├── App.jsx             # Router
        ├── api/
        │   └── index.js        # Axios API client
        ├── hooks/
        │   └── useNIDSSocket.js # WebSocket hook (auto-reconnect)
        ├── pages/
        │   ├── Login.jsx
        │   └── Dashboard.jsx   # Main dashboard orchestrator
        └── components/
            ├── StatCards.jsx   # 4 KPI cards
            ├── LiveAlerts.jsx  # Real-time WS feed
            ├── Charts.jsx      # Recharts timeline + pie + bar
            └── LogTable.jsx    # Paginated log table
```

---

## Prerequisites

| Tool | Version |
|------|---------|
| Node.js | ≥ 18 |
| Python | ≥ 3.10 |
| PostgreSQL | ≥ 14 |
| npm | ≥ 9 |

---

## Step-by-Step Setup

### 1. PostgreSQL — Create database

```bash
# Option A: use the SQL script
psql -U postgres -f backend/db/setup.sql

# Option B: manual
psql -U postgres
CREATE DATABASE nids_db;
\q
```

Edit `backend/.env` if your PostgreSQL credentials differ from the defaults (`postgres`/`postgres`).

---

### 2. ML Model — Train and start

```bash
cd ml-model

# Install dependencies
pip install -r requirements.txt

# (Optional) Download real NSL-KDD dataset
# https://www.unb.ca/cic/datasets/nsl.html
# Place KDDTrain+.txt and KDDTest+.txt in ./data/
# Without them, the script generates synthetic demo data automatically.

# Train the model (creates ./model/*.pkl files)
python train.py

# Start the Flask prediction API
python app.py
# → Running on http://0.0.0.0:5000
```

Verify it works:
```bash
curl -X POST http://localhost:5000/predict \
  -H "Content-Type: application/json" \
  -d '{"features": {"duration": 0, "protocol_type": "tcp", "service": "http",
       "flag": "S0", "src_bytes": 0, "dst_bytes": 0,
       "count": 511, "serror_rate": 1.0}}'
```

---

### 3. Backend — Install and start

```bash
cd backend
npm install
npm run dev
# → NIDS Backend running on http://localhost:3001
# → WebSocket listening on ws://localhost:3001/ws
# → Traffic simulator starts in 3 seconds
```

Verify:
```bash
curl http://localhost:3001/health
```

---

### 4. Frontend — Install and start

```bash
cd frontend
npm install
npm run dev
# → http://localhost:5173
```

Login with:
- Username: `admin`  Password: `admin123`
- Username: `analyst` Password: `analyst123`

---

## API Reference

### Node.js Backend (port 3001)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/health` | Service health check |
| `POST` | `/api/analyze` | Analyze single traffic sample |
| `POST` | `/api/analyze/batch` | Analyze up to 100 samples |
| `GET`  | `/api/logs` | Paginated log retrieval |
| `GET`  | `/api/logs/stats` | Aggregate statistics |
| `GET`  | `/api/logs/:id` | Single log by ID |
| `WS`   | `/ws` | Real-time event stream |

### POST /api/analyze — Request Body

```json
{
  "source_ip":      "192.168.1.1",
  "destination_ip": "10.0.0.5",
  "protocol":       "tcp",
  "service":        "http",
  "features": {
    "duration":       0,
    "protocol_type":  "tcp",
    "service":        "http",
    "flag":           "S0",
    "src_bytes":      0,
    "dst_bytes":      0,
    "count":          511,
    "serror_rate":    1.0
    // ... other NSL-KDD fields (all optional, defaults filled in)
  }
}
```

### WebSocket Events (ws://localhost:3001/ws)

```json
{ "type": "CONNECTED",        "message": "NIDS WebSocket active" }
{ "type": "ATTACK_DETECTED",  "data": { ...log_entry } }
{ "type": "NORMAL_TRAFFIC",   "data": { ...log_entry } }
```

### Python Flask API (port 5000)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/health` | Model health + readiness |
| `POST` | `/predict` | Single prediction |
| `POST` | `/batch-predict` | Batch predictions (≤ 200) |
| `GET`  | `/feature-importance` | Top 20 feature importances |

---

## NSL-KDD Features (41 total)

The 41 NSL-KDD features used by the model:

| # | Feature | Type | Description |
|---|---------|------|-------------|
| 1 | duration | int | Length of connection (seconds) |
| 2 | protocol_type | categorical | tcp / udp / icmp |
| 3 | service | categorical | http, ftp, smtp, etc. |
| 4 | flag | categorical | Normal or error status flag |
| 5 | src_bytes | int | Bytes from source to dest |
| 6 | dst_bytes | int | Bytes from dest to source |
| 7-9 | land, wrong_fragment, urgent | int | Misc binary flags |
| 10-22 | Content features | int | Login attempts, root access, etc. |
| 23-31 | Time-based features | float | Error rates, same-service rate |
| 32-41 | Host-based features | float | Per-host connection stats |

---

## Attack Categories (NSL-KDD)

| Category | Examples | Behavior |
|----------|----------|---------|
| **DoS** | neptune, smurf, back | High volume, high serror_rate |
| **Probe** | ipsweep, portsweep, nmap | Port scanning, low count |
| **R2L** | guess_passwd, ftp_write | Failed logins, brute force |
| **U2R** | buffer_overflow, rootkit | Root shell access |

---

## Environment Variables

### backend/.env

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | 3001 | Express server port |
| `DB_HOST` | localhost | PostgreSQL host |
| `DB_PORT` | 5432 | PostgreSQL port |
| `DB_NAME` | nids_db | Database name |
| `DB_USER` | postgres | DB username |
| `DB_PASSWORD` | postgres | DB password |
| `ML_API_URL` | http://localhost:5000 | Flask ML service URL |
| `ENABLE_SIMULATOR` | true | Auto-start traffic simulator |

---

## Production Deployment Notes

1. **Auth**: Replace the demo localStorage auth with JWT (`jsonwebtoken` + bcrypt).
2. **HTTPS**: Put Nginx in front with SSL termination; use `wss://` for WebSocket.
3. **ML API**: Run Flask with `gunicorn -w 2 -b 0.0.0.0:5000 app:app`.
4. **Rate Limiting**: Add `express-rate-limit` to `/api/analyze`.
5. **Real Packet Capture**: Integrate `node_pcap` or route `tcpdump` output into the analyzer.
6. **Alerting**: Add email/Slack webhook calls inside `routes/analyze.js` for critical attacks.

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `ECONNREFUSED` on `/api/analyze` | Make sure `python app.py` is running |
| `DB connection failed` | Check PostgreSQL is running and `.env` credentials are correct |
| `Model not loaded` from Flask | Run `python train.py` first to generate `.pkl` files |
| Frontend shows no data | Check CORS in `backend/.env` — `FRONTEND_URL` must match Vite port |
| WebSocket keeps reconnecting | Ensure backend `server.js` is running with the HTTP server (not just Express) |
