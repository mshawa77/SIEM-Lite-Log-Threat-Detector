# SIEM-Lite & Log Threat Detector

A lightweight, production-ready web application for parsing logs and detecting security threats using regex-based pattern matching.

## Architecture

```
p1/
├── backend/
│   ├── main.py       # FastAPI server & REST endpoints
│   ├── database.py   # SQLite DB setup & connection
│   └── detector.py   # Regex-based threat detection engine
├── static/
│   └── index.html    # Dark-theme dashboard (TailwindCSS + Chart.js)
├── sample_logs/
│   └── auth.log      # Test data with mixed normal/attack logs
└── README.md
```

## Detection Capabilities

| Threat Type | Examples | Severity |
|-------------|----------|----------|
| SSH Brute Force | Failed password, auth failure | High |
| SQL Injection | `' OR '1'='1`, `UNION SELECT`, `DROP TABLE` | High |
| Path Traversal/LFI | `../../../etc/passwd`, `..\\windows\\` | Medium |

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/upload-log` | Upload `.log`/`.txt` file for analysis |
| GET | `/api/alerts?threat_level=` | List alerts (optional severity filter) |
| GET | `/api/stats` | Dashboard statistics & top attacker IPs |

## Setup & Run

```bash
# Install dependencies
pip install fastapi uvicorn

# Start the server
python backend/main.py
```

Open http://localhost:8000 in your browser. Upload `sample_logs/auth.log` to test.
