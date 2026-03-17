# TRISHIKA: Architecture & Implementation Guide

## System Architecture

TRISHIKA follows a modular, layered architecture designed for flexibility and independent component development.

```
┌─────────────────────────────────────────────────────────────────┐
│                     Frontend (React + D3.js)                    │
│         Dashboard | Timeline | Correlation | Alerts | Reports   │
└──────────────────────────────┬──────────────────────────────────┘
                               │
                   ┌───────────┴───────────┐
                   │  WebSocket / REST API │
                   └───────────┬───────────┘
                               │
┌──────────────────────────────▼──────────────────────────────────┐
│                    Backend (FastAPI)                            │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │           API Routes (v1)                               │  │
│  │  POST /ingest   GET /artifacts   GET /scores           │  │
│  │  GET /timeline  GET /process-tree  POST /report         │  │
│  └──────────────────────────────────────────────────────────┘  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │           Core Modules                                   │  │
│  │  ┌─────────────┐ ┌──────────────┐ ┌────────────────────┐│  │
│  │  │   Ingest    │ │   Process    │ │  Analyze (ML)      ││  │
│  │  │             │ │              │ │  - Isolation       ││  │
│  │  │ - Validate  │ │ - Normalize  │ │    Forest          ││  │
│  │  │ - Hash      │ │ - Extract    │ │  - Behavioral      ││  │
│  │  │ - Store     │ │ - Normalize  │ │    Analysis        ││  │
│  │  └─────────────┘ └──────────────┘ └────────────────────┘│  │
│  │  ┌──────────────────┐  ┌────────────────────────────────┐  │
│  │  │  Threat Intel    │  │  Scoring Engine                │  │
│  │  │                  │  │  - ML Score (40%)              │  │
│  │  │ - VirusTotal API │  │  - Behavioral (30%)            │  │
│  │  │ - Caching (24h)  │  │  - Threat Intel (30%)          │  │
│  │  │ - Rate Limit     │  │  - Final Score 0-100           │  │
│  │  └──────────────────┘  └────────────────────────────────┘  │
│  └──────────────────────────────────────────────────────────┘  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │           SQLite Database                               │  │
│  │  Hosts | Artifacts | Processes | Network | Files | ...  │  │
│  └──────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│              Collection Agents (CLI / Scripts)                   │
│  ┌────────────────────┐ ┌────────────────────┐ ┌──────────────┐ │
│  │ windows_collector  │ │ linux_collector    │ │ mac_collector│ │
│  │ (WMI/PowerShell)   │ │ (/proc, cron)      │ │ (launchd)    │ │
│  └────────────────────┘ └────────────────────┘ └──────────────┘ │
│         ↓                      ↓                       ↓          │
│     artifacts.json (artifacts with hashes)                       │
└──────────────────────────────────────────────────────────────────┘
```

---

## Data Flow

### Collection Phase
1. **Agent Execution**: Collection agent runs on target system
2. **Data Extraction**: Queries volatile/non-volatile data sources
3. **Hashing**: Calculates SHA-256 for each artifact (chain of custody)
4. **JSON Output**: Exports artifacts as JSON with metadata
5. **Transmission**: Sends to backend via REST API or manual upload

### Ingest Phase
1. **API Reception**: Backend receives artifacts at `/api/v1/ingest`
2. **Validation**: Verifies hashes, structure, and completeness
3. **Duplicate Check**: Prevents duplicate ingestion using hash uniqueness
4. **Database Storage**: Stores raw artifacts in `artifacts` table
5. **Structured Extraction**: Normalizes into specific tables (processes, network, etc.)

### Analysis Phase
1. **ML Training**: Trains Isolation Forest on host data
2. **Anomaly Detection**: Identifies statistical outliers
3. **Behavioral Rules**: Evaluates against known-suspicious patterns
4. **Threat Intel**: Queries VirusTotal for file hashes (with caching)
5. **Scoring**: Combines all signals into 0-100 risk score
6. **Storage**: Stores scores linked to artifacts

### Visualization Phase
1. **UI Rendering**: React frontend loads data via REST API
2. **Pagination**: Fetches 100 artifacts at a time
3. **Timeline**: Renders D3.js timeline of events
4. **Interactive Graphs**: Shows process trees and network correlations
5. **Alerts**: Highlights high-risk items (score > 75)
6. **Report Generation**: Exports PDF/JSON/CSV with findings

---

## Database Schema

### Core Tables

**Hosts**
- `host_id`: UUID primary key
- `hostname`: Source system name
- `os`: Operating system (Windows/Linux/macOS)
- `os_version`: OS version
- `collection_time`: When artifacts were collected
- `total_artifacts`: Count of ingested artifacts

**Artifacts** (Raw)
- `artifact_id`: Auto-increment primary key
- `host_id`: Foreign key to Hosts
- `artifact_type`: process|network|file|registry|log
- `raw_data`: JSON blob of unparsed artifact
- `hash_value`: SHA-256 (unique, for chain of custody)
- `collected_at`: Timestamp

**Processes** (Parsed)
- `process_id`: Primary key
- `pid`: Windows/Linux process ID
- `name`: Process name (e.g., explorer.exe)
- `exe_path`: Full path to executable
- `command_line`: Full command with arguments
- `user`: Running user account
- `parent_pid`: Parent process ID (for tree reconstruction)
- `is_signed`: Whether executable is digitally signed
- `exe_hash`: SHA-256 of executable file

**NetworkConnections**
- `connection_id`: Primary key
- `local_ip`, `local_port`: Listening interface
- `remote_ip`, `remote_port`: Remote endpoint
- `protocol`: TCP/UDP/ICMP
- `state`: Connection state (ESTABLISHED, LISTEN, etc.)

**Scores**
- `score_id`: Primary key
- `artifact_id`: Foreign key to Artifacts
- `risk_score`: 0-100 (0=safe, 100=critical)
- `ml_anomaly_score`: Isolated Forest score
- `behavioral_flags`: JSON array of triggered rules
- `threat_intel_match`: Whether hash is known malware

---

## Deployment Models

### 1. Standalone Agent (Field Deployment)

**Use Case**: Incident responder collects artifacts offline

```bash
# On target system
python agents/windows_collector.py --output artifacts.json

# Later, transfer artifacts to analysis system
python -c "
import json
import requests

with open('artifacts.json') as f:
    data = json.load(f)

response = requests.post(
    'http://analysis-server:8000/api/v1/ingest',
    json={
        'hostname': data['hostname'],
        'os': data['os'],
        'artifacts': [
            {'artifact_type': a['artifact_type'],
             'raw_data': a['raw_data'],
             'hash_value': a['hash_value']}
            for a in data['artifacts']
        ]
    }
)
print(response.json())
"
```

### 2. Monolithic Stack (Docker Compose)

**Use Case**: Full SOC deployment with backend and frontend

```bash
docker-compose up

# Access:
# - Backend API: http://localhost:8000
# - API Docs: http://localhost:8000/docs
# - Frontend: http://localhost:3000
```

### 3. Cloud-Native (Future)

**Use Case**: AWS/Azure deployment with serverless processing

- Collection agents run in VMs/containers
- Lambda functions process large artifact batches
- RDS (managed PostgreSQL) replaces SQLite
- S3 stores artifact archives
- CloudFront distributes frontend

---

## API Endpoints Reference

### Ingest
```
POST /api/v1/ingest
Body: {
  "hostname": "WORKSTATION-01",
  "os": "Windows",
  "artifacts": [
    {
      "artifact_type": "process",
      "raw_data": {pid: 1234, name: "svchost.exe", ...},
      "hash_value": "abc123..."
    }
  ]
}

Response: 202 Accepted
{
  "status": "accepted",
  "host_id": "uuid-xxx",
  "ingested_count": 847
}
```

### List Artifacts
```
GET /api/v1/artifacts?skip=0&limit=100&artifact_type=process

Response: {
  "total": 5234,
  "skip": 0,
  "limit": 100,
  "count": 100,
  "artifacts": [
    {
      "artifact_id": 1,
      "artifact_type": "process",
      "raw_data": {...},
      "collected_at": "2026-03-17T12:34:56"
    }
  ]
}
```

### Get High-Risk Artifacts
```
GET /api/v1/scores?min_score=75&limit=50

Response: {
  "total": 23,
  "high_risk_count": 23,
  "medium_risk_count": 45,
  "low_risk_count": 5312,
  "scores": [
    {
      "score_id": 1,
      "artifact_id": 42,
      "risk_score": 95.5,
      "reason": "Known malicious hash detected"
    }
  ]
}
```

### Get Timeline
```
GET /api/v1/timeline?host_id=uuid-xxx&limit=500

Response: {
  "count": 500,
  "timeline": {
    "2026-03-17 10:00": [
      {"artifact_id": 1, "type": "process", "time": "2026-03-17T10:15:30"}
    ],
    "2026-03-17 11:00": [...]
  }
}
```

### Get Process Tree
```
GET /api/v1/process-tree/uuid-xxx

Response: {
  "host_id": "uuid-xxx",
  "process_tree": {
    "1": {
      "pid": 1,
      "name": "System",
      "children": [
        {"pid": 456, "name": "explorer.exe", "children": []}
      ]
    }
  }
}
```

---

## Configuration

### Backend (.env file)
```env
# Server
ENVIRONMENT=production
DEBUG=false

# Database
DATABASE_URL=sqlite:///./trishika.db

# API
API_KEY=your-secure-api-key-here
SECRET_KEY=your-jwt-secret-here

# Threat Intelligence
VIRUSTOTAL_API_KEY=your-vt-api-key
VIRUSTOTAL_CACHE_HOURS=24

# CORS
CORS_ORIGINS=http://localhost:3000,http://yourdomain.com
```

---

## Performance Tuning

### Database Optimization
- Indices on `(artifact_type, collected_at)`
- Indices on `(risk_score)` for sorting high-risk items
- Batch inserts of 1000 artifacts at a time

### ML Optimization
- Train Isolation Forest on representative sample (not all data)
- Cache model predictions for 1 hour
- Use n_estimators=100 (balance between accuracy and speed)

### API Optimization
- Response pagination (100 items max per request)
- In-memory caching of last 100 queries (Redis optional)
- Gzip compression on endpoints

### Frontend Optimization
- Code splitting per route
- Virtual scrolling for large lists
- D3.js canvas renderer for 10k+ node graphs

---

## Security Checklist

- [ ] Change default API keys
- [ ] Enable HTTPS in production (self-signed or CA)
- [ ] Configure rate limiting (100 req/min per IP)
- [ ] Validate all inputs via Pydantic models
- [ ] Implement audit logging for API calls
- [ ] Store sensitive configs in .env (not git)
- [ ] Hash all files/processes for chain of custody
- [ ] Regular database backups

---

## Troubleshooting

### "collection timed out after 30s"
- Check system resource availability
- Reduce artifact collection scope (filter processes)
- Run on less-loaded system

### "VirusTotal API rate limit exceeded"
- Free tier: 4 requests/minute
- Upgrade to paid tier or batch lookups
- Cache results are used automatically

### "Database locked"
- SQLite only allows one writer at a time
- For concurrent access, migrate to PostgreSQL
- Increase connection timeout in config

### "High memory usage during ML training"
- Limit training dataset to last 10,000 artifacts
- Reduce n_estimators from 100 to 50
- Train models on lower-resource machine first

---

## Development Roadmap

**Current Version (1.0)**
- ✅ Evidence collection (Windows/Linux/macOS)
- ✅ ML anomaly detection (Isolation Forest)
- ✅ Threat intelligence (VirusTotal)
- ✅ Risk scoring (multi-factor)
- ✅ REST API
- ✅ Interactive dashboard

**Planned (v1.1)**
- [ ] EDR/SOAR platform integration (Cortex XDR, Sentinel One)
- [ ] Memory dump analysis
- [ ] Event log timeline reconstruction
- [ ] Malware sandboxing (VirusShare integration)
- [ ] Collaborative analysis (teams)

**Future (v2.0+)**
- [ ] Cloud forensics (AWS, Azure, GCP)
- [ ] Machine memory imaging
- [ ] Mobile device acquisition
- [ ] Blockchain-based audit trail
- [ ] AI-powered narrative generation

---

## References

- **Digital Forensics Standards**: NIST SP 800-86
- **Evidence Integrity**: ISO 27037
- **Incident Response**: NIST SP 800-61
- **ML Anomaly Detection**: Isolation Forests (Z. Ding et al., 2008)
