# TRISHIKA Quick Start Guide

## 5-Minute Setup

### Option 1: Docker Compose (Recommended)

```bash
# Clone repository
git clone https://github.com/yourusername/trishika.git
cd trishika

# Start full stack
docker-compose up

# Access
# - Backend: http://localhost:8000
# - API Docs: http://localhost:8000/docs
# - Frontend: http://localhost:3000
```

### Option 2: Manual Setup

#### Backend

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run server
uvicorn app.main:app --reload

# Server runs at http://localhost:8000
```

#### Frontend

```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm start

# Frontend runs at http://localhost:3000
```

---

## Collect Artifacts

### Windows

```bash
cd agents
python windows_collector.py --output artifacts.json
```

**What it collects:**
- All running processes (name, PID, path, command line, user)
- Network connections (local/remote IP/ports, connection state)
- Windows Registry startup entries
- Certificate information (signed/unsigned executables)

**Output**: `artifacts.json` with 500-2000 artifacts (depending on system state)

### Linux

```bash
python linux_collector.py --output artifacts.json
```

**What it collects:**
- All running processes
- Network connections (TCP/UDP)
- Cron jobs
- Systemd timers

### macOS

```bash
python mac_collector.py --output artifacts.json
```

**What it collects:**
- All running processes
- Network connections
- LaunchAgents and LaunchDaemons
- System launch scripts

---

## Ingest Artifacts

### Using Python

```python
import json
import requests

# Load collected artifacts
with open('artifacts.json') as f:
    data = json.load(f)

# Prepare ingest payload
payload = {
    'hostname': data['hostname'],
    'os': data['os'],
    'artifacts': data['artifacts']
}

# Send to backend
response = requests.post(
    'http://localhost:8000/api/v1/ingest',
    json=payload,
    headers={'X-API-Key': 'default-api-key-change-in-production'}
)

print(response.json())
# Output: {"status": "accepted", "host_id": "...", "ingested_count": 847}
```

### Using curl

```bash
curl -X POST http://localhost:8000/api/v1/ingest \
  -H "Content-Type: application/json" \
  -d @artifacts.json
```

### Using Web UI

1. Go to http://localhost:3000
2. Click "Upload Artifacts"
3. Select `artifacts.json`
4. Click "Ingest"

---

## Analyze Results

### Via API

```python
import requests

# Get high-risk artifacts
response = requests.get(
    'http://localhost:8000/api/v1/scores?min_score=75',
    headers={'X-API-Key': 'your-api-key'}
)

high_risk = response.json()
print(f"Found {high_risk['high_risk_count']} high-risk artifacts")

for score in high_risk['scores']:
    if score['risk_score'] > 75:
        print(f"
  Alert: {score['reason']} (Score: {score['risk_score']:.1f})")
```

### Via Dashboard

1. Open http://localhost:3000
2. View **Overview** tab (total artifacts, risk distribution)
3. Click **Alerts** to see high-risk items
4. Click **Timeline** to see chronological events
5. Click **Process Tree** to see parent-child relationships
6. Click **Network** to see connection graph

---

## Generate Report

### Via API

```python
import requests

response = requests.post(
    'http://localhost:8000/api/v1/report/generate',
    json={
        'host_id': 'your-host-id',
        'format': 'pdf',  # or 'json', 'csv'
        'min_score': 75,
        'include_details': True
    }
)

# Save report
with open('report.pdf', 'wb') as f:
    f.write(response.content)
```

### Via UI

1. Go to Dashboard → Reports
2. Select min risk score (e.g., 75)
3. Click "Generate PDF" / "Export JSON" / "Export CSV"
4. File downloads automatically

---

## Common Tasks

### Check Collection Status

```bash
curl http://localhost:8000/api/v1/status
```

Response:
```json
{
  "status": "healthy",
  "total_artifacts": 5234,
  "total_hosts": 3,
  "high_risk_count": 23,
  "database": "connected"
}
```

### List All Artifacts

```bash
curl "http://localhost:8000/api/v1/artifacts?limit=10"
```

### Get Process Tree

```bash
curl "http://localhost:8000/api/v1/process-tree/{host_id}"
```

### Get Timeline

```bash
curl "http://localhost:8000/api/v1/timeline?limit=500"
```

---

## Troubleshooting

### Backend won't start

```bash
# Check logs
docker logs trishika-backend

# Common issues:
# 1. Port already in use: Change port in docker-compose.yml
# 2. Database locked: Remove trishika.db and restart
# 3. Missing dependencies: pip install -r requirements.txt
```

### Frontend shows "API Error"

```bash
# Check backend is running
curl http://localhost:8000/health

# Check CORS configuration
# Ensure CORS_ORIGINS includes your frontend URL
```

### Collection takes too long

- **Windows**: Some systems have 5000+ processes. Normal collection is 5-30 minutes.
- **Linux**: Faster than Windows, typically 1-5 minutes.
- **Large enterprise**: Reduce collection scope (specific processes/ports).

### No artifacts ingested

- Verify collection completed: `artifacts.json` file size > 1KB
- Check ingest status: POST request should return 202 Accepted
- View API logs: `docker logs trishika-backend | grep ERROR`

---

## Configuration

### Enable VirusTotal Lookups

```bash
# Get free API key at https://www.virustotal.com/gui/register
export VIRUSTOTAL_API_KEY="your-key-here"

# Restart backend
docker-compose restart backend
```

### Change Security API Key

```bash
# Generate new secure key
openssl rand -base64 32

# Update .env
echo "API_KEY=your-new-key" >> .env

# Restart backend
docker-compose restart backend
```

### Increase Rate Limiting

Edit `backend/app/config.py`:
```python
RATE_LIMIT_PER_MINUTE = 200  # Increase from 100
```

---

## Next Steps

1. **Collect from multiple hosts** to build activity baseline
2. **Enable VirusTotal** for malware hash detection
3. **Customize scoring rules** in `backend/app/core/scoring.py`
4. **Deploy to production** with HTTPS and authentication
5. **Integrate with SOAR** (ServiceNow, Dataminr, etc.)

---

## API Reference

For complete API documentation, visit: **http://localhost:8000/docs**

This provides interactive Swagger UI to test all endpoints.

---

## Support & Contributing

- Issues: https://github.com/yourusername/trishika/issues
- Discussions: https://github.com/yourusername/trishika/discussions
- Pull Requests: Welcome!

---

**Version**: 1.0.0
**Last Updated**: March 17, 2026
**License**: [Your License]
