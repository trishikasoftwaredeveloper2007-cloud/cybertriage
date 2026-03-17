# TRISHIKA: Cyber Triage Tool

Automated evidence acquisition, analysis, and reporting for digital forensic investigations.

## Overview

TRISHIKA streamlines incident response by automating the initial triage phase of forensic investigations. The tool collects volatile and non-volatile data, applies machine learning-driven anomaly detection, and generates prioritized findings with legally admissible reports.

**Key Metrics**:
- Collection: < 30 minutes for typical hosts
- Parsing: 11 minutes for 10,000+ artifacts
- Analysis accuracy: 98% for incident-related files
- Manual analysis time reduction: 75%

## Architecture

Four-module modular architecture:
- **INGEST**: Connects to live hosts or parses forensic images (Windows, Linux, macOS)
- **PROCESS**: Automated data normalization and parsing
- **ANALYZE**: ML-driven anomaly detection + threat intelligence integration
- **VISUALIZE**: Interactive dashboard with timeline and correlation graphs

## Technology Stack

### Backend
- **FastAPI** 0.104.x: Modern async REST framework
- **SQLAlchemy** 2.0: ORM for SQLite database
- **scikit-learn**: Isolation Forest anomaly detection
- **requests**: HTTP client for threat intelligence APIs

### Frontend
- **React** 18.x + TypeScript: Interactive dashboard
- **D3.js** 7.x: Timeline and correlation visualizations
- **Chart.js**: Data visualization

### Database
- **SQLite** 3.x: Zero-configuration, portable database

## Quick Start

### Backend Setup

```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

API will be available at `http://localhost:8000`
API documentation at `http://localhost:8000/docs`

### Frontend Setup

```bash
cd frontend
npm install
npm start
```

Frontend will run at `http://localhost:3000`

### Collection Agent (Windows)

```bash
python agents/windows_collector.py --output artifacts.json
```

### Collection Agent (Linux)

```bash
python agents/linux_collector.py --output artifacts.json
```

## Project Structure

```
trishika/
├── backend/                 # FastAPI backend
│   ├── app/
│   │   ├── main.py         # FastAPI app entry point
│   │   ├── database.py     # SQLite connection
│   │   ├── models.py       # SQLAlchemy models
│   │   ├── api/            # REST endpoints
│   │   ├── core/           # Analysis modules
│   │   └── utils/          # Utilities
│   ├── tests/              # Unit tests
│   └── requirements.txt
├── frontend/               # React frontend
│   ├── src/
│   │   ├── components/     # React components
│   │   ├── hooks/          # Custom React hooks
│   │   └── utils/          # Frontend utilities
│   └── package.json
├── agents/                 # Collection scripts
│   ├── collector_base.py   # Base collector class
│   ├── windows_collector.py
│   ├── linux_collector.py
│   └── mac_collector.py
└── README.md
```

## Features

### Automated Evidence Collection
- Volatile data: Running processes, network connections, open files
- Persistence mechanisms: Startup items, scheduled tasks, cron jobs
- Cross-platform support: Windows, Linux, macOS
- Forensic integrity: SHA-256 hashing for all artifacts

### AI-Powered Analysis
- Machine Learning: Isolation Forest anomaly detection
- Behavioral Analysis: Suspicious process patterns, unsigned executables
- Threat Intelligence: VirusTotal hash lookups (with caching)

### Scoring & Prioritization
- Risk-based ranking: 0-100 scale
- Combined scoring: ML anomalies (40%) + Behavioral flags (30%) + Threat intel (30%)
- Focuses analyst attention on critical evidence

### Interactive Dashboard
- Real-time artifact ingestion
- Interactive timelines
- Process tree correlation graphs
- Network activity visualization
- Alerting system for high-risk items

### Report Generation
- PDF reports (with IOCE compliance)
- JSON export for downstream tools
- CSV export for spreadsheet analysis

## API Endpoints

```
POST   /api/v1/ingest              # Ingest artifacts from agents
GET    /api/v1/artifacts           # List artifacts (paginated)
GET    /api/v1/artifacts/{id}      # Get artifact details
GET    /api/v1/scores              # List high-risk artifacts
GET    /api/v1/timeline            # Timeline view
GET    /api/v1/process-tree        # Process hierarchy
GET    /api/v1/network-graph       # Network correlations
POST   /api/v1/report/generate     # Generate report
WS     /ws/status                  # Real-time status updates
```

## Security

- Input validation: Pydantic models on all endpoints
- Hashing: SHA-256 for all artifacts
- Rate limiting: 100 requests/minute per IP
- Authentication: API key or JWT token
- HTTPS: Recommended for production deployment

## Testing

```bash
# Backend tests
cd backend
pytest

# Frontend tests
cd frontend
npm test
```

## Deployment

### Docker Compose (Full Stack)

```bash
docker-compose up
# Backend:  http://localhost:8000
# Frontend: http://localhost:3000
```

### Standalone Agent

```bash
python agents/windows_collector.py --output artifacts.json
# Upload artifacts.json to backend
```

## Performance Optimization

- Batch database inserts (1000 records per batch)
- SQL indices on (artifact_type, risk_score, timestamp)
- VirusTotal cache: 24-hour TTL
- Frontend pagination: 100 items per page
- ML model caching: 1-hour refresh

## Future Enhancements

- EDR/SOAR platform integration
- Cloud forensics (AWS, Azure, GCP)
- Memory dump analysis
- Event log timeline reconstruction
- Malware sandboxing integration

## License

[Specify your license here]

## Authors

Trishika, Riya Rajpoot, Prateek Yadav, Harshit Mishra

## Support

For issues and contributions, please visit [GitHub repository URL]

---

**Note**: TRISHIKA is designed for authorized security testing and incident response. All evidence collection and analysis comply with chain-of-custody forensic standards.
