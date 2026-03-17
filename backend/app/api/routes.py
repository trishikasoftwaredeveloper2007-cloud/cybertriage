"""
API v1 routes for TRISHIKA
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import List, Optional
import logging

from app.database import get_db
from app.api.auth import get_optional_api_key
from app.core import ingest, process, analyze, scoring
from app.models import Artifact, Process, Score, Host
from app.schemas import (
    ArtifactIngest,
    ArtifactResponse,
    ScoreResponse,
    HostResponse,
    TimelineResponse
)

router = APIRouter()
logger = logging.getLogger(__name__)

# ============================================================================
# INGEST ENDPOINTS
# ============================================================================

@router.post("/ingest", response_model=dict, status_code=status.HTTP_202_ACCEPTED)
async def ingest_artifacts(
    ingest_data: ArtifactIngest,
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """
    Ingest artifacts from collection agents

    Accepts:
    - artifacts: List of collected artifacts
    - hostname: Source hostname
    - os: Operating system ("Windows", "Linux", "macOS")

    Returns:
    - host_id: ID for this collection session
    - ingested_count: Number of artifacts accepted
    """
    try:
        logger.info(f"Ingesting {len(ingest_data.artifacts)} artifacts from {ingest_data.hostname}")

        # Call ingest module
        host_id, ingested_count = await ingest.ingest_artifacts(
            db=db,
            hostname=ingest_data.hostname,
            os=ingest_data.os,
            artifacts=ingest_data.artifacts
        )

        logger.info(f"Successfully ingested {ingested_count} artifacts for host {host_id}")
        return {
            "status": "accepted",
            "host_id": host_id,
            "ingested_count": ingested_count,
            "message": f"Ingestion started for {ingest_count} artifacts"
        }
    except Exception as e:
        logger.error(f"Ingest error: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )

# ============================================================================
# ARTIFACT ENDPOINTS
# ============================================================================

@router.get("/artifacts", response_model=dict)
async def list_artifacts(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    artifact_type: Optional[str] = None,
    host_id: Optional[str] = None,
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """
    List artifacts with pagination and filtering

    Query Parameters:
    - skip: Number of artifacts to skip (default: 0)
    - limit: Number of artifacts to return (default: 100, max: 1000)
    - artifact_type: Filter by type ("process", "file", "network", "registry", "log")
    - host_id: Filter by source host
    """
    try:
        query = db.query(Artifact)

        if artifact_type:
            query = query.filter(Artifact.artifact_type == artifact_type)
        if host_id:
            query = query.filter(Artifact.host_id == host_id)

        total = query.count()
        artifacts = query.order_by(desc(Artifact.collected_at)).offset(skip).limit(limit).all()

        return {
            "total": total,
            "skip": skip,
            "limit": limit,
            "artifacts": artifacts,
            "count": len(artifacts)
        }
    except Exception as e:
        logger.error(f"Error listing artifacts: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )

@router.get("/artifacts/{artifact_id}", response_model=dict)
async def get_artifact(
    artifact_id: int,
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """Get details for a specific artifact"""
    artifact = db.query(Artifact).filter(Artifact.artifact_id == artifact_id).first()
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")

    score = db.query(Score).filter(Score.artifact_id == artifact_id).first()

    return {
        "artifact": artifact,
        "score": score
    }

# ============================================================================
# SCORING & ANALYSIS ENDPOINTS
# ============================================================================

@router.get("/scores", response_model=dict)
async def list_high_risk_artifacts(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    min_score: float = Query(0, ge=0, le=100),
    host_id: Optional[str] = None,
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """
    List artifacts sorted by risk score (highest first)

    Query Parameters:
    - skip: Pagination offset
    - limit: Number of results
    - min_score: Only return artifacts with risk >= min_score
    - host_id: Filter by source host
    """
    try:
        query = db.query(Score)

        if min_score > 0:
            query = query.filter(Score.risk_score >= min_score)
        if host_id:
            query = query.filter(Score.host_id == host_id)

        total = query.count()
        scores = query.order_by(desc(Score.risk_score)).offset(skip).limit(limit).all()

        return {
            "total": total,
            "skip": skip,
            "limit": limit,
            "high_risk_count": db.query(Score).filter(Score.risk_score >= 75).count(),
            "medium_risk_count": db.query(Score).filter((Score.risk_score >= 50) & (Score.risk_score < 75)).count(),
            "scores": scores
        }
    except Exception as e:
        logger.error(f"Error listing scores: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )

# ============================================================================
# TIMELINE ENDPOINTS
# ============================================================================

@router.get("/timeline", response_model=dict)
async def get_timeline(
    host_id: Optional[str] = None,
    limit: int = Query(500, ge=1, le=10000),
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """
    Get timeline of artifacts sorted by collection time

    Query Parameters:
    - host_id: Filter by source host
    - limit: Number of items (default: 500, max: 10000)
    """
    try:
        query = db.query(Artifact)

        if host_id:
            query = query.filter(Artifact.host_id == host_id)

        artifacts = query.order_by(Artifact.collected_at).limit(limit).all()

        # Group by hour for visualization
        timeline_data = {}
        for artifact in artifacts:
            hour_key = artifact.collected_at.strftime("%Y-%m-%d %H:00")
            if hour_key not in timeline_data:
                timeline_data[hour_key] = []
            timeline_data[hour_key].append({
                "artifact_id": artifact.artifact_id,
                "type": artifact.artifact_type,
                "time": artifact.collected_at.isoformat()
            })

        return {
            "count": len(artifacts),
            "timeline": timeline_data
        }
    except Exception as e:
        logger.error(f"Error retrieving timeline: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )

# ============================================================================
# PROCESS TREE ENDPOINTS
# ============================================================================

@router.get("/process-tree/{host_id}", response_model=dict)
async def get_process_tree(
    host_id: str,
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """
    Get process hierarchy tree for a host

    Returns:
    - tree: Reconstructed process tree (parent-child relationships)
    - suspicious_processes: Processes flagged as suspicious
    """
    try:
        processes = db.query(Process).filter(Process.host_id == host_id).all()

        # Build tree structure
        tree = {}
        for process in processes:
            if process.parent_pid is None:
                tree[process.pid] = {
                    "pid": process.pid,
                    "name": process.name,
                    "children": []
                }

        for process in processes:
            if process.parent_pid is not None:
                # Find parent in tree
                for root_pid in tree:
                    if root_pid == process.parent_pid:
                        tree[root_pid]["children"].append({
                            "pid": process.pid,
                            "name": process.name,
                            "children": []
                        })

        return {
            "host_id": host_id,
            "process_tree": tree,
            "total_processes": len(processes)
        }
    except Exception as e:
        logger.error(f"Error retrieving process tree: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e)
        )

# ============================================================================
# HEALTH & STATUS
# ============================================================================

@router.get("/status", response_model=dict)
async def get_status(
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(get_optional_api_key)
):
    """Get system status and statistics"""
    try:
        total_artifacts = db.query(Artifact).count()
        total_hosts = db.query(Host).count()
        high_risk = db.query(Score).filter(Score.risk_score >= 75).count()

        return {
            "status": "healthy",
            "total_artifacts": total_artifacts,
            "total_hosts": total_hosts,
            "high_risk_count": high_risk,
            "database": "connected"
        }
    except Exception as e:
        logger.error(f"Error getting status: {str(e)}")
        return {
            "status": "error",
            "database": "disconnected",
            "error": str(e)
        }
