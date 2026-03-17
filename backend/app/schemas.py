"""
Pydantic schemas for request/response validation
"""

from pydantic import BaseModel, Field
from typing import List, Optional, Any
from datetime import datetime

class ArtifactBase(BaseModel):
    """Base artifact schema"""
    artifact_type: str = Field(..., description="Type: process, file, network, registry, log")
    raw_data: dict = Field(..., description="Raw artifact data")

class ArtifactIngestRequest(ArtifactBase):
    """Single artifact in ingest request"""
    hash_value: str = Field(..., description="SHA-256 hash of artifact")

class ArtifactIngest(BaseModel):
    """Ingest request from collection agent"""
    hostname: str = Field(..., description="Source hostname")
    os: str = Field(..., description="Operating system: Windows, Linux, macOS")
    artifacts: List[ArtifactIngestRequest] = Field(..., description="List of artifacts")

class ArtifactResponse(BaseModel):
    """Artifact response"""
    artifact_id: int
    host_id: str
    artifact_type: str
    collected_at: datetime
    hash_value: str

    class Config:
        from_attributes = True

class ProcessResponse(BaseModel):
    """Process artifact response"""
    process_id: int
    pid: int
    name: str
    exe_path: Optional[str]
    parent_pid: Optional[int]
    user: Optional[str]
    creation_time: Optional[datetime]

    class Config:
        from_attributes = True

class NetworkConnectionResponse(BaseModel):
    """Network connection response"""
    connection_id: int
    local_ip: str
    local_port: Optional[int]
    remote_ip: str
    remote_port: Optional[int]
    protocol: Optional[str]
    state: Optional[str]

    class Config:
        from_attributes = True

class ScoreResponse(BaseModel):
    """Score response"""
    score_id: int
    artifact_id: int
    risk_score: float
    ml_anomaly_score: Optional[float]
    behavioral_flags: Optional[List[str]]
    threat_intel_match: Optional[bool]
    reason: Optional[str]

    class Config:
        from_attributes = True

class HostResponse(BaseModel):
    """Host response"""
    host_id: str
    hostname: str
    os: str
    collection_time: datetime
    total_artifacts: int

    class Config:
        from_attributes = True

class TimelineResponse(BaseModel):
    """Timeline response"""
    count: int
    timeline: dict

class ProcessTreeNode(BaseModel):
    """Process tree node"""
    pid: int
    name: str
    children: List['ProcessTreeNode'] = []

class ProcessTreeResponse(BaseModel):
    """Process tree response"""
    host_id: str
    process_tree: dict
    total_processes: int

class ReportGenerateRequest(BaseModel):
    """Request to generate report"""
    host_id: str = Field(..., description="Host ID")
    format: str = Field("pdf", description="Format: pdf, json, csv")
    min_score: float = Field(0, ge=0, le=100, description="Minimum risk score to include")
    include_details: bool = Field(True, description="Include artifact details")

class ErrorResponse(BaseModel):
    """Error response"""
    detail: str
    status_code: int

# Update forward references
ProcessTreeNode.model_rebuild()
