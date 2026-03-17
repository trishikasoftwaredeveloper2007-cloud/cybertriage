"""
SQLAlchemy database models for TRISHIKA
"""

from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, JSON, Boolean, Index, Text
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid

from app.database import Base

class Host(Base):
    """Host/machine that artifacts were collected from"""
    __tablename__ = "hosts"

    host_id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    hostname = Column(String, nullable=False, index=True)
    os = Column(String, nullable=False)  # "Windows", "Linux", "macOS"
    os_version = Column(String)
    collection_time = Column(DateTime, default=datetime.utcnow, nullable=False)
    collection_completed = Column(Boolean, default=False)
    total_artifacts = Column(Integer, default=0)

    # Relationships
    artifacts = relationship("Artifact", back_populates="host", cascade="all, delete-orphan")
    processes = relationship("Process", back_populates="host", cascade="all, delete-orphan")
    connections = relationship("NetworkConnection", back_populates="host", cascade="all, delete-orphan")
    files = relationship("File", back_populates="host", cascade="all, delete-orphan")
    scores = relationship("Score", back_populates="host", cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_hostname_collection", "hostname", "collection_time"),
    )

class Artifact(Base):
    """Raw artifact collected from host"""
    __tablename__ = "artifacts"

    artifact_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    artifact_type = Column(String, nullable=False, index=True)  # "process", "file", "network", "registry", "log"
    raw_data = Column(JSON, nullable=False)
    hash_value = Column(String, unique=True, nullable=False, index=True)  # SHA-256
    collected_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    # Relationships
    host = relationship("Host", back_populates="artifacts")
    score = relationship("Score", back_populates="artifact", uselist=False, cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_artifact_type_collected", "artifact_type", "collected_at"),
        Index("idx_artifact_type_host", "artifact_type", "host_id"),
    )

class Process(Base):
    """Process artifact (parsed from raw artifact)"""
    __tablename__ = "processes"

    process_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    pid = Column(Integer, nullable=False)
    parent_pid = Column(Integer)
    name = Column(String, nullable=False, index=True)
    exe_path = Column(String)
    command_line = Column(Text)
    user = Column(String)
    creation_time = Column(DateTime)
    exit_time = Column(DateTime)
    exe_hash = Column(String, index=True)  # SHA-256 of executable
    is_signed = Column(Boolean)
    signing_info = Column(JSON)  # Certificate info for signed executables

    # Relationships
    host = relationship("Host", back_populates="processes")
    children = relationship(
        "Process",
        remote_side=[process_id],
        backref="parent",
        foreign_keys=[parent_pid]
    )

    __table_args__ = (
        Index("idx_process_pid_host", "pid", "host_id"),
        Index("idx_process_name_host", "name", "host_id"),
    )

class NetworkConnection(Base):
    """Network connection artifact"""
    __tablename__ = "network_connections"

    connection_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    process_id = Column(Integer, ForeignKey("processes.process_id"))
    local_ip = Column(String, nullable=False, index=True)
    local_port = Column(Integer)
    remote_ip = Column(String, nullable=False, index=True)
    remote_port = Column(Integer)
    protocol = Column(String)  # "TCP", "UDP", "ICMP"
    state = Column(String)  # "ESTABLISHED", "LISTEN", "TIME_WAIT", etc.
    bytes_sent = Column(Integer)
    bytes_received = Column(Integer)
    connection_time = Column(DateTime)

    # Relationships
    host = relationship("Host", back_populates="connections")

    __table_args__ = (
        Index("idx_network_remote_ip", "remote_ip"),
        Index("idx_network_state", "state"),
    )

class File(Base):
    """File artifact"""
    __tablename__ = "files"

    file_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    file_path = Column(String, nullable=False, index=True)
    file_size = Column(Integer)
    file_hash = Column(String, index=True)  # SHA-256
    created = Column(DateTime)
    modified = Column(DateTime)
    accessed = Column(DateTime)
    owner = Column(String)
    permissions = Column(String)
    is_executable = Column(Boolean)
    is_signed = Column(Boolean)

    # Relationships
    host = relationship("Host", back_populates="files")

    __table_args__ = (
        Index("idx_file_hash", "file_hash"),
        Index("idx_file_path_host", "file_path", "host_id"),
    )

class RegistryKey(Base):
    """Windows Registry key artifact"""
    __tablename__ = "registry_keys"

    registry_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    key_path = Column(String, nullable=False, index=True)
    value_name = Column(String)
    value_data = Column(Text)
    value_type = Column(String)  # REG_SZ, REG_DWORD, etc.
    last_written = Column(DateTime)

    __table_args__ = (
        Index("idx_registry_key_path", "key_path"),
    )

class EventLog(Base):
    """Event log artifact (Windows/Linux)"""
    __tablename__ = "event_logs"

    log_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    log_source = Column(String, nullable=False, index=True)  # "Security", "Application", "syslog", etc.
    event_id = Column(String)
    level = Column(String, index=True)  # "Information", "Warning", "Error", "Critical"
    message = Column(Text)
    event_time = Column(DateTime, index=True)
    computer = Column(String)
    user = Column(String, index=True)

    __table_args__ = (
        Index("idx_log_source_time", "log_source", "event_time"),
    )

class ThreatIntelCache(Base):
    """Cache for VirusTotal and other threat intelligence lookups"""
    __tablename__ = "threat_intel_cache"

    cache_id = Column(Integer, primary_key=True)
    file_hash = Column(String, unique=True, nullable=False, index=True)
    vt_response = Column(JSON)  # Full VirusTotal API response
    is_malicious = Column(Boolean)
    malware_count = Column(Integer)  # Number of engines flagging as malicious
    cached_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime)

class Score(Base):
    """Risk score and analysis results for an artifact"""
    __tablename__ = "scores"

    score_id = Column(Integer, primary_key=True)
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    artifact_id = Column(Integer, ForeignKey("artifacts.artifact_id"), nullable=False, unique=True)
    risk_score = Column(Float, nullable=False, index=True)  # 0-100
    ml_anomaly_score = Column(Float)  # Isolation Forest score
    behavioral_flags = Column(JSON)  # List of behavioral rules triggered
    threat_intel_match = Column(Boolean)
    reason = Column(Text)  # Explanation of scoring
    analysis_completed_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    host = relationship("Host", back_populates="scores")
    artifact = relationship("Artifact", back_populates="score")

    __table_args__ = (
        Index("idx_score_risk_score", "risk_score"),
    )

class AnalysisSession(Base):
    """Track analysis sessions for reporting and auditing"""
    __tablename__ = "analysis_sessions"

    session_id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    host_id = Column(String, ForeignKey("hosts.host_id"), nullable=False, index=True)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime)
    status = Column(String)  # "in_progress", "completed", "failed"
    total_artifacts = Column(Integer)
    high_risk_count = Column(Integer, default=0)
    medium_risk_count = Column(Integer, default=0)
    low_risk_count = Column(Integer, default=0)
    notes = Column(Text)
