"""
Process module - normalizes and extracts structured data from artifacts
"""

import logging
from datetime import datetime
from sqlalchemy.orm import Session

from app.models import (
    Artifact, Host, Process, NetworkConnection,
    File, RegistryKey, EventLog
)

logger = logging.getLogger(__name__)

async def process_artifact(
    db: Session,
    host: Host,
    artifact: Artifact
) -> None:
    """
    Process (normalize) an artifact - extract structured data

    Args:
        db: Database session
        host: Host model
        artifact: Artifact model
    """
    try:
        artifact_type = artifact.artifact_type
        raw_data = artifact.raw_data

        if artifact_type == "process":
            await _process_process_artifact(db, host, raw_data)
        elif artifact_type == "network":
            await _process_network_artifact(db, host, raw_data)
        elif artifact_type == "file":
            await _process_file_artifact(db, host, raw_data)
        elif artifact_type == "registry":
            await _process_registry_artifact(db, host, raw_data)
        elif artifact_type == "log":
            await _process_log_artifact(db, host, raw_data)
        else:
            logger.warning(f"Unknown artifact type: {artifact_type}")

    except Exception as e:
        logger.error(f"Error processing artifact {artifact.artifact_id}: {str(e)}")
        raise

async def _process_process_artifact(db: Session, host: Host, data: dict) -> None:
    """Extract and store process artifact"""
    try:
        process = Process(
            host_id=host.host_id,
            pid=data.get("pid"),
            parent_pid=data.get("parent_pid"),
            name=data.get("name"),
            exe_path=data.get("exe_path"),
            command_line=data.get("command_line"),
            user=data.get("user"),
            creation_time=None,  # Parse if provided
            exe_hash=data.get("exe_hash"),
            is_signed=data.get("is_signed"),
            signing_info=data.get("signing_info")
        )
        db.add(process)
        logger.debug(f"Stored process: {data.get('name')} (PID: {data.get('pid')})")
    except Exception as e:
        logger.error(f"Error processing process artifact: {str(e)}")

async def _process_network_artifact(db: Session, host: Host, data: dict) -> None:
    """Extract and store network artifact"""
    try:
        conn = NetworkConnection(
            host_id=host.host_id,
            local_ip=data.get("local_ip"),
            local_port=data.get("local_port"),
            remote_ip=data.get("remote_ip"),
            remote_port=data.get("remote_port"),
            protocol=data.get("protocol"),
            state=data.get("state"),
            bytes_sent=data.get("bytes_sent"),
            bytes_received=data.get("bytes_received")
        )
        db.add(conn)
        logger.debug(
            f"Stored network connection: "
            f"{data.get('local_ip')}:{data.get('local_port')} -> "
            f"{data.get('remote_ip')}:{data.get('remote_port')}"
        )
    except Exception as e:
        logger.error(f"Error processing network artifact: {str(e)}")

async def _process_file_artifact(db: Session, host: Host, data: dict) -> None:
    """Extract and store file artifact"""
    try:
        file = File(
            host_id=host.host_id,
            file_path=data.get("file_path"),
            file_size=data.get("file_size"),
            file_hash=data.get("file_hash"),
            owner=data.get("owner"),
            permissions=data.get("permissions"),
            is_executable=data.get("is_executable"),
            is_signed=data.get("is_signed")
        )
        db.add(file)
        logger.debug(f"Stored file: {data.get('file_path')}")
    except Exception as e:
        logger.error(f"Error processing file artifact: {str(e)}")

async def _process_registry_artifact(db: Session, host: Host, data: dict) -> None:
    """Extract and store registry artifact (Windows only)"""
    try:
        reg_key = RegistryKey(
            host_id=host.host_id,
            key_path=data.get("key_path"),
            value_name=data.get("value_name"),
            value_data=data.get("value_data"),
            value_type=data.get("value_type")
        )
        db.add(reg_key)
        logger.debug(f"Stored registry key: {data.get('key_path')}")
    except Exception as e:
        logger.error(f"Error processing registry artifact: {str(e)}")

async def _process_log_artifact(db: Session, host: Host, data: dict) -> None:
    """Extract and store event log artifact"""
    try:
        log = EventLog(
            host_id=host.host_id,
            log_source=data.get("log_source"),
            event_id=data.get("event_id"),
            level=data.get("level"),
            message=data.get("message"),
            user=data.get("user")
        )
        db.add(log)
        logger.debug(f"Stored log entry from {data.get('log_source')}")
    except Exception as e:
        logger.error(f"Error processing log artifact: {str(e)}")
