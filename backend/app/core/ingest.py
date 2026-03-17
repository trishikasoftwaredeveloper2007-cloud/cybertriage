"""
Ingest module - receives and validates artifacts from collection agents
"""

import logging
from typing import List, Tuple
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.models import Artifact, Host, Score
from app.schemas import ArtifactIngestRequest
from app.core import process as process_module

logger = logging.getLogger(__name__)

async def ingest_artifacts(
    db: Session,
    hostname: str,
    os: str,
    artifacts: List[ArtifactIngestRequest]
) -> Tuple[str, int]:
    """
    Ingest artifacts from collection agent

    Args:
        db: Database session
        hostname: Source hostname
        os: Operating system
        artifacts: List of artifacts to ingest

    Returns:
        Tuple of (host_id, ingested_count)
    """
    try:
        # Get or create host
        host = db.query(Host).filter(Host.hostname == hostname).first()
        if not host:
            host = Host(
                hostname=hostname,
                os=os,
                os_version="",
                collection_time=datetime.utcnow()
            )
            db.add(host)
            db.commit()
            logger.info(f"Created new host: {host.host_id} ({hostname})")
        else:
            logger.info(f"Found existing host: {host.host_id} ({hostname})")

        ingested_count = 0
        failed_count = 0

        # Process each artifact
        for artifact_data in artifacts:
            try:
                # Validate artifact hash exists (required for integrity)
                if not artifact_data.hash_value or len(artifact_data.hash_value) != 64:
                    logger.warning(
                        f"Invalid hash for {artifact_data.artifact_type}: {artifact_data.hash_value}"
                    )
                    failed_count += 1
                    continue

                # Check for duplicate (hash must be unique)
                existing = db.query(Artifact).filter(
                    Artifact.hash_value == artifact_data.hash_value
                ).first()
                if existing:
                    logger.debug(f"Duplicate artifact (hash: {artifact_data.hash_value})")
                    failed_count += 1
                    continue

                # Create artifact record
                artifact = Artifact(
                    host_id=host.host_id,
                    artifact_type=artifact_data.artifact_type,
                    raw_data=artifact_data.raw_data,
                    hash_value=artifact_data.hash_value,
                    collected_at=datetime.utcnow()
                )
                db.add(artifact)
                db.flush()  # Get artifact_id without committing yet

                # Process artifact (normalize and extract structured data)
                await process_module.process_artifact(db, host, artifact)

                ingested_count += 1
                logger.debug(
                    f"Ingested artifact {artifact.artifact_id}: "
                    f"{artifact_data.artifact_type} from {hostname}"
                )

            except IntegrityError as e:
                db.rollback()
                logger.error(f"Database integrity error: {str(e)}")
                failed_count += 1
            except Exception as e:
                db.rollback()
                logger.error(f"Error processing artifact: {str(e)}")
                failed_count += 1

        # Update host
        host.total_artifacts = host.total_artifacts + ingested_count
        host.collection_completed = True
        db.commit()

        logger.info(
            f"Ingest completed for {hostname}: "
            f"ingested={ingested_count}, failed={failed_count}"
        )

        return host.host_id, ingested_count

    except Exception as e:
        db.rollback()
        logger.error(f"Critical error in ingest_artifacts: {str(e)}")
        raise

async def validate_artifact(artifact_data: ArtifactIngestRequest) -> bool:
    """
    Validate artifact data before ingestion

    Args:
        artifact_data: Artifact to validate

    Returns:
        True if valid, False otherwise
    """
    # Check required fields
    if not artifact_data.artifact_type:
        logger.warning("Missing artifact_type")
        return False

    if not artifact_data.raw_data or not isinstance(artifact_data.raw_data, dict):
        logger.warning("Missing or invalid raw_data")
        return False

    if not artifact_data.hash_value or len(artifact_data.hash_value) != 64:
        logger.warning(f"Invalid hash format: {artifact_data.hash_value}")
        return False

    # Validate artifact type
    valid_types = ["process", "file", "network", "registry", "log"]
    if artifact_data.artifact_type not in valid_types:
        logger.warning(f"Unknown artifact_type: {artifact_data.artifact_type}")
        return False

    return True
