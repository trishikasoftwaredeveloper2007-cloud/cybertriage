"""
Scoring module - Calculate risk scores from analysis results
"""

import logging
from sqlalchemy.orm import Session
from datetime import datetime
from typing import List, Tuple, Optional

from app.models import Artifact, Score, Process, File, NetworkConnection
from app.core.threat_intel import get_threat_intel_manager

logger = logging.getLogger(__name__)

class ScoringEngine:
    """Calculate risk scores for artifacts"""

    # Scoring weights
    ML_ANOMALY_WEIGHT = 0.40
    BEHAVIORAL_WEIGHT = 0.30
    THREAT_INTEL_WEIGHT = 0.30

    def __init__(self):
        """Initialize scoring engine"""
        pass

    def calculate_risk_score(
        self,
        ml_anomaly_score: Optional[float] = None,
        behavioral_flags: Optional[List[str]] = None,
        threat_intel_match: bool = False,
        artifact_type: str = "unknown"
    ) -> Tuple[float, List[str]]:
        """
        Calculate overall risk score

        Args:
            ml_anomaly_score: ML anomaly score (0-1)
            behavioral_flags: List of behavioral indicators
            threat_intel_match: Whether hash matches known malware
            artifact_type: Type of artifact

        Returns:
            Tuple of (risk_score, reasons)
        """
        score = 0.0
        reasons = []

        # ML anomaly score (0-100)
        if ml_anomaly_score is not None:
            ml_normalized = min(1.0, max(0.0, ml_anomaly_score))
            ml_contribution = ml_normalized * 100 * self.ML_ANOMALY_WEIGHT
            score += ml_contribution
            if ml_normalized > 0.7:
                reasons.append(f"ML anomaly detected (score: {ml_normalized:.2f})")

        # Behavioral flags (0-100)
        behavioral_score = 0.0
        if behavioral_flags:
            behavioral_score = min(100.0, len(behavioral_flags) * 20)  # max 5 flags
            score += behavioral_score * self.BEHAVIORAL_WEIGHT
            for flag in behavioral_flags:
                reasons.append(f"Behavioral: {flag}")

        # Threat intelligence (0-100)
        if threat_intel_match:
            ti_contribution = 100 * self.THREAT_INTEL_WEIGHT
            score += ti_contribution
            reasons.append("Known malicious hash detected")

        # Cap score at 100
        final_score = min(100.0, score)

        return final_score, reasons

    def evaluate_process_behavioral_flags(
        self,
        process_name: str,
        exe_path: Optional[str],
        command_line: Optional[str],
        parent_pid: Optional[int],
        user: Optional[str],
        is_signed: Optional[bool]
    ) -> List[str]:
        """
        Evaluate process against behavioral rules

        Returns:
            List of behavioral flags
        """
        flags = []

        if not exe_path:
            return flags

        # Check for unsigned executables
        if is_signed is False:
            flags.append("Unsigned executable")

        # Check for suspicious paths
        suspicious_paths = [
            "temp", "appdata", "windows\\temp",
            "/tmp", "/var/tmp", "/dev/shm",
            "users\\public"
        ]
        exe_lower = exe_path.lower()
        for path in suspicious_paths:
            if path in exe_lower:
                flags.append(f"Suspicious location: {exe_path}")
                break

        # Check for system processes running from non-standard locations
        if process_name.lower() in ["explorer.exe", "svchost.exe", "winlogon.exe"]:
            if "system32" not in exe_lower:
                flags.append(f"System process in unusual location: {exe_path}")

        # Check for command line injection indicators
        if command_line:
            cmd_lower = command_line.lower()
            injection_indicators = ["powershell", "cmd.exe", "rundll32", "regsvcs", "&"]
            for indicator in injection_indicators:
                if indicator in cmd_lower:
                    flags.append(f"Potential command injection: {indicator}")
                    break

        # Check for process masquerading
        if process_name.lower() != exe_path.lower().split("\\")[-1]:
            flags.append(f"Process name mismatch: {process_name} vs {exe_path}")

        return flags

    def evaluate_network_behavioral_flags(
        self,
        local_ip: str,
        remote_ip: str,
        remote_port: Optional[int],
        protocol: Optional[str],
        bytes_sent: Optional[int]
    ) -> List[str]:
        """
        Evaluate network connection against behavioral rules

        Returns:
            List of behavioral flags
        """
        flags = []

        # Check for suspicious ports
        if remote_port:
            suspicious_ports = [4444, 5555, 6666, 7777, 8888]
            if remote_port in suspicious_ports:
                flags.append(f"Suspicious port: {remote_port}")

            # Check for high-numbered ephemeral ports used for C2
            if 49152 <= remote_port <= 65535:
                flags.append(f"Ephemeral port (possible C2): {remote_port}")

        # Check for private IP space (internal scanning)
        private_ranges = ["192.168", "10.", "172.16", "172.31"]
        for prefix in private_ranges:
            if remote_ip.startswith(prefix) and not local_ip.startswith(prefix):
                flags.append(f"Connection to private IP from external context")
                break

        # Check for low data volume (possible scanning)
        if bytes_sent is not None and bytes_sent < 100:
            flags.append("Low data volume (possible scanning)")

        return flags

async def score_host_artifacts(db: Session, host_id: str) -> int:
    """
    Score all artifacts for a host

    Args:
        db: Database session
        host_id: Host to score

    Returns:
        Number of artifacts scored
    """
    try:
        engine = ScoringEngine()
        threat_intel = await get_threat_intel_manager()

        # Get all artifacts for host
        artifacts = db.query(Artifact).filter(
            Artifact.host_id == host_id
        ).all()

        scored_count = 0

        for artifact in artifacts:
            try:
                behavioral_flags = []
                threat_intel_match = False
                ml_score = 0.0

                # Evaluate based on artifact type
                if artifact.artifact_type == "process":
                    # Get process data
                    process = db.query(Process).filter(
                        Process.host_id == host_id
                    ).first()
                    if process:
                        behavioral_flags = engine.evaluate_process_behavioral_flags(
                            process_name=process.name,
                            exe_path=process.exe_path,
                            command_line=process.command_line,
                            parent_pid=process.parent_pid,
                            user=process.user,
                            is_signed=process.is_signed
                        )

                        # Check threat intel on executable hash
                        if process.exe_hash:
                            ti_result = await threat_intel.query_file_hash(db, process.exe_hash)
                            threat_intel_match = ti_result.get("is_malicious", False)

                elif artifact.artifact_type == "file":
                    # Get file data
                    file = db.query(File).filter(
                        File.file_id == artifact.artifact_id
                    ).first()
                    if file and file.file_hash:
                        ti_result = await threat_intel.query_file_hash(db, file.file_hash)
                        threat_intel_match = ti_result.get("is_malicious", False)

                        if not file.is_signed:
                            behavioral_flags.append("Unsigned file")

                elif artifact.artifact_type == "network":
                    # Get network data
                    conn = db.query(NetworkConnection).filter(
                        NetworkConnection.host_id == host_id
                    ).first()
                    if conn:
                        behavioral_flags = engine.evaluate_network_behavioral_flags(
                            local_ip=conn.local_ip,
                            remote_ip=conn.remote_ip,
                            remote_port=conn.remote_port,
                            protocol=conn.protocol,
                            bytes_sent=conn.bytes_sent
                        )

                # Calculate risk score
                risk_score, reasons = engine.calculate_risk_score(
                    ml_anomaly_score=ml_score,
                    behavioral_flags=behavioral_flags,
                    threat_intel_match=threat_intel_match,
                    artifact_type=artifact.artifact_type
                )

                # Store score
                score = Score(
                    host_id=host_id,
                    artifact_id=artifact.artifact_id,
                    risk_score=risk_score,
                    ml_anomaly_score=ml_score,
                    behavioral_flags=behavioral_flags,
                    threat_intel_match=threat_intel_match,
                    reason=". ".join(reasons) if reasons else "Normal",
                    analysis_completed_at=datetime.utcnow()
                )
                db.merge(score)
                scored_count += 1

                logger.debug(
                    f"Scored artifact {artifact.artifact_id}: "
                    f"{risk_score:.1f} - {artifact.artifact_type}"
                )

            except Exception as e:
                logger.error(f"Error scoring artifact {artifact.artifact_id}: {str(e)}")

        db.commit()
        logger.info(f"Scored {scored_count} artifacts for host {host_id}")
        return scored_count

    except Exception as e:
        logger.error(f"Error in score_host_artifacts: {str(e)}")
        return 0
