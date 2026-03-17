"""
Base collector class for cross-platform evidence collection
"""

import json
import logging
import platform
from abc import ABC, abstractmethod
from typing import List, Dict, Any
from datetime import datetime
from dataclasses import dataclass, asdict

logger = logging.getLogger(__name__)

@dataclass
class ProcessArtifact:
    """Process artifact data structure"""
    artifact_type: str = "process"
    pid: int = 0
    parent_pid: int = None
    name: str = ""
    exe_path: str = ""
    command_line: str = ""
    user: str = ""
    creation_time: str = None
    is_signed: bool = None
    signing_info: Dict = None

@dataclass
class NetworkArtifact:
    """Network connection artifact data structure"""
    artifact_type: str = "network"
    local_ip: str = ""
    local_port: int = None
    remote_ip: str = ""
    remote_port: int = None
    protocol: str = ""
    state: str = ""
    bytes_sent: int = None
    bytes_received: int = None

@dataclass
class FileArtifact:
    """File artifact data structure"""
    artifact_type: str = "file"
    file_path: str = ""
    file_size: int = None
    file_hash: str = ""
    owner: str = ""
    permissions: str = ""
    is_executable: bool = None
    is_signed: bool = None

@dataclass
class RegistryArtifact:
    """Registry artifact data structure"""
    artifact_type: str = "registry"
    key_path: str = ""
    value_name: str = ""
    value_data: str = ""
    value_type: str = ""

@dataclass
class LogArtifact:
    """Event log artifact data structure"""
    artifact_type: str = "log"
    log_source: str = ""
    event_id: str = ""
    level: str = ""
    message: str = ""
    user: str = ""
    timestamp: str = None

class CollectorBase(ABC):
    """
    Base collector class for all platforms

    Subclasses should implement platform-specific collection methods
    """

    def __init__(self):
        """Initialize collector"""
        self.hostname = platform.node()
        self.os = platform.system()
        self.os_version = platform.release()
        self.artifacts: List[Dict[str, Any]] = []
        logger.info(f"Collector initialized: {self.hostname} ({self.os} {self.os_version})")

    @abstractmethod
    async def collect_processes(self) -> List[Dict[str, Any]]:
        """
        Collect process artifacts

        Returns:
            List of process artifacts
        """
        pass

    @abstractmethod
    async def collect_network(self) -> List[Dict[str, Any]]:
        """
        Collect network connection artifacts

        Returns:
            List of network artifacts
        """
        pass

    @abstractmethod
    async def collect_persistence(self) -> List[Dict[str, Any]]:
        """
        Collect persistence mechanism artifacts

        Returns:
            List of persistence artifacts
        """
        pass

    async def collect_all(self) -> List[Dict[str, Any]]:
        """
        Collect all artifacts

        Returns:
            List of all collected artifacts
        """
        self.artifacts = []

        try:
            logger.info("Starting process collection...")
            processes = await self.collect_processes()
            self.artifacts.extend(processes)
            logger.info(f"Collected {len(processes)} process artifacts")

            logger.info("Starting network collection...")
            network = await self.collect_network()
            self.artifacts.extend(network)
            logger.info(f"Collected {len(network)} network artifacts")

            logger.info("Starting persistence collection...")
            persistence = await self.collect_persistence()
            self.artifacts.extend(persistence)
            logger.info(f"Collected {len(persistence)} persistence artifacts")

        except Exception as e:
            logger.error(f"Error during collection: {str(e)}")

        logger.info(f"Collection complete. Total artifacts: {len(self.artifacts)}")
        return self.artifacts

    def add_artifact(self, artifact_data: Dict[str, Any]) -> None:
        """
        Add artifact to collection

        Args:
            artifact_data: Artifact dictionary with hash_value and raw_data
        """
        if "hash_value" in artifact_data and artifact_data["hash_value"]:
            self.artifacts.append(artifact_data)

    def export_json(self, output_file: str) -> None:
        """
        Export artifacts to JSON file

        Args:
            output_file: Path to output file
        """
        try:
            data = {
                "hostname": self.hostname,
                "os": self.os,
                "os_version": self.os_version,
                "collection_time": datetime.utcnow().isoformat(),
                "artifact_count": len(self.artifacts),
                "artifacts": self.artifacts
            }

            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)

            logger.info(f"Artifacts exported to {output_file}")
        except Exception as e:
            logger.error(f"Error exporting artifacts: {str(e)}")

    @staticmethod
    def _artifact_to_dict(artifact_obj: Any) -> Dict[str, Any]:
        """Convert artifact dataclass to dictionary"""
        if hasattr(artifact_obj, '__dataclass_fields__'):
            return asdict(artifact_obj)
        return artifact_obj
