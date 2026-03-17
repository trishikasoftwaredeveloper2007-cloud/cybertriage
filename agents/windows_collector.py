"""
Windows collector agent - collects forensic artifacts from Windows systems
"""

import subprocess
import json
import logging
import sys
import asyncio
from typing import List, Dict, Any
from datetime import datetime
import hashlib

# Add parent directory to path for imports
sys.path.insert(0, str(__file__).rsplit('\\', 1)[0])

from collector_base import (
    CollectorBase, ProcessArtifact, NetworkArtifact,
    RegistryArtifact, LogArtifact
)

logger = logging.getLogger(__name__)

class WindowsCollector(CollectorBase):
    """Windows-specific forensic collector"""

    async def collect_processes(self) -> List[Dict[str, Any]]:
        """
        Collect process artifacts using WMI/PowerShell

        Returns:
            List of process artifacts
        """
        artifacts = []

        try:
            # Use PowerShell to get process list
            ps_command = """
            Get-Process | Select-Object -Property ProcessName, Id, Path, CommandLine, UserName |
            ConvertTo-Json
            """

            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0:
                processes = json.loads(result.stdout) if result.stdout else []
                if not isinstance(processes, list):
                    processes = [processes]

                for proc in processes:
                    try:
                        proc_name = proc.get("ProcessName", "")
                        pid = proc.get("Id", 0)
                        exe_path = proc.get("Path", "")
                        cmd_line = proc.get("CommandLine", "")
                        user = proc.get("UserName", "")

                        # Create artifact
                        artifact_data = {
                            "artifact_type": "process",
                            "pid": pid,
                            "name": proc_name,
                            "exe_path": exe_path,
                            "command_line": cmd_line,
                            "user": user,
                            "is_signed": self._check_signature(exe_path) if exe_path else None
                        }

                        # Calculate hash
                        artifact_hash = self._calculate_artifact_hash(artifact_data)

                        artifacts.append({
                            "artifact_type": "process",
                            "raw_data": artifact_data,
                            "hash_value": artifact_hash
                        })

                    except Exception as e:
                        logger.warning(f"Error processing process: {str(e)}")

            else:
                logger.error(f"PowerShell error: {result.stderr}")

        except Exception as e:
            logger.error(f"Error collecting processes: {str(e)}")

        logger.info(f"Collected {len(artifacts)} process artifacts")
        return artifacts

    async def collect_network(self) -> List[Dict[str, Any]]:
        """
        Collect network connection artifacts

        Returns:
            List of network artifacts
        """
        artifacts = []

        try:
            # Use netstat to get network connections
            result = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines[4:]:  # Skip header lines
                    try:
                        parts = line.split()
                        if len(parts) < 5:
                            continue

                        protocol = parts[0]
                        local_addr = parts[1]
                        remote_addr = parts[2]
                        state = parts[3]
                        pid = parts[4]

                        # Parse addresses
                        local_ip, local_port = self._parse_address(local_addr)
                        remote_ip, remote_port = self._parse_address(remote_addr)

                        artifact_data = {
                            "artifact_type": "network",
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "protocol": protocol,
                            "state": state,
                            "pid": pid
                        }

                        artifact_hash = self._calculate_artifact_hash(artifact_data)

                        artifacts.append({
                            "artifact_type": "network",
                            "raw_data": artifact_data,
                            "hash_value": artifact_hash
                        })

                    except Exception as e:
                        logger.debug(f"Error parsing netstat line: {str(e)}")

            else:
                logger.error(f"netstat error: {result.stderr}")

        except Exception as e:
            logger.error(f"Error collecting network: {str(e)}")

        logger.info(f"Collected {len(artifacts)} network artifacts")
        return artifacts

    async def collect_persistence(self) -> List[Dict[str, Any]]:
        """
        Collect persistence mechanism artifacts

        Returns:
            List of persistence artifacts
        """
        artifacts = []

        try:
            # Collect startup registry entries
            ps_command = """
            Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' | ConvertTo-Json
            """

            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0 and result.stdout:
                try:
                    reg_items = json.loads(result.stdout)
                    if not isinstance(reg_items, dict):
                        reg_items = [reg_items] if reg_items else []
                    else:
                        reg_items = [reg_items]

                    for item in reg_items:
                        for key, value in item.items():
                            if not key.startswith("PS"):
                                artifact_data = {
                                    "artifact_type": "registry",
                                    "key_path": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                    "value_name": key,
                                    "value_data": value,
                                    "value_type": "REG_SZ"
                                }

                                artifact_hash = self._calculate_artifact_hash(artifact_data)

                                artifacts.append({
                                    "artifact_type": "registry",
                                    "raw_data": artifact_data,
                                    "hash_value": artifact_hash
                                })
                except json.JSONDecodeError:
                    logger.debug("No startup entries found")

        except Exception as e:
            logger.error(f"Error collecting persistence: {str(e)}")

        logger.info(f"Collected {len(artifacts)} persistence artifacts")
        return artifacts

    def _parse_address(self, address: str) -> tuple:
        """Parse IP:port address"""
        try:
            if ':' in address:
                ip, port = address.rsplit(':', 1)
                return ip, int(port)
            return address, None
        except Exception:
            return address, None

    def _check_signature(self, exe_path: str) -> bool:
        """Check if executable is signed (Windows)"""
        try:
            if not exe_path or not exe_path.endswith('.exe'):
                return None

            ps_command = f"""
            (Get-AuthenticodeSignature '{exe_path}').Status -eq 'Valid'
            """

            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_command],
                capture_output=True,
                text=True,
                timeout=5
            )

            return result.stdout.strip().lower() == 'true'
        except Exception:
            return None

    def _calculate_artifact_hash(self, artifact_data: Dict[str, Any]) -> str:
        """Calculate SHA-256 hash of artifact"""
        try:
            json_str = json.dumps(artifact_data, sort_keys=True, default=str)
            return hashlib.sha256(json_str.encode()).hexdigest()
        except Exception as e:
            logger.error(f"Error calculating hash: {str(e)}")
            return ""

async def main():
    """Main entry point"""
    import argparse

    parser = argparse.ArgumentParser(description="TRISHIKA Windows Collector")
    parser.add_argument("--output", help="Output file for collected artifacts")
    args = parser.parse_args()

    collector = WindowsCollector()
    artifacts = await collector.collect_all()

    if args.output:
        collector.export_json(args.output)
        print(f"Collected {len(artifacts)} artifacts. Exported to {args.output}")
    else:
        print(json.dumps({
            "hostname": collector.hostname,
            "os": collector.os,
            "artifact_count": len(artifacts),
            "artifacts": artifacts
        }, indent=2))

if __name__ == "__main__":
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # Run collection
    asyncio.run(main())
