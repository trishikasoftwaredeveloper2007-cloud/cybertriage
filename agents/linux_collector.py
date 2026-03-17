"""
Linux collector agent - collects forensic artifacts from Linux systems
"""

import subprocess
import json
import logging
import sys
import asyncio
import re
from typing import List, Dict, Any
from datetime import datetime
import hashlib

# Add parent directory to path for imports
sys.path.insert(0, str(__file__).rsplit('/', 1)[0] if '/' in __file__ else '.')

try:
    from collector_base import (
        CollectorBase, ProcessArtifact, NetworkArtifact,
        RegistryArtifact, LogArtifact
    )
except ImportError:
    # Fallback for module import
    import sys
    sys.path.insert(0, '.')
    from collector_base import CollectorBase

logger = logging.getLogger(__name__)

class LinuxCollector(CollectorBase):
    """Linux-specific forensic collector"""

    async def collect_processes(self) -> List[Dict[str, Any]]:
        """
        Collect process artifacts using /proc filesystem

        Returns:
            List of process artifacts
        """
        artifacts = []

        try:
            # Use ps to get process list
            result = subprocess.run(
                ["ps", "aux"],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines[1:]:  # Skip header
                    try:
                        parts = line.split(None, 10)  # Split into max 11 parts
                        if len(parts) < 11:
                            continue

                        user = parts[0]
                        pid = int(parts[1])
                        cpu = parts[2]
                        mem = parts[3]
                        vsz = parts[4]
                        rss = parts[5]
                        stat = parts[6]
                        start = parts[7]
                        time = parts[8]
                        cmd = parts[9] if len(parts) > 9 else ""
                        args = parts[10] if len(parts) > 10 else ""

                        full_cmd = f"{cmd} {args}"

                        # Get additional process info from /proc
                        exe_path = self._get_process_exe(pid)
                        parent_pid = self._get_process_ppid(pid)

                        artifact_data = {
                            "artifact_type": "process",
                            "pid": pid,
                            "parent_pid": parent_pid,
                            "name": cmd.split('/')[-1],
                            "exe_path": exe_path,
                            "command_line": full_cmd,
                            "user": user,
                            "cpu_percent": float(cpu),
                            "memory_percent": float(mem),
                            "stat": stat
                        }

                        artifact_hash = self._calculate_artifact_hash(artifact_data)

                        artifacts.append({
                            "artifact_type": "process",
                            "raw_data": artifact_data,
                            "hash_value": artifact_hash
                        })

                    except Exception as e:
                        logger.debug(f"Error parsing ps line: {str(e)}")

            else:
                logger.error(f"ps error: {result.stderr}")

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
            # Use netstat or ss to get connections
            cmd = ["ss", "-tuanp"] if self._command_exists("ss") else ["netstat", "-tuanp"]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines[1:]:  # Skip header
                    try:
                        parts = line.split()
                        if len(parts) < 4:
                            continue

                        proto = parts[0]
                        recv = parts[1]
                        send = parts[2]
                        local_addr = parts[3]
                        remote_addr = parts[4]
                        state = parts[5] if len(parts) > 5 else "UNKNOWN"

                        local_ip, local_port = self._parse_address(local_addr)
                        remote_ip, remote_port = self._parse_address(remote_addr)

                        artifact_data = {
                            "artifact_type": "network",
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "protocol": proto.upper(),
                            "state": state,
                            "recv_q": int(recv) if recv.isdigit() else 0,
                            "send_q": int(send) if send.isdigit() else 0
                        }

                        artifact_hash = self._calculate_artifact_hash(artifact_data)

                        artifacts.append({
                            "artifact_type": "network",
                            "raw_data": artifact_data,
                            "hash_value": artifact_hash
                        })

                    except Exception as e:
                        logger.debug(f"Error parsing network line: {str(e)}")

            else:
                logger.error(f"Network collection error: {result.stderr}")

        except Exception as e:
            logger.error(f"Error collecting network: {str(e)}")

        logger.info(f"Collected {len(artifacts)} network artifacts")
        return artifacts

    async def collect_persistence(self) -> List[Dict[str, Any]]:
        """
        Collect persistence mechanism artifacts (cron, systemd, etc.)

        Returns:
            List of persistence artifacts
        """
        artifacts = []

        try:
            # Collect cron jobs
            result = subprocess.run(
                ["crontab", "-l"],
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode == 0 and result.stdout:
                cron_entries = result.stdout.strip().split('\n')
                for idx, entry in enumerate(cron_entries):
                    if entry.strip() and not entry.startswith('#'):
                        artifact_data = {
                            "artifact_type": "cron",
                            "entry": entry,
                            "user": "current_user"
                        }

                        artifact_hash = self._calculate_artifact_hash(artifact_data)

                        artifacts.append({
                            "artifact_type": "log",
                            "raw_data": artifact_data,
                            "hash_value": artifact_hash
                        })

        except subprocess.CalledProcessError:
            logger.debug("No crontab entries found")
        except Exception as e:
            logger.debug(f"Error collecting cron: {str(e)}")

        # Collect systemd timers
        try:
            result = subprocess.run(
                ["systemctl", "list-timers", "--all"],
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if line.strip():
                        artifact_data = {
                            "artifact_type": "systemd_timer",
                            "entry": line
                        }

                        artifact_hash = self._calculate_artifact_hash(artifact_data)

                        artifacts.append({
                            "artifact_type": "log",
                            "raw_data": artifact_data,
                            "hash_value": artifact_hash
                        })

        except Exception as e:
            logger.debug(f"Error collecting systemd timers: {str(e)}")

        logger.info(f"Collected {len(artifacts)} persistence artifacts")
        return artifacts

    def _get_process_exe(self, pid: int) -> str:
        """Get process executable path from /proc"""
        try:
            exe_path = f"/proc/{pid}/exe"
            import os
            if os.path.islink(exe_path):
                return os.readlink(exe_path)
        except Exception:
            pass
        return ""

    def _get_process_ppid(self, pid: int) -> int:
        """Get process parent ID from /proc"""
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for line in f:
                    if line.startswith("PPid:"):
                        return int(line.split()[1])
        except Exception:
            pass
        return 0

    def _parse_address(self, address: str) -> tuple:
        """Parse IP:port address"""
        try:
            if ':' in address:
                # Handle IPv6
                if address.count(':') > 1:
                    # IPv6
                    ip, port = address.rsplit(':', 1)
                    return ip, int(port) if port else None
                else:
                    # IPv4
                    ip, port = address.rsplit(':', 1)
                    return ip, int(port) if port else None
            return address, None
        except Exception:
            return address, None

    def _calculate_artifact_hash(self, artifact_data: Dict[str, Any]) -> str:
        """Calculate SHA-256 hash of artifact"""
        try:
            json_str = json.dumps(artifact_data, sort_keys=True, default=str)
            return hashlib.sha256(json_str.encode()).hexdigest()
        except Exception as e:
            logger.error(f"Error calculating hash: {str(e)}")
            return ""

    def _command_exists(self, command: str) -> bool:
        """Check if a command exists"""
        try:
            subprocess.run(
                ["which", command],
                capture_output=True,
                timeout=5
            )
            return True
        except Exception:
            return False

async def main():
    """Main entry point"""
    import argparse

    parser = argparse.ArgumentParser(description="TRISHIKA Linux Collector")
    parser.add_argument("--output", help="Output file for collected artifacts")
    args = parser.parse_args()

    collector = LinuxCollector()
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
