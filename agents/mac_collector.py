"""
macOS collector agent - collects forensic artifacts from macOS systems
"""

import subprocess
import json
import logging
import sys
import asyncio
from typing import List, Dict, Any
from datetime import datetime
import hashlib
import plistlib

# Add parent directory to path for imports
sys.path.insert(0, str(__file__).rsplit('/', 1)[0] if '/' in __file__ else '.')

try:
    from collector_base import CollectorBase
except ImportError:
    import sys
    sys.path.insert(0, '.')
    from collector_base import CollectorBase

logger = logging.getLogger(__name__)

class MacOSCollector(CollectorBase):
    """macOS-specific forensic collector"""

    async def collect_processes(self) -> List[Dict[str, Any]]:
        """
        Collect process artifacts using system commands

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
                for line in lines[1:]:
                    try:
                        parts = line.split(None, 10)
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

                        # Get process path using lsof
                        exe_path = self._get_process_exe(pid)
                        parent_pid = self._get_process_ppid(pid)

                        artifact_data = {
                            "artifact_type": "process",
                            "pid": pid,
                            "parent_pid": parent_pid,
                            "name": cmd.split('/')[-1] if '/' in cmd else cmd,
                            "exe_path": exe_path,
                            "command_line": cmd,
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
            # Use lsof to get network connections
            result = subprocess.run(
                ["lsof", "-i", "-P", "-n"],
                capture_output=True,
                text=True,
                timeout=30
            )

            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines[1:]:
                    try:
                        parts = line.split()
                        if len(parts) < 7:
                            continue

                        cmd = parts[0]
                        pid = parts[1]
                        fd = parts[3]
                        proto = parts[4]

                        # Parse connection info
                        if '->' in line:
                            addr_parts = line.split('->')
                            local_addr = addr_parts[0].split()[-1] if addr_parts else ""
                            remote_addr = addr_parts[1].split()[0] if len(addr_parts) > 1 else ""

                            local_ip, local_port = self._parse_address(local_addr)
                            remote_ip, remote_port = self._parse_address(remote_addr)

                            if local_ip and remote_ip:
                                artifact_data = {
                                    "artifact_type": "network",
                                    "local_ip": local_ip,
                                    "local_port": local_port,
                                    "remote_ip": remote_ip,
                                    "remote_port": remote_port,
                                    "protocol": proto.upper(),
                                    "pid": pid,
                                    "process": cmd
                                }

                                artifact_hash = self._calculate_artifact_hash(artifact_data)

                                artifacts.append({
                                    "artifact_type": "network",
                                    "raw_data": artifact_data,
                                    "hash_value": artifact_hash
                                })

                    except Exception as e:
                        logger.debug(f"Error parsing lsof line: {str(e)}")

        except Exception as e:
            logger.error(f"Error collecting network: {str(e)}")

        logger.info(f"Collected {len(artifacts)} network artifacts")
        return artifacts

    async def collect_persistence(self) -> List[Dict[str, Any]]:
        """
        Collect persistence mechanism artifacts (LaunchAgents, LaunchDaemons, etc.)

        Returns:
            List of persistence artifacts
        """
        artifacts = []

        try:
            # Collect LaunchAgents
            persistence_paths = [
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
                "~/Library/LaunchAgents",
                "/System/Library/LaunchAgents"
            ]

            for path in persistence_paths:
                try:
                    import os
                    expanded_path = os.path.expanduser(path)
                    if os.path.exists(expanded_path):
                        for filename in os.listdir(expanded_path):
                            if filename.endswith('.plist'):
                                plist_path = os.path.join(expanded_path, filename)
                                try:
                                    with open(plist_path, 'rb') as f:
                                        plist_data = plistlib.load(f)

                                    artifact_data = {
                                        "artifact_type": "launchd",
                                        "path": plist_path,
                                        "label": plist_data.get("Label", ""),
                                        "program": plist_data.get("Program", ""),
                                        "program_arguments": plist_data.get("ProgramArguments", [])
                                    }

                                    artifact_hash = self._calculate_artifact_hash(artifact_data)

                                    artifacts.append({
                                        "artifact_type": "log",
                                        "raw_data": artifact_data,
                                        "hash_value": artifact_hash
                                    })
                                except Exception as e:
                                    logger.debug(f"Error reading plist {plist_path}: {str(e)}")

                except Exception as e:
                    logger.debug(f"Error checking path {path}: {str(e)}")

        except Exception as e:
            logger.error(f"Error collecting persistence: {str(e)}")

        logger.info(f"Collected {len(artifacts)} persistence artifacts")
        return artifacts

    def _get_process_exe(self, pid: int) -> str:
        """Get process executable path"""
        try:
            result = subprocess.run(
                ["lsof", "-p", str(pid), "-a", "-c", "/"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'REG' in line or 'VREG' in line:
                        parts = line.split()
                        return parts[-1] if parts else ""
        except Exception:
            pass
        return ""

    def _get_process_ppid(self, pid: int) -> int:
        """Get process parent ID"""
        try:
            result = subprocess.run(
                ["ps", "-p", str(pid), "-o", "ppid="],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                ppid_str = result.stdout.strip()
                return int(ppid_str) if ppid_str.isdigit() else 0
        except Exception:
            pass
        return 0

    def _parse_address(self, address: str) -> tuple:
        """Parse IP:port address"""
        try:
            if ':' in address and not address.count(':') > 1:
                # IPv4
                ip, port = address.rsplit(':', 1)
                return ip, int(port) if port.isdigit() else None
            elif address.count(':') > 1:
                # IPv6
                ip, port = address.rsplit(':', 1)
                return ip, int(port) if port.isdigit() else None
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

async def main():
    """Main entry point"""
    import argparse

    parser = argparse.ArgumentParser(description="TRISHIKA macOS Collector")
    parser.add_argument("--output", help="Output file for collected artifacts")
    args = parser.parse_args()

    collector = MacOSCollector()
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
