"""
Hashing utilities for forensic integrity
"""

import hashlib
import logging
from pathlib import Path
from typing import Tuple, Dict

logger = logging.getLogger(__name__)

def calculate_file_hash(file_path: str) -> str:
    """
    Calculate SHA-256 hash of a file

    Args:
        file_path: Path to file

    Returns:
        Hex-encoded SHA-256 hash
    """
    try:
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        logger.error(f"Error calculating hash for {file_path}: {str(e)}")
        return ""

def calculate_data_hash(data: bytes) -> str:
    """
    Calculate SHA-256 hash of data

    Args:
        data: Data to hash

    Returns:
        Hex-encoded SHA-256 hash
    """
    try:
        return hashlib.sha256(data).hexdigest()
    except Exception as e:
        logger.error(f"Error calculating data hash: {str(e)}")
        return ""

def calculate_json_hash(json_data: Dict) -> str:
    """
    Calculate SHA-256 hash of JSON data (for deterministic hashing)

    Args:
        json_data: Dictionary to hash

    Returns:
        Hex-encoded SHA-256 hash
    """
    try:
        import json
        json_str = json.dumps(json_data, sort_keys=True)
        return hashlib.sha256(json_str.encode()).hexdigest()
    except Exception as e:
        logger.error(f"Error calculating JSON hash: {str(e)}")
        return ""

def verify_hash(file_path: str, expected_hash: str) -> bool:
    """
    Verify file hash matches expected value

    Args:
        file_path: Path to file
        expected_hash: Expected SHA-256 hash

    Returns:
        True if hash matches, False otherwise
    """
    calculated = calculate_file_hash(file_path)
    return calculated.lower() == expected_hash.lower()
