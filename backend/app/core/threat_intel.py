"""
Threat Intelligence module - VirusTotal and other threat intel APIs
"""

import logging
import requests
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from typing import Optional, Dict, Any
import time

from app.models import ThreatIntelCache
from app.config import settings

logger = logging.getLogger(__name__)

class VirusTotalClient:
    """VirusTotal API client with rate limiting and caching"""

    BASE_URL = "https://www.virustotal.com/api/v3"
    RATE_LIMIT = 4  # requests per minute for free tier

    def __init__(self, api_key: str):
        """
        Initialize VirusTotal client

        Args:
            api_key: VirusTotal API key
        """
        self.api_key = api_key
        self.last_request_time = 0
        self.session = requests.Session()

    def _check_rate_limit(self) -> None:
        """Enforce rate limiting"""
        now = time.time()
        time_since_last_request = now - self.last_request_time
        min_interval = 60 / self.RATE_LIMIT

        if time_since_last_request < min_interval:
            wait_time = min_interval - time_since_last_request
            logger.debug(f"Rate limiting - waiting {wait_time:.2f}s")
            time.sleep(wait_time)

        self.last_request_time = time.time()

    async def lookup_file_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """
        Look up file hash in VirusTotal

        Args:
            file_hash: SHA-256 or MD5 hash

        Returns:
            VirusTotal response or None if error
        """
        if not self.api_key:
            logger.warning("VirusTotal API key not configured")
            return None

        try:
            self._check_rate_limit()

            headers = {"x-apikey": self.api_key}
            url = f"{self.BASE_URL}/files/{file_hash}"

            response = self.session.get(url, headers=headers, timeout=10)

            if response.status_code == 200:
                logger.debug(f"VirusTotal lookup successful for {file_hash}")
                return response.json()
            elif response.status_code == 404:
                logger.debug(f"File hash not found in VirusTotal: {file_hash}")
                return {"data": None}  # Not malicious
            else:
                logger.error(f"VirusTotal error ({response.status_code}): {response.text}")
                return None

        except requests.Timeout:
            logger.error("VirusTotal request timeout")
            return None
        except Exception as e:
            logger.error(f"Error querying VirusTotal: {str(e)}")
            return None

class ThreatIntelManager:
    """Manage threat intelligence queries with caching"""

    def __init__(self, api_key: str, cache_hours: int = 24):
        """
        Initialize threat intel manager

        Args:
            api_key: VirusTotal API key
            cache_hours: How long to cache results
        """
        self.vt_client = VirusTotalClient(api_key)
        self.cache_hours = cache_hours

    async def query_file_hash(
        self,
        db: Session,
        file_hash: str
    ) -> Dict[str, Any]:
        """
        Query file hash with caching

        Args:
            db: Database session
            file_hash: SHA-256 or MD5 hash

        Returns:
            Dictionary with threat intel results
        """
        try:
            # Check cache
            cached = db.query(ThreatIntelCache).filter(
                ThreatIntelCache.file_hash == file_hash
            ).first()

            if cached and cached.expires_at > datetime.utcnow():
                logger.debug(f"Cache hit for {file_hash}")
                return {
                    "is_malicious": cached.is_malicious,
                    "malware_count": cached.malware_count,
                    "source": "cache"
                }

            # Query VirusTotal
            vt_response = await self.vt_client.lookup_file_hash(file_hash)

            if vt_response is None:
                logger.warning(f"Failed to query threat intel for {file_hash}")
                return {"is_malicious": False, "malware_count": 0, "source": "error"}

            # Parse response
            is_malicious = False
            malware_count = 0

            if "data" in vt_response and vt_response["data"]:
                attributes = vt_response["data"].get("attributes", {})
                stats = attributes.get("last_analysis_stats", {})
                malware_count = stats.get("malicious", 0)
                is_malicious = malware_count > 0

            # Cache result
            expires_at = datetime.utcnow() + timedelta(hours=self.cache_hours)
            cache_entry = ThreatIntelCache(
                file_hash=file_hash,
                vt_response=vt_response,
                is_malicious=is_malicious,
                malware_count=malware_count,
                expires_at=expires_at
            )

            db.merge(cache_entry)
            db.commit()

            logger.debug(
                f"VirusTotal result: {file_hash} - "
                f"is_malicious={is_malicious}, count={malware_count}"
            )

            return {
                "is_malicious": is_malicious,
                "malware_count": malware_count,
                "source": "virustotal"
            }

        except Exception as e:
            logger.error(f"Error in threat intel query: {str(e)}")
            return {"is_malicious": False, "malware_count": 0, "source": "error"}

async def get_threat_intel_manager() -> ThreatIntelManager:
    """Factory function to get threat intel manager"""
    return ThreatIntelManager(
        api_key=settings.VIRUSTOTAL_API_KEY,
        cache_hours=settings.VIRUSTOTAL_CACHE_HOURS
    )
