"""
Configuration and environment variables
"""

from pydantic_settings import BaseSettings
from typing import List
import os

class Settings(BaseSettings):
    """Application settings"""

    # Server
    SERVER_HOST: str = "0.0.0.0"
    SERVER_PORT: int = 8000
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    # Database
    DATABASE_URL: str = "sqlite:///./trishika.db"

    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:8000",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:8000"
    ]

    # API
    API_V1_PREFIX: str = "/api/v1"

    # Security
    API_KEY: str = "default-api-key-change-in-production"
    SECRET_KEY: str = "your-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    # Threat Intelligence
    VIRUSTOTAL_API_KEY: str = ""  # Set via environment variable
    VIRUSTOTAL_CACHE_HOURS: int = 24
    VIRUSTOTAL_RATE_LIMIT: int = 4  # requests per minute (free tier)

    # Rate limiting
    RATE_LIMIT_PER_MINUTE: int = 100

    # Collection
    MAX_ARTIFACTS_PER_INGEST: int = 10000
    BATCH_INSERT_SIZE: int = 1000

    class Config:
        env_file = ".env"
        env_file_encoding = 'utf-8'

# Load settings from environment
settings = Settings()

# Verify critical configuration
if settings.ENVIRONMENT == "production":
    if settings.SECRET_KEY == "your-secret-key-change-in-production":
        raise ValueError("SECRET_KEY must be configured for production")
    if settings.API_KEY == "default-api-key-change-in-production":
        raise ValueError("API_KEY must be configured for production")
