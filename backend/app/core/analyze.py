"""
Analyze module - ML-driven anomaly detection using Isolation Forest
"""

import logging
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sqlalchemy.orm import Session
from typing import List, Tuple, Optional
from datetime import datetime

from app.models import Process, NetworkConnection, Score, Artifact, Host

logger = logging.getLogger(__name__)

class AnomalyDetector:
    """Detects anomalies using Isolation Forest"""

    def __init__(self, contamination: float = 0.1):
        """
        Initialize detector

        Args:
            contamination: Expected proportion of anomalies (0 to 0.5)
        """
        self.contamination = contamination
        self.process_model = None
        self.network_model = None
        self.scaler_process = StandardScaler()
        self.scaler_network = StandardScaler()

    def train_process_model(self, db: Session, host_id: str) -> bool:
        """
        Train Isolation Forest on process data

        Args:
            db: Database session
            host_id: Host to train on

        Returns:
            True if training successful, False otherwise
        """
        try:
            processes = db.query(Process).filter(Process.host_id == host_id).all()

            if len(processes) < 5:
                logger.warning(f"Insufficient process data to train model ({len(processes)} processes)")
                return False

            # Extract features
            features = []
            for p in processes:
                feature_row = [
                    len(p.command_line) if p.command_line else 0,  # Command line length
                    1 if p.user and p.user.lower() == "system" else 0,  # System user flag
                    1 if p.exe_path and "System32" not in p.exe_path else 0,  # Non-standard path
                    1 if not p.is_signed else 0,  # Unsigned executable
                    len(p.name) if p.name else 0,  # Name length
                ]
                features.append(feature_row)

            X = np.array(features)

            # Scale features
            X_scaled = self.scaler_process.fit_transform(X)

            # Train Isolation Forest
            self.process_model = IsolationForest(
                contamination=min(self.contamination, 0.3),
                random_state=42,
                n_estimators=100
            )
            self.process_model.fit(X_scaled)

            logger.info(f"Process model trained on {len(processes)} processes")
            return True

        except Exception as e:
            logger.error(f"Error training process model: {str(e)}")
            return False

    def train_network_model(self, db: Session, host_id: str) -> bool:
        """
        Train Isolation Forest on network data

        Args:
            db: Database session
            host_id: Host to train on

        Returns:
            True if training successful, False otherwise
        """
        try:
            connections = db.query(NetworkConnection).filter(
                NetworkConnection.host_id == host_id
            ).all()

            if len(connections) < 5:
                logger.warning(
                    f"Insufficient network data to train model ({len(connections)} connections)"
                )
                return False

            # Extract features
            features = []
            for conn in connections:
                # Convert IP to numeric (simplified)
                remote_ip_parts = [int(x) for x in conn.remote_ip.split('.')]
                remote_ip_numeric = (
                    remote_ip_parts[0] * 256**3 +
                    remote_ip_parts[1] * 256**2 +
                    remote_ip_parts[2] * 256 +
                    remote_ip_parts[3]
                ) if len(remote_ip_parts) == 4 else 0

                feature_row = [
                    conn.remote_port if conn.remote_port else 0,
                    remote_ip_numeric % 65536,  # Bucketed IP
                    1 if conn.state == "ESTABLISHED" else 0,
                    conn.bytes_sent if conn.bytes_sent else 0,
                ]
                features.append(feature_row)

            X = np.array(features)

            # Scale features
            X_scaled = self.scaler_network.fit_transform(X)

            # Train Isolation Forest
            self.network_model = IsolationForest(
                contamination=min(self.contamination, 0.3),
                random_state=42,
                n_estimators=100
            )
            self.network_model.fit(X_scaled)

            logger.info(f"Network model trained on {len(connections)} connections")
            return True

        except Exception as e:
            logger.error(f"Error training network model: {str(e)}")
            return False

    def detect_process_anomalies(self, db: Session, host_id: str) -> List[Tuple[int, float]]:
        """
        Detect anomalies in process data

        Args:
            db: Database session
            host_id: Host to analyze

        Returns:
            List of (process_id, anomaly_score) tuples
        """
        if not self.process_model:
            logger.debug("Process model not trained")
            return []

        try:
            processes = db.query(Process).filter(Process.host_id == host_id).all()

            features = []
            process_ids = []

            for p in processes:
                feature_row = [
                    len(p.command_line) if p.command_line else 0,
                    1 if p.user and p.user.lower() == "system" else 0,
                    1 if p.exe_path and "System32" not in p.exe_path else 0,
                    1 if not p.is_signed else 0,
                    len(p.name) if p.name else 0,
                ]
                features.append(feature_row)
                process_ids.append(p.process_id)

            if not features:
                return []

            X = np.array(features)
            X_scaled = self.scaler_process.transform(X)

            # Get anomaly scores (-1 = anomaly, 1 = normal)
            predictions = self.process_model.predict(X_scaled)
            anomaly_scores = self.process_model.score_samples(X_scaled)

            # Normalize scores to 0-1 scale
            anomaly_results = []
            for pid, score in zip(process_ids, anomaly_scores):
                # Convert to 0-1 scale (lower score = more anomalous)
                normalized_score = 1 / (1 + np.exp(-score))
                if normalized_score > 0.5:  # Only return anomalies
                    anomaly_results.append((pid, normalized_score))

            logger.debug(f"Detected {len(anomaly_results)} process anomalies")
            return anomaly_results

        except Exception as e:
            logger.error(f"Error detecting process anomalies: {str(e)}")
            return []

    def detect_network_anomalies(self, db: Session, host_id: str) -> List[Tuple[int, float]]:
        """
        Detect anomalies in network data

        Args:
            db: Database session
            host_id: Host to analyze

        Returns:
            List of (connection_id, anomaly_score) tuples
        """
        if not self.network_model:
            logger.debug("Network model not trained")
            return []

        try:
            connections = db.query(NetworkConnection).filter(
                NetworkConnection.host_id == host_id
            ).all()

            features = []
            connection_ids = []

            for conn in connections:
                remote_ip_parts = [int(x) for x in conn.remote_ip.split('.')]
                remote_ip_numeric = (
                    remote_ip_parts[0] * 256**3 +
                    remote_ip_parts[1] * 256**2 +
                    remote_ip_parts[2] * 256 +
                    remote_ip_parts[3]
                ) if len(remote_ip_parts) == 4 else 0

                feature_row = [
                    conn.remote_port if conn.remote_port else 0,
                    remote_ip_numeric % 65536,
                    1 if conn.state == "ESTABLISHED" else 0,
                    conn.bytes_sent if conn.bytes_sent else 0,
                ]
                features.append(feature_row)
                connection_ids.append(conn.connection_id)

            if not features:
                return []

            X = np.array(features)
            X_scaled = self.scaler_network.transform(X)

            anomaly_scores = self.network_model.score_samples(X_scaled)

            anomaly_results = []
            for conn_id, score in zip(connection_ids, anomaly_scores):
                normalized_score = 1 / (1 + np.exp(-score))
                if normalized_score > 0.5:
                    anomaly_results.append((conn_id, normalized_score))

            logger.debug(f"Detected {len(anomaly_results)} network anomalies")
            return anomaly_results

        except Exception as e:
            logger.error(f"Error detecting network anomalies: {str(e)}")
            return []

async def run_analysis(db: Session, host_id: str) -> int:
    """
    Run full analysis on a host

    Args:
        db: Database session
        host_id: Host to analyze

    Returns:
        Number of artifacts analyzed
    """
    try:
        detector = AnomalyDetector(contamination=0.1)

        # Train models
        detector.train_process_model(db, host_id)
        detector.train_network_model(db, host_id)

        # Detect anomalies
        process_anomalies = detector.detect_process_anomalies(db, host_id)
        network_anomalies = detector.detect_network_anomalies(db, host_id)

        # Store anomaly information for later scoring
        logger.info(
            f"Analysis complete for {host_id}: "
            f"{len(process_anomalies)} process anomalies, "
            f"{len(network_anomalies)} network anomalies"
        )

        return len(process_anomalies) + len(network_anomalies)

    except Exception as e:
        logger.error(f"Error running analysis: {str(e)}")
        return 0
