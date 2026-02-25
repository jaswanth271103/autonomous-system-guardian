"""
ml_engine/anomaly_detector.py
==============================
Isolation Forest–based anomaly detection with:
 - Multi-dimensional feature extraction
 - Composite risk scoring (0–100)
 - Per-process scoring for targeted response
 - Incremental model retraining (rolling window)
"""

import time
import logging
import numpy as np
from typing import List, Tuple, Dict, Any

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

logger = logging.getLogger("ASG.ml_engine")

# ── Thresholds ─────────────────────────────────────────────────────────────────
ANOMALY_RISK_THRESHOLD  = 55    # 0–100 composite score
RETRAIN_WINDOW          = 500   # keep last N samples for rolling retrain
RETRAIN_EVERY           = 100   # re-fit every N predictions


class AnomalyDetector:
    """
    Two-level anomaly detection:
      1. System-level: global resource snapshot → IsolationForest
      2. Process-level: per-process features → lightweight scoring rules
    Both contribute to the composite risk score.
    """

    def __init__(self, contamination: float = 0.05):
        self.contamination   = contamination
        self.pipeline        = self._build_pipeline()
        self.is_trained      = False
        self._sample_buffer  : List[List[float]] = []
        self._pred_count     = 0
        logger.info("AnomalyDetector initialised (Isolation Forest).")

    # ── Build sklearn pipeline ─────────────────────────────────────────────────

    def _build_pipeline(self) -> Pipeline:
        return Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(
                n_estimators   = 200,
                contamination  = self.contamination,
                max_samples    = "auto",
                random_state   = 42,
                n_jobs         = -1,
            )),
        ])

    # ── Feature extraction ────────────────────────────────────────────────────

    def extract_features(self, snapshot) -> List[float]:
        """
        Convert a SystemSnapshot into a fixed-length feature vector.
        Features are carefully chosen to catch: crypto-miners, scanners,
        privilege escalation, data exfiltration, fork bombs, ransomware.
        """
        procs = snapshot.processes

        # Aggregate process-level stats
        cpu_values  = [p.cpu_percent  for p in procs] or [0.0]
        mem_values  = [p.memory_mb    for p in procs] or [0.0]
        conn_values = [p.connections  for p in procs] or [0.0]
        file_values = [p.open_files   for p in procs] or [0.0]

        # Processes with high CPU (>50%)
        high_cpu_procs = sum(1 for p in procs if p.cpu_percent > 50)
        # Processes with many connections (>20)
        high_conn_procs = sum(1 for p in procs if p.connections > 20)
        # Very new processes (running < 5 seconds) — beacon/injection indicator
        now = time.time()
        new_procs = sum(1 for p in procs if (now - p.create_time) < 5)

        return [
            snapshot.cpu_percent,
            snapshot.memory_percent,
            snapshot.swap_percent,
            snapshot.disk_read_mbps,
            snapshot.disk_write_mbps,
            snapshot.net_sent_mbps,
            snapshot.net_recv_mbps,
            snapshot.net_connections,
            len(procs),
            max(cpu_values),
            np.mean(cpu_values),
            np.std(cpu_values),
            max(mem_values),
            np.mean(mem_values),
            max(conn_values),
            np.mean(conn_values),
            max(file_values),
            snapshot.open_files_total,
            snapshot.load_avg[0],
            snapshot.load_avg[1],
            high_cpu_procs,
            high_conn_procs,
            new_procs,
            len(snapshot.listening_ports),
        ]

    # ── Training ──────────────────────────────────────────────────────────────

    def train(self, samples: List[List[float]]):
        """Fit the pipeline on baseline samples."""
        X = np.array(samples)
        self.pipeline.fit(X)
        self.is_trained = True
        self._sample_buffer = list(samples[-RETRAIN_WINDOW:])
        logger.info(f"Model trained on {len(samples)} baseline samples. "
                    f"Features: {X.shape[1]}")

    def _rolling_retrain(self, features: List[float]):
        """Append new sample and periodically re-fit to adapt to drift."""
        self._sample_buffer.append(features)
        if len(self._sample_buffer) > RETRAIN_WINDOW:
            self._sample_buffer = self._sample_buffer[-RETRAIN_WINDOW:]
        if self._pred_count % RETRAIN_EVERY == 0 and len(self._sample_buffer) >= 50:
            X = np.array(self._sample_buffer)
            self.pipeline.fit(X)
            logger.debug("Rolling retrain complete.")

    # ── Prediction ────────────────────────────────────────────────────────────

    def predict(self, features: List[float], snapshot) -> Tuple[bool, float, List[Dict]]:
        """
        Returns (is_anomaly, risk_score_0_100, suspicious_details_list).
        """
        if not self.is_trained:
            return False, 0.0, []

        self._pred_count += 1

        X = np.array([features])

        # IsolationForest: -1 = anomaly, +1 = normal
        label  = self.pipeline.predict(X)[0]
        # score_samples returns negative average path length; more negative = more anomalous
        raw_score = self.pipeline.score_samples(X)[0]

        # Normalise: map [-0.7, 0.0] → [100, 0] risk
        ml_risk = float(np.clip((raw_score + 0.7) / -0.7 * 100, 0, 100))

        # Rule-based boosts (catch obvious threats even before model matures)
        rule_risk, details = self._rule_engine(snapshot)

        # Weighted composite
        composite_risk = round(0.6 * ml_risk + 0.4 * rule_risk, 2)

        is_anomaly = label == -1 or composite_risk >= ANOMALY_RISK_THRESHOLD

        self._rolling_retrain(features)

        return is_anomaly, composite_risk, details

    # ── Rule engine ───────────────────────────────────────────────────────────

    def _rule_engine(self, snapshot) -> Tuple[float, List[Dict]]:
        """
        Deterministic rules that boost risk score and generate detail records.
        Designed to catch OWASP top threats on Linux endpoints.
        """
        score   = 0.0
        details = []
        now     = time.time()

        # ─ System-level rules ─────────────────────────────────────────────────
        if snapshot.cpu_percent > 90:
            score += 30
            details.append({"type": "SYSTEM", "level": "HIGH",
                             "msg": f"CPU at {snapshot.cpu_percent:.1f}% (possible crypto-miner / fork bomb)"})

        if snapshot.memory_percent > 90:
            score += 20
            details.append({"type": "SYSTEM", "level": "MEDIUM",
                             "msg": f"Memory exhaustion: {snapshot.memory_percent:.1f}%"})

        if snapshot.net_sent_mbps > 50:
            score += 35
            details.append({"type": "NETWORK", "level": "HIGH",
                             "msg": f"Abnormal outbound traffic: {snapshot.net_sent_mbps:.1f} MB/s (exfiltration?)"})

        if snapshot.net_connections > 500:
            score += 25
            details.append({"type": "NETWORK", "level": "HIGH",
                             "msg": f"{snapshot.net_connections} simultaneous connections (port scan / botnet?)"})

        # ─ Process-level rules ────────────────────────────────────────────────
        for p in snapshot.processes:
            proc_age = now - p.create_time

            # Crypto-miner heuristic: high CPU + long runtime
            if p.cpu_percent > 80 and proc_age > 30:
                score += 25
                details.append({"type": "PROCESS", "level": "CRITICAL", "pid": p.pid,
                                 "name": p.name,
                                 "msg": f"PID {p.pid} ({p.name}) using {p.cpu_percent:.1f}% CPU"})

            # Network scanner heuristic: many connections
            if p.connections > 50:
                score += 20
                details.append({"type": "PROCESS", "level": "HIGH", "pid": p.pid,
                                 "name": p.name,
                                 "msg": f"PID {p.pid} ({p.name}) has {p.connections} connections (scanner?)"})

            # Suspicious process names
            suspicious_names = {"nc", "ncat", "nmap", "masscan", "tcpdump",
                                 "wireshark", "metasploit", "msfconsole",
                                 "cryptominer", "xmrig", "minerd"}
            if p.name.lower() in suspicious_names:
                score += 40
                details.append({"type": "PROCESS", "level": "CRITICAL", "pid": p.pid,
                                 "name": p.name,
                                 "msg": f"Suspicious process name detected: {p.name} (PID {p.pid})"})

            # Root-owned process in unusual location
            if p.username == "root" and "/tmp/" in p.cmdline:
                score += 35
                details.append({"type": "PROCESS", "level": "CRITICAL", "pid": p.pid,
                                 "name": p.name,
                                 "msg": f"Root process running from /tmp: {p.cmdline[:80]}"})

        # ─ Port-level rules ───────────────────────────────────────────────────
        suspicious_ports = {4444, 31337, 1337, 6666, 6667, 6668, 8888, 9999}
        open_suspicious  = suspicious_ports & set(snapshot.listening_ports)
        if open_suspicious:
            score += 40
            details.append({"type": "NETWORK", "level": "CRITICAL",
                             "msg": f"Suspicious ports open: {sorted(open_suspicious)}"})

        return min(score, 100.0), details
