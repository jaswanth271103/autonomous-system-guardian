"""
response/response_engine.py
============================
Autonomous threat response engine.
Actions are tiered by risk level and type:
  CRITICAL (≥80) → Kill process + block IP
  HIGH     (≥60) → Kill process or block IP
  MEDIUM   (≥40) → Log + alert only
All destructive actions can be run in SIMULATION mode (env var DRY_RUN=1).
"""

import os
import logging
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any

logger = logging.getLogger("ASG.response")

DRY_RUN   = os.getenv("DRY_RUN", "1") == "1"   # default = safe/simulate
LOG_FILE  = Path(__file__).resolve().parent.parent / "logs" / "actions.log"
LOG_FILE.parent.mkdir(exist_ok=True)

# Track already-killed/blocked to avoid duplicate actions
_killed_pids : set = set()
_blocked_ips  : set = set()
_lock = threading.Lock()


class ResponseEngine:
    """
    Executes autonomous defensive actions in response to detected anomalies.
    """

    def __init__(self):
        mode = "SIMULATION" if DRY_RUN else "LIVE"
        logger.info(f"ResponseEngine ready — mode: {mode}")

    # ── Public API ─────────────────────────────────────────────────────────────

    def respond(self, snapshot, details: List[Dict], risk_score: float):
        """
        Evaluate details list and dispatch appropriate actions.
        Actions run in separate threads to avoid blocking the monitor loop.
        """
        t = threading.Thread(
            target=self._dispatch,
            args=(snapshot, details, risk_score),
            daemon=True,
        )
        t.start()

    # ── Internal dispatch ─────────────────────────────────────────────────────

    def _dispatch(self, snapshot, details: List[Dict], risk_score: float):
        for d in details:
            level = d.get("level", "MEDIUM")
            dtype = d.get("type", "SYSTEM")

            if dtype == "PROCESS" and "pid" in d:
                if level in ("CRITICAL", "HIGH") and risk_score >= 60:
                    self._kill_process(d["pid"], d.get("name", "?"), d["msg"])

            if dtype == "NETWORK":
                # Extract IPs from active connections if outbound traffic is high
                if risk_score >= 80:
                    suspicious_ips = self._collect_suspicious_ips(snapshot)
                    for ip in suspicious_ips:
                        self._block_ip(ip)

    # ── Kill process ──────────────────────────────────────────────────────────

    def _kill_process(self, pid: int, name: str, reason: str):
        with _lock:
            if pid in _killed_pids:
                return
            _killed_pids.add(pid)

        action = f"KILL_PROCESS | PID={pid} name={name} | Reason: {reason}"
        self._log_action(action)

        if DRY_RUN:
            logger.warning(f"[SIM] Would kill PID {pid} ({name})")
            return

        try:
            subprocess.run(["kill", "-9", str(pid)], check=True, timeout=5)
            logger.warning(f"✂  Killed PID {pid} ({name})")
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to kill PID {pid}: {e}")
        except Exception as e:
            logger.error(f"Unexpected error killing PID {pid}: {e}")

    # ── Block IP ──────────────────────────────────────────────────────────────

    def _block_ip(self, ip: str):
        with _lock:
            if ip in _blocked_ips:
                return
            _blocked_ips.add(ip)

        action = f"BLOCK_IP | ip={ip} via iptables"
        self._log_action(action)

        if DRY_RUN:
            logger.warning(f"[SIM] Would iptables DROP {ip}")
            return

        try:
            # Block all traffic from the suspicious IP
            subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                check=True, timeout=5
            )
            # Also block outbound (data exfiltration)
            subprocess.run(
                ["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"],
                check=True, timeout=5
            )
            logger.warning(f"🔒 Blocked IP {ip} via iptables")
        except subprocess.CalledProcessError as e:
            logger.error(f"iptables failed for {ip}: {e}")
        except FileNotFoundError:
            logger.error("iptables not found — ensure root privileges.")

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _collect_suspicious_ips(self, snapshot) -> List[str]:
        """Collect external IPs with ESTABLISHED connections."""
        ips = []
        for c in snapshot.top_connections:
            if c.raddr and c.status == "ESTABLISHED":
                ip = c.raddr.split(":")[0]
                # Filter private/loopback
                if not (ip.startswith("127.") or ip.startswith("10.")
                        or ip.startswith("192.168.") or ip.startswith("172.")):
                    ips.append(ip)
        return list(set(ips))[:5]   # cap at 5 IPs per event

    def _log_action(self, action: str):
        ts   = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        mode = "[SIM]" if DRY_RUN else "[LIVE]"
        line = f"{ts} {mode} {action}\n"
        logger.warning(f"ACTION: {action}")
        try:
            with open(LOG_FILE, "a") as f:
                f.write(line)
        except Exception as e:
            logger.error(f"Failed to write action log: {e}")

    # ── Status helpers for dashboard ──────────────────────────────────────────

    @staticmethod
    def get_recent_actions(n: int = 50) -> List[str]:
        """Return last n lines from the actions log."""
        try:
            with open(LOG_FILE, "r") as f:
                lines = f.readlines()
            return [l.rstrip() for l in lines[-n:]][::-1]
        except FileNotFoundError:
            return []

    @staticmethod
    def get_blocked_ips() -> List[str]:
        return sorted(_blocked_ips)

    @staticmethod
    def get_killed_pids() -> List[int]:
        return sorted(_killed_pids)
