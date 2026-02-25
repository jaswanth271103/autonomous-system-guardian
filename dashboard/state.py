"""
dashboard/state.py
===================
Thread-safe singleton that holds the latest monitoring data.
The HTTP handler reads from this; the monitor loop writes to it.
No database or web framework dependency.
"""

import threading
import time
from collections import deque
from typing import List, Dict, Any, Optional


class SharedState:
    """Global in-memory state. Import `shared_state` from this module."""

    def __init__(self, history_len: int = 120):
        self._lock    = threading.RLock()
        self._history = deque(maxlen=history_len)
        self.snapshot  = None
        self.risk_score: float = 0.0
        self.anomaly   : bool  = False
        self.details   : List[Dict] = []
        self.training  : bool  = True
        self.last_updated: float = time.time()

    def update(self, snapshot, risk_score: float,
               anomaly: bool, details: List[Dict], training: bool):
        with self._lock:
            self.snapshot     = snapshot
            self.risk_score   = risk_score
            self.anomaly      = anomaly
            self.details      = details
            self.training     = training
            self.last_updated = time.time()
            if snapshot:
                self._history.append({
                    "ts"        : snapshot.timestamp,
                    "cpu"       : snapshot.cpu_percent,
                    "mem"       : snapshot.memory_percent,
                    "net_sent"  : snapshot.net_sent_mbps,
                    "net_recv"  : snapshot.net_recv_mbps,
                    "conns"     : snapshot.net_connections,
                    "risk_score": risk_score,
                    "anomaly"   : anomaly,
                })

    def get_state(self) -> Dict:
        with self._lock:
            snap = self.snapshot
            if snap is None:
                return {"ready": False}

            top_procs = sorted(snap.processes,
                               key=lambda p: p.cpu_percent, reverse=True)[:15]
            return {
                "ready"          : True,
                "training"       : self.training,
                "timestamp"      : snap.timestamp,
                "risk_score"     : round(self.risk_score, 2),
                "anomaly"        : self.anomaly,
                "cpu"            : round(snap.cpu_percent, 1),
                "cpu_per_core"   : [round(c, 1) for c in snap.cpu_per_core],
                "memory"         : round(snap.memory_percent, 1),
                "memory_used_gb" : round(snap.memory_used_gb, 2),
                "memory_total_gb": round(snap.memory_total_gb, 2),
                "swap"           : round(snap.swap_percent, 1),
                "disk_read"      : round(snap.disk_read_mbps, 2),
                "disk_write"     : round(snap.disk_write_mbps, 2),
                "net_sent"       : round(snap.net_sent_mbps, 3),
                "net_recv"       : round(snap.net_recv_mbps, 3),
                "net_connections": snap.net_connections,
                "process_count"  : len(snap.processes),
                "load_avg"       : [round(x, 2) for x in snap.load_avg],
                "uptime_seconds" : int(snap.uptime_seconds),
                "open_files"     : snap.open_files_total,
                "listening_ports": snap.listening_ports[:20],
                "processes"      : [
                    {
                        "pid"    : p.pid,
                        "name"   : p.name,
                        "cpu"    : round(p.cpu_percent, 1),
                        "mem_mb" : round(p.memory_mb, 1),
                        "status" : p.status,
                        "user"   : p.username,
                        "conns"  : p.connections,
                        "cmdline": p.cmdline[:80],
                    }
                    for p in top_procs
                ],
                "details" : self.details[:10],
                "history" : list(self._history),
            }


# ── Module-level singleton ────────────────────────────────────────────────────
shared_state = SharedState()
