"""
monitor/system_monitor.py
==========================
Collects real-time system telemetry using psutil + subprocess.
Returns a rich snapshot dict consumed by the ML engine and dashboard.
Gracefully handles restricted environments (containers, VMs).
"""

import time
import socket
import logging
import subprocess
from dataclasses import dataclass, field
from typing import List, Optional

import psutil

logger = logging.getLogger("ASG.monitor")


# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class ProcessInfo:
    pid: int
    name: str
    cpu_percent: float
    memory_mb: float
    status: str
    username: str
    create_time: float
    cmdline: str
    connections: int = 0
    open_files: int = 0


@dataclass
class NetworkConnection:
    laddr: str
    raddr: str
    status: str
    pid: int
    proto: str


@dataclass
class SystemSnapshot:
    timestamp: float
    cpu_percent: float
    cpu_per_core: List[float]
    memory_percent: float
    memory_used_gb: float
    memory_total_gb: float
    swap_percent: float
    disk_read_mbps: float
    disk_write_mbps: float
    net_sent_mbps: float
    net_recv_mbps: float
    net_connections: int
    processes: List[ProcessInfo]
    top_connections: List[NetworkConnection]
    load_avg: tuple
    uptime_seconds: float
    open_files_total: int
    listening_ports: List[int]


class SystemMonitor:
    """
    High-frequency, low-overhead system monitor.
    Tracks deltas for I/O rates between successive calls.
    Handles None returns from psutil gracefully (container environments).
    """

    def __init__(self):
        self._prev_disk_io  = self._safe_disk_io()
        self._prev_net_io   = psutil.net_io_counters()
        self._prev_time     = time.time()
        self._boot_time     = psutil.boot_time()
        logger.info("SystemMonitor initialised.")

    def _safe_disk_io(self):
        """Return disk IO counters or a zero-value stub if unavailable."""
        val = psutil.disk_io_counters()
        if val is None:
            # Stub with zero values for container environments
            class _ZeroDisk:
                read_bytes = 0
                write_bytes = 0
            return _ZeroDisk()
        return val

    # ── Public API ─────────────────────────────────────────────────────────────

    def collect(self) -> SystemSnapshot:
        """Gather a full system snapshot and return it."""
        now = time.time()
        dt  = max(now - self._prev_time, 0.001)

        # Non-blocking CPU (uses internal interval since last call)
        cpu_pct      = psutil.cpu_percent(interval=None)
        cpu_per_core = psutil.cpu_percent(interval=None, percpu=True)

        mem  = psutil.virtual_memory()
        swap = psutil.swap_memory()

        # Disk IO — safe for containers where this may be None
        disk_io         = self._safe_disk_io()
        disk_read_mbps  = max((disk_io.read_bytes  - self._prev_disk_io.read_bytes)  / dt / 1e6, 0)
        disk_write_mbps = max((disk_io.write_bytes - self._prev_disk_io.write_bytes) / dt / 1e6, 0)
        self._prev_disk_io = disk_io

        # Network IO
        net_io        = psutil.net_io_counters()
        net_sent_mbps = max((net_io.bytes_sent - self._prev_net_io.bytes_sent) / dt / 1e6, 0)
        net_recv_mbps = max((net_io.bytes_recv - self._prev_net_io.bytes_recv) / dt / 1e6, 0)
        self._prev_net_io = net_io
        self._prev_time   = now

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            connections = []

        processes  = self._get_processes()
        top_conns  = self._parse_connections(connections)
        listening  = self._get_listening_ports()
        open_files = self._get_open_file_count()

        try:
            load_avg = psutil.getloadavg()
        except (AttributeError, OSError):
            load_avg = (0.0, 0.0, 0.0)

        return SystemSnapshot(
            timestamp       = now,
            cpu_percent     = cpu_pct,
            cpu_per_core    = cpu_per_core if cpu_per_core else [cpu_pct],
            memory_percent  = mem.percent,
            memory_used_gb  = mem.used  / 1e9,
            memory_total_gb = mem.total / 1e9,
            swap_percent    = swap.percent,
            disk_read_mbps  = disk_read_mbps,
            disk_write_mbps = disk_write_mbps,
            net_sent_mbps   = net_sent_mbps,
            net_recv_mbps   = net_recv_mbps,
            net_connections = len(connections),
            processes       = processes,
            top_connections = top_conns,
            load_avg        = load_avg,
            uptime_seconds  = now - self._boot_time,
            open_files_total= open_files,
            listening_ports = listening,
        )

    # ── Private helpers ────────────────────────────────────────────────────────

    def _get_processes(self) -> List[ProcessInfo]:
        """Enumerate all running processes with enriched metadata."""
        procs = []
        attrs = ["pid", "name", "cpu_percent", "memory_info",
                 "status", "username", "create_time", "cmdline",
                 "net_connections"]
        for p in psutil.process_iter(attrs, ad_value=None):
            try:
                i = p.info
                if i["memory_info"] is None:
                    continue
                cmdline = " ".join(i["cmdline"] or []) if i["cmdline"] else (i["name"] or "")
                conns   = len(i["net_connections"]) if i["net_connections"] else 0
                ofiles = 0  # open_files excluded from process_iter for stability
                procs.append(ProcessInfo(
                    pid         = i["pid"],
                    name        = i["name"]        or "unknown",
                    cpu_percent = i["cpu_percent"]  or 0.0,
                    memory_mb   = i["memory_info"].rss / 1e6,
                    status      = i["status"]       or "unknown",
                    username    = i["username"]     or "unknown",
                    create_time = i["create_time"]  or 0.0,
                    cmdline     = cmdline[:200],
                    connections = conns,
                    open_files  = ofiles,
                ))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return procs

    def _parse_connections(self, connections) -> List[NetworkConnection]:
        result = []
        for c in connections:
            try:
                laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
                result.append(NetworkConnection(
                    laddr  = laddr,
                    raddr  = raddr,
                    status = c.status,
                    pid    = c.pid or 0,
                    proto  = "tcp" if c.type == socket.SOCK_STREAM else "udp",
                ))
            except Exception:
                pass
        return result[:50]

    def _get_listening_ports(self) -> List[int]:
        ports = []
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.status == psutil.CONN_LISTEN and c.laddr:
                    ports.append(c.laddr.port)
        except (psutil.AccessDenied, PermissionError):
            pass
        return sorted(set(ports))

    def _get_open_file_count(self) -> int:
        try:
            result = subprocess.run(
                ["bash", "-c", "ls /proc/*/fd 2>/dev/null | wc -l"],
                capture_output=True, text=True, timeout=2
            )
            return int(result.stdout.strip() or 0)
        except Exception:
            return 0
