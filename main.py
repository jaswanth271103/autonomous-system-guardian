"""
Autonomous System Guardian (ASG) - Main Entry Point
====================================================
Serves the dashboard using Python's BUILT-IN http.server — zero extra
web-framework deps required (Django optional via USE_DJANGO=1 env var).

Architecture:
  Main thread  → HTTP server (serves dashboard HTML + JSON APIs)
  Daemon thread → monitoring / ML / response loop → writes shared_state
"""

import os
import sys
import json
import time
import threading
import logging
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

# ── Project root on Python path ───────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

# ── Logging setup ─────────────────────────────────────────────────────────────
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.FileHandler(LOG_DIR / "asg.log"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("ASG.main")

# ── Internal imports ──────────────────────────────────────────────────────────
from monitor.system_monitor import SystemMonitor
from ml_engine.anomaly_detector import AnomalyDetector
from response.response_engine import ResponseEngine
from dashboard.state import shared_state   # module-level singleton

# ── Constants ─────────────────────────────────────────────────────────────────
BASELINE_DURATION = 60     # seconds of normal behaviour to learn
POLL_INTERVAL     = 2      # seconds between snapshots
DASHBOARD_HTML    = BASE_DIR / "dashboard" / "templates" / "dashboard" / "index.html"


# ══════════════════════════════════════════════════════════════════════════════
#  HTTP REQUEST HANDLER — serves HTML + JSON with zero dependencies
# ══════════════════════════════════════════════════════════════════════════════

class ASGHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        path = self.path.split("?")[0]   # strip query string

        if path in ("/", "/index.html"):
            self._serve_html()
        elif path == "/api/state":
            self._serve_json(shared_state.get_state())
        elif path == "/api/logs":
            self._serve_json({
                "actions"    : ResponseEngine.get_recent_actions(50),
                "blocked_ips": ResponseEngine.get_blocked_ips(),
                "killed_pids": ResponseEngine.get_killed_pids(),
            })
        else:
            self.send_error(404, "Not found")

    def _serve_html(self):
        try:
            html = DASHBOARD_HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type",  "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        except FileNotFoundError:
            self.send_error(500, "Dashboard template not found")

    def _serve_json(self, data: dict):
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type",   "application/json")
        self.send_header("Content-Length",  str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # Suppress noisy /api/state polling logs
        if "/api/" not in (args[0] if args else ""):
            logger.debug(f"HTTP {args[0] if args else ''}")


# ══════════════════════════════════════════════════════════════════════════════
#  MONITORING LOOP — runs in background daemon thread
# ══════════════════════════════════════════════════════════════════════════════

def run_monitoring_loop(monitor, detector, responder):
    """
    Infinite loop:
      collect → extract features → (train OR predict) → respond → update state
    Writes directly into the shared_state singleton (thread-safe via RLock).
    """
    logger.info("⚙  Monitoring loop started.")

    # Prime psutil's CPU % counter (first call always returns 0.0)
    monitor.collect()
    time.sleep(1)

    baseline_start   = time.time()
    training_samples = []
    training_phase   = True

    while True:
        try:
            snapshot = monitor.collect()
            features = detector.extract_features(snapshot)

            if training_phase:
                training_samples.append(features)
                elapsed = time.time() - baseline_start
                remaining = max(0, BASELINE_DURATION - int(elapsed))
                logger.info(
                    f"📚 Learning baseline … {int(elapsed)}s/{BASELINE_DURATION}s "
                    f"({len(training_samples)} samples, {remaining}s remaining)"
                )
                if elapsed >= BASELINE_DURATION:
                    detector.train(training_samples)
                    training_phase = False
                    logger.info("✅ Baseline complete — DETECTION MODE ACTIVE")

                risk_score, anomaly, details = 0.0, False, []

            else:
                anomaly, risk_score, details = detector.predict(features, snapshot)
                if anomaly:
                    logger.warning(f"🚨 ANOMALY — risk={risk_score:.1f}")
                    responder.respond(snapshot, details, risk_score)

            # ← Critical: push live data into the singleton the HTTP server reads
            shared_state.update(
                snapshot   = snapshot,
                risk_score = risk_score,
                anomaly    = anomaly,
                details    = details,
                training   = training_phase,
            )

        except Exception as exc:
            logger.error(f"Monitor loop error: {exc}", exc_info=True)

        time.sleep(POLL_INTERVAL)


# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def main():
    logger.info("=" * 60)
    logger.info("   Autonomous System Guardian (ASG) — v2.0")
    logger.info("=" * 60)

    monitor   = SystemMonitor()
    detector  = AnomalyDetector()
    responder = ResponseEngine()

    # Start monitoring in background daemon thread
    mon_thread = threading.Thread(
        target = run_monitoring_loop,
        args   = (monitor, detector, responder),
        daemon = True,
        name   = "ASG-Monitor",
    )
    mon_thread.start()

    # HTTP server runs on main thread (blocking)
    host, port = "0.0.0.0", 8000
    httpd = HTTPServer((host, port), ASGHandler)

    logger.info(f"🌐 Dashboard live → http://127.0.0.1:{port}")
    logger.info("   Press Ctrl+C to stop.\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutdown requested — goodbye.")
        httpd.server_close()


if __name__ == "__main__":
    main()
