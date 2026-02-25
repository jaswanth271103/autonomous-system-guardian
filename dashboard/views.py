"""
dashboard/views.py
===================
Django views:
  /              → main HTML dashboard
  /api/state     → JSON snapshot (polled every 2s by frontend)
  /api/logs      → recent action log lines
"""

import json
from django.http import JsonResponse, HttpResponse
from django.views.decorators.http import require_GET
from django.template.loader import render_to_string

from .state import shared_state
from response.response_engine import ResponseEngine


@require_GET
def index(request):
    """Render the single-page dashboard."""
    html = render_to_string("dashboard/index.html", {})
    return HttpResponse(html)


@require_GET
def api_state(request):
    """Return current system state as JSON."""
    state = shared_state.get_state()
    return JsonResponse(state)


@require_GET
def api_logs(request):
    """Return recent action log entries."""
    actions = ResponseEngine.get_recent_actions(50)
    blocked = ResponseEngine.get_blocked_ips()
    killed  = ResponseEngine.get_killed_pids()
    return JsonResponse({
        "actions": actions,
        "blocked_ips": blocked,
        "killed_pids": killed,
    })
