"""
dashboard/wsgi.py
WSGI config for ASG — used by main.py's make_server().
"""
import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "dashboard.settings")

from django.core.wsgi import get_wsgi_application
application = get_wsgi_application()
