"""dashboard/urls.py"""

from django.urls import path
from . import views

urlpatterns = [
    path("",          views.index,       name="index"),
    path("api/state", views.api_state,   name="api_state"),
    path("api/logs",  views.api_logs,    name="api_logs"),
]
