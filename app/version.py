"""Application version metadata."""

from __future__ import annotations

import os

APP_VERSION: str = os.environ.get("APP_VERSION") or "1.0.0"
GIT_SHA: str = os.environ.get("GIT_SHA") or "dev"
