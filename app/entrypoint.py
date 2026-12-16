"""Optional process entrypoint respecting APP_PORT while running Uvicorn."""

from __future__ import annotations

import uvicorn

from app.config import get_app_port


def main() -> None:
    """Start ZimaOS SSL Manager HTTP server (Caddy is supervised via FastAPI lifespan)."""
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=get_app_port(),
        log_level="info",
    )


if __name__ == "__main__":
    main()
