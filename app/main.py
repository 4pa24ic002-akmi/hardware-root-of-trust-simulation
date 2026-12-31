"""FastAPI application for the integrated security dashboard.

Run locally::

    python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

Then open http://127.0.0.1:8000/
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .api.routes import create_router
from .api.services import DashboardConfig, DashboardService

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(config: DashboardConfig | None = None) -> FastAPI:
    """Create an app with an isolated dashboard service (useful in tests)."""
    service = DashboardService(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        service.initialize()
        yield
        service.close()

    application = FastAPI(
        title="Hardware Root of Trust Simulation",
        description=(
            "Educational software simulation of a device security lifecycle. "
            "Not a physical PUF, TPM, secure boot or real OTA deployment."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )
    application.state.dashboard = service
    application.include_router(create_router(service))
    application.mount(
        "/static", StaticFiles(directory=STATIC_DIR), name="static"
    )

    @application.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @application.get("/health", tags=["health"])
    def health() -> dict:
        """Simple liveness endpoint for local monitoring."""
        return {"status": "ok", "simulation": True}

    return application


app = create_app()
