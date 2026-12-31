"""REST endpoints for the simulated security dashboard."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from .schemas import AuthRequest, InstallRequest, PackageRequest, RegisterRequest
from .services import DashboardService


def create_router(service: DashboardService) -> APIRouter:
    """Build a router bound to one dashboard service instance."""
    router = APIRouter(prefix="/api", tags=["security-dashboard"])

    def _require_package(package_id: str):
        try:
            return service.package_info(package_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/status")
    def get_status() -> dict:
        """Overview counters and most recent security events."""
        return service.overview()

    @router.post("/devices/register", status_code=201)
    def register_device(request: RegisterRequest | None = None) -> dict:
        """Register a simulated device (or create one when no ID is given)."""
        return service.register_device(request.device_id if request else None)

    @router.get("/devices/identity")
    def get_identity() -> dict:
        """Public simulated device identity status."""
        return service.identity()

    @router.get("/boot/status")
    def boot_status() -> dict:
        """Return the last known status of each boot verification stage."""
        return service.stage_status()

    @router.get("/boot/bootloader")
    def verify_bootloader() -> dict:
        """Verify the bootloader signature using trusted configuration."""
        return service.verify_bootloader()

    @router.get("/boot/kernel")
    def verify_kernel() -> dict:
        """Verify the kernel signature using trusted configuration."""
        return service.verify_kernel()

    @router.get("/boot/filesystem")
    def verify_filesystem() -> dict:
        """Verify root filesystem integrity against the trusted manifest."""
        return service.verify_filesystem()

    @router.post("/boot/run")
    def run_boot() -> dict:
        """Run the full fail-closed boot workflow."""
        return service.run_boot()

    @router.get("/ota/packages")
    def list_packages() -> list[dict]:
        """List server-generated update packages and their signature status."""
        return service.packages()

    @router.post("/ota/packages", status_code=201)
    def create_package() -> dict:
        """Create and sign a new simulated update package."""
        return service.create_package()

    @router.post("/ota/verify")
    def verify_package(request: PackageRequest) -> dict:
        """Verify an update package without installing it."""
        _require_package(request.package_id)
        return service.verify_package(request.package_id)

    @router.post("/ota/install")
    def install_package(request: InstallRequest) -> dict:
        """Verify and install an update through the trusted updater."""
        _require_package(request.package_id)
        return service.install_package(request.package_id, request.health_check_ok)

    @router.get("/ota/status")
    def ota_status() -> dict:
        """Return A/B slot state, installed version and rollback status."""
        return service.ota_status()

    @router.post("/auth/request")
    def authenticate(request: AuthRequest | None = None) -> dict:
        """Run a fresh challenge-response authentication attempt."""
        return service.authenticate(request.device_id if request else None)

    @router.get("/auth/history")
    def authentication_history() -> list[dict]:
        """Return recorded authentication events."""
        return service.auth_history()

    @router.get("/events")
    def security_events(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
        """Return central security events with timestamps and device IDs."""
        return service.events(limit)

    # Controlled security tests: fixed operations, no client-supplied paths.
    @router.post("/test/bootloader-tamper")
    def test_bootloader_tamper() -> dict:
        return service.simulate_bootloader_tamper()

    @router.post("/test/kernel-tamper")
    def test_kernel_tamper() -> dict:
        return service.simulate_kernel_tamper()

    @router.post("/test/filesystem-tamper")
    def test_filesystem_tamper() -> dict:
        return service.simulate_filesystem_tamper()

    @router.post("/test/unsigned-update")
    def test_unsigned_update() -> dict:
        return service.test_unsigned_update()

    @router.post("/test/incompatible-update")
    def test_incompatible_update() -> dict:
        return service.test_incompatible_update()

    @router.post("/test/invalid-update")
    def test_invalid_update() -> dict:
        return service.test_invalid_update()

    @router.post("/test/health-failure")
    def test_health_failure() -> dict:
        return service.simulate_health_failure()

    @router.post("/test/unregistered-auth")
    def test_unregistered_auth() -> dict:
        return service.attempt_unregistered_auth()

    @router.post("/activity/clear")
    def clear_activity_history() -> dict:
        return service.clear_activity_history()

    @router.post("/test/reset")
    def reset_simulation() -> dict:
        return service.reset_simulation()

    return router
