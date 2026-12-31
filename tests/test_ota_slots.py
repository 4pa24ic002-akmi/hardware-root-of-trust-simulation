"""Phase 5 tests: A/B slots, installation decisions, health checks and rollback."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.modules.ota import (
    HISTORY_ACTIVATED,
    HISTORY_DOWNGRADE_REJECTED,
    HISTORY_INSTALLED,
    HISTORY_REJECTED,
    HISTORY_ROLLED_BACK,
    HEALTH_FAILED,
    HEALTH_OK,
    OTAUpdater,
    REASON_DOWNGRADE_REJECTED,
    REASON_HEALTH_CHECK_FAILED,
    REASON_INCOMPATIBLE_TARGET,
    REASON_PACKAGE_MISSING,
    REASON_UNSIGNED_PACKAGE,
    REASON_UPDATE_APPLIED,
    SLOT_A,
    SLOT_B,
    SLOT_FAILED,
    SLOT_HEALTHY,
    SlotStateError,
    display_update_history,
    format_history,
    get_update_history,
    run_health_check,
)
from tests.helpers import make_signed_package, prepare_update_identity


@pytest.fixture(autouse=True)
def _identity(assets: SimpleNamespace) -> None:
    prepare_update_identity(assets)


def _updater(assets: SimpleNamespace) -> OTAUpdater:
    return OTAUpdater(state_path=assets.ota_state, update_public_key=assets.ota_public)


def test_initial_slot_state(assets: SimpleNamespace) -> None:
    """A fresh device boots from slot A holding the baseline version."""
    updater = _updater(assets)
    state = updater.state

    assert state.active_slot == SLOT_A
    assert state.slots[SLOT_A].version == "1.0.0"
    assert state.slots[SLOT_A].status == SLOT_HEALTHY
    assert state.slots[SLOT_B].version is None
    assert state.history == ()


def test_successful_update_activates_new_slot(assets: SimpleNamespace) -> None:
    """A verified healthy update is staged in B and B becomes active."""
    updater = _updater(assets)
    package = make_signed_package(assets, "1.1.0")

    result = updater.install_update(package)

    assert result.success is True
    assert result.reason == REASON_UPDATE_APPLIED
    assert result.rolled_back is False
    assert result.previous_active_slot == SLOT_A
    assert result.installed_slot == SLOT_B
    assert result.installed_version == "1.1.0"
    assert updater.state.active_slot == SLOT_B
    assert updater.state.slots[SLOT_B].version == "1.1.0"
    assert updater.state.slots[SLOT_B].status == SLOT_HEALTHY
    assert updater.state.slots[SLOT_A].version == "1.0.0"
    actions = [entry.action for entry in updater.history]
    assert HISTORY_INSTALLED in actions
    assert HISTORY_ACTIVATED in actions


def test_failed_health_check_restores_previous_slot(assets: SimpleNamespace) -> None:
    """A failed health check keeps the original working slot active."""
    updater = _updater(assets)
    package = make_signed_package(assets, "1.1.0")

    result = updater.install_update(package, health_check_ok=False)

    assert result.success is False
    assert result.reason == REASON_HEALTH_CHECK_FAILED
    assert result.rolled_back is True
    assert result.active_slot == SLOT_A
    assert updater.state.active_slot == SLOT_A
    assert updater.state.slots[SLOT_A].version == "1.0.0"
    assert updater.state.slots[SLOT_B].status == SLOT_FAILED
    assert any(entry.action == HISTORY_ROLLED_BACK for entry in updater.history)


def test_failed_second_update_keeps_latest_working_slot(
    assets: SimpleNamespace,
) -> None:
    """After a good update, a later failed update returns to that good slot."""
    updater = _updater(assets)
    updater.install_update(make_signed_package(assets, "1.1.0"))
    assert updater.state.active_slot == SLOT_B

    failed = updater.install_update(
        make_signed_package(assets, "1.2.0"), health_check_ok=False
    )

    assert failed.success is False
    assert updater.state.active_slot == SLOT_B
    assert updater.state.slots[SLOT_B].version == "1.1.0"
    assert updater.state.slots[SLOT_A].status == SLOT_FAILED


def test_older_update_rejected(assets: SimpleNamespace) -> None:
    """A signed but older version is rejected by the version policy."""
    updater = _updater(assets)
    updater.install_update(make_signed_package(assets, "1.1.0"))
    older = make_signed_package(assets, "1.0.5")

    result = updater.install_update(older)

    assert result.success is False
    assert result.reason == REASON_DOWNGRADE_REJECTED
    assert updater.state.active_slot == SLOT_B
    assert updater.state.slots[SLOT_B].version == "1.1.0"
    assert any(e.action == HISTORY_DOWNGRADE_REJECTED for e in updater.history)


def test_missing_package_install_handled_safely(assets: SimpleNamespace) -> None:
    """A missing package causes a recorded rejection without slot changes."""
    updater = _updater(assets)

    result = updater.install_update(assets.updates_dir / "missing.json")

    assert result.success is False
    assert result.reason == REASON_PACKAGE_MISSING
    assert updater.state.active_slot == SLOT_A
    assert updater.state.slots[SLOT_B].version is None
    assert any(e.action == HISTORY_REJECTED for e in updater.history)


def test_unsigned_and_incompatible_updates_rejected(
    assets: SimpleNamespace,
) -> None:
    """Unsigned and wrong-target packages never reach a firmware slot."""
    updater = _updater(assets)

    unsigned = updater.install_update(
        make_signed_package(assets, "1.1.0", signed=False)
    )
    wrong_target = updater.install_update(
        make_signed_package(assets, "1.1.0", target="OTHER-PLATFORM")
    )

    assert unsigned.reason == REASON_UNSIGNED_PACKAGE
    assert wrong_target.reason == REASON_INCOMPATIBLE_TARGET
    assert updater.state.active_slot == SLOT_A
    assert updater.state.slots[SLOT_B].version is None


def test_state_persists_across_service_restarts(assets: SimpleNamespace) -> None:
    """A new updater with the same state file sees the installed version."""
    first = _updater(assets)
    first.install_update(make_signed_package(assets, "1.1.0"))

    restarted = _updater(assets)
    assert restarted.state.active_slot == SLOT_B
    assert restarted.state.slots[SLOT_B].version == "1.1.0"
    assert len(restarted.history) == len(first.history)


def test_activate_and_rollback_operations(assets: SimpleNamespace) -> None:
    """Explicit activation and rollback are available and recorded."""
    updater = _updater(assets)
    with pytest.raises(SlotStateError):
        updater.activate_slot(SLOT_B)

    updater.install_update(make_signed_package(assets, "1.1.0"))
    assert updater.activate_slot(SLOT_A) == SLOT_A
    assert updater.state.active_slot == SLOT_A

    assert updater.rollback(failed_slot=SLOT_A) == SLOT_B
    assert updater.state.active_slot == SLOT_B
    assert any(e.action == HISTORY_ROLLED_BACK for e in updater.history)


def test_health_check_scenarios() -> None:
    """Health checks can pass or fail by explicit simulation control."""
    passed = run_health_check(healthy=True)
    failed = run_health_check(healthy=False)

    assert passed.healthy is True and passed.status == HEALTH_OK
    assert failed.healthy is False and failed.status == HEALTH_FAILED


def test_update_history_display(assets: SimpleNamespace, capsys: pytest.CaptureFixture) -> None:
    """History is retrievable and printable as a clear table."""
    updater = _updater(assets)
    updater.install_update(make_signed_package(assets, "1.1.0"))

    persisted = get_update_history(assets.ota_state)
    assert persisted == updater.history
    text = display_update_history(updater.history)
    assert HISTORY_INSTALLED in text
    assert HISTORY_ACTIVATED in text
    assert "OTA-TEST-1_1_0" in text
    assert text in capsys.readouterr().out
    assert "no update events recorded" in format_history(())


def test_corrupted_state_fails_safely(assets: SimpleNamespace) -> None:
    """A malformed persisted state is rejected rather than trusted."""
    _updater(assets)
    assets.ota_state.write_text("{broken", encoding="utf-8")

    with pytest.raises(SlotStateError):
        _updater(assets)
