"""Exceptions raised by the simulated authentication module."""

from __future__ import annotations


class AuthenticationError(Exception):
    """Base class for authentication simulation errors."""


class DeviceNotRegisteredError(AuthenticationError, LookupError):
    """The device is not registered for authentication."""


class InvalidChallengeError(AuthenticationError, ValueError):
    """A challenge nonce is malformed or cannot be used."""
