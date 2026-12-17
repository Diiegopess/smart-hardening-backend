"""Fake adapters and collaborators used by tests."""

from tests.support.fakes.fake_event_bus import FakeEventBus
from tests.support.fakes.fake_fortinet_client import FakeFortinetClient

__all__ = ["FakeEventBus", "FakeFortinetClient"]
