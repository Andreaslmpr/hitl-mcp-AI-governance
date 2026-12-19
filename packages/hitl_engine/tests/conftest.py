"""Shared fixtures for the component tests."""

from __future__ import annotations

import pytest
from support import EventFactory, HandleFactory, make_event, make_handle


@pytest.fixture
def event() -> EventFactory:
    return make_event


@pytest.fixture
def handle() -> HandleFactory:
    return make_handle
