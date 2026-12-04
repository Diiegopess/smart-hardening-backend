import json
import uuid
from uuid import uuid4

import pytest
from jwt import DecodeError, ExpiredSignatureError, InvalidSignatureError

from app.core.events.base import DomainEvent
from app.core.security import decrypt_secret, verify_password
from app.hardening.models import (
    AuditFinding,
    AuditReport,
    HardeningProfile,
    HardeningRule,
)
from app.devices.models import FortigateDevice
from app.users.models import User
from tests.support.auth_helpers import (
    create_test_token,
    expired_auth_headers,
    tampered_auth_headers,
    valid_auth_headers,
)
from tests.support.factories import ClientFactory, DeviceFactory, HardeningFactory
from tests.support.factories.user_factory import UserFactory
from tests.support.fakes import FakeEventBus, FakeFortinetClient


@pytest.mark.asyncio
async def test_hardening_factory_persists_finding_with_default_relations(db_session):
    finding = await HardeningFactory.create_finding(db_session)

    assert finding.report_id is not None
    assert finding.rule_id is not None
    assert finding.rule_code.startswith("TEST-")


def test_user_factory_builds_user_with_bcrypt_credentials_and_overrides():
    user = UserFactory.build(
        email="qa@example.com",
        full_name="QA User",
        password="test-password",
        is_superuser=True,
    )

    assert isinstance(user, User)
    assert user.email == "qa@example.com"
    assert user.is_superuser is True
    assert user.credentials is not None
    assert verify_password("test-password", user.credentials.password_hash)


def test_client_factory_builds_valid_client_and_applies_overrides():
    client = ClientFactory.build(name="QA Tenant", address="Test Avenue")

    assert client.name == "QA Tenant"
    assert client.tax_id
    assert client.contact_email
    assert client.address == "Test Avenue"


def test_device_factory_builds_device_with_encrypted_api_token():
    device = DeviceFactory.build(
        name="QA Firewall",
        host="192.0.2.10",
        api_token="raw-fortinet-token",
    )

    assert isinstance(device, FortigateDevice)
    assert device.name == "QA Firewall"
    assert device.host == "192.0.2.10"
    assert device.encrypted_api_token != "raw-fortinet-token"
    assert decrypt_secret(device.encrypted_api_token) == "raw-fortinet-token"


def test_hardening_factory_builds_overridable_orm_models():
    rule = HardeningFactory.build_rule(name="QA Rule")
    profile = HardeningFactory.build_profile(name="QA Profile", rules=[rule])
    report = HardeningFactory.build_report(score=75.0)
    finding = HardeningFactory.build_finding(rule=rule, report_id=report.id)

    assert isinstance(rule, HardeningRule)
    assert isinstance(rule.id, uuid.UUID)
    assert isinstance(profile, HardeningProfile)
    assert profile.rules == [rule]
    assert isinstance(report, AuditReport)
    assert report.score == 75.0
    assert isinstance(finding, AuditFinding)
    assert finding.report_id == report.id
    assert finding.rule_id == rule.id
    assert finding.rule_code == rule.code


@pytest.mark.asyncio
async def test_fake_fortinet_client_returns_configured_payload_without_network():
    payload = {"results": [{"name": "wan1"}]}
    client = FakeFortinetClient(
        responses={"api/v2/cmdb/system/interface": payload}
    )

    result = await client.get("api/v2/cmdb/system/interface", {"vdom": "root"})
    raw = await client.get_raw_text("api/v2/cmdb/system/interface")

    assert result == payload
    assert json.loads(raw) == payload
    assert client.requests[0]["params"] == {"vdom": "root"}
    assert len(client.requests) == 2


@pytest.mark.asyncio
async def test_fake_event_bus_stores_domain_events_in_memory():
    event = DomainEvent(event_type="qa.created", payload={"id": "123"})
    bus = FakeEventBus()

    event_id = await bus.publish("qa-events", event)

    assert event_id == "memory-1"
    assert bus.events == [event]
    assert bus.messages == [("qa-events", event)]


def test_auth_helpers_create_valid_expired_and_tampered_bearer_headers():
    user_id = str(uuid4())
    valid_headers = valid_auth_headers(user_id, extra_claims={"role": "ADMIN"})
    expired_headers = expired_auth_headers(user_id)
    tampered_headers = tampered_auth_headers(create_test_token(user_id))

    assert valid_headers["Authorization"].startswith("Bearer ")
    assert expired_headers["Authorization"].startswith("Bearer ")
    assert tampered_headers["Authorization"].startswith("Bearer ")

    from app.core.security import decode_token

    assert decode_token(valid_headers["Authorization"][7:])["role"] == "ADMIN"
    with pytest.raises(ExpiredSignatureError):
        decode_token(expired_headers["Authorization"][7:])
    with pytest.raises((InvalidSignatureError, DecodeError)):
        decode_token(tampered_headers["Authorization"][7:])
