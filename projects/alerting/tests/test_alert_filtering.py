"""Tests for alert filtering vs delivery failure distinction."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from common.alert_filters import AlertFilters
from common.models import Alert
from common.project_alerts import Policy

# Mock DaprClient before importing alerting.main (it runs DaprClient at module level)
_mock_secret = MagicMock()
_mock_secret.secret = {"HASURA_ADMIN_SECRET": "test-secret"}
_mock_dapr = MagicMock()
_mock_dapr.get_secret.return_value = _mock_secret
_mock_dapr.__enter__ = MagicMock(return_value=_mock_dapr)
_mock_dapr.__exit__ = MagicMock(return_value=False)

with patch("dapr.clients.DaprClient", return_value=_mock_dapr):
    import alerting.main as alerting_main


DISCORD = "discord://123456789012345678/" + "A" * 40 + "?footer=no"


@pytest.fixture(autouse=True)
def deliver(monkeypatch):
    """The deployment's alerts go to a Discord webhook; what would be delivered is recorded, not sent."""
    sent = AsyncMock(return_value=True)
    monkeypatch.setattr(alerting_main, "deliver_project_alert", sent)
    monkeypatch.setattr(alerting_main, "read_deployment_destination", AsyncMock(return_value=DISCORD))
    monkeypatch.setattr(alerting_main, "get_deployment_alert_policy", lambda: Policy(("discord",), {}))
    # Projects send to the deployment's destination
    monkeypatch.setattr(alerting_main, "read_alert_destination", AsyncMock(return_value=None))
    return sent


PROJECT = "3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30"


@pytest.fixture(autouse=True)
def filters(monkeypatch):
    """The project's alert filters (the defaults until a test changes them), as read for each of its alerts."""
    saved = AlertFilters()
    read = AsyncMock(side_effect=lambda _project: saved)
    monkeypatch.setattr(alerting_main, "project_filters", read)
    return saved


@pytest.fixture
def low_severity_alert():
    return Alert(title="Low Severity", body="test", severity=3)


@pytest.fixture
def high_severity_alert():
    return Alert(title="High Severity", body="test", severity=5)


@pytest.fixture
def no_severity_alert():
    return Alert(title="No Severity", body="test")


class TestSendAlertWithRetries:
    """Tests for send_alert_with_retries return values."""

    @pytest.mark.asyncio
    async def test_filtered_alert_returns_filtered(self, low_severity_alert, filters):
        """Alert below its project's severity threshold should return 'filtered', not 'failed'."""
        result = await alerting_main.send_alert_with_retries(low_severity_alert, project_id=PROJECT)
        assert result == "filtered"
        alerting_main.project_filters.assert_awaited_once_with(PROJECT)

    @pytest.mark.asyncio
    async def test_excluded_category_returns_filtered(self, filters):
        """Alert with a category its project excludes should return 'filtered'."""
        filters.category_excluded = ["yara_match"]
        alert = Alert(title="Excluded", body="test", category="yara_match", severity=5)
        assert await alerting_main.send_alert_with_retries(alert, project_id=PROJECT) == "filtered"

    @pytest.mark.asyncio
    async def test_filters_already_read_are_used(self, high_severity_alert):
        strict = AlertFilters(minimum_severity=9)
        assert await alerting_main.send_alert_with_retries(high_severity_alert, project_id=PROJECT, filters=strict) == (
            "filtered"
        )
        alerting_main.project_filters.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_unreadable_filters_send_nothing(self, high_severity_alert, deliver, monkeypatch):
        monkeypatch.setattr(alerting_main, "project_filters", AsyncMock(side_effect=OSError("down")))
        assert await alerting_main.send_alert_with_retries(high_severity_alert, project_id=PROJECT) == "failed"
        deliver.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_an_alert_of_no_project_is_not_filtered(self, low_severity_alert):
        """File feedback and ready-made alerts belong to no project's filters."""
        assert await alerting_main.send_alert_with_retries(low_severity_alert) == "sent"
        alerting_main.project_filters.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_successful_send_returns_sent(self, high_severity_alert):
        """Successfully sent alert should return 'sent'."""
        result = await alerting_main.send_alert_with_retries(high_severity_alert)
        assert result == "sent"

    @pytest.mark.asyncio
    async def test_failed_send_returns_failed(self, high_severity_alert, deliver):
        """Alert that fails all retries should return 'failed'."""
        original_retries = alerting_main.MAX_ALERT_RETRIES
        original_delay = alerting_main.RETRY_DELAY_SECONDS
        alerting_main.MAX_ALERT_RETRIES = 1
        alerting_main.RETRY_DELAY_SECONDS = 0
        try:
            deliver.return_value = False
            result = await alerting_main.send_alert_with_retries(high_severity_alert)
            assert result == "failed"
        finally:
            alerting_main.MAX_ALERT_RETRIES = original_retries
            alerting_main.RETRY_DELAY_SECONDS = original_delay

    @pytest.mark.asyncio
    async def test_without_a_destination_nothing_is_sent(self, high_severity_alert, deliver, monkeypatch):
        """With no deployment destination set, the alert goes nowhere and is not retried."""
        monkeypatch.setattr(alerting_main, "read_deployment_destination", AsyncMock(return_value=None))
        assert await alerting_main.send_alert_with_retries(high_severity_alert) == "unrouted"
        deliver.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_unreadable_deployment_destination_fails(self, high_severity_alert, deliver, monkeypatch):
        monkeypatch.setattr(alerting_main, "read_deployment_destination", AsyncMock(side_effect=OSError("down")))
        assert await alerting_main.send_alert_with_retries(high_severity_alert) == "failed"
        deliver.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_destination_of_a_disallowed_provider_fails(self, high_severity_alert, deliver, monkeypatch):
        monkeypatch.setattr(alerting_main, "get_deployment_alert_policy", lambda: Policy(("slack",), {}))
        assert await alerting_main.send_alert_with_retries(high_severity_alert) == "failed"
        deliver.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_feedback_goes_to_the_feedback_destination_else_the_alerts(self, deliver, monkeypatch):
        feedback = "discord://223456789012345678/" + "B" * 40 + "?footer=no"
        destinations = {"feedback": feedback, "alerts": DISCORD}
        read = AsyncMock(side_effect=destinations.get)
        monkeypatch.setattr(alerting_main, "read_deployment_destination", read)
        alert = Alert(title="Nemesis Feedback", body="test", tag="feedback")
        assert await alerting_main.send_alert_with_retries(alert) == "sent"
        assert deliver.await_args.args[:2] == (feedback, "discord.com")
        del destinations["feedback"]
        assert await alerting_main.send_alert_with_retries(alert) == "sent"
        assert deliver.await_args.args[0] == DISCORD
        # Other alerts never go to the feedback destination
        destinations["feedback"] = feedback
        read.reset_mock()
        assert await alerting_main.send_alert_with_retries(Alert(title="Finding", body="test")) == "sent"
        assert [call.args for call in read.await_args_list] == [("alerts",)]

    @pytest.mark.asyncio
    async def test_no_severity_alert_not_filtered(self, no_severity_alert):
        """Alert without severity should not be filtered by severity threshold."""
        result = await alerting_main.send_alert_with_retries(no_severity_alert, project_id=PROJECT)
        assert result == "sent"


class TestShouldFilterAlert:
    """A project's filters, each applied only when the alert has what it looks at."""

    def test_severity_below_threshold(self, low_severity_alert):
        should_filter, reason = alerting_main.should_filter_alert(low_severity_alert, AlertFilters())
        assert should_filter is True
        assert "below minimum threshold" in reason

    def test_severity_meets_threshold(self, high_severity_alert):
        assert alerting_main.should_filter_alert(high_severity_alert, AlertFilters())[0] is False
        assert alerting_main.should_filter_alert(high_severity_alert, AlertFilters(minimum_severity=6))[0] is True

    def test_categories_included_then_excluded(self):
        alert = Alert(title="t", body="b", severity=9, category="credential")
        assert alerting_main.should_filter_alert(alert, AlertFilters(category_included=["pii"]))[0] is True
        assert alerting_main.should_filter_alert(alert, AlertFilters(category_included=["credential"]))[0] is False
        both = AlertFilters(category_included=["credential"], category_excluded=["credential"])
        assert alerting_main.should_filter_alert(alert, both)[0] is True

    def test_file_path_regexes(self):
        alert = Alert(title="test", body="test", severity=5, file_path="/data/foo.tmp")
        should_filter, reason = alerting_main.should_filter_alert(
            alert, AlertFilters(file_path_excluded_regex=[r".*\.tmp$"])
        )
        assert should_filter is True
        assert "excluded regex" in reason
        assert alerting_main.should_filter_alert(alert, AlertFilters(file_path_included_regex=[r"^/etc/"]))[0] is True
        assert alerting_main.should_filter_alert(alert, AlertFilters(file_path_included_regex=[r"^/data/"]))[0] is False
        # No path: the path filters don't apply
        assert (
            alerting_main.should_filter_alert(
                Alert(title="t", body="b", severity=5), AlertFilters(file_path_included_regex=[r"^/etc/"])
            )[0]
            is False
        )
