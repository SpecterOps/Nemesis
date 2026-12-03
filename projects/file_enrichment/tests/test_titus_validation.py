"""Tests for the Titus validation result model.

Severity and the finding summary are built by titus_scanner now (internal/findings, with its Go tests).
"""

from common.models import ValidationResult


class TestValidationResult:
    """Test the ValidationResult model."""

    def test_default_values(self):
        vr = ValidationResult()
        assert vr.status == "undetermined"
        assert vr.confidence == 0.0
        assert vr.message is None
        assert vr.validated_at is None
        assert vr.details is None
        assert vr.is_valid is False

    def test_valid_status(self):
        vr = ValidationResult(status="valid", confidence=0.95)
        assert vr.is_valid is True

    def test_invalid_status(self):
        vr = ValidationResult(status="invalid", confidence=1.0, message="Token expired")
        assert vr.is_valid is False
        assert vr.message == "Token expired"

    def test_undetermined_status(self):
        vr = ValidationResult(status="undetermined")
        assert vr.is_valid is False

    def test_full_model(self):
        vr = ValidationResult(
            status="valid",
            confidence=0.99,
            message="Key is active",
            validated_at="2025-06-15T10:30:00Z",
            details={"account_id": "123456789", "username": "testuser"},
        )
        assert vr.is_valid is True
        assert vr.confidence == 0.99
        assert vr.validated_at == "2025-06-15T10:30:00Z"
        assert vr.details["account_id"] == "123456789"

    def test_serialization_roundtrip(self):
        vr = ValidationResult(status="valid", confidence=0.9, message="Active")
        data = vr.model_dump()
        vr2 = ValidationResult(**data)
        assert vr2.status == "valid"
        assert vr2.confidence == 0.9
        assert vr2.is_valid is True
