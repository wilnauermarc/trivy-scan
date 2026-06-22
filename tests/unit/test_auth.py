"""Tests for authentication and rate limiting."""

import tempfile
from pathlib import Path

import pytest

from app.services.auth_service import APIKeyManager
from app.services.rate_limiter import RateLimiter, RateLimitConfig


class TestAPIKeyManager:
    """Test API key manager functionality."""

    def test_generate_key(self, tmp_path: Path) -> None:
        """Test generating a new API key."""
        manager = APIKeyManager(tmp_path)
        key = manager.generate_key("test_key")

        assert key.startswith("sk_")
        assert len(key) > 10
        assert "test_key" in manager.list_keys()

    def test_validate_valid_key(self, tmp_path: Path) -> None:
        """Test validating a valid API key."""
        manager = APIKeyManager(tmp_path)
        key = manager.generate_key("test_key")

        is_valid, key_id = manager.validate_key(key)
        assert is_valid
        assert key_id == "test_key"

    def test_validate_invalid_key(self, tmp_path: Path) -> None:
        """Test validating an invalid API key."""
        manager = APIKeyManager(tmp_path)
        manager.generate_key("test_key")

        is_valid, key_id = manager.validate_key("invalid_key")
        assert not is_valid
        assert key_id == ""

    def test_revoke_key(self, tmp_path: Path) -> None:
        """Test revoking an API key."""
        manager = APIKeyManager(tmp_path)
        manager.generate_key("test_key")
        assert "test_key" in manager.list_keys()

        success = manager.revoke_key("test_key")
        assert success
        assert "test_key" not in manager.list_keys()

    def test_revoke_nonexistent_key(self, tmp_path: Path) -> None:
        """Test revoking a non-existent key."""
        manager = APIKeyManager(tmp_path)
        success = manager.revoke_key("nonexistent")
        assert not success

    def test_persistence(self, tmp_path: Path) -> None:
        """Test API keys persist across restarts."""
        manager1 = APIKeyManager(tmp_path)
        key1 = manager1.generate_key("persistent_key")

        # Create new manager with same storage path
        manager2 = APIKeyManager(tmp_path)
        is_valid, key_id = manager2.validate_key(key1)

        assert is_valid
        assert key_id == "persistent_key"

    def test_list_keys(self, tmp_path: Path) -> None:
        """Test listing all keys."""
        manager = APIKeyManager(tmp_path)
        manager.generate_key("key1")
        manager.generate_key("key2")
        manager.generate_key("key3")

        keys = manager.list_keys()
        assert len(keys) == 3
        assert "key1" in keys
        assert "key2" in keys
        assert "key3" in keys


class TestRateLimiter:
    """Test rate limiting functionality."""

    def test_check_limit_allowed(self) -> None:
        """Test that requests within limit are allowed."""
        limiter = RateLimiter(
            RateLimitConfig(requests_per_minute=10, requests_per_hour=100)
        )

        for _ in range(10):
            is_allowed, stats = limiter.check_limit("test_key")
            assert is_allowed

    def test_check_limit_exceeded_per_minute(self) -> None:
        """Test that minute limit is enforced."""
        limiter = RateLimiter(
            RateLimitConfig(requests_per_minute=3, requests_per_hour=100)
        )

        # Use up the limit
        for i in range(3):
            is_allowed, _ = limiter.check_limit("test_key")
            assert is_allowed

        # Next request should be denied
        is_allowed, stats = limiter.check_limit("test_key")
        assert not is_allowed
        assert stats["limit_exceeded"] == "minute"

    def test_check_limit_exceeded_per_hour(self) -> None:
        """Test that hour limit is enforced."""
        limiter = RateLimiter(
            RateLimitConfig(requests_per_minute=1000, requests_per_hour=5)
        )

        # Use up the limit
        for i in range(5):
            is_allowed, _ = limiter.check_limit("test_key")
            assert is_allowed

        # Next request should be denied
        is_allowed, stats = limiter.check_limit("test_key")
        assert not is_allowed
        assert stats["limit_exceeded"] == "hour"

    def test_different_keys_independent(self) -> None:
        """Test that different keys have independent rate limits."""
        limiter = RateLimiter(
            RateLimitConfig(requests_per_minute=2, requests_per_hour=100)
        )

        # Use up limit for key1
        for _ in range(2):
            limiter.check_limit("key1")

        # key2 should still have requests available
        is_allowed, _ = limiter.check_limit("key2")
        assert is_allowed

    def test_get_stats(self) -> None:
        """Test getting rate limit stats."""
        limiter = RateLimiter(
            RateLimitConfig(requests_per_minute=10, requests_per_hour=100)
        )

        limiter.check_limit("test_key")
        limiter.check_limit("test_key")

        stats = limiter.get_stats("test_key")
        assert stats["requests_minute"] == 2
        assert stats["limit_minute"] == 10

    def test_reset_key(self) -> None:
        """Test resetting rate limit for a key."""
        limiter = RateLimiter(
            RateLimitConfig(requests_per_minute=3, requests_per_hour=100)
        )

        # Use up limit
        for _ in range(3):
            limiter.check_limit("test_key")

        # Should be limited
        is_allowed, _ = limiter.check_limit("test_key")
        assert not is_allowed

        # Reset
        limiter.reset_key("test_key")

        # Should be allowed again
        is_allowed, _ = limiter.check_limit("test_key")
        assert is_allowed

    def test_get_stats_nonexistent_key(self) -> None:
        """Test getting stats for a non-existent key."""
        limiter = RateLimiter()
        stats = limiter.get_stats("nonexistent_key")

        assert stats["requests_minute"] == 0
        assert stats["limit_minute"] == 100  # default
