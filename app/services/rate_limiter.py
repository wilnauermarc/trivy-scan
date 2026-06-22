"""Rate limiting utilities for API key based access control."""

import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class RateLimitConfig:
    """Rate limiting configuration."""

    requests_per_minute: int = 100
    requests_per_hour: int = 5000


@dataclass
class RateLimitBucket:
    """Token bucket for rate limiting."""

    key_id: str
    config: RateLimitConfig
    minute_requests: list[float] = field(default_factory=list)
    hour_requests: list[float] = field(default_factory=list)

    def is_allowed(self) -> tuple[bool, dict]:
        """Check if request is allowed under rate limit.

        Returns:
            Tuple of (is_allowed, stats_dict).
        """
        now = time.time()
        minute_ago = now - 60
        hour_ago = now - 3600

        # Clean old requests
        self.minute_requests = [
            t for t in self.minute_requests if t > minute_ago
        ]
        self.hour_requests = [t for t in self.hour_requests if t > hour_ago]

        # Check limits
        minute_ok = len(self.minute_requests) < self.config.requests_per_minute
        hour_ok = len(self.hour_requests) < self.config.requests_per_hour

        if minute_ok and hour_ok:
            self.minute_requests.append(now)
            self.hour_requests.append(now)
            return True, {
                "remaining_minute": self.config.requests_per_minute
                - len(self.minute_requests),
                "remaining_hour": self.config.requests_per_hour
                - len(self.hour_requests),
                "reset_minute": int(min(self.minute_requests)) + 60
                if self.minute_requests
                else int(now) + 60,
                "reset_hour": int(min(self.hour_requests)) + 3600
                if self.hour_requests
                else int(now) + 3600,
            }

        return False, {
            "limit_exceeded": "minute" if not minute_ok else "hour",
            "requests_minute": len(self.minute_requests),
            "limit_minute": self.config.requests_per_minute,
            "requests_hour": len(self.hour_requests),
            "limit_hour": self.config.requests_per_hour,
        }


class RateLimiter:
    """Rate limiter for API keys."""

    def __init__(self, default_config: RateLimitConfig | None = None):
        """Initialize rate limiter.

        Args:
            default_config: Default rate limit configuration.
        """
        self.default_config = default_config or RateLimitConfig()
        self.buckets: dict[str, RateLimitBucket] = defaultdict(
            lambda: RateLimitBucket(
                key_id="", config=self.default_config
            )
        )

    def check_limit(self, key_id: str) -> tuple[bool, dict]:
        """Check if key_id is within rate limits.

        Args:
            key_id: The API key identifier.

        Returns:
            Tuple of (is_allowed, stats_dict).
        """
        if key_id not in self.buckets:
            bucket = RateLimitBucket(
                key_id=key_id, config=self.default_config
            )
            self.buckets[key_id] = bucket
        else:
            bucket = self.buckets[key_id]

        is_allowed, stats = bucket.is_allowed()
        logger.debug(
            f"Rate limit check for {key_id}: allowed={is_allowed}, "
            f"minute={len(bucket.minute_requests)}/{self.default_config.requests_per_minute}"
        )
        return is_allowed, stats

    def get_stats(self, key_id: str) -> dict:
        """Get current rate limit stats for a key.

        Args:
            key_id: The API key identifier.

        Returns:
            Dictionary with current stats.
        """
        bucket = self.buckets.get(key_id)
        if not bucket:
            return {
                "requests_minute": 0,
                "requests_hour": 0,
                "limit_minute": self.default_config.requests_per_minute,
                "limit_hour": self.default_config.requests_per_hour,
            }

        return {
            "requests_minute": len(bucket.minute_requests),
            "requests_hour": len(bucket.hour_requests),
            "limit_minute": self.default_config.requests_per_minute,
            "limit_hour": self.default_config.requests_per_hour,
        }

    def reset_key(self, key_id: str) -> None:
        """Reset rate limit counter for a key.

        Args:
            key_id: The API key identifier.
        """
        if key_id in self.buckets:
            self.buckets[key_id].minute_requests = []
            self.buckets[key_id].hour_requests = []
            logger.info(f"Reset rate limits for {key_id}")
