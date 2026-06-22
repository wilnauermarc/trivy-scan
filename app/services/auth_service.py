"""Authentication service for API key management and validation."""

import logging
import secrets
from pathlib import Path

import bcrypt

logger = logging.getLogger(__name__)


class APIKeyManager:
    """Manages API keys and their validation."""

    def __init__(self, storage_path: Path):
        """Initialize API key manager.

        Args:
            storage_path: Path to store API keys configuration.
        """
        self.storage_path = storage_path
        self.keys_file = storage_path / "api_keys.txt"
        self._load_keys()

    def _load_keys(self) -> None:
        """Load API keys from storage file."""
        self.keys: dict[str, dict] = {}
        if self.keys_file.exists():
            try:
                with open(self.keys_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split(":")
                        if len(parts) >= 2:
                            key_id, hashed_key = parts[0], parts[1]
                            self.keys[key_id] = {"hashed": hashed_key}
                logger.info(f"Loaded {len(self.keys)} API keys")
            except Exception as e:
                logger.error(f"Error loading API keys: {e}")

    def generate_key(self, name: str = "default") -> str:
        """Generate a new API key.

        Args:
            name: Name/identifier for the key.

        Returns:
            The generated API key (plain text - only shown once).
        """
        # Generate key: sk_<32 random chars>
        key = f"sk_{secrets.token_urlsafe(24)}"
        hashed = bcrypt.hashpw(key.encode(), bcrypt.gensalt()).decode()

        # Store in memory
        self.keys[name] = {"hashed": hashed}

        # Persist to file
        self._save_keys()

        logger.info(f"Generated new API key: {name}")
        return key

    def _save_keys(self) -> None:
        """Persist API keys to storage file."""
        try:
            self.storage_path.mkdir(parents=True, exist_ok=True)
            with open(self.keys_file, "w") as f:
                f.write("# API Keys - Do not edit manually\n")
                for key_id, data in self.keys.items():
                    f.write(f"{key_id}:{data['hashed']}\n")
        except Exception as e:
            logger.error(f"Error saving API keys: {e}")

    def validate_key(self, provided_key: str) -> tuple[bool, str]:
        """Validate an API key.

        Args:
            provided_key: The API key to validate.

        Returns:
            Tuple of (is_valid, key_id).
        """
        # Reload keys from file to catch any new keys added since startup
        self._load_keys()

        for key_id, data in self.keys.items():
            try:
                if bcrypt.checkpw(
                    provided_key.encode(), data["hashed"].encode()
                ):
                    return True, key_id
            except Exception as e:
                logger.error(f"Error validating key {key_id}: {e}")
                continue

        return False, ""

    def revoke_key(self, key_id: str) -> bool:
        """Revoke an API key.

        Args:
            key_id: The key identifier to revoke.

        Returns:
            True if key was revoked, False if not found.
        """
        if key_id in self.keys:
            del self.keys[key_id]
            self._save_keys()
            logger.info(f"Revoked API key: {key_id}")
            return True
        return False

    def list_keys(self) -> list[str]:
        """List all active key IDs.

        Returns:
            List of key identifiers.
        """
        return list(self.keys.keys())
