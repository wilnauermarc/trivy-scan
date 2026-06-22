#!/usr/bin/env python3
"""CLI tool for managing API keys."""

import sys
from pathlib import Path

from app.config import get_settings
from app.services.auth_service import APIKeyManager


def print_help() -> None:
    """Print help message."""
    print(
        """
API Key Management Tool

Usage:
    python manage_keys.py <command> [args]

Commands:
    generate <name>     Generate a new API key
    list               List all API keys
    revoke <name>      Revoke an API key
    help               Show this help message

Examples:
    python manage_keys.py generate my_client
    python manage_keys.py list
    python manage_keys.py revoke my_client
"""
    )


def main() -> None:
    """Main entry point."""
    settings = get_settings()
    manager = APIKeyManager(settings.storage_path)

    if len(sys.argv) < 2:
        print_help()
        sys.exit(1)

    command = sys.argv[1]

    if command == "help":
        print_help()
    elif command == "generate":
        if len(sys.argv) < 3:
            print("Error: name argument required")
            sys.exit(1)
        name = sys.argv[2]
        key = manager.generate_key(name)
        print(f"✓ API Key generated for '{name}':")
        print(f"  {key}")
        print(
            "\n⚠️  Save this key securely. You won't be able to see it again!"
        )
        print(f"  Use header: X-API-Key: {key}")
    elif command == "list":
        keys = manager.list_keys()
        if not keys:
            print("No API keys configured.")
        else:
            print("Active API Keys:")
            for key_id in keys:
                print(f"  - {key_id}")
    elif command == "revoke":
        if len(sys.argv) < 3:
            print("Error: name argument required")
            sys.exit(1)
        name = sys.argv[2]
        if manager.revoke_key(name):
            print(f"✓ API Key '{name}' revoked.")
        else:
            print(f"✗ API Key '{name}' not found.")
            sys.exit(1)
    else:
        print(f"Unknown command: {command}")
        print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
