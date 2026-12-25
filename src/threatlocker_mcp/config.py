"""Configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

# Skipped when the key is already set, so a .env in someone else's folder cannot redirect that key.
if not os.getenv("THREATLOCKER_API_KEY"):
    load_dotenv(".env")  # an explicit path: the default search starts at this file, not the cwd


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


@dataclass(frozen=True)
class Config:
    api_key: str
    default_org_id: str
    base_url: str
    timeout: float
    log_level: str
    http_host: str
    http_port: int

    @classmethod
    def from_env(cls) -> Config:
        api_key = os.getenv("THREATLOCKER_API_KEY", "").strip()
        if not api_key:
            raise ConfigError(
                "THREATLOCKER_API_KEY is required. Set it in your environment or .env file."
            )

        if not (api_key.isascii() and api_key.isprintable()):
            # Caught here because the HTTP library quotes the whole value in its error text.
            raise ConfigError(
                "THREATLOCKER_API_KEY contains a line break, control or non-ASCII character. "
                "Copy the key again."
            )

        default_org_id = os.getenv("THREATLOCKER_ORG_ID", "").strip()
        if not default_org_id:
            raise ConfigError("THREATLOCKER_ORG_ID is required (your default organization GUID).")

        # No default: a guess would send the API key to another tenant's portal instance.
        base_url = os.getenv("THREATLOCKER_BASE_URL", "").strip().rstrip("/")
        if not base_url:
            raise ConfigError(
                "THREATLOCKER_BASE_URL is required, e.g. https://portalapi.h.threatlocker.com "
                "(use the subdomain letter shown in your portal)."
            )
        if not base_url.startswith(("http://", "https://")):
            raise ConfigError(
                f"THREATLOCKER_BASE_URL must start with http:// or https:// (got {base_url!r})"
            )

        try:
            timeout = float(os.getenv("THREATLOCKER_TIMEOUT", "30"))
        except ValueError as e:
            raise ConfigError(f"THREATLOCKER_TIMEOUT must be a number: {e}") from e

        log_level = os.getenv("LOG_LEVEL", "INFO").upper()

        http_host = os.getenv("MCP_HTTP_HOST", "127.0.0.1")
        try:
            http_port = int(os.getenv("MCP_HTTP_PORT", "8765"))
        except ValueError as e:
            raise ConfigError(f"MCP_HTTP_PORT must be an integer: {e}") from e

        return cls(
            api_key=api_key,
            default_org_id=default_org_id,
            base_url=base_url,
            timeout=timeout,
            log_level=log_level,
            http_host=http_host,
            http_port=http_port,
        )


_config: Config | None = None


def get_config() -> Config:
    """Return the lazily-loaded global config."""
    global _config
    if _config is None:
        _config = Config.from_env()
    return _config
