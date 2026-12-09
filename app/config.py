from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration, overridable with TP_* environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="TP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- identity ---------------------------------------------------------
    app_name: str = "Tracepoint"
    environment: str = "development"
    debug: bool = False
    secret_key: str = "dev-only-insecure-secret-change-me"
    access_token_ttl_minutes: int = 720
    cookie_secure: bool = False

    # --- storage ----------------------------------------------------------
    database_url: str = "sqlite:///./tracepoint.db"

    # --- background worker ------------------------------------------------
    worker_enabled: bool = True
    worker_poll_seconds: float = 0.75
    worker_concurrency: int = 3
    scan_timeout_seconds: float = 90.0
    scanner_timeout_seconds: float = 25.0

    # --- server -----------------------------------------------------------
    host: str = "127.0.0.1"
    port: int = 8000
    reload: bool = False

    # --- network behaviour ------------------------------------------------
    http_timeout_seconds: float = 12.0
    user_agent: str = "Tracepoint/0.1 (+https://github.com/ADII1205/osint-saas)"
    allow_private_targets: bool = False
    subdomain_lookup_enabled: bool = True
    whois_enabled: bool = True
    exposure_checks_enabled: bool = True

    # --- username OSINT ---------------------------------------------------
    username_sites_path: str = ""  # empty -> packaged 1,000+ site catalog
    username_max_sites: int = 1200
    username_concurrency: int = 40
    username_site_timeout_seconds: float = 6.0
    username_scan_seconds: float = 180.0

    # --- email intelligence ----------------------------------------------
    email_check_gravatar: bool = True
    email_check_github: bool = True
    # Optional third-party enrichment. Leave blank to stay fully self-contained.
    hibp_api_key: str = ""
    hunter_api_key: str = ""

    # --- product limits ---------------------------------------------------
    max_findings_per_scan: int = 500
    signup_enabled: bool = True


@lru_cache
def get_settings() -> Settings:
    return Settings()
