"""Application settings, loaded from environment variables with safe dev defaults."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AUTHGUARD_", env_file=".env")

    # In production, set AUTHGUARD_SECRET_KEY to a long random value and keep it secret.
    secret_key: str = "dev-only-insecure-secret-change-me"
    database_url: str = "sqlite:///./authguard.db"
    audit_log_path: str = "audit.log"

    access_token_ttl_seconds: int = 900          # 15 minutes
    refresh_token_ttl_seconds: int = 60 * 60 * 24 * 7  # 7 days

    max_failed_logins: int = 5                   # failures before lockout
    lockout_seconds: int = 900                   # 15 minutes

    # Rate limits (requests per window, per key)
    rate_limit_window_seconds: int = 60
    rate_limit_per_ip: int = 20                  # per IP across all auth endpoints
    rate_limit_per_account: int = 10             # per username on login attempts


settings = Settings()
