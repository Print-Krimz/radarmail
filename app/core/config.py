from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    DATABASE_URL: str = "postgresql://postgres:postgres@localhost:5432/radarmail"
    APP_TITLE: str = "RadarMail API"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = True
    CHECKPHISH_API_KEY: str = ""
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    VIRUSTOTAL_API_KEY: str = ""


settings = Settings()
