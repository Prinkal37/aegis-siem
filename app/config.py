from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):   
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    ingest_token: str
    redis_url: str = "redis://127.0.0.1:6379/0"


settings = Settings()
