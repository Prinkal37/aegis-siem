from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):   
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    ingest_token: str


settings = Settings()