from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):   
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    ingest_token: str
    redis_url: str = "redis://127.0.0.1:6379/0"
    postgres_user: str
    postgres_password: str
    postgres_db: str
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    @property
    def database_url(self) -> str:
        return f"postgresql://{self.postgres_user}:{self.postgres_password}@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"


settings = Settings()

