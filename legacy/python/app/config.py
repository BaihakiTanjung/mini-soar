from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    # extra="ignore": the deployed pod env carries SOAR_AUTH_USER/SOAR_AUTH_PASSWORD
    # (consumed by app.main). extra="forbid" rejected them and broke import.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    DATABASE_URL: str = "postgresql+psycopg2://soar:soar@db:5432/soar"
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    SLACK_WEBHOOK_URL: str = ""
    PLAYBOOK_DIR: str = "./playbooks"

settings = Settings()
