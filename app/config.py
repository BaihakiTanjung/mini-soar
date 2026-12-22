from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+psycopg2://soar:soar@db:5432/soar"
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    SLACK_WEBHOOK_URL: str = ""
    PLAYBOOK_DIR: str = "./playbooks"
    class Config:
        env_file = ".env"

settings = Settings()
