import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    INFLUXDB_URL: str = os.getenv("INFLUXDB_URL", "http://localhost:8086")
    INFLUXDB_TOKEN: str = os.getenv("INFLUXDB_TOKEN", "modbus-token-12345")
    INFLUXDB_ORG: str = os.getenv("INFLUXDB_ORG", "modbus-org")
    INFLUXDB_BUCKET: str = os.getenv("INFLUXDB_BUCKET", "modbus-data")

    MAX_REGISTER_ADDRESS: int = int(os.getenv("MAX_REGISTER_ADDRESS", "65535"))
    CONSECUTIVE_READ_THRESHOLD: int = int(os.getenv("CONSECUTIVE_READ_THRESHOLD", "3"))

    READ_ONLY_REGISTERS_START: int = int(os.getenv("READ_ONLY_REGISTERS_START", "0"))
    READ_ONLY_REGISTERS_END: int = int(os.getenv("READ_ONLY_REGISTERS_END", "9999"))

    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))


settings = Settings()
