from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = Field(default="127.0.0.1", alias="HOST")
    port: int = Field(default=8000, alias="PORT")

    # Full armored OpenPGP secret key block (multiline in .env — use quotes)
    openpgp_private_key: str = Field(default="", alias="OPENPGP_PRIVATE_KEY")

    # Matching public key (armored) — used when encrypting to yourself
    openpgp_public_key: str = Field(default="", alias="OPENPGP_PUBLIC_KEY")

    openpgp_key_passphrase: str | None = Field(
        default=None,
        alias="OPENPGP_KEY_PASSPHRASE",
    )

    def private_key_armored(self) -> str:
        return (self.openpgp_private_key or "").strip()

    def public_key_armored(self) -> str:
        return (self.openpgp_public_key or "").strip()
