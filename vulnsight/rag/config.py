"""Environment-only configuration; never log credentials."""

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    pinecone_key: str = field(repr=False)
    index_name: str = "vulnsight-security-knowledge"
    namespace: str = "public-nvd-v1"
    embedding_model: str = "multilingual-e5-large"
    bob_key: str = field(default="", repr=False)
    bob_team: str = ""
    bob_accept_license: bool = False
    bob_enabled: bool = False
    bob_timeout: int = 180
    bob_cli_mode: str = "classic"
    bob_home_dir: str = field(default="", repr=False)

    @classmethod
    def from_env(cls) -> "Settings":
        timeout = int(os.getenv("BOB_TIMEOUT", "180"))
        if not 1 <= timeout <= 300:
            raise ValueError("BOB_TIMEOUT must be between 1 and 300 seconds.")
        mode = os.getenv("BOB_CLI_MODE", "classic").strip().lower()
        if mode not in {"classic", "run"}:
            raise ValueError("BOB_CLI_MODE must be classic or run.")
        return cls(
            pinecone_key=os.getenv("PINECONE_API_KEY", ""),
            index_name=os.getenv("PINECONE_INDEX_NAME", "vulnsight-security-knowledge"),
            namespace=os.getenv("PINECONE_NAMESPACE", "public-nvd-v1"),
            embedding_model=os.getenv("PINECONE_EMBEDDING_MODEL", "multilingual-e5-large"),
            bob_key=os.getenv("BOB_API_KEY", ""),
            bob_team=os.getenv("BOB_TEAM_ID", ""),
            bob_accept_license=os.getenv("BOB_ACCEPT_LICENSE", "").lower() == "true",
            bob_enabled=os.getenv("BOB_ENABLED", "").lower() == "true",
            bob_timeout=timeout,
            bob_cli_mode=mode,
            bob_home_dir=os.getenv("BOB_HOME_DIR", "").strip(),
        )
