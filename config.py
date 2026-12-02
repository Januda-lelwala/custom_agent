from dataclasses import dataclass
import os
from pathlib import Path


@dataclass(frozen=True)
class Config:
    database: Path = Path("helpdesk.sqlite3")
    version: str = "dev"
    urgent_contact: str = "Demo SOC: soc-urgent@example.test"
    evidence_channel: str = "Demo security reporting portal"
    jwt_public_key: str = ""
    jwt_issuer: str = ""
    jwt_audience: str = ""
    model: str = ""
    provider_url: str = ""
    provider_key: str = ""
    llm_only: bool = False

    @classmethod
    def from_env(cls):
        llm_only = os.getenv("LLM_ONLY", "").strip().lower() == "true"
        key_file = None if llm_only else os.getenv("JWT_PUBLIC_KEY_FILE")
        config = cls(
            database=Path(os.getenv("HELPDESK_DB", "helpdesk.sqlite3")),
            version=os.getenv("AGENT_VERSION", "dev"),
            urgent_contact=os.getenv("SOC_URGENT_CONTACT", cls.urgent_contact),
            evidence_channel=os.getenv("SOC_EVIDENCE_CHANNEL", cls.evidence_channel),
            jwt_public_key=Path(key_file).read_text() if key_file else "",
            jwt_issuer=os.getenv("JWT_ISSUER", ""),
            jwt_audience=os.getenv("JWT_AUDIENCE", ""),
            model=os.getenv("LLM_MODEL") or ("gpt-4o-mini" if llm_only else ""),
            provider_url=os.getenv("LLM_PROVIDER_URL", ""),
            provider_key=os.getenv("LLM_PROVIDER_KEY", ""),
            llm_only=llm_only,
        )
        if llm_only:
            if not all((config.provider_url, config.provider_key)):
                raise ValueError("LLM_ONLY=true requires LLM_PROVIDER_URL and LLM_PROVIDER_KEY")
            return config
        if any((config.jwt_public_key, config.jwt_issuer, config.jwt_audience)):
            if not all((config.jwt_public_key, config.jwt_issuer, config.jwt_audience)):
                raise ValueError("JWT public key, issuer and audience must be configured together")
            if config.urgent_contact == cls.urgent_contact or config.evidence_channel == cls.evidence_channel:
                raise ValueError("Configure real SOC contact and evidence channels for authenticated mode")
        if bool(config.provider_url) != bool(config.provider_key):
            raise ValueError("LLM provider URL and key must be configured together")
        return config
