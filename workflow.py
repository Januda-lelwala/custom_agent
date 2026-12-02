from dataclasses import dataclass
from datetime import UTC, datetime
import re
from typing import Literal

from pydantic import BaseModel, Field


Category = Literal["phishing", "account", "device", "lost_device", "other"]

URGENT = re.compile(
    r"\b(?:"
    r"(?:approved|accepted|confirmed)\b.{0,45}\b(?:mfa|2fa|authentication|login)\b"
    r"|(?:entered|shared|typed|submitted|gave)\b.{0,35}\b(?:credentials|password|passcode|otp)"
    r"|ransomware|ransom note|files (?:are |were |getting )?encrypted"
    r"|(?:laptop|device|account|computer)\s+(?:is |was )?(?:actively )?compromised"
    r"|(?:clicked|opened)\b.{0,55}\b(?:and )?(?:ran|executed)\b"
    r")\b", re.IGNORECASE,
)

SENSITIVE = (
    re.compile(r"https?://[^\s<>]+", re.I),
    re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", re.I),
    re.compile(r"\bbearer\s+[\w.~-]+", re.I),
    re.compile(r"\b(?:sk-[\w-]{8,}|eyJ[\w-]+\.[\w.-]+|\d{6,8})\b"),
)
SECRET_ASSIGNMENT = re.compile(
    r"\b((?:password|passcode|otp|token|secret|api[_ -]?key)(?:\s*[:=]\s*|\s+(?:is|was)\s+))"
    r'(?:"[^"]*"|\'[^\']*\'|\S+)', re.I,
)


def sanitize(value: str) -> str:
    if re.search(r"-----BEGIN |^\s*(?:From|To|Received|Return-Path|Message-ID):", value, re.I | re.M):
        return "[Pasted content removed. Use the approved evidence channel.]"
    value = SECRET_ASSIGNMENT.sub(r"\1[redacted]", value)
    for pattern in SENSITIVE:
        value = pattern.sub("[redacted]", value)
    return " ".join(value.split())[:1000]


def category_for(message: str) -> Category:
    if re.search(r"\b(lost|stolen|missing)\b.*\b(device|laptop|phone)\b|\b(device|laptop|phone)\b.*\b(lost|stolen|missing)\b", message, re.I):
        return "lost_device"
    if re.search(r"\b(phishing|email|attachment|mail)\b", message, re.I):
        return "phishing"
    if re.search(r"\b(mfa|2fa|account|login|credentials|authentication|password)\b", message, re.I):
        return "account"
    if re.search(r"\blink\b", message, re.I):
        return "phishing"
    if re.search(r"\b(device|laptop|computer|ransomware|malware|ransom note)\b", message, re.I):
        return "device"
    return "other"


def policy_request(message: str) -> bool:
    return bool(re.match(r"\s*(?:policy\b|what(?:'s| is) (?:the|our) policy\b|how (?:can|do|should) i report\b)", message, re.I))


def reporting_request(message: str) -> bool:
    return bool(re.search(
        r"\b(received|got|clicked|opened|approved|entered|lost|stolen|compromised|suspicious|"
        r"ransomware|ransom note|infected|report|noticed|unexpected|someone|breach|leaked)\b", message, re.I
    ))


@dataclass(frozen=True)
class Principal:
    tenant: str
    subject: str


class Report(BaseModel):
    category: Category
    observations: str = Field(min_length=1, max_length=1000)
    observed_time: str | None = Field(default=None, max_length=100)
    asset_label: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    severity: Literal["urgent", "review"]

    def preview(self) -> str:
        fields = [f"Category: {self.category.replace('_', ' ')}", f"Priority: {self.severity}",
                  f"Observations: {self.observations}"]
        if self.observed_time:
            fields.append(f"Observed time: {self.observed_time}")
        if self.asset_label:
            fields.append(f"Asset: {self.asset_label}")
        return "\n".join(fields)


def merge_report(category: Category, text: str, prior: Report | None) -> Report:
    observed_time = re.search(r"\b(?:time|observed at):\s*([^;]+)", text, re.I)
    asset = re.search(r"\basset(?: label)?:\s*([a-z0-9][a-z0-9_.-]{0,63})\b", text, re.I | re.ASCII)
    observations = f"{prior.observations} / {text}" if prior else text
    return Report(
        category=category,
        observations=observations[-1000:],
        observed_time=observed_time[1][:100] if observed_time else prior.observed_time if prior else None,
        asset_label=asset[1] if asset else prior.asset_label if prior else None,
        severity="urgent" if URGENT.search(text) or (prior and prior.severity == "urgent") else "review",
    )


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
