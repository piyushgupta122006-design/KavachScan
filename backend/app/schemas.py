from typing import Any, Literal
from pydantic import BaseModel, Field

Verdict = Literal["SAFE", "SUSPICIOUS", "DANGER"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
Category = Literal["UPI", "URL", "APK"]


def score_to_verdict(score: int) -> tuple[int, Verdict]:
    """Clamp risk score to 0-100 and map fixed verdict thresholds."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 65:
        return clamped, "DANGER"
    if clamped >= 30:
        return clamped, "SUSPICIOUS"
    return clamped, "SAFE"


class ScanFlag(BaseModel):
    rule: str
    points: int = Field(ge=0)
    severity: Severity
    evidence: str


class ScanResult(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    category: Category
    extracted_data: dict[str, Any]
    flags: list[ScanFlag]


class UpiScanRequest(BaseModel):
    payload: str = Field(..., min_length=1, max_length=2048)


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class DemoPreset(BaseModel):
    id: str
    title: str
    description: str
    category: Category
    target: str
    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    extracted_data: dict[str, Any]
    flags: list[ScanFlag]


class HistoryRecord(BaseModel):
    id: int
    created_at: str
    category: Category
    target: str
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    report: ScanResult
