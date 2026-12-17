from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    check_id: str
    title: str
    description: str
    severity: Severity
    recommendation: str


class ScanResult(BaseModel):
    target: str
    findings: list[Finding] = Field(default_factory=list)
