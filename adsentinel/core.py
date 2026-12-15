"""Contracts for collection, offline checks and safe report data."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum
from typing import Protocol


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    NOT_EVALUATED = "NOT_EVALUATED"
    ERROR = "ERROR"


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class Privilege(str, Enum):
    DOMAIN_USER = "DomainUser"
    DOMAIN_ADMIN = "DomainAdmin"
    LOCAL_ADMIN_ON_DC = "LocalAdminOnDC"


@dataclass(frozen=True)
class CheckMetadata:
    id: str
    title: str
    category: str
    severity: Severity
    risk_score: int
    maturity_level: int
    requires_privilege: Privilege
    data_sources: tuple[str, ...]
    ldap_filter: str | None
    logic: str
    false_positive_notes: str
    impact_of_fix: str
    remediation_steps: tuple[str, ...]
    remediation_script: str | None
    detection_guidance: str
    references: tuple[str, ...]
    mitre_attack: tuple[str, ...]
    equivalent_in: tuple[str, ...]
    status_values: tuple[Status, ...] = tuple(Status)

    def __post_init__(self) -> None:
        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")
        if not 1 <= self.maturity_level <= 5:
            raise ValueError("maturity_level must be between 1 and 5")


@dataclass(frozen=True)
class AffectedObject:
    """Stable object identifier and operator-facing location."""

    identifier: str
    location: str


@dataclass(frozen=True)
class Evidence:
    """Collector-sanitized fact. Omit secret values before constructing it."""

    source: str
    field: str
    observation: str


@dataclass(frozen=True)
class Finding:
    check_id: str
    status: Status
    explanation: str
    affected_objects: tuple[AffectedObject, ...] = ()
    evidence: tuple[Evidence, ...] = ()


@dataclass(frozen=True)
class CollectionRequest:
    """An approved source identifier scoped to an operator-selected target."""

    source: str
    target: str


@dataclass(frozen=True)
class CollectionRecord:
    subject: AffectedObject
    evidence: tuple[Evidence, ...]


class Collector(Protocol):
    def collect(self, request: CollectionRequest) -> Iterator[CollectionRecord]:
        """Yield sanitized records. Raise on denied, interrupted or failed reads."""
        ...


class CheckContext(Protocol):
    """Read-only access to the staged local snapshot for one target."""

    def unavailable_reason(self, source: str) -> str | None:
        """Return None only after the entire source was collected successfully."""
        ...

    def records(self, source: str) -> Iterator[CollectionRecord]:
        """Stream committed records for the requested source."""
        ...


class BaseCheck(ABC):
    @property
    @abstractmethod
    def metadata(self) -> CheckMetadata:
        """Return this check's validated rule definition."""

    @property
    def id(self) -> str:
        return self.metadata.id

    @property
    def required_data(self) -> tuple[str, ...]:
        return self.metadata.data_sources

    @abstractmethod
    def run(self, context: CheckContext) -> list[Finding]:
        """Evaluate locally collected facts after source completeness checks."""
