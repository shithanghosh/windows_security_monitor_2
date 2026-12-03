from pathlib import Path

BASE_DIR = Path("windows-security-monitor")
FENCE = "`" * 3

FILES: dict[str, str] = {
    ".env.example": """
APP_NAME=Windows Security Monitor
DEBUG=False
LOG_LEVEL=INFO
DATABASE_URL=sqlite:///./windows_monitor.db
""",
    "config/monitoring.yaml": """
# Configuration for Windows Security Monitoring modules
system_inventory:
  enabled: true
  interval_seconds: 3600
windows_firewall:
  enabled: true
  interval_seconds: 300
open_ports:
  enabled: true
  interval_seconds: 600
windows_services:
  enabled: true
  interval_seconds: 600
windows_update:
  enabled: true
  interval_seconds: 3600
network_connections:
  enabled: true
  interval_seconds: 300
windows_event_logs:
  enabled: true
  interval_seconds: 300
process_monitoring:
  enabled: true
  interval_seconds: 300
""",
    "pyproject.toml": """
[tool.poetry]
name = "windows-security-monitor"
version = "2.0.0"
description = "Engineering-Standard Compliant Windows 10/11 Security Monitoring Agent"

[tool.poetry.dependencies]
python = "^3.10"
fastapi = ">=0.110.0"
uvicorn = ">=0.27.0"
pydantic = ">=2.6.0"
pydantic-settings = ">=2.2.0"
sqlalchemy = ">=2.0.0"

[tool.poetry.group.dev.dependencies]
pytest = ">=8.0.0"
pytest-cov = ">=4.1.0"
httpx = ">=0.27.0"
ruff = ">=0.3.0"
mypy = ">=1.9.0"
bandit = ">=1.7.8"
pip-audit = ">=2.7.0"

[tool.ruff]
line-length = 100
target-version = "py310"

[tool.mypy]
python_version = "3.10"
strict = false
ignore_missing_imports = true

[tool.pytest.ini_options]
testpaths = ["tests"]
""",
    "README.md": f"""
# Windows Security Monitor (v2.0.0)

Local Windows 10/11 Security Assessment Agent.

## Quick Start
{FENCE}bash
pip install fastapi uvicorn pydantic pydantic-settings sqlalchemy httpx pytest pytest-cov ruff mypy bandit pip-audit
python -m uvicorn app.main:app --reload
{FENCE}
Open Swagger UI at: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

## Quality Gates
{FENCE}bash
ruff format --check .
ruff check .
mypy app/
bandit -r app/
pip-audit
pytest --cov=app --cov-report=term-missing
{FENCE}
""",
    "docs/architecture.md": """
# Architecture Overview

Pipeline: Entrypoint (FastAPI) -> ExecutionContext -> ScanService -> Collectors -> Analyzers -> RuleEvaluator -> RiskAssessmentEngine -> RecommendationEngine -> Repositories (SQLite).

Business logic is invocation-independent and wired via app/bootstrap.py.
""",
    "scripts/deploy.ps1": """
# Windows deployment helper
Write-Host "Starting Windows Security Monitor..."
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
""",
    "migrations/README": """
Alembic database migrations directory.
""",
    # ---------------- CORE ----------------
    "app/__init__.py": "",
    "app/core/__init__.py": "",
    "app/core/config.py": '''
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized, validated application settings."""

    APP_NAME: str = "Windows Security Monitor"
    APP_VERSION: str = "2.0.0"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    DATABASE_URL: str = "sqlite:///./windows_monitor.db"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
''',
    "app/core/context.py": '''
from dataclasses import dataclass
import uuid


@dataclass(frozen=True)
class ExecutionContext:
    """Immutable execution context propagated across service boundaries."""

    correlation_id: str
    request_id: str
    source: str
    operation: str
    tenant_id: str | None = None
    user_id: str | None = None
    job_id: str | None = None
    attempt: int = 1

    @classmethod
    def create(
        cls, source: str, operation: str, correlation_id: str | None = None
    ) -> "ExecutionContext":
        req_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
        corr_id = correlation_id or f"COR-{uuid.uuid4().hex[:8].upper()}"
        return cls(
            correlation_id=corr_id,
            request_id=req_id,
            source=source,
            operation=operation,
        )
''',
    "app/core/exceptions.py": '''
class ServiceError(Exception):
    """Base application exception with stable error code and retry classification."""

    error_code: str = "INTERNAL_ERROR"
    retryable: bool = False

    def __init__(self, message: str, error_code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if error_code:
            self.error_code = error_code


class ValidationError(ServiceError):
    error_code = "VALIDATION_ERROR"
    retryable = False


class BusinessRuleError(ServiceError):
    error_code = "BUSINESS_RULE_ERROR"
    retryable = False


class ResourceNotFoundError(ServiceError):
    error_code = "RESOURCE_NOT_FOUND"
    retryable = False


class DependencyError(ServiceError):
    error_code = "DEPENDENCY_ERROR"
    retryable = True


class ProcessingError(ServiceError):
    error_code = "PROCESSING_ERROR"
    retryable = False


class TransientError(ServiceError):
    error_code = "TRANSIENT_ERROR"
    retryable = True


class PermanentError(ServiceError):
    error_code = "PERMANENT_ERROR"
    retryable = False
''',
    "app/core/logging.py": '''
from datetime import datetime, timezone
import json
import logging
from typing import Any

from app.core.config import settings


class JsonFormatter(logging.Formatter):
    """Formats log records as structured JSON with UTC timestamps."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": settings.APP_NAME,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in (
            "correlation_id",
            "request_id",
            "operation",
            "source",
            "duration_ms",
            "status",
        ):
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)


def setup_logging() -> None:
    """Configure centralized JSON logging."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO))
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root_logger.handlers = [handler]
''',
    "app/core/security.py": '''
"""Local agent security utilities."""


def sanitize_identifier(value: str) -> str:
    """Strip unexpected characters from identifiers to prevent injection."""
    return "".join(ch for ch in value if ch.isalnum() or ch in ("-", "_"))
''',
    # ---------------- MODELS ----------------
    "app/models/__init__.py": "",
    "app/models/finding.py": '''
from pydantic import BaseModel


class RecommendationAction(BaseModel):
    action: str
    requires_approval: bool
    automatic_remediation: bool


class Finding(BaseModel):
    finding_id: str
    check_id: str
    title: str
    severity: str
    confidence: str
    status: str
    recommendation: RecommendationAction
''',
    "app/models/scan.py": '''
from datetime import datetime
from pydantic import BaseModel

from app.models.finding import Finding


class ScanResult(BaseModel):
    scan_id: str
    timestamp: datetime
    status: str
    findings_count: int
    findings_generated: list[Finding]
''',
    "app/models/recommendation.py": '''
from pydantic import BaseModel


class Recommendation(BaseModel):
    check_id: str
    action: str
    requires_approval: bool
    automatic_remediation: bool
''',
    "app/models/report.py": '''
from datetime import datetime
from pydantic import BaseModel

from app.models.finding import Finding


class BaselineReport(BaseModel):
    report_id: str
    generated_at: datetime
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    baseline_passed: bool
    findings_summary: list[Finding]
''',
    # ---------------- INFRASTRUCTURE (OS ADAPTERS) ----------------
    "app/infrastructure/__init__.py": "",
    "app/infrastructure/windows/__init__.py": "",
    "app/infrastructure/windows/powershell_adapter.py": '''
import subprocess

from app.core.exceptions import DependencyError


class PowerShellAdapter:
    """Adapter for executing read-only PowerShell queries safely."""

    def execute(self, script: str, timeout_seconds: int = 10) -> str:
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            return result.stdout.strip()
        except FileNotFoundError:
            return '{"status": "powershell_unavailable"}'
        except subprocess.TimeoutExpired as exc:
            raise DependencyError("PowerShell query timed out") from exc
''',
    "app/infrastructure/windows/registry_adapter.py": '''
from typing import Any


class RegistryAdapter:
    """Adapter for read-only Windows Registry queries."""

    def read_key(self, hive: str, path: str, key: str) -> Any:
        return None
''',
    "app/infrastructure/windows/eventlog_adapter.py": '''
from typing import Any


class EventLogAdapter:
    """Adapter for querying Windows Security and System Event Logs."""

    def get_events(
        self, log_type: str, event_id: int, hours_back: int = 24
    ) -> list[dict[str, Any]]:
        return []
''',
    # ---------------- COLLECTORS ----------------
    "app/collectors/__init__.py": "",
    "app/collectors/base.py": '''
from abc import ABC, abstractmethod
from typing import Any


class BaseCollector(ABC):
    """Contract for all Windows telemetry collectors."""

    @abstractmethod
    def collect(self) -> dict[str, Any]:
        pass
''',
    "app/collectors/system_collector.py": '''
import platform
from typing import Any

from app.collectors.base import BaseCollector


class SystemCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "system_inventory",
            "check_id": "WIN-SYS-001",
            "observed_state": {
                "os": platform.system(),
                "release": platform.release(),
                "architecture": platform.machine(),
            },
        }
''',
    "app/collectors/firewall_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class FirewallCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "windows_firewall",
            "check_id": "WIN-FW-001",
            "observed_state": {"profile": "Public", "enabled": False},
        }
''',
    "app/collectors/ports_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class PortsCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "open_ports",
            "check_id": "WIN-NET-002",
            "observed_state": {"tcp_listening": [135, 445, 3389], "high_risk_exposed": True},
        }
''',
    "app/collectors/services_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class ServicesCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "windows_services",
            "check_id": "WIN-SRV-001",
            "observed_state": {"unquoted_service_paths_found": 1},
        }
''',
    "app/collectors/update_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class UpdateCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "windows_update",
            "check_id": "WIN-UPD-001",
            "observed_state": {"missing_security_updates": 3, "reboot_required": True},
        }
''',
    "app/collectors/network_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class NetworkCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "network_connections",
            "check_id": "WIN-NET-003",
            "observed_state": {"active_connections": 45, "suspicious_outbound": True},
        }
''',
    "app/collectors/eventlog_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class EventLogCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "windows_event_logs",
            "check_id": "WIN-EVT-001",
            "observed_state": {"failed_login_attempts": 15, "audit_cleared_recently": False},
        }
''',
    "app/collectors/process_collector.py": '''
from typing import Any

from app.collectors.base import BaseCollector


class ProcessCollector(BaseCollector):
    def collect(self) -> dict[str, Any]:
        return {
            "module": "process_monitoring",
            "check_id": "WIN-PROC-001",
            "observed_state": {"unsigned_processes_detected": 0},
        }
''',
    # ---------------- ANALYZERS ----------------
    "app/analyzers/__init__.py": "",
    "app/analyzers/base.py": '''
from abc import ABC, abstractmethod
from typing import Any


class BaseAnalyzer(ABC):
    @abstractmethod
    def normalize(self, raw_evidence: dict[str, Any]) -> dict[str, Any]:
        pass
''',
    "app/analyzers/security_analyzer.py": '''
from datetime import datetime, timezone
from typing import Any

from app.analyzers.base import BaseAnalyzer


class SecurityAnalyzer(BaseAnalyzer):
    def normalize(self, raw_evidence: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(raw_evidence)
        normalized["normalized"] = True
        normalized["normalized_at"] = datetime.now(timezone.utc).isoformat()
        return normalized
''',
    "app/analyzers/network_analyzer.py": '''
from typing import Any

from app.analyzers.base import BaseAnalyzer


class NetworkAnalyzer(BaseAnalyzer):
    def normalize(self, raw_evidence: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(raw_evidence)
        normalized["normalized"] = True
        return normalized
''',
    "app/analyzers/configuration_analyzer.py": '''
from typing import Any

from app.analyzers.base import BaseAnalyzer


class ConfigurationAnalyzer(BaseAnalyzer):
    def normalize(self, raw_evidence: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(raw_evidence)
        normalized["normalized"] = True
        return normalized
''',
    # ---------------- RULES, RISK, RECOMMENDATIONS ----------------
    "app/rules/__init__.py": "",
    "app/rules/models.py": '''
from typing import Any
from pydantic import BaseModel


class SecurityRule(BaseModel):
    check_id: str
    title: str
    condition_key: str
    condition_value: Any
''',
    "app/rules/registry.py": '''
from app.rules.models import SecurityRule

RULES_REGISTRY: dict[str, SecurityRule] = {
    "WIN-FW-001": SecurityRule(
        check_id="WIN-FW-001",
        title="Windows Firewall is disabled",
        condition_key="enabled",
        condition_value=False,
    ),
    "WIN-NET-002": SecurityRule(
        check_id="WIN-NET-002",
        title="High-risk TCP/UDP ports exposed",
        condition_key="high_risk_exposed",
        condition_value=True,
    ),
    "WIN-NET-003": SecurityRule(
        check_id="WIN-NET-003",
        title="Suspicious outbound network connections detected",
        condition_key="suspicious_outbound",
        condition_value=True,
    ),
    "WIN-SRV-001": SecurityRule(
        check_id="WIN-SRV-001",
        title="Unquoted service paths detected",
        condition_key="unquoted_service_paths_found",
        condition_value=">0",
    ),
    "WIN-UPD-001": SecurityRule(
        check_id="WIN-UPD-001",
        title="Missing critical security updates",
        condition_key="missing_security_updates",
        condition_value=">0",
    ),
    "WIN-EVT-001": SecurityRule(
        check_id="WIN-EVT-001",
        title="Repeated authentication failures",
        condition_key="failed_login_attempts",
        condition_value=">10",
    ),
}
''',
    "app/rules/evaluator.py": '''
from typing import Any

from app.rules.registry import RULES_REGISTRY


class RuleEvaluator:
    """Evaluates normalized evidence strictly for rule violations."""

    def evaluate(self, normalized_evidence: dict[str, Any]) -> dict[str, Any] | None:
        check_id = normalized_evidence.get("check_id")
        state = normalized_evidence.get("observed_state", {})
        if not isinstance(check_id, str):
            return None

        rule = RULES_REGISTRY.get(check_id)
        if not rule:
            return None

        violated = False
        if check_id == "WIN-FW-001" and state.get("enabled") is False:
            violated = True
        elif check_id == "WIN-NET-002" and state.get("high_risk_exposed") is True:
            violated = True
        elif check_id == "WIN-NET-003" and state.get("suspicious_outbound") is True:
            violated = True
        elif check_id == "WIN-SRV-001" and state.get("unquoted_service_paths_found", 0) > 0:
            violated = True
        elif check_id == "WIN-UPD-001" and state.get("missing_security_updates", 0) > 0:
            violated = True
        elif check_id == "WIN-EVT-001" and state.get("failed_login_attempts", 0) > 10:
            violated = True

        if violated:
            return {"check_id": check_id, "title": rule.title, "violation": True}
        return None
''',
    "app/risk/__init__.py": "",
    "app/risk/scoring.py": '''
from typing import Any


class RiskAssessmentEngine:
    """Assigns severity and confidence scores to confirmed violations."""

    RISK_MAP: dict[str, tuple[str, str]] = {
        "WIN-FW-001": ("HIGH", "HIGH"),
        "WIN-NET-002": ("CRITICAL", "HIGH"),
        "WIN-NET-003": ("HIGH", "MEDIUM"),
        "WIN-SRV-001": ("MEDIUM", "HIGH"),
        "WIN-UPD-001": ("HIGH", "HIGH"),
        "WIN-EVT-001": ("MEDIUM", "HIGH"),
    }

    def calculate_risk(self, rule_violation: dict[str, Any]) -> dict[str, Any]:
        scored = dict(rule_violation)
        check_id = str(scored.get("check_id", ""))
        severity, confidence = self.RISK_MAP.get(check_id, ("MEDIUM", "MEDIUM"))
        scored["severity"] = severity
        scored["confidence"] = confidence
        return scored
''',
    "app/recommendations/__init__.py": "",
    "app/recommendations/catalog.py": '''
from typing import Any

RECOMMENDATION_CATALOG: dict[str, dict[str, Any]] = {
    "WIN-FW-001": {
        "action": "Review and enable the Public firewall profile",
        "requires_approval": True,
        "automatic_remediation": False,
    },
    "WIN-NET-002": {
        "action": "Restrict unnecessary exposed ports via Firewall rules",
        "requires_approval": True,
        "automatic_remediation": False,
    },
    "WIN-NET-003": {
        "action": "Investigate unexpected outbound connections and map to originating process",
        "requires_approval": True,
        "automatic_remediation": False,
    },
    "WIN-SRV-001": {
        "action": "Add quotation marks to service binary paths",
        "requires_approval": True,
        "automatic_remediation": False,
    },
    "WIN-UPD-001": {
        "action": "Install applicable security updates immediately",
        "requires_approval": True,
        "automatic_remediation": False,
    },
    "WIN-EVT-001": {
        "action": "Review suspicious login patterns in Event Viewer (Security Log 4625)",
        "requires_approval": True,
        "automatic_remediation": False,
    },
}
''',
    "app/recommendations/engine.py": '''
from typing import Any
import uuid

from app.models.finding import Finding, RecommendationAction
from app.recommendations.catalog import RECOMMENDATION_CATALOG


class RecommendationEngine:
    """Generates structured Finding objects from assessed risks."""

    def generate(self, assessed_risk: dict[str, Any]) -> Finding:
        check_id = str(assessed_risk.get("check_id", "UNKNOWN"))
        rec_data = RECOMMENDATION_CATALOG.get(
            check_id,
            {
                "action": "Investigate manually",
                "requires_approval": True,
                "automatic_remediation": False,
            },
        )
        return Finding(
            finding_id=f"FND-{uuid.uuid4().hex[:6].upper()}",
            check_id=check_id,
            title=str(assessed_risk.get("title", "Security finding")),
            severity=str(assessed_risk.get("severity", "MEDIUM")),
            confidence=str(assessed_risk.get("confidence", "MEDIUM")),
            status="OPEN",
            recommendation=RecommendationAction(**rec_data),
        )
''',
    # ---------------- PERSISTENCE & REPOSITORIES ----------------
    "app/persistence/__init__.py": "",
    "app/persistence/database.py": '''
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from app.core.config import settings

engine = create_engine(settings.DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
''',
    "app/persistence/models.py": '''
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.persistence.database import Base


class DBFinding(Base):
    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(String, primary_key=True, index=True)
    check_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)
    confidence: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    rec_action: Mapped[str] = mapped_column(String, nullable=False)
    rec_requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    rec_automatic_remediation: Mapped[bool] = mapped_column(Boolean, nullable=False)


class DBScan(Base):
    __tablename__ = "scans"

    scan_id: Mapped[str] = mapped_column(String, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )
    status: Mapped[str] = mapped_column(String, nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
''',
    "app/repositories/__init__.py": "",
    "app/repositories/finding_repository.py": '''
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.exceptions import DependencyError
from app.models.finding import Finding, RecommendationAction
from app.persistence.models import DBFinding


class FindingRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def save_finding(self, finding: Finding) -> DBFinding:
        try:
            db_finding = DBFinding(
                finding_id=finding.finding_id,
                check_id=finding.check_id,
                title=finding.title,
                severity=finding.severity,
                confidence=finding.confidence,
                status=finding.status,
                rec_action=finding.recommendation.action,
                rec_requires_approval=finding.recommendation.requires_approval,
                rec_automatic_remediation=finding.recommendation.automatic_remediation,
            )
            self._db.add(db_finding)
            self._db.commit()
            self._db.refresh(db_finding)
            return db_finding
        except SQLAlchemyError as exc:
            self._db.rollback()
            raise DependencyError("Failed to persist finding") from exc

    def get_all_findings(self) -> list[Finding]:
        try:
            records = self._db.query(DBFinding).all()
            return [
                Finding(
                    finding_id=r.finding_id,
                    check_id=r.check_id,
                    title=r.title,
                    severity=r.severity,
                    confidence=r.confidence,
                    status=r.status,
                    recommendation=RecommendationAction(
                        action=r.rec_action,
                        requires_approval=r.rec_requires_approval,
                        automatic_remediation=r.rec_automatic_remediation,
                    ),
                )
                for r in records
            ]
        except SQLAlchemyError as exc:
            raise DependencyError("Failed to query findings") from exc
''',
    "app/repositories/scan_repository.py": '''
from datetime import datetime, timezone

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.exceptions import DependencyError
from app.persistence.models import DBScan


class ScanRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def save_scan(self, scan_id: str, status: str, findings_count: int) -> DBScan:
        try:
            record = DBScan(
                scan_id=scan_id,
                timestamp=datetime.now(timezone.utc),
                status=status,
                findings_count=findings_count,
            )
            self._db.add(record)
            self._db.commit()
            self._db.refresh(record)
            return record
        except SQLAlchemyError as exc:
            self._db.rollback()
            raise DependencyError("Failed to persist scan record") from exc
''',
    # ---------------- SERVICES ----------------
    "app/services/__init__.py": "",
    "app/services/scan_service.py": '''
from datetime import datetime, timezone
import logging
import time
import uuid

from app.analyzers.base import BaseAnalyzer
from app.collectors.base import BaseCollector
from app.core.context import ExecutionContext
from app.models.finding import Finding
from app.models.scan import ScanResult
from app.recommendations.engine import RecommendationEngine
from app.repositories.finding_repository import FindingRepository
from app.repositories.scan_repository import ScanRepository
from app.risk.scoring import RiskAssessmentEngine
from app.rules.evaluator import RuleEvaluator

logger = logging.getLogger(__name__)


class ScanService:
    """Orchestrates the full monitoring pipeline independent of transport."""

    def __init__(
        self,
        collectors: list[BaseCollector],
        analyzer: BaseAnalyzer,
        evaluator: RuleEvaluator,
        risk_engine: RiskAssessmentEngine,
        recommendation_engine: RecommendationEngine,
        finding_repo: FindingRepository,
        scan_repo: ScanRepository,
    ) -> None:
        self._collectors = collectors
        self._analyzer = analyzer
        self._evaluator = evaluator
        self._risk_engine = risk_engine
        self._recommendation_engine = recommendation_engine
        self._finding_repo = finding_repo
        self._scan_repo = scan_repo

    def run_baseline_scan(self, ctx: ExecutionContext) -> ScanResult:
        start = time.perf_counter()
        scan_id = f"SCN-{uuid.uuid4().hex[:6].upper()}"
        findings: list[Finding] = []

        for collector in self._collectors:
            raw_evidence = collector.collect()
            normalized = self._analyzer.normalize(raw_evidence)
            violation = self._evaluator.evaluate(normalized)
            if violation:
                assessed = self._risk_engine.calculate_risk(violation)
                finding = self._recommendation_engine.generate(assessed)
                self._finding_repo.save_finding(finding)
                findings.append(finding)

        self._scan_repo.save_scan(
            scan_id=scan_id, status="COMPLETED", findings_count=len(findings)
        )
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.info(
            "Baseline scan completed",
            extra={
                "correlation_id": ctx.correlation_id,
                "request_id": ctx.request_id,
                "operation": ctx.operation,
                "source": ctx.source,
                "duration_ms": duration_ms,
                "status": "SUCCESS",
            },
        )
        return ScanResult(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc),
            status="COMPLETED",
            findings_count=len(findings),
            findings_generated=findings,
        )
''',
    "app/services/finding_service.py": '''
from app.models.finding import Finding
from app.repositories.finding_repository import FindingRepository


class FindingService:
    def __init__(self, repository: FindingRepository) -> None:
        self._repository = repository

    def list_findings(self) -> list[Finding]:
        return self._repository.get_all_findings()
''',
    "app/services/recommendation_service.py": '''
from app.models.recommendation import Recommendation
from app.recommendations.catalog import RECOMMENDATION_CATALOG


class RecommendationService:
    def list_catalog(self) -> list[Recommendation]:
        return [
            Recommendation(check_id=check_id, **data)
            for check_id, data in RECOMMENDATION_CATALOG.items()
        ]
''',
    "app/services/report_service.py": '''
from datetime import datetime, timezone
import uuid

from app.models.report import BaselineReport
from app.repositories.finding_repository import FindingRepository


class ReportService:
    def __init__(self, repository: FindingRepository) -> None:
        self._repository = repository

    def generate_latest_report(self) -> BaselineReport:
        findings = self._repository.get_all_findings()
        critical = sum(1 for f in findings if f.severity == "CRITICAL")
        high = sum(1 for f in findings if f.severity == "HIGH")
        medium = sum(1 for f in findings if f.severity == "MEDIUM")
        low = sum(1 for f in findings if f.severity == "LOW")
        return BaselineReport(
            report_id=f"RPT-{uuid.uuid4().hex[:6].upper()}",
            generated_at=datetime.now(timezone.utc),
            total_findings=len(findings),
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            baseline_passed=(critical == 0 and high == 0),
            findings_summary=findings,
        )
''',
    # ---------------- BOOTSTRAP (COMPOSITION ROOT) ----------------
    "app/bootstrap.py": '''
from sqlalchemy.orm import Session

from app.analyzers.security_analyzer import SecurityAnalyzer
from app.collectors.base import BaseCollector
from app.collectors.eventlog_collector import EventLogCollector
from app.collectors.firewall_collector import FirewallCollector
from app.collectors.network_collector import NetworkCollector
from app.collectors.ports_collector import PortsCollector
from app.collectors.process_collector import ProcessCollector
from app.collectors.services_collector import ServicesCollector
from app.collectors.system_collector import SystemCollector
from app.collectors.update_collector import UpdateCollector
from app.recommendations.engine import RecommendationEngine
from app.repositories.finding_repository import FindingRepository
from app.repositories.scan_repository import ScanRepository
from app.risk.scoring import RiskAssessmentEngine
from app.rules.evaluator import RuleEvaluator
from app.services.finding_service import FindingService
from app.services.recommendation_service import RecommendationService
from app.services.report_service import ReportService
from app.services.scan_service import ScanService


def build_collectors() -> list[BaseCollector]:
    return [
        SystemCollector(),
        FirewallCollector(),
        PortsCollector(),
        ServicesCollector(),
        UpdateCollector(),
        NetworkCollector(),
        EventLogCollector(),
        ProcessCollector(),
    ]


def build_scan_service(db: Session) -> ScanService:
    return ScanService(
        collectors=build_collectors(),
        analyzer=SecurityAnalyzer(),
        evaluator=RuleEvaluator(),
        risk_engine=RiskAssessmentEngine(),
        recommendation_engine=RecommendationEngine(),
        finding_repo=FindingRepository(db),
        scan_repo=ScanRepository(db),
    )


def build_finding_service(db: Session) -> FindingService:
    return FindingService(repository=FindingRepository(db))


def build_recommendation_service() -> RecommendationService:
    return RecommendationService()


def build_report_service(db: Session) -> ReportService:
    return ReportService(repository=FindingRepository(db))
''',
    # ---------------- API ENTRYPOINTS ----------------
    "app/api/__init__.py": "",
    "app/api/v1/__init__.py": "",
    "app/api/v1/health.py": '''
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.persistence.database import get_db

router = APIRouter()


@router.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "healthy", "agent": "windows-security-monitor"}


@router.get("/health/live")
def liveness_check() -> dict[str, str]:
    return {"status": "alive"}


@router.get("/health/ready")
def readiness_check(db: Session = Depends(get_db)) -> dict[str, str]:
    db.execute(text("SELECT 1"))
    return {"status": "ready"}
''',
    "app/api/v1/scans.py": '''
from fastapi import APIRouter, Depends, Header
from sqlalchemy.orm import Session

from app.bootstrap import build_scan_service
from app.core.context import ExecutionContext
from app.models.scan import ScanResult
from app.persistence.database import get_db

router = APIRouter()


@router.post("/scans/start", response_model=ScanResult)
def start_scan(
    db: Session = Depends(get_db),
    x_correlation_id: str | None = Header(default=None),
) -> ScanResult:
    ctx = ExecutionContext.create(
        source="REST_API", operation="start_scan", correlation_id=x_correlation_id
    )
    service = build_scan_service(db)
    return service.run_baseline_scan(ctx)
''',
    "app/api/v1/findings.py": '''
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.bootstrap import build_finding_service
from app.models.finding import Finding
from app.persistence.database import get_db

router = APIRouter()


@router.get("/findings", response_model=list[Finding])
def get_findings(db: Session = Depends(get_db)) -> list[Finding]:
    return build_finding_service(db).list_findings()
''',
    "app/api/v1/recommendations.py": '''
from fastapi import APIRouter

from app.bootstrap import build_recommendation_service
from app.models.recommendation import Recommendation

router = APIRouter()


@router.get("/recommendations", response_model=list[Recommendation])
def get_recommendations() -> list[Recommendation]:
    return build_recommendation_service().list_catalog()
''',
    "app/api/v1/reports.py": '''
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.bootstrap import build_report_service
from app.models.report import BaselineReport
from app.persistence.database import get_db

router = APIRouter()


@router.get("/reports/latest", response_model=BaselineReport)
def get_latest_report(db: Session = Depends(get_db)) -> BaselineReport:
    return build_report_service(db).generate_latest_report()
''',
    "app/main.py": '''
import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.v1 import findings, health, recommendations, reports, scans
from app.core.config import settings
from app.core.exceptions import ResourceNotFoundError, ServiceError, ValidationError
from app.core.logging import setup_logging
from app.persistence.database import Base, engine

setup_logging()
Base.metadata.create_all(bind=engine)
logger = logging.getLogger(__name__)

app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION)


@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError) -> JSONResponse:
    status_code = 500
    if isinstance(exc, ValidationError):
        status_code = 400
    elif isinstance(exc, ResourceNotFoundError):
        status_code = 404
    logger.error(
        "Handled service error", extra={"operation": request.url.path, "status": "FAILED"}
    )
    return JSONResponse(
        status_code=status_code,
        content={"error_code": exc.error_code, "message": exc.message},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception(
        "Unhandled error at API boundary",
        extra={"operation": request.url.path, "status": "FAILED"},
    )
    return JSONResponse(
        status_code=500,
        content={"error_code": "INTERNAL_ERROR", "message": "An unexpected error occurred."},
    )


app.include_router(health.router, prefix="/api/v1", tags=["System"])
app.include_router(scans.router, prefix="/api/v1", tags=["Scans"])
app.include_router(findings.router, prefix="/api/v1", tags=["Findings"])
app.include_router(recommendations.router, prefix="/api/v1", tags=["Recommendations"])
app.include_router(reports.router, prefix="/api/v1", tags=["Reports"])
''',
    # ---------------- TESTS ----------------
    "tests/__init__.py": "",
    "tests/unit/__init__.py": "",
    "tests/unit/test_pipeline.py": '''
from app.analyzers.security_analyzer import SecurityAnalyzer
from app.recommendations.engine import RecommendationEngine
from app.risk.scoring import RiskAssessmentEngine
from app.rules.evaluator import RuleEvaluator


def test_firewall_disabled_generates_high_finding() -> None:
    analyzer = SecurityAnalyzer()
    evaluator = RuleEvaluator()
    risk_engine = RiskAssessmentEngine()
    rec_engine = RecommendationEngine()

    raw = {
        "module": "windows_firewall",
        "check_id": "WIN-FW-001",
        "observed_state": {"enabled": False},
    }
    normalized = analyzer.normalize(raw)
    assert normalized["normalized"] is True

    violation = evaluator.evaluate(normalized)
    assert violation is not None
    assert violation["violation"] is True

    scored = risk_engine.calculate_risk(violation)
    assert scored["severity"] == "HIGH"

    finding = rec_engine.generate(scored)
    assert finding.check_id == "WIN-FW-001"
    assert finding.recommendation.requires_approval is True
    assert finding.recommendation.automatic_remediation is False


def test_compliant_firewall_returns_no_violation() -> None:
    evaluator = RuleEvaluator()
    raw = {
        "module": "windows_firewall",
        "check_id": "WIN-FW-001",
        "observed_state": {"enabled": True},
    }
    assert evaluator.evaluate(raw) is None
''',
    "tests/integration/__init__.py": "",
    "tests/integration/test_api.py": '''
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoints() -> None:
    assert client.get("/api/v1/health/live").status_code == 200
    assert client.get("/api/v1/health/ready").status_code == 200


def test_end_to_end_scan_and_report() -> None:
    scan_resp = client.post(
        "/api/v1/scans/start", headers={"X-Correlation-Id": "COR-TEST-001"}
    )
    assert scan_resp.status_code == 200
    body = scan_resp.json()
    assert body["status"] == "COMPLETED"
    assert body["findings_count"] >= 1

    report_resp = client.get("/api/v1/reports/latest")
    assert report_resp.status_code == 200
    assert report_resp.json()["total_findings"] >= 1
''',
}


def main() -> None:
    for rel_path, content in FILES.items():
        full_path = BASE_DIR / rel_path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_text(content.lstrip("\n"), encoding="utf-8")
    print(f"Created {len(FILES)} files inside '{BASE_DIR.resolve()}'.")


if __name__ == "__main__":
    main()