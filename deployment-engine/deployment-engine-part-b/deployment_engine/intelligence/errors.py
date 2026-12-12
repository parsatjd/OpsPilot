from __future__ import annotations

from ..errors import DeploymentEngineError


class IntelligenceError(DeploymentEngineError):
    """Base error for project intelligence operations."""


class ScanError(IntelligenceError):
    """Raised when project scanning fails."""


class DetectionError(IntelligenceError):
    """Raised when technology detection fails."""


class DependencyAnalysisError(IntelligenceError):
    """Raised when dependency analysis fails."""


class RuntimeAnalysisError(IntelligenceError):
    """Raised when runtime analysis fails."""


class ServiceDiscoveryError(IntelligenceError):
    """Raised when service discovery fails."""


class AIAnalysisError(IntelligenceError):
    """Raised when optional AI analysis fails."""


class ReportError(IntelligenceError):
    """Raised when an intelligence report cannot be generated."""