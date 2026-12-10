class DeploymentEngineError(Exception):
    """Base exception for expected application errors."""


class IntakeError(DeploymentEngineError):
    """Raised when source intake cannot safely complete."""


class ValidationError(DeploymentEngineError):
    """Raised when a source fails validation."""


class SnapshotError(DeploymentEngineError):
    """Raised when a snapshot cannot be created or verified."""


class ManifestError(DeploymentEngineError):
    """Raised when a manifest cannot be written or read."""
