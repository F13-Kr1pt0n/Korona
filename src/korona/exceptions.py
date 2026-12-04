"""Project module."""


class KoronaError(Exception):
    pass


class ConfigError(KoronaError):
    pass


class ConfigParseError(ConfigError):
    pass


class ConfigNotFoundError(ConfigError):
    pass


class PlanningError(KoronaError):
    """Base class for failures in the planning pipeline."""


class TargetSyntaxError(PlanningError):
    """Raised when a raw target string can't be parsed (bad CIDR, bad host)."""


class TargetExcludedError(PlanningError):
    """Raised when a target is blacklisted or fails a whitelist check."""


class TargetCapExceeded(PlanningError):
    """Raised when expanded targets exceed the configured ``max_targets`` cap.

    Enforced during and after expansion so that a single broad CIDR or range
    cannot silently explode into a scan far larger than the operator approved.
    """


class PortRangeError(PlanningError):
    """Raised when a port spec contains an invalid range or out-of-bounds port."""


class UnknownPresetError(PlanningError):
    """Raised when a port preset name isn't in spec/presets.py."""


class StorageError(KoronaError):
    """Base class for SQLite storage layer failures."""


class DiffError(KoronaError):
    """Base class for baseline-diff failures."""


class CrossPlanDiffError(DiffError):
    """Raised when two runs being compared have different scan_ids."""


class NoParsedDataError(DiffError):
    """Raised when a run has no parsed_hosts rows (typically --no-db)."""
