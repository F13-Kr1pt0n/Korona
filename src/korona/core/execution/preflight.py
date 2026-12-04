"""Pre-execution validation checks.

P3-T05. Verifies that the environment can actually run the planned
scan: engine binaries are present and executable, the outdir is
writable, DNS can resolve, and (optionally) raw-socket privileges are
available.

The report is report-only by default — non-root is a warning, not an
error, because the argv builders downgrade to TCP-connect transparently.
Strict callers (compliance pipelines, ops gates) pass
``require_root=True`` to make the missing capability a hard failure.
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from korona.core.execution.capabilities import has_raw_socket
from korona.core.models.engine import EngineValidationSnapshot
from korona.core.models.scan import ScanConfig, ScanPlan
from korona.engines.registry import get_engine


class CheckResult(BaseModel):
    """Outcome of one preflight check."""

    model_config = ConfigDict(frozen=True)

    name: str
    passed: bool
    detail: str = ""
    validation: EngineValidationSnapshot | None = None


class PreflightReport(BaseModel):
    """Aggregated preflight outcome."""

    model_config = ConfigDict(frozen=True)

    ok: bool
    checks: list[CheckResult] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    runtime_capabilities: dict[str, bool] = Field(default_factory=dict)
    engine_validations: dict[str, EngineValidationSnapshot] = Field(default_factory=dict)
    engine_mismatches: dict[str, str] = Field(default_factory=dict)


def run_preflight(
    plan: ScanPlan,
    config: ScanConfig,
    *,
    require_root: bool = False,
    outdir: Path | None = None,
    dns_probe_host: str = "localhost",
    require_nse_data: bool = True,
) -> PreflightReport:
    """Run all preflight checks against ``plan`` + ``config``.

    Args:
        plan: the ScanPlan whose phases enumerate the engines we need.
        config: the resolved ScanConfig (for binary-path overrides).
        require_root: when True, missing raw-socket capability fails the
            run instead of merely warning.
        outdir: filesystem destination for scan output. Tested for
            write access. Defaults to ``config`` / plan outdir.
        dns_probe_host: hostname used for the DNS sanity check.
        require_nse_data: when False, skip NSE data checks for dry-run paths
            that do not invoke nmap subprocesses.
    """
    checks: list[CheckResult] = []
    errors: list[str] = []
    warnings: list[str] = []
    engine_validations: dict[str, EngineValidationSnapshot] = {}
    engine_mismatches: dict[str, str] = {}

    # 1) Engine binaries.
    for engine_name in _engines_in_plan(plan):
        result = _check_engine_binary(engine_name, plan, config)
        checks.append(result)
        if result.validation is not None:
            engine_validations[engine_name] = result.validation
            if result.validation.mismatch and result.validation.mismatch_reason:
                engine_mismatches[engine_name] = result.validation.mismatch_reason
        if not result.passed:
            errors.append(result.detail)

    # 2) Nmap service/script runtime data.
    if require_nse_data:
        nse_check = _check_nmap_nse_data(plan)
        if nse_check is not None:
            checks.append(nse_check)
            if not nse_check.passed:
                errors.append(nse_check.detail)

    # 3) Raw-socket capability.
    raw = has_raw_socket()
    if raw:
        checks.append(CheckResult(name="raw_socket", passed=True, detail="root: yes"))
    else:
        detail = (
            "raw sockets unavailable (non-root); nmap port_scan will fall "
            "back to TCP connect (-sT); os_detect requires root"
        )
        checks.append(CheckResult(name="raw_socket", passed=False, detail=detail))
        if require_root:
            errors.append(detail)
        else:
            warnings.append(detail)

    # 3) Outdir writability.
    chosen_outdir = outdir if outdir is not None else Path(plan.outdir)
    outdir_check = _check_outdir_writable(chosen_outdir)
    checks.append(outdir_check)
    if not outdir_check.passed:
        errors.append(outdir_check.detail)

    # 4) DNS sanity.
    dns_check = _check_dns(dns_probe_host)
    checks.append(dns_check)
    if not dns_check.passed:
        # DNS is informational unless config wants strict.
        warnings.append(dns_check.detail)

    runtime_capabilities = {"raw_socket": raw}
    return PreflightReport(
        ok=not errors,
        checks=checks,
        errors=errors,
        warnings=warnings,
        runtime_capabilities=runtime_capabilities,
        engine_validations=engine_validations,
        engine_mismatches=engine_mismatches,
    )


def _engines_in_plan(plan: ScanPlan) -> list[str]:
    """Return the sorted, deduplicated list of engine names used by ``plan``."""
    seen: set[str] = set()
    for phase in plan.phases:
        for command in phase.commands:
            if command.engine.name in ("nmap", "masscan"):
                seen.add(command.engine.name)
    return sorted(seen)


def _check_nmap_nse_data(plan: ScanPlan) -> CheckResult | None:
    """Fail early when planned nmap service/script phases need missing NSE data."""
    if not _plan_needs_nmap_nse_data(plan):
        return None

    datadir = _find_nmap_datadir()
    if datadir is None:
        return CheckResult(
            name="nmap_nse_data",
            passed=False,
            detail=(
                "nmap NSE runtime data unavailable for service/script phases: "
                "could not find nse_main.lua. Install the nmap data package "
                "(for example: nmap/nmap-common) or set NMAPDIR to a directory "
                "containing nse_main.lua before running service enumeration or scripts."
            ),
        )
    missing = [name for name in ("nse_main.lua", "nmap-services", "nmap-protocols")
               if not (datadir / name).is_file()]
    if missing:
        return CheckResult(
            name="nmap_nse_data",
            passed=False,
            detail=(
                f"nmap NSE runtime data incomplete in {datadir}: missing "
                f"{', '.join(missing)}. Install the nmap data package or set "
                "NMAPDIR to a complete nmap datadir."
            ),
        )
    return CheckResult(
        name="nmap_nse_data",
        passed=True,
        detail=str(datadir),
    )


def _plan_needs_nmap_nse_data(plan: ScanPlan) -> bool:
    """Return True when a planned nmap phase is known to initialize NSE."""
    for phase in plan.phases:
        if phase.kind not in {"service_enum", "scripts"}:
            continue
        for command in phase.commands:
            if command.engine.name == "nmap":
                return True
    return False


def _find_nmap_datadir() -> Path | None:
    """Locate nmap runtime data without adding any user-facing flags."""
    candidates: list[Path] = []
    env_dir = os.environ.get("NMAPDIR")
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    candidates.extend(
        Path(p) for p in (
            "/usr/share/nmap",
            "/usr/local/share/nmap",
            "/opt/homebrew/share/nmap",
            "/home/linuxbrew/.linuxbrew/share/nmap",
        )
    )
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        if resolved in seen:
            continue
        seen.add(resolved)
        if (resolved / "nse_main.lua").is_file():
            return resolved
    return None


def _check_engine_binary(engine_name: str, plan: ScanPlan, config: ScanConfig) -> CheckResult:
    """Verify the engine binary still matches the planned execution contract."""
    planned = plan.engine_provenance.get(engine_name)
    if planned is not None:
        return _check_planned_engine_binary(engine_name, planned.path, planned)
    return _check_engine_binary_legacy(engine_name, config)


def _check_planned_engine_binary(engine_name: str, planned_path: str, planned) -> CheckResult:
    path = Path(planned_path)
    try:
        resolved = path.expanduser().resolve(strict=True)
    except FileNotFoundError:
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=f"{engine_name} planned binary not found at {planned_path}",
            validation=EngineValidationSnapshot(
                path=planned_path,
                executable=False,
                matched_planned_identity=False,
                mismatch=True,
                mismatch_reason="not_found",
            ),
        )

    if not resolved.is_file():
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=f"{engine_name} planned binary at {resolved} is not a file",
            validation=EngineValidationSnapshot(
                path=str(resolved),
                executable=False,
                matched_planned_identity=False,
                mismatch=True,
                mismatch_reason="not_a_file",
            ),
        )
    if not _is_executable(resolved):
        stat_result = resolved.stat()
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=f"{engine_name} planned binary at {resolved} is not executable",
            validation=EngineValidationSnapshot(
                path=str(resolved),
                executable=False,
                matched_planned_identity=False,
                mismatch=True,
                mismatch_reason="not_executable",
                size=stat_result.st_size,
                mtime_ns=stat_result.st_mtime_ns,
                device=getattr(stat_result, "st_dev", None),
                inode=getattr(stat_result, "st_ino", None),
            ),
        )

    stat_result = resolved.stat()
    current_dev = getattr(stat_result, "st_dev", None)
    current_ino = getattr(stat_result, "st_ino", None)
    mismatches: list[str] = []
    if stat_result.st_size != planned.size:
        mismatches.append(f"size planned={planned.size} current={stat_result.st_size}")
    if stat_result.st_mtime_ns != planned.mtime_ns:
        mismatches.append(
            f"mtime_ns planned={planned.mtime_ns} current={stat_result.st_mtime_ns}"
        )
    if planned.device is not None and current_dev != planned.device:
        mismatches.append(f"device planned={planned.device} current={current_dev}")
    if planned.inode is not None and current_ino != planned.inode:
        mismatches.append(f"inode planned={planned.inode} current={current_ino}")
    if mismatches:
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=(
                f"{engine_name} planned binary provenance mismatch at {resolved}: "
                + ", ".join(mismatches)
            ),
            validation=EngineValidationSnapshot(
                path=str(resolved),
                executable=True,
                matched_planned_identity=False,
                mismatch=True,
                mismatch_reason=", ".join(mismatches),
                size=stat_result.st_size,
                mtime_ns=stat_result.st_mtime_ns,
                device=current_dev,
                inode=current_ino,
            ),
        )

    return CheckResult(
        name=f"{engine_name}_binary",
        passed=True,
        detail=str(resolved),
        validation=EngineValidationSnapshot(
            path=str(resolved),
            executable=True,
            matched_planned_identity=True,
            mismatch=False,
            mismatch_reason=None,
            size=stat_result.st_size,
            mtime_ns=stat_result.st_mtime_ns,
            device=current_dev,
            inode=current_ino,
            # Execution provenance captured at scan time: which host resolved
            # and will run this exact binary (kept out of plan_id by design).
            host=socket.gethostname(),
        ),
    )


def _check_engine_binary_legacy(engine_name: str, config: ScanConfig) -> CheckResult:
    """Compatibility path for synthetic tests/plans that predate plan provenance."""
    engine = get_engine(engine_name)
    path = engine.resolve_binary(config.engine)
    if path is None:
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=(
                f"{engine_name} binary not found on PATH and no "
                f"{engine_name}_path override set"
            ),
        )
    if not path.exists():
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=f"{engine_name} binary not found at {path}",
        )
    if not _is_executable(path):
        return CheckResult(
            name=f"{engine_name}_binary",
            passed=False,
            detail=f"{engine_name} binary at {path} is not executable",
        )
    return CheckResult(
        name=f"{engine_name}_binary",
        passed=True,
        detail=str(path),
    )


def _is_executable(path: Path) -> bool:
    import os

    return os.access(str(path), os.X_OK)


def _check_outdir_writable(outdir: Path) -> CheckResult:
    """Verify the outdir exists (or can be created) and is writable."""
    try:
        outdir.mkdir(parents=True, exist_ok=True)
    except (OSError, PermissionError) as exc:
        return CheckResult(
            name="outdir_writable",
            passed=False,
            detail=f"cannot create outdir {outdir}: {exc}",
        )

    probe = outdir / ".korona-preflight"
    try:
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except (OSError, PermissionError) as exc:
        return CheckResult(
            name="outdir_writable",
            passed=False,
            detail=f"outdir {outdir} is not writable: {exc}",
        )

    return CheckResult(
        name="outdir_writable",
        passed=True,
        detail=str(outdir),
    )


def _check_dns(host: str) -> CheckResult:
    """Sanity-check DNS by resolving a known host."""
    try:
        socket.gethostbyname(host)
    except OSError as exc:
        return CheckResult(
            name="dns",
            passed=False,
            detail=f"DNS lookup for {host!r} failed: {exc}",
        )
    return CheckResult(name="dns", passed=True, detail=f"resolved {host!r}")


__all__ = ["CheckResult", "PreflightReport", "run_preflight"]
