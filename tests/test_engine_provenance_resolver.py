from __future__ import annotations

import stat
from pathlib import Path

import pytest

from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.engine_provenance import (
    EngineResolutionError,
    resolve_engine_provenance,
    resolve_required_engine_provenance,
)
from korona.core.planning.engine_selector import select_engine
from korona.core.planning.planner import build_plan
from korona.core.planning.port_resolver import resolve_ports
from korona.core.planning.target_resolver import resolve_targets


def _make_executable(path: Path, content: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _cfg(*, engine: str = "nmap", nmap_path: Path | None = None, masscan_path: Path | None = None) -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=["192.0.2.1"]),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(engine=engine, nmap_path=nmap_path, masscan_path=masscan_path),
    )


def test_resolve_engine_provenance_honors_override_and_canonicalizes_path(tmp_path: Path) -> None:
    real_binary = _make_executable(tmp_path / "bin" / "real-nmap")
    override_link = tmp_path / "override-nmap"
    override_link.parent.mkdir(parents=True, exist_ok=True)
    override_link.symlink_to(real_binary)

    provenance = resolve_engine_provenance("nmap", EngineConfig(nmap_path=override_link))

    assert provenance.name == "nmap"
    assert provenance.source == "override"
    assert provenance.path == str(real_binary.resolve())
    assert provenance.size == real_binary.stat().st_size
    assert provenance.mtime_ns == real_binary.stat().st_mtime_ns



def test_resolve_engine_provenance_uses_path_lookup_once(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = _make_executable(tmp_path / "nmap")
    calls: list[str] = []

    def fake_which(name: str) -> str:
        calls.append(name)
        return str(binary)

    monkeypatch.setattr("korona.core.planning.engine_provenance.shutil.which", fake_which)

    provenance = resolve_engine_provenance("nmap", EngineConfig())

    assert provenance.source == "PATH"
    assert provenance.path == str(binary.resolve())
    assert calls == ["nmap"]



def test_resolve_engine_provenance_rejects_missing_override(tmp_path: Path) -> None:
    missing = tmp_path / "missing-nmap"

    with pytest.raises(EngineResolutionError) as excinfo:
        resolve_engine_provenance("nmap", EngineConfig(nmap_path=missing))

    err = excinfo.value
    assert err.engine_name == "nmap"
    assert err.source == "override"
    assert err.reason == "not_found"
    assert err.override_value == str(missing)



def test_resolve_required_engine_provenance_resolves_hybrid_once_per_engine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    nmap = _make_executable(tmp_path / "nmap")
    masscan = _make_executable(tmp_path / "masscan")
    calls: list[str] = []

    def fake_which(name: str) -> str | None:
        calls.append(name)
        if name == "nmap":
            return str(nmap)
        if name == "masscan":
            return str(masscan)
        return None

    monkeypatch.setattr("korona.core.planning.engine_provenance.shutil.which", fake_which)

    cfg = _cfg(engine="hybrid")
    targets = resolve_targets(cfg.targets)
    ports = resolve_ports(cfg.ports)
    engine_choice = select_engine(cfg, targets, ports)

    provenance = resolve_required_engine_provenance(cfg, engine_choice)

    assert set(provenance) == {"nmap", "masscan"}
    assert calls == ["masscan", "nmap"]



def test_build_plan_fails_before_phase_build_when_engine_resolution_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(engine="nmap")

    monkeypatch.setattr(
        "korona.core.planning.planner.resolve_required_engine_provenance",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            EngineResolutionError(
                engine_name="nmap",
                source="PATH",
                reason="not_found",
                candidate_path=None,
                override_value=None,
            )
        ),
    )

    with pytest.raises(EngineResolutionError, match="nmap"):
        build_plan(cfg)


def test_build_plan_records_engine_provenance_and_resolved_argv0(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    nmap = _make_executable(tmp_path / "bin" / "nmap")

    monkeypatch.setattr(
        "korona.core.planning.engine_provenance.shutil.which",
        lambda name: str(nmap) if name == "nmap" else None,
    )

    plan = build_plan(_cfg(engine="nmap"), outdir=str(tmp_path / "out"))

    assert plan.engine_provenance["nmap"].path == str(nmap.resolve())
    executable_phases = [phase for phase in plan.phases if phase.commands[0].argv]
    assert executable_phases
    for phase in executable_phases:
        cmd = phase.commands[0]
        assert cmd.engine.path == str(nmap.resolve())
        assert cmd.argv[0] == str(nmap.resolve())
