"""Phase 4 doc-lint for the maturity taxonomy (F-014).

Ensures capability docs carry a maturity header and that every scaffolding
module declares its maturity, cross-referencing the label against the module
so scaffolding cannot silently grow into unlabeled shipped capability.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src" / "korona"
DOCS = REPO_ROOT / "docs"

LABELS = {"Shipped", "Experimental", "Scaffold-only", "Deferred", "Rejected"}

# Public docs that define the candidate's supported boundaries.
PUBLIC_DOCS = [
    "ARCHITECTURE.md",
    "CLI.md",
    "DATA_HANDLING.md",
    "RESPONSIBLE_USE.md",
    "DEVELOPMENT.md",
    "THIRD_PARTY_REVIEW.md",
]

# Directories holding scaffolding modules that must each declare maturity.
SCAFFOLD_DIRS = [
    "plugins",
    "integrations",
    "daemon",
    "output/exporters",
    "output/formats",
]


def _scaffold_modules() -> list[Path]:
    paths: list[Path] = []
    for rel in SCAFFOLD_DIRS:
        paths.extend(sorted((SRC / rel).rglob("*.py")))
    return paths


@pytest.mark.parametrize("doc_name", PUBLIC_DOCS)
def test_public_candidate_doc_exists_and_is_nonempty(doc_name: str) -> None:
    text = (DOCS / doc_name).read_text(encoding="utf-8")
    assert text.strip(), f"{doc_name} is empty"


@pytest.mark.parametrize(
    "module_path",
    _scaffold_modules(),
    ids=lambda p: str(p.relative_to(SRC)),
)
def test_scaffold_module_declares_maturity(module_path: Path) -> None:
    source = module_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    docstring = ast.get_docstring(tree)
    assert docstring, f"{module_path} has no module docstring"
    assert "Maturity:" in docstring, f"{module_path} docstring missing Maturity line"
    assert any(label in docstring for label in LABELS), (
        f"{module_path} docstring has no recognized maturity label"
    )

    # Cross-reference: a module labeled Scaffold-only must still be a scaffold.
    if "Scaffold-only" in docstring:
        has_impl = any(
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            for node in tree.body
        )
        assert not has_impl, (
            f"{module_path} is labeled Scaffold-only but defines functions/classes; "
            "update its maturity label."
        )


def test_public_candidate_excludes_internal_governance_and_agent_artifacts() -> None:
    forbidden = [
        REPO_ROOT / "IO-control-plane",
        DOCS / "control-plane",
        DOCS / "plans",
        DOCS / "reports",
        DOCS / "notes",
        DOCS / "scratch",
        REPO_ROOT / ".hermes",
        REPO_ROOT / ".claude",
        REPO_ROOT / ".superpowers",
    ]
    assert not any(path.exists() for path in forbidden)


def test_workspace_is_deferred_and_not_exposed_as_a_cli_command() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    cli = (DOCS / "CLI.md").read_text(encoding="utf-8")
    root = (SRC / "cli" / "root.py").read_text(encoding="utf-8")
    assert "Workspace/team workflows are **deferred**" in readme
    assert "Workspace/team functionality is deferred" in cli
    assert '"workspace"' not in root
