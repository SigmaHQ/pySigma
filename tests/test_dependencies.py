"""
Checks that the sigma package only imports modules from the standard library, from itself or from
declared runtime dependencies. Development dependencies are installed in the test environment, so
an undeclared runtime import would otherwise only fail in user installations.
"""

import ast
import importlib.metadata
import re
import sys
import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
SIGMA_ROOT = PROJECT_ROOT / "sigma"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_dependencies() -> set[str]:
    with open(PROJECT_ROOT / "pyproject.toml", "rb") as f:
        pyproject = tomllib.load(f)
    dependencies = pyproject["tool"]["poetry"]["dependencies"]
    return {normalize(name) for name in dependencies if name != "python"}


def is_type_checking_block(node: ast.AST) -> bool:
    return isinstance(node, ast.If) and (
        (isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING")
        or (isinstance(node.test, ast.Attribute) and node.test.attr == "TYPE_CHECKING")
    )


def handles_import_error(node: ast.AST) -> bool:
    if not isinstance(node, ast.Try):
        return False
    for handler in node.handlers:
        names = []
        if isinstance(handler.type, ast.Name):
            names = [handler.type.id]
        elif isinstance(handler.type, ast.Tuple):
            names = [e.id for e in handler.type.elts if isinstance(e, ast.Name)]
        if {"ImportError", "ModuleNotFoundError"} & set(names):
            return True
    return False


def runtime_imports(tree: ast.AST) -> set[str]:
    """Top-level module names imported at runtime, excluding TYPE_CHECKING and optional imports."""
    result: set[str] = set()

    def walk(node: ast.AST) -> None:
        if is_type_checking_block(node):
            for child in node.orelse:
                walk(child)
            return
        if handles_import_error(node):
            return
        if isinstance(node, ast.Import):
            result.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            result.add(node.module.split(".")[0])
        for child in ast.iter_child_nodes(node):
            walk(child)

    walk(tree)
    return result


def test_runtime_imports_are_declared_dependencies():
    declared = declared_dependencies()
    distributions = importlib.metadata.packages_distributions()
    undeclared = []
    for path in sorted(SIGMA_ROOT.rglob("*.py")):
        for module in runtime_imports(ast.parse(path.read_text(encoding="utf-8"))):
            if module in sys.stdlib_module_names or module in ("sigma", "__future__"):
                continue
            providers = {normalize(d) for d in distributions.get(module, [])}
            if not providers & declared:
                undeclared.append(f"{path.relative_to(PROJECT_ROOT)}: {module}")
    assert undeclared == [], "Imports of undeclared dependencies:\n" + "\n".join(undeclared)
