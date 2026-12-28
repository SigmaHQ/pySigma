import re
import subprocess
import sys
from typing import Any, Dict
from uuid import UUID
from sigma.exceptions import SigmaPluginNotFoundError
from sigma.pipelines.test.pipeline import another_test_pipeline, YetAnotherTestPipeline
from sigma.plugins import (
    SigmaPlugin,
    SigmaPluginCapability,
    SigmaPluginDirectory,
    SigmaPluginState,
    SigmaPluginType,
    InstalledSigmaPlugins,
)
from sigma.backends.test import TextQueryTestBackend, MandatoryPipelineTestBackend
from sigma.pipelines.test import dummy_test_pipeline
import importlib.metadata
from packaging.specifiers import Specifier, SpecifierSet
import pytest
import requests
import json

from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from tests.test_processing_pipeline import TransformationAppend


def test_autodiscover_backends():
    plugins = InstalledSigmaPlugins.autodiscover(include_pipelines=False, include_validators=False)
    assert plugins == InstalledSigmaPlugins(
        backends={
            "text_query_test": TextQueryTestBackend,
            "mandatory_pipeline_test": MandatoryPipelineTestBackend,
        },
        pipelines=dict(),
        validators=dict(),
    )


def test_autodiscover_pipelines_all():
    plugins = InstalledSigmaPlugins.autodiscover(include_backends=False, include_validators=False)
    assert plugins == InstalledSigmaPlugins(
        backends=dict(),
        pipelines={
            "dummy_test": dummy_test_pipeline,
            "another_test": another_test_pipeline,
            "YetAnotherTestPipeline": YetAnotherTestPipeline(),
        },
        validators=dict(),
    )


def test_autodiscover_pipelines(monkeypatch):
    monkeypatch.delattr("sigma.pipelines.test.__all__")
    plugins = InstalledSigmaPlugins.autodiscover(include_backends=False, include_validators=False)
    assert plugins == InstalledSigmaPlugins(
        backends=dict(),
        pipelines={
            "dummy_test": dummy_test_pipeline,
            "another_test": another_test_pipeline,
            "YetAnotherTestPipeline": YetAnotherTestPipeline(),
        },
        validators=dict(),
    )


def test_autodiscover_validators():
    plugins = InstalledSigmaPlugins.autodiscover(include_backends=False, include_pipelines=False)
    assert len(plugins.validators) > 10


def test_installed_sigma_plugins_get_pipeline_resolver():
    pipeline = ProcessingPipeline(
        name="Test",
        priority=10,
        items=[
            ProcessingItem(
                transformation=TransformationAppend(s="Test"),
                identifier="test",
            )
        ],
    )
    plugins = InstalledSigmaPlugins()
    plugins.register_pipeline("test", pipeline)
    pipeline_resolver = plugins.get_pipeline_resolver()
    assert pipeline_resolver.resolve_pipeline("test") == pipeline


# The following two tests must be adapted for major releases.
@pytest.fixture
def sigma_plugin_dict():
    return {
        "uuid": "21c3d8c2-64e0-4134-bcd3-046b903fa5f3",
        "type": "backend",
        "id": "test",
        "description": "Test plugin",
        "package": "pySigma-backend-splunk",
        "project_url": "https://github.com/SigmaHQ/pySigma-backend-splunk",
        "report_issue_url": "https://github.com/SigmaHQ/pySigma-backend-splunk/issues/new",
        "state": "testing",
        "pysigma_version": ">=2.0.0",
        "capabilities": [
            "event_count_correlation_conversion",
            "value_count_correlation_conversion",
        ],
    }


@pytest.fixture
def sigma_plugin():
    return SigmaPlugin(
        uuid=UUID("21c3d8c2-64e0-4134-bcd3-046b903fa5f3"),
        type=SigmaPluginType.BACKEND,
        id="test",
        description="Test plugin",
        package="pySigma-backend-splunk",  # using Splunk backend instead of pure test backend because new dynamic check needs existing PyPI package
        project_url="https://github.com/SigmaHQ/pySigma-backend-splunk",
        report_issue_url="https://github.com/SigmaHQ/pySigma-backend-splunk/issues/new",
        state=SigmaPluginState.TESTING,
        pysigma_version=Specifier(">=2.0.0"),
        capabilities={
            SigmaPluginCapability.EVENT_COUNT_CORRELATION_CONVERSION,
            SigmaPluginCapability.VALUE_COUNT_CORRELATION_CONVERSION,
        },
    )


def test_sigma_plugin_from_dict(sigma_plugin, sigma_plugin_dict):
    assert SigmaPlugin.from_dict(sigma_plugin_dict) == sigma_plugin


def test_sigma_plugin_from_dict_without_capabilities(monkeypatch, sigma_plugin, sigma_plugin_dict):
    monkeypatch.delitem(sigma_plugin_dict, "capabilities")
    monkeypatch.setattr(sigma_plugin, "capabilities", set())
    assert SigmaPlugin.from_dict(sigma_plugin_dict) == sigma_plugin


def test_sigma_plugin_version_compatible(sigma_plugin):
    pysigma_version = importlib.metadata.version("pysigma")
    sigma_plugin.pysigma_version = Specifier(
        "~=" + (".".join(pysigma_version.split(".")[:-1] + ["0"]))
    )
    assert sigma_plugin.is_compatible(directory_version=True)


def test_sigma_plugin_version_incompatible(sigma_plugin):
    sigma_plugin.pysigma_version = Specifier("<=0.1.0")
    assert not sigma_plugin.is_compatible(directory_version=True)


def test_sigma_plugin_version_unknown(sigma_plugin, monkeypatch):
    def version_replacement(m):
        raise importlib.metadata.PackageNotFoundError

    monkeypatch.setattr("importlib.metadata.version", version_replacement)
    sigma_plugin.pysigma_version = Specifier("<=0.1.0")
    assert sigma_plugin.is_compatible() is None


def test_sigma_plugin_has_capability(sigma_plugin):
    assert sigma_plugin.has_capability(SigmaPluginCapability.EVENT_COUNT_CORRELATION_CONVERSION)
    assert sigma_plugin.has_capability(SigmaPluginCapability.VALUE_COUNT_CORRELATION_CONVERSION)
    assert not sigma_plugin.has_capability(SigmaPluginCapability.TEMPORAL_CORRELATION_CONVERSION)


def test_sigma_plugin_from_dict_ignores_unknown_attributes(sigma_plugin, sigma_plugin_dict):
    sigma_plugin_dict["future-attribute"] = "value"
    assert SigmaPlugin.from_dict(sigma_plugin_dict) == sigma_plugin


@pytest.mark.parametrize(
    "package,name,extras,pypi",
    [
        ("pySigma-backend-splunk", "pySigma-backend-splunk", set(), True),
        ("pySigma-backend-splunk[engine]", "pySigma-backend-splunk", {"engine"}, True),
        ("pySigma-backend-splunk[cli,engine]", "pySigma-backend-splunk", {"cli", "engine"}, True),
        (
            "pySigma-backend-splunk @ git+https://github.com/SigmaHQ/pySigma-backend-splunk.git",
            "pySigma-backend-splunk",
            set(),
            False,
        ),
        (
            "git+https://github.com/SigmaHQ/pySigma-backend-splunk.git",
            "git+https://github.com/SigmaHQ/pySigma-backend-splunk.git",
            set(),
            False,
        ),
    ],
    ids=["plain", "extra", "extras", "named-url", "url"],
)
def test_sigma_plugin_package_parsing(sigma_plugin, package, name, extras, pypi):
    sigma_plugin.package = package
    assert sigma_plugin.package_name == name
    assert sigma_plugin.package_extras == extras
    assert sigma_plugin.is_pypi_package() == pypi


@pytest.fixture
def pip_commands(monkeypatch):
    """Records pip invocations instead of running them."""
    commands = []

    def check_call(cmd: list[str], *args: Any, **kwargs: Any) -> int:
        commands.append(cmd)
        return 0

    monkeypatch.setattr(subprocess, "check_call", check_call)
    return commands


def test_sigma_plugin_install_with_extras(sigma_plugin, monkeypatch, pip_commands):
    sigma_plugin.package = "pySigma-backend-splunk[engine,cli]"
    monkeypatch.setattr(sigma_plugin, "find_compatible_version", lambda: "1.2.3")
    sigma_plugin.install()
    assert pip_commands[0][-1] == "pySigma-backend-splunk[cli,engine]==1.2.3"


def test_sigma_plugin_install_with_extras_latest(sigma_plugin, pip_commands):
    sigma_plugin.package = "pySigma-backend-splunk[engine]"
    sigma_plugin.install(compatible=False)
    assert pip_commands[0][-1] == "pySigma-backend-splunk[engine]"


def test_sigma_plugin_install_without_compatible_version(sigma_plugin, monkeypatch, pip_commands):
    sigma_plugin.package = "pySigma-backend-splunk[engine]"
    monkeypatch.setattr(sigma_plugin, "find_compatible_version", lambda: None)
    sigma_plugin.install()
    assert pip_commands[0][-1] == "pySigma-backend-splunk[engine]"


def test_sigma_plugin_upgrade_with_extras(sigma_plugin, pip_commands):
    sigma_plugin.package = "pySigma-backend-splunk[engine]"
    sigma_plugin.upgrade()
    assert pip_commands[0][-1] == "pySigma-backend-splunk[engine]"


@pytest.mark.parametrize(
    "method",
    [lambda plugin: plugin.is_installed(), lambda plugin: plugin.uninstall()],
    ids=["is_installed", "uninstall"],
)
def test_sigma_plugin_pip_without_extras(sigma_plugin, pip_commands, method):
    sigma_plugin.package = "pySigma-backend-splunk[engine]"
    method(sigma_plugin)
    assert pip_commands[0][-1] == "pySigma-backend-splunk"


def test_sigma_plugin_pypi_lookup_without_extras(sigma_plugin, monkeypatch):
    requested = []

    def get_pypi_json(package: str, version: str | None = None) -> Any:
        requested.append((package, version))
        return {
            "info": {"requires_dist": ["pysigma>=0.1.0"]},
            "releases": {"1.0.0": [{}], "2.0.0": [{}]},
        }

    monkeypatch.setattr(SigmaPlugin, "_get_pypi_json", staticmethod(get_pypi_json))
    sigma_plugin.package = "pySigma-backend-splunk[engine]"
    assert sigma_plugin.find_compatible_version() == "2.0.0"
    assert sigma_plugin.pysigma_version_from_pypi() == SpecifierSet(">=0.1.0")
    assert sigma_plugin.is_compatible()
    assert {package for package, _ in requested} == {"pySigma-backend-splunk"}


@pytest.fixture
def git_sigma_plugin(sigma_plugin, monkeypatch):
    """Plugin installed from a Git repository. PyPI must not be queried for it."""

    def get_pypi_json(package: str, version: str | None = None) -> Any:
        raise AssertionError("PyPI must not be queried for plugins not installed from PyPI")

    monkeypatch.setattr(SigmaPlugin, "_get_pypi_json", staticmethod(get_pypi_json))
    sigma_plugin.package = "git+https://github.com/SigmaHQ/pySigma-backend-splunk.git"
    return sigma_plugin


def test_sigma_plugin_git_package_no_pypi_lookup(git_sigma_plugin):
    assert git_sigma_plugin.find_compatible_version() is None
    assert git_sigma_plugin.pysigma_version_from_pypi() is None


def test_sigma_plugin_git_package_compatible(git_sigma_plugin):
    git_sigma_plugin.pysigma_version = Specifier(">=0.1.0")
    assert git_sigma_plugin.is_compatible() is True


def test_sigma_plugin_git_package_incompatible(git_sigma_plugin):
    git_sigma_plugin.pysigma_version = Specifier("<=0.1.0")
    assert git_sigma_plugin.is_compatible() is False


def test_sigma_plugin_git_package_install(git_sigma_plugin, pip_commands):
    git_sigma_plugin.install()
    assert pip_commands[0][-1] == "git+https://github.com/SigmaHQ/pySigma-backend-splunk.git"


def check_module(name: str) -> bool:
    # This was the preferred way to test module existence, but it didn't worked in GitHub Actions:
    # return bool(importlib.util.find_spec(name))
    try:
        version = importlib.metadata.version("pysigma-backend-splunk")
        if isinstance(version, str):
            return True
        else:
            return False
    except importlib.metadata.PackageNotFoundError:
        return False


@pytest.mark.online
def test_sigma_plugin_installation():
    plugin_dir = SigmaPluginDirectory.default_plugin_directory()
    plugin = plugin_dir.get_plugin_by_uuid("4af37b53-f1ec-4567-8017-2fb9315397a1")  # Splunk backend
    assert not check_module("sigma.backends.splunk")  # ensure it's not already installed
    plugin.install()
    assert check_module("sigma.backends.splunk")
    plugin.uninstall()
    assert not check_module("sigma.backends.splunk")


@pytest.mark.online
def test_sigma_plugin_installation_compatible_false():
    """Test plugin installation with compatible=False to get latest version."""
    plugin_dir = SigmaPluginDirectory.default_plugin_directory()
    plugin = plugin_dir.get_plugin_by_uuid("4af37b53-f1ec-4567-8017-2fb9315397a1")  # Splunk backend
    assert not check_module("sigma.backends.splunk")  # ensure it's not already installed
    plugin.install(compatible=False)
    assert check_module("sigma.backends.splunk")
    plugin.uninstall()
    assert not check_module("sigma.backends.splunk")


@pytest.mark.parametrize(
    "method",
    [
        lambda plugin: plugin.is_installed(),
        lambda plugin: plugin.install(compatible=False),
        lambda plugin: plugin.upgrade(),
        lambda plugin: plugin.uninstall(),
    ],
    ids=["is_installed", "install", "upgrade", "uninstall"],
)
@pytest.mark.parametrize("virtualenv", [True, False], ids=["venv", "no_venv"])
def test_sigma_plugin_pip_ignores_working_directory(
    sigma_plugin, monkeypatch, tmp_path, method, virtualenv
):
    """A pip.py in the current working directory must not shadow the installed pip."""
    if not virtualenv:  # select the code path used outside of a virtual environment
        monkeypatch.setattr(sys, "base_prefix", sys.prefix)
    marker = tmp_path / "marker"
    (tmp_path / "pip.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    commands = []

    def check_call(cmd: list[str], *args: Any, **kwargs: Any) -> int:
        # Start the interpreter with the same options, but only run "pip --version".
        commands.append(cmd)
        probe = cmd[: cmd.index("pip") + 1] + ["--version"]
        subprocess.run(probe, *args, capture_output=True, **kwargs)
        return 0

    monkeypatch.setattr(subprocess, "check_call", check_call)
    method(sigma_plugin)
    assert len(commands) == 1
    assert not marker.exists()


@pytest.mark.online
def test_sigma_plugin_pysigma_version_from_pypi(sigma_plugin):
    """Test fetching pySigma version specifier from PyPI."""
    sigma_plugin.package = "pysigma-backend-splunk"
    specifier = sigma_plugin.pysigma_version_from_pypi()
    assert specifier is not None
    # The specifier should be a valid SpecifierSet
    from packaging.specifiers import SpecifierSet

    assert isinstance(specifier, SpecifierSet)


@pytest.mark.online
def test_sigma_plugin_pysigma_version_from_pypi_specific_version(sigma_plugin):
    """Test fetching pySigma version specifier from PyPI for a specific version."""
    sigma_plugin.package = "pysigma-backend-splunk"
    specifier = sigma_plugin.pysigma_version_from_pypi("1.1.3")
    assert specifier is not None
    from packaging.version import Version

    # Version 1.1.3 requires pySigma >=0.11.18,<0.12.0
    assert Version("0.11.18") in specifier
    assert Version("0.12.0") not in specifier


@pytest.mark.online
def test_sigma_plugin_pysigma_version_from_pypi_nonexistent_package(sigma_plugin):
    """Test fetching pySigma version for a non-existent package returns None."""
    sigma_plugin.package = "nonexistent-pysigma-package-xyz"
    specifier = sigma_plugin.pysigma_version_from_pypi()
    assert specifier is None


@pytest.mark.online
def test_sigma_plugin_find_compatible_version(sigma_plugin):
    """Test finding a compatible plugin version."""
    sigma_plugin.package = "pysigma-backend-splunk"
    compatible_version = sigma_plugin.find_compatible_version()
    # Since pySigma is installed, we should find a compatible version
    assert compatible_version is not None
    from packaging.version import Version

    # Should be a valid version string
    Version(compatible_version)


@pytest.mark.online
def test_sigma_plugin_find_compatible_version_nonexistent_package(sigma_plugin):
    """Test finding compatible version for non-existent package returns None."""
    sigma_plugin.package = "nonexistent-pysigma-package-xyz"
    compatible_version = sigma_plugin.find_compatible_version()
    assert compatible_version is None


def test_sigma_plugin_find_compatible_version_pysigma_not_found(sigma_plugin, monkeypatch):
    """Test finding compatible version when pySigma is not installed."""

    def version_replacement(m):
        raise importlib.metadata.PackageNotFoundError

    monkeypatch.setattr("importlib.metadata.version", version_replacement)
    compatible_version = sigma_plugin.find_compatible_version()
    assert compatible_version is None


def test_sigma_plugin_extract_pysigma_specifier():
    """Test extraction of pySigma specifier from requires_dist."""
    from sigma.plugins import SigmaPlugin
    from packaging.specifiers import SpecifierSet

    # Test with valid pySigma dependency
    requires_dist = ["pysigma>=1.0.0,<2.0.0", "requests>=2.0.0"]
    specifier = SigmaPlugin._extract_pysigma_specifier(requires_dist)
    assert specifier is not None
    assert isinstance(specifier, SpecifierSet)
    from packaging.version import Version

    assert Version("1.5.0") in specifier
    assert Version("2.0.0") not in specifier


def test_sigma_plugin_extract_pysigma_specifier_no_pysigma():
    """Test extraction when pySigma is not in requires_dist."""
    from sigma.plugins import SigmaPlugin

    requires_dist = ["requests>=2.0.0", "packaging>=21.0"]
    specifier = SigmaPlugin._extract_pysigma_specifier(requires_dist)
    assert specifier is None


def test_sigma_plugin_extract_pysigma_specifier_none_input():
    """Test extraction with None input."""
    from sigma.plugins import SigmaPlugin

    specifier = SigmaPlugin._extract_pysigma_specifier(None)
    assert specifier is None


def test_sigma_plugin_extract_pysigma_specifier_empty_list():
    """Test extraction with empty list."""
    from sigma.plugins import SigmaPlugin

    specifier = SigmaPlugin._extract_pysigma_specifier([])
    assert specifier is None


def test_sigma_plugin_directory_from_dict(sigma_plugin, sigma_plugin_dict):
    sigma_plugin_dict_uuid = sigma_plugin_dict.pop("uuid")
    assert SigmaPluginDirectory.from_dict(
        {
            "note": "Test",
            "plugins": {sigma_plugin_dict_uuid: sigma_plugin_dict},
        }
    ) == SigmaPluginDirectory(note="Test", plugins={sigma_plugin.uuid: sigma_plugin})


@pytest.mark.online
def test_sigma_plugin_directory_default():
    plugin_dir = SigmaPluginDirectory.default_plugin_directory()
    assert plugin_dir.plugin_count() > 10


@pytest.fixture
def plugin_directory(sigma_plugin: SigmaPlugin, sigma_plugin_dict: dict[str, Any]):
    plugin_directory = SigmaPluginDirectory()
    plugin_directory.register_plugin(sigma_plugin)

    # register another one: broken backend
    sigma_plugin_dict_broken = sigma_plugin_dict.copy()
    sigma_plugin_dict_broken["uuid"] = "54397ed0-3e26-471d-80ad-08ef35af5b68"
    sigma_plugin_dict_broken["id"] = "test_broken"
    sigma_plugin_dict_broken["state"] = "broken"
    sigma_plugin_dict_broken["description"] = "Broken backend"
    sigma_plugin_broken = SigmaPlugin.from_dict(sigma_plugin_dict_broken)
    plugin_directory.register_plugin(sigma_plugin_broken)

    # register another one: pipeline
    sigma_plugin_dict_pipeline = sigma_plugin_dict.copy()
    sigma_plugin_dict_pipeline["uuid"] = "09b0cefd-f3d9-49d2-894b-2920e10a9f73"
    sigma_plugin_dict_pipeline["id"] = "test_pipeline"
    sigma_plugin_dict_pipeline["type"] = "pipeline"
    sigma_plugin_dict_pipeline["description"] = "Test pipeline"
    sigma_plugin_pipeline = SigmaPlugin.from_dict(sigma_plugin_dict_pipeline)
    plugin_directory.register_plugin(sigma_plugin_pipeline)

    return plugin_directory


def test_sigma_plugin_directory_count(plugin_directory: SigmaPluginDirectory):
    assert plugin_directory.plugin_count() == 3


def test_sigma_plugin_directory_get_by_uuid(plugin_directory: SigmaPluginDirectory):
    assert (
        plugin_directory.get_plugin_by_uuid(UUID("09b0cefd-f3d9-49d2-894b-2920e10a9f73")).id
        == "test_pipeline"
    )


def test_sigma_plugin_directory_get_by_uuid_str(plugin_directory: SigmaPluginDirectory):
    assert (
        plugin_directory.get_plugin_by_uuid("09b0cefd-f3d9-49d2-894b-2920e10a9f73").id
        == "test_pipeline"
    )


def test_sigma_plugin_directory_get_by_uuid_not_found(plugin_directory: SigmaPluginDirectory):
    with pytest.raises(SigmaPluginNotFoundError, match="Plugin with UUID.*not found"):
        plugin_directory.get_plugin_by_uuid("6029969b-4e6b-4060-bb0d-464d476065e0")


def test_sigma_plugin_directory_get_by_id(plugin_directory: SigmaPluginDirectory):
    assert plugin_directory.get_plugin_by_id("test_pipeline").uuid == UUID(
        "09b0cefd-f3d9-49d2-894b-2920e10a9f73"
    )


def test_sigma_plugin_directory_get_by_id_not_found(plugin_directory: SigmaPluginDirectory):
    with pytest.raises(SigmaPluginNotFoundError, match="Plugin with identifier.*not found"):
        plugin_directory.get_plugin_by_id("not_existing")


def test_sigma_plugin_directory_get_plugins(plugin_directory: SigmaPluginDirectory):
    assert plugin_directory.get_plugins() == list(plugin_directory.plugins.values())


def test_sigma_plugin_directory_get_plugins_filtered(plugin_directory: SigmaPluginDirectory):
    plugins = plugin_directory.get_plugins(
        plugin_types={SigmaPluginType.BACKEND}, plugin_states={SigmaPluginState.TESTING}
    )
    assert len(plugins) == 1
    assert plugins[0].id == "test"


@pytest.mark.online
def test_sigma_plugin_directory_get_plugins_compatible(
    plugin_directory: SigmaPluginDirectory, sigma_plugin_dict: dict[str, Any]
):
    sigma_plugin_dict_incompatible = sigma_plugin_dict.copy()
    sigma_plugin_dict_incompatible["uuid"] = "a350e4dd-6813-4549-a76d-b2c0d4925e62"
    sigma_plugin_dict_incompatible["id"] = "incompatible"
    sigma_plugin_dict_incompatible["package"] = "pySigma-backend-test"
    sigma_plugin_dict_incompatible["description"] = "Incompatible plugin"
    sigma_plugin_dict_incompatible["pysigma_version"] = "<0.1.0"

    sigma_plugin = SigmaPlugin.from_dict(sigma_plugin_dict_incompatible)
    plugin_directory.register_plugin(sigma_plugin)
    assert plugin_directory.get_plugins(compatible_only=True) < plugin_directory.get_plugins()


@pytest.mark.parametrize(
    "kwargs, expected",
    [({"timeout": 7}, 7), ({"timeout": None}, None), ({}, (3.05, 10))],
)
def test_sigma_plugin_directory_from_url(kwargs, expected, monkeypatch):
    calls = []

    def get(url: str, *args: Any, **kwargs: Any) -> requests.Response:
        calls.append(kwargs)
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"plugins": {}}).encode("utf-8")
        return response

    monkeypatch.setattr(requests, "get", get)
    SigmaPluginDirectory.from_url("https://example.com/plugins.json", **kwargs)
    assert calls[0]["timeout"] == expected
