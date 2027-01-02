import pytest
from sigma.pipelines.common import (
    windows_logsource_mapping,
    logsource_linux_network_connection,
    logsource_linux_file_create,
    logsource_linux_process_creation,
    logsource_windows_dns_query,
    logsource_windows_file_change,
    logsource_windows_file_event,
    logsource_windows_network_connection,
    logsource_windows_network_connection_initiated,
    logsource_windows_process_creation,
    logsource_windows_registry_add,
    logsource_windows_registry_delete,
    logsource_windows_registry_event,
    logsource_windows_registry_set,
    logsource_windows_file_delete,
    logsource_windows_file_access,
    logsource_windows_file_rename,
    logsource_windows_image_load,
    logsource_windows_pipe_created,
    logsource_windows_ps_classic_start,
    logsource_windows_ps_module,
    logsource_windows_ps_script,
    logsource_windows_process_access,
    logsource_windows_raw_access_thread,
    logsource_windows_wmi_event,
    logsource_windows_driver_load,
    logsource_windows_create_stream_hash,
    logsource_windows_create_remote_thread,
    logsource_macos_process_creation,
    logsource_macos_file_create,
    logsource_azure_riskdetection,
    logsource_azure_pim,
    logsource_azure_auditlogs,
    logsource_azure_azureactivity,
    logsource_azure_signinlogs,
    logsource_linux,
    logsource_macos,
    logsource_windows,
    generate_windows_logsource_items,
    logsource_category,
)
from sigma.processing.conditions import (
    LogsourceCondition,
    RuleContainsDetectionItemCondition,
)
from sigma.processing.pipeline import ProcessingItem
from sigma.processing.transformations import AddConditionTransformation


def test_windows_logsource_mapping():
    assert isinstance(windows_logsource_mapping, dict)
    assert len(windows_logsource_mapping) > 15
    assert windows_logsource_mapping["security"] == "Security"


@pytest.mark.parametrize(
    ("func", "service", "product"),
    [
        (logsource_windows, "test", "windows"),
        (logsource_linux, "test", "linux"),
        (logsource_macos, "test", "macos"),
    ],
)
def test_generic_service_sources(func, service, product):
    assert func(service) == LogsourceCondition(service=service, product=product)


@pytest.mark.parametrize(
    ("func", "category", "product"),
    [
        (logsource_windows_process_creation, "process_creation", "windows"),
        (logsource_windows_registry_add, "registry_add", "windows"),
        (logsource_windows_registry_set, "registry_set", "windows"),
        (logsource_windows_registry_delete, "registry_delete", "windows"),
        (logsource_windows_registry_event, "registry_event", "windows"),
        (logsource_windows_file_change, "file_change", "windows"),
        (logsource_windows_file_event, "file_event", "windows"),
        (logsource_windows_network_connection, "network_connection", "windows"),
        (logsource_windows_dns_query, "dns_query", "windows"),
        (logsource_windows_file_delete, "file_delete", "windows"),
        (logsource_windows_file_access, "file_access", "windows"),
        (logsource_windows_file_rename, "file_rename", "windows"),
        (logsource_windows_image_load, "image_load", "windows"),
        (logsource_windows_pipe_created, "pipe_created", "windows"),
        (logsource_windows_ps_classic_start, "ps_classic_start", "windows"),
        (logsource_windows_ps_module, "ps_module", "windows"),
        (logsource_windows_ps_script, "ps_script", "windows"),
        (logsource_windows_process_access, "process_access", "windows"),
        (logsource_windows_raw_access_thread, "raw_access_thread", "windows"),
        (logsource_windows_wmi_event, "wmi_event", "windows"),
        (logsource_windows_driver_load, "driver_load", "windows"),
        (logsource_windows_create_stream_hash, "create_stream_hash", "windows"),
        (logsource_windows_create_remote_thread, "create_remote_thread", "windows"),
        (logsource_linux_process_creation, "process_creation", "linux"),
        (logsource_linux_network_connection, "network_connection", "linux"),
        (logsource_linux_file_create, "file_create", "linux"),
        (logsource_macos_process_creation, "process_creation", "macos"),
        (logsource_macos_file_create, "file_create", "macos"),
        (logsource_azure_riskdetection, "riskdetection", "azure"),
        (logsource_azure_pim, "pim", "azure"),
        (logsource_azure_auditlogs, "auditlogs", "azure"),
        (logsource_azure_azureactivity, "azureactivity", "azure"),
        (logsource_azure_signinlogs, "signinlogs", "azure"),
    ],
)
def test_generic_log_sources(func, category, product):
    assert func() == LogsourceCondition(category=category, product=product)


@pytest.mark.parametrize(
    ("initiated", "result"),
    [
        (True, "true"),
        (False, "false"),
    ],
)
def test_logsource_windows_network_connection_initiated(initiated, result):
    assert logsource_windows_network_connection_initiated(
        initiated
    ) == RuleContainsDetectionItemCondition(
        field="Initiated",
        value=result,
    )


def test_generate_windows_logsource_items():
    items = generate_windows_logsource_items("logsource", "Windows:{source}", "test-{service}")
    assert items[0] == ProcessingItem(
        identifier="test-security",
        transformation=AddConditionTransformation({"logsource": "Windows:Security"}),
        rule_conditions=[logsource_windows("security")],
    )

    # Check if multi log source items are mapped as array into the condition.
    multi_source_mapping_item_names = {
        "test-" + service
        for service, source in windows_logsource_mapping.items()
        if isinstance(source, list)
    }
    assert (
        len(multi_source_mapping_item_names) > 0
    )  # ensure there are multi-mappings, else this and the next test parts are obsolete and can be removed.

    multi_source_mapping_items = {
        item.identifier: item
        for item in items
        if item.identifier in multi_source_mapping_item_names
    }
    assert len(multi_source_mapping_items) == len(multi_source_mapping_item_names)
    assert multi_source_mapping_items[
        "test-powershell"
    ].transformation == AddConditionTransformation(
        {
            "logsource": [
                "Windows:Microsoft-Windows-PowerShell/Operational",
                "Windows:PowerShellCore/Operational",
            ]
        }
    )


# Windows services and channels from the Sigma specification taxonomy appendix
# (SigmaHQ/sigma-specification, specification/sigma-appendix-taxonomy.md).
@pytest.mark.parametrize(
    ("service", "channel"),
    [
        (
            "application-experience",
            [
                "Microsoft-Windows-Application-Experience/Program-Telemetry",
                "Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant",
            ],
        ),
        ("iis-configuration", "Microsoft-IIS-Configuration/Operational"),
        (
            "kernel-shimengine",
            [
                "Microsoft-Windows-Kernel-ShimEngine/Operational",
                "Microsoft-Windows-Kernel-ShimEngine/Diagnostic",
            ],
        ),
        ("ldap", "Microsoft-Windows-LDAP-Client/Debug"),
        ("ntfs", "Microsoft-Windows-Ntfs/Operational"),
        ("sense", "Microsoft-Windows-SENSE/Operational"),
        (
            "servicebus-client",
            ["Microsoft-ServiceBus-Client/Operational", "Microsoft-ServiceBus-Client/Admin"],
        ),
        # legacy keys kept as aliases
        ("ldap_debug", "Microsoft-Windows-LDAP-Client/Debug"),
        (
            "microsoft-servicebus-client",
            ["Microsoft-ServiceBus-Client/Operational", "Microsoft-ServiceBus-Client/Admin"],
        ),
    ],
)
def test_windows_logsource_mapping_spec_services(service, channel):
    assert windows_logsource_mapping[service] == channel


# Windows keeps two texts for a channel: its name, which every event has in Channel, and the one
# that Event Viewer shows, which is translated. "wevtutil gp <provider> /gm:true" lists both.
# The conditions need the name. The one of vhdmp changed with Windows 10 1511.
@pytest.mark.parametrize(
    ("service", "channel"),
    [
        ("dns-client", "Microsoft-Windows-DNS-Client/Operational"),
        ("dns-server-analytic", "Microsoft-Windows-DNSServer/Analytical"),
        ("dns-server-audit", "Microsoft-Windows-DNSServer/Audit"),
        (
            "hyper-v-worker",
            [
                "Microsoft-Windows-Hyper-V-Worker-Admin",
                "Microsoft-Windows-Hyper-V-Worker-Operational",
            ],
        ),
        ("kernel-event-tracing", "Microsoft-Windows-Kernel-EventTracing/Admin"),
        (
            "security-mitigations",
            [
                "Microsoft-Windows-Security-Mitigations/KernelMode",
                "Microsoft-Windows-Security-Mitigations/UserMode",
            ],
        ),
        (
            "vhdmp",
            [
                "Microsoft-Windows-VHDMP-Operational",
                "Microsoft-Windows-VHDMP/Operational",
            ],
        ),
    ],
)
def test_windows_logsource_mapping_uses_channel_names(service, channel):
    assert windows_logsource_mapping[service] == channel


def test_windows_logsource_items_scope_spec_service_rule():
    """A rule with a spec-named service (here: ldap) must get its Channel condition."""
    from sigma.backends.test import TextQueryTestBackend
    from sigma.collection import SigmaCollection
    from sigma.processing.pipeline import ProcessingPipeline

    pipeline = ProcessingPipeline(items=generate_windows_logsource_items("Channel", "{source}"))
    rules = SigmaCollection.from_yaml("""
title: LDAP recon
status: test
logsource:
    product: windows
    service: ldap
detection:
    selection:
        EventID: 30
    condition: selection
""")
    assert TextQueryTestBackend(pipeline).convert(rules) == [
        'Channel="Microsoft-Windows-LDAP-Client/Debug" and EventID=30'
    ]


# Services used by SigmaHQ rules that have no row in the Sigma specification taxonomy appendix.
@pytest.mark.parametrize(
    ("service", "channel"),
    [
        ("smbclient-connectivity", "Microsoft-Windows-SmbClient/Connectivity"),
        ("smbserver-connectivity", "Microsoft-Windows-SMBServer/Connectivity"),
    ],
)
def test_windows_logsource_mapping_smb_connectivity_services(service, channel):
    assert windows_logsource_mapping[service] == channel


def test_logsource_category():
    assert logsource_category("test") == LogsourceCondition(category="test")
