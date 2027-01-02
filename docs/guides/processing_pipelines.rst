Writing Processing Pipelines
=============================

Processing pipelines are the primary mechanism for transforming Sigma rules before they are
converted into target queries. They handle tasks like field name mapping, log source adjustments,
value transformations, and environment-specific adaptations.

This guide covers both YAML-based and Python-based pipeline definitions, when to use each,
and the full range of available transformations and conditions.

Overview
--------

A processing pipeline consists of three stages applied in order:

1. **Transformations** (rule pre-processing): Modify the Sigma rule structure before conversion.
   These operate on detection items, field names, and values.
2. **Post-processing**: Transform the generated query strings after backend conversion.
3. **Finalizers**: Operate on the complete set of queries for final output formatting.

.. image:: ../images/pipelines.png
   :alt: Processing pipeline stages

When to Use YAML vs Python
---------------------------

**Use YAML pipelines when:**

* Defining field mappings and environment-specific configurations.
* Creating reusable pipeline configurations that non-developers can modify.
* Distributing pipelines as configuration files.
* Combining existing transformations without custom logic.

**Use Python pipelines when:**

* Implementing custom transformation logic.
* Creating reusable pipeline packages (plugins).
* Needing dynamic or conditional behavior beyond what YAML supports.
* Building complex pipelines with programmatic construction.

Both approaches use the same underlying ``ProcessingPipeline`` class and can be combined.

Security-sensitive runtime options such as template vars execution, allowed vars paths,
external source access, and regex engine selection are carried by
:doc:`sigma_policy`, not by YAML keys inside a pipeline definition.

Pipeline Priorities
-------------------

When multiple pipelines are combined using the ``ProcessingPipelineResolver``, they are applied
in order of their priority value (lowest first). The following priority conventions are
recommended:

==========  ==============  ===============================================
Priority    Category        Purpose
==========  ==============  ===============================================
10          Log source      Generic log source transformations
20          Backend pre     Transformations before the backend pipeline
50          Backend         Backend-specific transformations (built-in)
60          Output format   Output format-specific transformations
==========  ==============  ===============================================

YAML Pipeline Definition
------------------------

A YAML pipeline has the following top-level structure:

.. code-block:: yaml

   name: my_pipeline
   priority: 20
   allowed_backends:
     - my_backend
   vars:
     custom_var: value
   transformations:
     - id: transformation_1
       type: transformation_type
       # ... transformation parameters ...
       rule_conditions:
         - type: condition_type
           # ... condition parameters ...
       rule_cond_op: and  # or "or"
       rule_cond_not: false
   postprocessing:
     - id: postproc_1
       type: postprocessing_type
       # ... parameters ...
   finalizers:
     - type: finalizer_type
       # ... parameters ...

Top-Level Keys
^^^^^^^^^^^^^^

* ``name``: Optional name identifier for the pipeline.
* ``priority``: Integer priority for ordering when combining pipelines.
* ``allowed_backends``: Optional list of backend identifiers this pipeline is intended for.
* ``vars``: Optional dictionary of variables accessible to transformations.
* ``transformations``: List of rule pre-processing transformation items.
* ``postprocessing``: List of query post-processing items.
* ``finalizers``: List of output finalizer items.

Example: Field Mapping Pipeline
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: yaml

   name: windows_field_mapping
   priority: 20
   transformations:
     - id: windows_process_creation_fieldmapping
       type: field_name_mapping
       mapping:
         CommandLine: process.command_line
         Image: process.executable
         ParentImage: process.parent.executable
         User: user.name
         LogonId: user.id
         IntegrityLevel: process.integrity_level
       rule_conditions:
         - type: logsource
           category: process_creation
           product: windows

Example: Log Source Transformation
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: yaml

   name: sysmon_logsource_mapping
   priority: 10
   transformations:
     - id: map_to_sysmon
       type: change_logsource
       service: sysmon
       rule_conditions:
         - type: logsource
           category: process_creation
           product: windows

This is a typical use case for log source transformations: mapping generic Sigma rules to
backend-specific log sources. In this example, any generic Windows process creation rule
is mapped to Sysmon events, ensuring the rule is queried against the appropriate data source
in your backend system. Backends often require rules to target specific event sources like
Sysmon, WinEventLog, or other data providers to generate correct queries.
Add `preserve_logsource: True` to keep existing logsource definitions.
By default these will be reset to `None`.

Example: Value Replacement
^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: yaml

   name: value_adjustments
   priority: 30
   transformations:
     - id: replace_backslash_path
       type: replace_string
       regex: "\\\\\\\\+"
       replacement: "/"
       field_name_conditions:
         - type: include_fields
           fields:
             - Image
             - ParentImage

Python Pipeline Definition
--------------------------

In Python, pipelines are constructed using the ``ProcessingPipeline``, ``ProcessingItem``,
``QueryPostprocessingItem``, and transformation classes directly:

.. code-block:: python

   from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem, QueryPostprocessingItem
   from sigma.processing.transformations import (
       FieldMappingTransformation,
       ChangeLogsourceTransformation,
       ReplaceStringTransformation,
   )
   from sigma.processing.conditions import LogsourceCondition, IncludeFieldCondition

   pipeline = ProcessingPipeline(
       name="my_pipeline",
       priority=20,
       items=[
           ProcessingItem(
               identifier="field_mapping",
               transformation=FieldMappingTransformation({
                   "CommandLine": "process.command_line",
                   "Image": "process.executable",
               }),
               rule_conditions=[
                   LogsourceCondition(
                       category="process_creation",
                       product="windows",
                   )
               ],
           ),
           ProcessingItem(
               identifier="logsource_change",
               transformation=ChangeLogsourceTransformation(
                   category="endpoint",
               ),
               rule_conditions=[
                   LogsourceCondition(
                       category="process_creation",
                       product="windows",
                   )
               ],
           ),
       ],
   )

Loading Pipelines from YAML
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: python

   from sigma.processing.pipeline import ProcessingPipeline

   # From a YAML string
   pipeline = ProcessingPipeline.from_yaml(yaml_string)

   # From a file
   with open("pipeline.yml") as f:
       pipeline = ProcessingPipeline.from_yaml(f.read(), source_path="pipeline.yml")

To opt into security-sensitive behavior, pass a ``SigmaPolicy`` explicitly:

.. code-block:: python

   from sigma.policy import SigmaPolicy
   from sigma.policy.regex_engine import RE2RegexEngine
   from sigma.processing.pipeline import ProcessingPipeline

   policy = SigmaPolicy(
     regex_engine=RE2RegexEngine(),
     allow_template_vars=True,
   )

   with open("pipeline.yml") as f:
     pipeline = ProcessingPipeline.from_yaml(
       f.read(),
       source_path="pipeline.yml",
       policy=policy,
     )

.. note::

   ``policy``, ``allow_template_vars``, ``vars_allowed_paths``,
   ``allow_external_sources``, and ``restrict_template_path`` are not part of the
   trusted YAML schema for pipeline items. pySigma sanitizes these keys when nested
   transformation or finalizer definitions are loaded from dictionaries or YAML.
   See :doc:`sigma_policy` for the effective policy model.

Combining Pipelines
^^^^^^^^^^^^^^^^^^^

There are two ways to combine pipelines, but only one respects priority ordering:

**Using ProcessingPipelineResolver (Recommended)**

The resolver automatically sorts pipelines by priority before merging them:

.. code-block:: python

   from sigma.processing.resolver import ProcessingPipelineResolver
   
   resolver = ProcessingPipelineResolver()
   resolver.add_pipeline_class(pipeline1)  # e.g., priority=10
   resolver.add_pipeline_class(pipeline2)  # e.g., priority=20
   
   # Resolves and merges in priority order (pipeline1, then pipeline2)
   combined = resolver.resolve([pipeline1.name, pipeline2.name])

**Simple Addition (Use with Caution)**

Direct addition with the ``+`` operator does **not** respect pipeline priorities:

.. code-block:: python

   # WARNING: This combines pipelines in the order specified, ignoring priorities
   combined = pipeline1 + pipeline2  # Always in this order, regardless of priority values

.. important::

   Use ``ProcessingPipelineResolver.resolve()`` when you have multiple pipelines with
   different priority values. Simple addition (``+``) concatenates pipelines in the order
   specified without considering priorities. If pipeline priorities matter for your use case,
   use the resolver.

Conditions
----------

Conditions control when a transformation is applied. There are three levels of conditions:

* **Rule conditions**: Evaluated against the whole rule (e.g., log source matching).
* **Detection item conditions**: Evaluated against individual detection items.
* **Field name conditions**: Evaluated against field names.

Rule Conditions
^^^^^^^^^^^^^^^

Applied at the processing item level. If all conditions match (by default), the transformation
is applied.

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``logsource``
     - ``LogsourceCondition``
     - Match by log source category, product, and/or service.
   * - ``contains_detection_item``
     - ``RuleContainsDetectionItemCondition``
     - Rule contains a detection item with specified field and value.
   * - ``contains_field``
     - ``RuleContainsFieldCondition``
     - Rule contains a field with the specified field name.
   * - ``is_sigma_rule``
     - ``IsSigmaRuleCondition``
     - The rule is a regular Sigma rule (not a correlation rule).
   * - ``is_sigma_correlation_rule``
     - ``IsSigmaCorrelationRuleCondition``
     - The rule is a correlation rule.
   * - ``rule_attribute``
     - ``RuleAttributeCondition``
     - Match by rule attribute (title, id, status, level, etc.). Unset optional attributes do not
       match. Use ``in`` and ``not_in`` only with list-valued attributes.
   * - ``tag``
     - ``RuleTagCondition``
     - Match by rule tag.
   * - ``processing_item_applied``
     - ``RuleProcessingItemAppliedCondition``
     - A specific processing item was already applied to this rule.
   * - ``processing_state``
     - ``RuleProcessingStateCondition``
     - Match by pipeline state variable.

**Condition linking**: By default, multiple conditions are combined with AND (all must match).
Use ``rule_cond_op: or`` to use OR logic. Use ``rule_cond_not: true`` to negate the result.

**Condition expressions**: For complex logic, use ``rule_cond_expr`` instead of ``rule_cond_op``:

.. code-block:: yaml

   transformations:
     - id: complex_condition
       type: field_name_mapping
       mapping:
         FieldA: field_a
       rule_conditions:
         cond1:
           type: logsource
           category: process_creation
         cond2:
           type: logsource
           product: windows
       rule_cond_expr: cond1 and not cond2

Detection Item Conditions
^^^^^^^^^^^^^^^^^^^^^^^^^

Applied per detection item within a rule.

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``match_string``
     - ``MatchStringCondition``
     - Detection item value matches a string pattern.
   * - ``match_value``
     - ``MatchValueCondition``
     - Detection item value matches a specific value.
   * - ``contains_wildcard``
     - ``ContainsWildcardCondition``
     - Detection item value contains wildcard characters.
   * - ``is_null``
     - ``IsNullCondition``
     - Detection item value is null.
   * - ``processing_item_applied``
     - ``DetectionItemProcessingItemAppliedCondition``
     - A specific processing item was applied to this detection item.
   * - ``processing_state``
     - ``DetectionItemProcessingStateCondition``
     - Match by processing state.

Field Name Conditions
^^^^^^^^^^^^^^^^^^^^^

Control which field names a transformation applies to.

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``include_fields``
     - ``IncludeFieldCondition``
     - Only apply to listed field names (supports wildcards).
   * - ``exclude_fields``
     - ``ExcludeFieldCondition``
     - Exclude listed field names from transformation.
   * - ``processing_item_applied``
     - ``FieldNameProcessingItemAppliedCondition``
     - A specific processing item was applied.
   * - ``processing_state``
     - ``FieldNameProcessingStateCondition``
     - Match by processing state.

Transformations Reference
-------------------------

Rule Pre-Processing Transformations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

These are the ``type`` values for the ``transformations`` section.

**Field Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``field_name_mapping``
     - ``FieldMappingTransformation``
     - Map field names using a dictionary. Supports one-to-many mappings: the target fields are OR-linked, for ``neq`` items none of them may match.
   * - ``field_name_prefix_mapping``
     - ``FieldPrefixMappingTransformation``
     - Map field name prefixes (e.g., ``win.`` → ``windows.``).
   * - ``field_name_transform``
     - ``FieldFunctionTransformation``
     - Apply a function to field names (e.g., ``lower``, ``upper``).
   * - ``field_name_suffix``
     - ``AddFieldnameSuffixTransformation``
     - Add a suffix to all matching field names.
   * - ``field_name_prefix``
     - ``AddFieldnamePrefixTransformation``
     - Add a prefix to all matching field names.
   * - ``add_field``
     - ``AddFieldTransformation``
     - Add a new field to the rule's fields list.
   * - ``remove_field``
     - ``RemoveFieldTransformation``
     - Remove a field from the rule's fields list.
   * - ``set_field``
     - ``SetFieldTransformation``
     - Replace the rule's output ``fields`` list. Each rule gets its own copy, so later
       ``add_field`` and ``remove_field`` steps affect only the rules they match.

**Value Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``replace_string``
     - ``ReplaceStringTransformation``
     - Replace strings in values using regex patterns, preserving case-sensitive
       matching for values with the ``cased`` modifier.
   * - ``map_string``
     - ``MapStringTransformation``
     - Map string values using a dictionary.
   * - ``regex``
     - ``RegexTransformation``
     - Transform values using regex with capture groups.
   * - ``set_value``
     - ``SetValueTransformation``
     - Set detection item values to a fixed value.
   * - ``convert_type``
     - ``ConvertTypeTransformation``
     - Convert value types (e.g., string to regex).
   * - ``case``
     - ``CaseTransformation``
     - Change case of string values (lower, upper, title).
   * - ``hashes_fields``
     - ``HashesFieldsDetectionItemTransformation``
     - Split detection items with hash values into separate items per algorithm.
   * - ``extract_fields``
     - ``ExtractFieldsTransformation``
     - Extract and expand fields from detection items into separate fields.

``replace_string``, ``map_string``, ``regex`` and ``case`` are also applied to each value generated by
the ``windash`` modifier. Values encoded by the ``base64offset`` modifier are left unchanged.
``regex`` converts values with the ``cased`` modifier into case-sensitive regular expressions,
regardless of the configured method.

``convert_type`` is applied to each value generated by the ``windash`` or ``base64offset`` modifier, but
not if both are combined. If no value changes, the detection item is not marked as processed.

**Detection Item Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``drop_detection_item``
     - ``DropDetectionItemTransformation``
     - Remove a detection item from the detection.

**Condition Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``add_condition``
     - ``AddConditionTransformation``
     - Combine the added expression with each existing condition using ``and``.
       For example, adding a detection named ``tenant`` to ``first or second``
       produces ``tenant and (first or second)``. The combined condition is
       preserved when exporting the rule with ``to_dict()``.

**Rule Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``change_logsource``
     - ``ChangeLogsourceTransformation``
     - Change the log source category, product, or service.
   * - ``set_custom_attribute``
     - ``SetCustomAttributeTransformation``
     - Set a custom attribute on the rule.

**State Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``set_state``
     - ``SetStateTransformation``
     - Set a variable in the pipeline state.

**Placeholder Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``value_placeholders``
     - ``ValueListPlaceholderTransformation``
     - Replace placeholders with lists of values.
   * - ``wildcard_placeholders``
     - ``WildcardPlaceholderTransformation``
     - Replace placeholders with wildcard patterns.
   * - ``query_expression_placeholders``
     - ``QueryExpressionPlaceholderTransformation``
     - Replace placeholders with query-language expressions.
   * - ``file_placeholders``
     - ``FilePlaceholderTransformation``
     - Replace placeholders with values from external files.
   * - ``http_placeholders``
     - ``HTTPPlaceholderTransformation``
     - Replace placeholders with values from HTTP endpoints. The response is decoded with the
       charset declared in its ``Content-Type`` header, or as UTF-8 (with ISO-8859-1 as fallback)
       if there is no known one.
   * - ``command_placeholders``
     - ``CommandPlaceholderTransformation``
     - Replace placeholders with values from external command outputs.

Value and wildcard placeholder transformations preserve the ``cased`` modifier on the
original string. The replacement values inherit its case-sensitive matching behavior.

**Failure Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``rule_failure``
     - ``RuleFailureTransformation``
     - Raise an error for rules matching the condition.
   * - ``detection_item_failure``
     - ``DetectionItemFailureTransformation``
     - Raise an error for detection items matching the condition.
   * - ``strict_field_mapping_failure``
     - ``StrictFieldMappingFailure``
     - Raise an error for rules with unmapped field names.

**Meta Transformations:**

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``nest``
     - ``NestedProcessingTransformation``
     - Apply a nested pipeline to matching rules.

Query Post-Processing Transformations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

These operate on the query strings generated by the backend.

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``embed``
     - ``EmbedQueryTransformation``
     - Embed query in a prefix/suffix string.
   * - ``simple_template``
     - ``QuerySimpleTemplateTransformation``
     - Apply a Python format string with access to rule and pipeline data, see `Templates`_.
   * - ``template``
     - ``QueryTemplateTransformation``
     - Apply a Jinja2 template with access to rule and pipeline data, see `Templates`_.
   * - ``json``
     - ``EmbedQueryInJSONTransformation``
     - Embed query into a JSON structure.
   * - ``replace``
     - ``ReplaceQueryTransformation``
     - Replace patterns in the query string using regex.
   * - ``nest``
     - ``NestedQueryPostprocessingTransformation``
     - Apply a nested set of post-processing transformations.

Output Finalizers
^^^^^^^^^^^^^^^^^

Finalizers operate on the complete list of generated queries.

.. list-table::
   :header-rows: 1
   :widths: 25 25 50

   * - YAML Type
     - Python Class
     - Description
   * - ``concat``
     - ``ConcatenateQueriesFinalizer``
     - Concatenate all queries with a separator.
   * - ``json``
     - ``JSONFinalizer``
     - Output all queries as a JSON array.
   * - ``yaml``
     - ``YAMLFinalizer``
     - Output all queries as a YAML document.
   * - ``template``
     - ``TemplateFinalizer``
     - Apply a Jinja2 template to the full query list, see `Templates`_.
   * - ``nested``
     - ``NestedFinalizer``
     - Apply a nested set of finalizers.

Templates
^^^^^^^^^

Jinja2 templates (``template``) in pipelines that are loaded from YAML or dictionaries must be
enabled with ``allow_jinja_templates=True`` in the policy that is passed to the loader or to the
``ProcessingPipelineResolver``, see :doc:`sigma_policy`. Without it, loading such a pipeline fails
with a ``SigmaSecurityError``. ``simple_template`` and template objects that are created by Python
code don't need it:

.. code-block:: python

   from sigma.policy import SigmaPolicy
   from sigma.processing.pipeline import ProcessingPipeline

   pipeline = ProcessingPipeline.from_yaml(
       yaml_text, policy=SigmaPolicy(allow_jinja_templates=True)
   )

Templates only get plain data: strings, numbers, dates, UUIDs, lists, sets and dictionaries. They
have no access to the Python objects of pySigma, so methods like ``rule.to_dict()`` are not
available. Changes that a template makes to the data don't affect the rule or the pipeline. The
following variables are available:

* ``query``: the query (``simple_template`` and ``template`` postprocessing).
* ``queries``: the list of queries or the output of the previous finalizer (``template``
  finalizer).
* ``rule``: the attributes of the Sigma rule or correlation rule, except its policy
  (postprocessing only).

  * ``rule.level``, ``rule.status`` and other enumerations are strings like ``high`` with the
    additional attributes ``name`` (``HIGH``) and ``value``.
  * ``rule.tags`` is a list of strings like ``attack.t1059`` with the additional attributes
    ``namespace`` and ``name``.
  * ``rule.source`` is the location of the rule as string with the additional attributes ``path``,
    ``line`` and ``char``. ``rule.source.path`` has the additional attributes ``name``, ``stem``,
    ``suffix`` and ``parent``.
  * ``rule.detection`` contains the ``condition`` list and the ``detections`` by their name, each
    with ``detection_items`` and ``item_linking`` (``and`` or ``or``). A detection item has the
    attributes ``field``, ``modifiers``, ``value``, ``value_linking`` and ``negated``.
  * ``rule.rules`` of a correlation rule is a list with the ``reference`` and the general
    attributes of the referenced ``rule``, like its title.

* ``pipeline``: ``name``, ``priority``, ``allowed_backends``, ``vars``, ``state``, ``applied``,
  ``applied_ids``, ``field_name_applied_ids`` and ``field_mappings`` of the pipeline. Its items,
  finalizers and policy are not available.

Other Python objects, e.g. in the pipeline state or returned as query by a backend, are passed as
their string representation. Functions from a ``vars`` file get the same plain data if a template
passes them one of these variables.

The exports of a ``vars`` file are restricted as well, because a template can come from a less
trusted source than the ``vars`` file:

* Templates can call exported functions with arbitrary arguments, so export only functions that are
  safe for this. Their result is converted into plain data. Iterators, dictionary views and ranges
  become lists, paths become strings with the attributes ``name``, ``stem``, ``suffix`` and
  ``parent``, and ``markupsafe.Markup`` strings are kept. Other objects are passed as their string
  representation, their methods and attributes are not available.
* Exported functions get copies of lists and dictionaries, so changing them has no effect on the
  template. They can call macros and other callables that a template passes as an argument, but
  everything they pass to them is converted into plain data. Callables inside of lists and
  dictionaries are passed as strings. The same applies to the variables in the context of functions
  that are decorated with ``pass_context``.
* Exported values are converted into plain data in the same way as the variables above.
* Modules and classes can't be exported and cause a ``SigmaSecurityError``. Export a function that
  returns the required data instead.

The resources that a ``template`` consumes are limited, so that a template from a pipeline can't
block the conversion or exhaust the memory:

* Nothing is evaluated when the pipeline is loaded, also not constant expressions.
* One rendering may execute at most ``max_template_operations`` operations of the policy (see
  :doc:`sigma_policy`). Loop iterations, calls, filters, tests and operators are counted, the
  processing of long lists and strings with a higher weight.
* One rendering may create at most ten times the characters its result is allowed to have
  (``max_query_size`` for postprocessing, ``max_output_size`` for finalizers), as output and in
  intermediate values.
* Integers are limited to 16,384 bits, the widths and precisions of format specifications to
  ``max_format_spec_number`` and the indentation of the ``tojson`` filter to ``max_json_indent``.
  A variable width like in ``'%*d'`` is not allowed.
* The ``lipsum`` function of Jinja2 is not available.

A template that exceeds a limit fails with a ``SigmaTransformationError`` or
``SigmaConfigurationError``. These limits make it much harder to misuse a template, but they are
not a complete protection against a template that is written to waste resources. This is one of
the reasons why templates must be enabled in the policy. Don't enable them for pipelines from
sources that you don't trust at all.

Complete YAML Example
---------------------

Here is a comprehensive pipeline example:

.. code-block:: yaml

   name: comprehensive_example
   priority: 20
   allowed_backends:
     - splunk
   vars:
     index_name: main
     source_type: WinEventLog
   transformations:
     # Map field names for Windows process creation events
     - id: proc_creation_fields
       type: field_name_mapping
       mapping:
         CommandLine: process
         Image: process_path
         ParentImage: parent_process_path
         User: user
       rule_conditions:
         - type: logsource
           category: process_creation
           product: windows

     # Add index condition
     - id: add_index
       type: add_condition
       conditions:
         index: "{vars.index_name}"
       rule_conditions:
         - type: logsource
           product: windows

     # Change log source
     - id: change_logsource
       type: change_logsource
       category: endpoint
       rule_conditions:
         - type: logsource
           category: process_creation
           product: windows

     # Set pipeline state for query structure
     - id: set_index_state
       type: set_state
       key: index
       value: main

   postprocessing:
     # Prefix all queries with the data source
     - id: add_source
       type: embed
       prefix: "index={pipeline.state[index]} "
       suffix: ""

   finalizers:
     # Concatenate all queries
     - type: concat
       separator: "\\n\\n"

Writing Custom Transformations
------------------------------

To create a custom transformation, subclass the appropriate base class:

.. code-block:: python

   from dataclasses import dataclass
   from sigma.processing.transformations.base import (
       DetectionItemTransformation,
       StringValueTransformation,
       PreprocessingTransformation,
   )
   from sigma.rule import SigmaRule, SigmaDetectionItem
   from sigma.types import SigmaString

   @dataclass
   class MyDetectionItemTransformation(DetectionItemTransformation):
       """My custom transformation that operates on detection items."""
       my_param: str = "default"

       def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
           # Modify the detection item in place
           # Mark as applied for condition tracking:
           self.processing_item_applied(detection_item)

   @dataclass
   class MyValueTransformation(StringValueTransformation):
       """Transform string values."""

       def apply_string_value(self, field: str, val: SigmaString) -> SigmaString | None:
           # Return transformed value, or None to keep original
           return val + "_modified"

Filtering External CSV Rows
---------------------------

The ``file_placeholders``, ``http_placeholders``, and ``command_placeholders``
transformations can select CSV rows by metadata columns before extracting
``csv_column``. Set ``csv_filters`` to a mapping of header names to regular
expressions. Each expression must match its corresponding cell using regex search;
all configured column filters must match a row. Anchors such as ``^`` and ``$``
restrict a pattern to the entire cell. Patterns use the regex engine selected by
:doc:`sigma_policy`.

For example, consider this synthetic threat-intelligence feed:

.. code-block:: text

   indicator,actor,kind
   one.example,APT-example,domain
   two.example,other,domain
   192.0.2.1,APT-example,ip

This pipeline selects ``one.example`` as the replacement for ``%myvar%``:

.. code-block:: yaml

   transformations:
     - type: http_placeholders
       include: [myvar]
       url: https://example.invalid/feed.csv
       format: csv
       csv_column: indicator
       csv_filters:
         actor: '^APT-example$'
         kind: '^domain$'

External-source access still requires an explicit policy with
``allow_external_sources=True`` (or ``allow_http_sources=True`` for HTTP sources only) or
``PYSIGMA_ALLOW_EXTERNAL_SOURCES=1``; see :doc:`sigma_policy`. The example URL is illustrative, not a live feed.

``csv_filters`` requires ``format: csv`` and ``csv_has_header: true`` (the default).
``csv_column`` can still be a header name or a zero-based integer index. Missing
configured header names and invalid regexes raise ``SigmaConfigurationError``.
Rows missing a required cell are skipped; an explicitly empty cell can match
``^$``. An empty source, a header-only source, or no matching rows yields no
replacement values. An omitted or empty ``csv_filters`` mapping keeps the existing
CSV parsing behavior.

The existing ``filter`` option remains an extracted-value filter for every format.
It does not search other CSV columns. When both options are set, ``csv_filters``
selects rows first, then ``filter`` is applied to the values extracted from
``csv_column``.

Pipeline Variables
------------------

Variables defined in the ``vars`` section can be referenced in transformations and
post-processing using the ``{vars.variable_name}`` syntax in template-enabled parameters.

The pipeline state (set by ``set_state`` transformations) is accessible in post-processing
and finalization via ``{pipeline.state[key]}``.

Additionally, the backend automatically sets these pipeline variables:

* ``backend``: Name of the current backend.
* ``output_format``: Current output format.
* ``backend_<option>``: Backend options passed by the user.

These variables are not available to rules by default: the ``value_placeholders`` transformation
only replaces a placeholder like ``%backend_<option>%`` if its name is listed in the ``include``
parameter of the transformation. Otherwise a rule could read backend options, which might contain
sensitive values, by simply using the placeholder.
