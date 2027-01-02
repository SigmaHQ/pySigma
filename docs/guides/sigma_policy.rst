SigmaPolicy
===========

pySigma can be used in different environments with vastly different trust models:

* **Private detection CI/CD pipeline**: Your organization controls both the Sigma rules and
  the conversion pipeline. Rules come from trusted, internal sources. In this scenario, you
  can afford to enable more powerful features like template vars execution and broader regex
  support.

* **Public web application**: Users upload or specify Sigma rules, and you convert them and
  apply processing pipelines. Rules may come from untrusted sources or even malicious actors.
  In this scenario, you must disable powerful features that could be exploited (arbitrary code
  execution, denial-of-service via regex backtracking) and enforce path-based restrictions on
  template loading.

``SigmaPolicy`` lets you declare your trust model once and have those settings propagate
automatically through the entire pipeline. Components that might be exploited by untrusted
rules (template vars, external sources, unbounded regex) respect your policy settings and
remain disabled by default.

The effective policy is used by:

* pipeline regex resolution
* Jinja templates in pipelines loaded from YAML or dictionaries
* Jinja template vars loading
* template path restrictions for YAML or dictionary-defined templates
* external source placeholder transformations
* growth limits for rules transformed by detection item transformations
* limits for the expansion of rules and collections during parsing, condition postprocessing and
  correlation rule conversion

API
---

.. autoclass:: sigma.policy.SigmaPolicy
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.policy.regex_engine.RE2RegexEngine
   :members: max_mem, max_pattern_length

.. autoclass:: sigma.policy.regex_engine.PythonRegexEngine

Settings
--------

``regex_engine``
   Regex backend for conversions and transformations. Defaults to ``RE2RegexEngine`` for DoS
   protection with no backtracking. Can be set to ``PythonRegexEngine`` for broader regex
   support when DoS protection is not a concern.

   ``RE2RegexEngine`` has two limits that bound the time and memory needed to compile each
   pattern, for example a pattern with many counted repetitions like ``a{1,1000}``. They apply to
   each pattern on its own, ``max_regex_program_size`` below limits all patterns together.

   * ``max_pattern_length`` is the longest pattern in characters that is compiled. Defaults to
     4,096. When the matcher compiles a ``|re`` value, the count includes the inline flags (like
     ``(?i)``) added for the ``|i``, ``|m`` and ``|s`` sub-modifiers. When a rule is loaded, the
     value is usually checked before they are added; ``|contains``, ``|startswith`` and
     ``|endswith`` check it with the ``.*`` they add and with the flags of the sub-modifiers
     written before them. RE2 uses memory in proportion to the length of a pattern before it
     checks its memory budget, so only this limit bounds that memory.
   * ``max_mem`` is the memory budget in bytes that RE2 may use for one compiled pattern. It
     bounds the compile time and the size of the compiled pattern. Defaults to 524,288 (512 KiB);
     RE2's own default is 8 MiB. Accepted values are from 4,096 (4 KiB) to 2**62 - 1: RE2 gives
     two thirds of the budget to the compiler and treats a share of 0 bytes (for a budget of 1)
     as no budget at all, as it does for 2**62 and more, where its calculation of the share
     overflows. Budgets below about 850 bytes reject even ``.*``.

   A pattern over either limit is rejected as an invalid regular expression. ``max_mem`` must be
   an integer of at least 4,096 and less than 2**62, and ``max_pattern_length`` one of at least 1
   and less than 2**63, otherwise a ``SigmaPolicyError`` is raised. Increase them by passing a
   configured engine to the policy:

   .. code-block:: python

      from sigma.policy import SigmaPolicy
      from sigma.policy.regex_engine import RE2RegexEngine

      policy = SigmaPolicy(
          regex_engine=RE2RegexEngine(max_mem=8 * 1024 * 1024, max_pattern_length=16_384)
      )

   ``PythonRegexEngine`` has neither limit.

``allow_jinja_templates``
   Enables Jinja2 templates (the ``template`` query postprocessing and finalizer) in pipelines that
   are loaded from YAML or dictionaries. They are disabled by default: loading a pipeline that
   contains one fails with a ``SigmaSecurityError``. A template can read all data of the rules and
   the pipeline, render files below the template path into the output and consume considerable
   resources within its limits, so enable this only for pipelines you trust. Template objects that
   are created by Python code, e.g. in the pipeline of a backend, don't need this setting, and
   ``simple_template`` is always available. To load pipeline files with a
   ``ProcessingPipelineResolver``, pass the policy to the resolver.

``allow_template_vars``
   Enables the ``vars`` feature of template-based postprocessing and finalizers. That feature
   executes Python code from a referenced file and is therefore disabled by default.

``vars_allowed_paths``
   Restricts template vars files, and restricted template directories, to one or more trusted
   base paths. If this is ``None``, no base-path restriction is enforced. When a pipeline is
   loaded via ``ProcessingPipeline.from_yaml(..., source_path=...)`` and the effective policy
   has ``vars_allowed_paths=None``, pySigma derives a one-entry allowlist from the directory
   containing ``source_path``.

   A pipeline can render each file below these directories as a template into its output, apart
   from hidden files and the content of hidden directories (names that begin with a dot, e.g.
   ``.env`` or ``.git``), which are refused. Therefore don't keep confidential files in or below
   a directory from which you load pipelines that you don't fully trust.

``allow_external_sources``
   Enables transformations that load data from local files, HTTP endpoints, or command output.
   These transformations are disabled by default. This setting enables all of them, which
   includes the execution of commands, and it lifts the restriction of template paths. The
   environment variable ``PYSIGMA_ALLOW_EXTERNAL_SOURCES=1`` enables all external source
   transformations as well, even if the policy doesn't.

``allow_file_sources``, ``allow_http_sources``, ``allow_command_sources``
   Enable only the transformations that read local files (``file_placeholders``), request HTTP
   endpoints (``http_placeholders``) or run commands (``command_placeholders``). Use them instead
   of ``allow_external_sources`` if a pipeline needs only one kind of source, e.g. a lookup file
   but no command execution. All of them are disabled by default.

   A pipeline that may use an external source must still be trusted with the data this source
   can reach: a file source reads any file the process can read, an HTTP source can request
   internal endpoints, and the ``jq_expression`` of the ``json`` and ``yaml`` formats can read
   the environment variables of the process and isn't limited in its run time.

``max_rule_elements``
   Maximum number of detection items and values a detection item transformation may grow a rule
   to. It is also the maximum number of entries of the ``fields`` and ``group-by`` lists after
   field name mappings. Defaults to 100,000. ``None`` disables the limit. The value must be a
   positive integer or ``None``, otherwise a ``SigmaPolicyError`` is raised.

``max_rule_string_length``
   Maximum total length in characters of the string values a detection item transformation may
   grow a rule to. Defaults to 1,000,000. ``None`` disables the limit. The value must be a
   positive integer or ``None``, otherwise a ``SigmaPolicyError`` is raised. Both limits are
   absolute limits for a whole rule, see :doc:`/reference/transformations` for the details.

``max_collection_expansion``
   Maximum number of nodes that the ``global`` and ``repeat`` collection actions may add to a
   collection by merging documents into the following rules. Defaults to 500,000 (about one
   second of parse time). ``None`` disables the limit. The value must be a positive integer or
   ``None``, otherwise a ``SigmaPolicyError`` is raised. Applies to ``SigmaCollection.from_dicts``,
   ``from_yaml`` and ``load_ruleset`` called with this policy, see :doc:`/reference/collection`.

``max_condition_nodes``
   Maximum number of condition tree nodes that a rule may create by referencing detections
   multiple times, in addition to one reference to each detection. Only multiple references
   multiply the values of a detection, a single reference to a detection with many values doesn't
   count. Defaults to 50,000. ``None`` disables the limit. The value must be a positive integer
   or ``None``. Applies to the policy that the rule was parsed with, see
   :doc:`/reference/rules`.

``max_condition_depth``
   Maximum nesting depth of the ``and``, ``or`` and ``not`` operators in the condition of a rule
   and in the extended condition of a correlation rule. Defaults to 50. ``None`` disables the
   limit, a deeply nested condition can then exceed the recursion limit of Python and raise a
   ``RecursionError``. The value must be a positive integer or ``None``. Applies to the policy
   that the rule was parsed with, see :doc:`/reference/rules` and :doc:`/reference/correlations`.

``max_yaml_depth``
   Maximum nesting depth of the mappings and lists in the YAML document of a rule, correlation
   rule, filter, processing pipeline or validator configuration, where the document itself is the
   first level. Defaults to 50. ``None`` disables the limit, a deeply nested document can then
   exceed the recursion limit of Python and raise a ``RecursionError``. The value must be a
   positive integer or ``None``. YAML data that a pipeline loads from external sources isn't
   limited. Applies to the policy that is passed when the document is loaded, see
   :doc:`/reference/rules`.

``max_alias_expansion``
   Maximum number of nodes that the aliases of a YAML document may add to it, compared to a
   document where each aliased node is counted once. This
   protects against small documents that expand to huge ones ("billion laughs"). Defaults to
   10,000. ``None`` disables the limit, which is only safe for trusted documents. The value must
   be a positive integer or ``None``. Applies to the same documents as ``max_yaml_depth`` and to
   YAML data that a pipeline loads from external sources.

``alias_expansion_chars_per_node``
   Number of characters of a string that count as one additional node for ``max_alias_expansion``,
   so that repeating a long string through many aliases is limited as well. A smaller value is
   stricter. Defaults to 100. With ``None``, a string counts as one node regardless of its length.
   The value must be a positive integer or ``None``.

``max_placeholder_expansions``
   Maximum number of values that result from replacing the placeholders of one value in a
   processing pipeline. A value with several placeholders results in all combinations of their
   replacements. Defaults to 200. ``None`` disables the limit. The value must be a positive integer
   or ``None``. Applies to the policy of the pipeline.

``max_windash_dashes``
   Maximum number of dashes in one value that the ``windash`` modifier expands. Each dash multiplies
   the number of resulting values by five. Defaults to 3, which results in up to 125 values.
   ``None`` disables the limit. The value must be a positive integer or ``None``. Applies to the
   policy that the rule was parsed with, see :doc:`/reference/modifiers`.

``max_json_indent``
   Maximum number of spaces, or length of the string, used as ``indent`` of the ``json`` finalizer.
   Defaults to 16. ``None`` disables the limit. The value must be a positive integer or ``None``.

``max_format_spec_number``
   Maximum width and precision of format specifications in simple templates and query expressions
   (e.g. ``{id:>1000}``). Defaults to 1,000. ``None`` disables the limit. The value must be a
   positive integer or ``None``.

``max_external_response_size``
   Maximum size in bytes of the data that a pipeline loads from a file, an HTTP endpoint or the
   output of a command. Defaults to 10,485,760 (10 MiB). ``None`` disables the limit. The value
   must be a positive integer or ``None``. The parameters ``max_body_size`` and ``max_stdout`` of
   the HTTP and command transformations replace this limit if they are set.

``max_regex_work``
   Maximum work that the regular expressions of a processing pipeline may spend on one rule and the
   queries generated from it. The work of one search is the number of searched characters multiplied
   by the size of the compiled pattern (at least 250 for ``replace_string``). This covers the
   patterns of ``replace_string``, ``extract_fields``, the ``match_string`` and ``include_fields``
   conditions and the ``replace`` query postprocessing, also in nested pipelines. RE2 searches in
   time linear in the length of the text, but a large pattern applied many times to a long value
   still adds up. Defaults to 500,000,000, which bounds this work to some seconds per rule in the
   worst case and is far above what the rules of the SigmaHQ repository need. ``None`` disables the
   limit. The value must be a positive integer or ``None``. Applies to the policy of the pipeline.

``max_template_operations``
   Maximum number of operations that one rendering of a Jinja2 template (``template`` query
   postprocessing and finalizer) may execute. Loop iterations, calls of functions, macros and
   methods, filters, tests and operators count as operation, and additionally one operation is
   counted for each item of a list or 1,024 characters of a string they process. Defaults to
   10,000,000, which bounds a rendering to some seconds and allows a finalizer template to process
   the queries of very large rule sets. ``None`` disables the limit. The value must be a positive
   integer or ``None``. Applies to the policy of the pipeline. See :doc:`processing_pipelines` for
   the other limits of templates.

``max_correlation_query_length``
   Maximum total length in characters of the converted queries of the rules that a correlation
   rule references. Defaults to 10,000,000. ``None`` disables the limit. The value must be a
   positive integer or ``None``. The limit is applied by ``TextQueryBackend`` based backends
   only. Backends that are not based on it must implement their own limit. It is read from the
   policy of the processing pipeline of the backend, see :doc:`/reference/correlations`.

``max_modifier_growth``
   Maximum number of characters that the modifiers of a detection item may add to the total
   length of its string values. Defaults to 100,000. ``None`` disables the limit. The value must
   be a positive integer or ``None``. Applies to the policy that the rule was parsed with, see
   :doc:`/reference/modifiers`.

``max_query_size``
   Maximum length in characters of a query that results from a query postprocessing item.
   The size is checked after each postprocessing item, including nested items, ``template`` and
   ``simple_template`` items. The output of ``replace`` items and the formatted fields of
   ``simple_template`` items are checked while they are built. Defaults to 10,000,000. ``None``
   disables the limit. The value must be a positive integer or ``None``.

``max_output_size``
   Maximum length in characters of the output that results from a finalizer. The size is checked
   after each finalizer, including nested finalizers and ``template`` finalizers. The ``concat``
   finalizer checks the resulting size before it concatenates. Defaults to 100,000,000. ``None``
   disables the limit. The value must be a positive integer or ``None``.

``max_regex_program_size``
   Maximum total size of the large regular expressions that are checked while rules are loaded,
   measured in instructions of the compiled RE2 programs. Defaults to 250,000, which takes a few
   seconds to compile at most. Only patterns that need more than 16 KiB of memory to compile are
   counted, which is the case from roughly 1,000 instructions. Ordinary patterns are much smaller
   and are still accepted after the limit is reached; further large ones are rejected as invalid
   regular expressions. The pattern that reaches the limit is still accepted. Each distinct
   pattern is compiled and counted only once, no matter how often YAML aliases or the ``repeat``
   collection action use it.

   The limit applies to all rules of one call of ``SigmaCollection.from_dicts`` or ``from_yaml``,
   to each file loaded by ``load_ruleset``, and to a rule or filter that is loaded on its own. It
   is read from the policy that the rules are parsed with. Patterns that a processing pipeline
   creates in a rule, e.g. by replacing placeholders, are limited for each converted rule by the
   policy of the pipeline. ``None`` disables the limit. The value must be a positive integer or
   ``None``. ``PythonRegexEngine`` doesn't support this limit.

If two pipelines with different policies are added, the stricter limit wins: the smaller value is
used for each of the policy limits above independently and ``None`` (no limit) counts as
infinity, so ``None`` and 500 result in 500 and 100 and 500 in 100. This doesn't depend on the
order of the pipelines. Policy differences in other settings are handled as before. Two
``RE2RegexEngine`` objects with different ``max_mem`` or ``max_pattern_length`` are different
regex engines, so pipelines whose policies use them can't be merged and raise a
``SigmaPolicyError``.

.. note::

   The output size limits check the *result* of postprocessing items and finalizers. Where an
   item can build its result incrementally (``replace``, ``simple_template``) the limit is
   enforced while the result is built, otherwise after the result exists. In particular, the
   limits do **not** restrict the memory and CPU time that a Jinja ``template`` or finalizer
   uses while it is rendered (e.g. ``{{ 'x' * 1000000000 }}`` is only rejected after the string
   was allocated), and they are no time limit. Do not run templates from untrusted pipelines
   without additional resource limits of the process.

Effective Policy Resolution
---------------------------

Processing components prefer the policy attached to the active
``ProcessingPipeline`` and fall back to ``sigma.policy.default_policy`` only when no explicit policy
was provided. Parsing of rules and collections happens without a pipeline. These components use
the ``policy`` parameter of ``SigmaCollection.from_dicts``, ``SigmaCollection.from_yaml``,
``SigmaCollection.load_ruleset``, ``SigmaRule.from_yaml`` and ``SigmaRule.from_dict`` and fall
back to ``sigma.policy.default_policy``.

pySigma ships with these predefined profiles:

* ``sigma.policy.profiles.SafePolicy``: RE2-based default policy with the security-sensitive
  features disabled.
* ``sigma.policy.profiles.TrustedPolicy``: Python regex engine policy for trusted execution
  environments.

Usage
-----

Pass a policy when loading pipelines from YAML or dictionaries:

.. code-block:: python

   from sigma.policy import SigmaPolicy
   from sigma.policy.regex_engine import RE2RegexEngine
   from sigma.processing.pipeline import ProcessingPipeline

   policy = SigmaPolicy(
       regex_engine=RE2RegexEngine(),
       allow_jinja_templates=True,
       allow_template_vars=True,
       vars_allowed_paths=("/srv/sigma/pipelines",),
   )

   pipeline = ProcessingPipeline.from_yaml(
       yaml_text,
       source_path="/srv/sigma/pipelines/linux/pipeline.yml",
       policy=policy,
   )

You can also attach the same policy to a Python-constructed pipeline:

.. code-block:: python

   pipeline = ProcessingPipeline(
       items=[...],
       postprocessing_items=[...],
       finalizers=[...],
       policy=policy,
   )

This keeps the policy decisions in one place and allows nested transformations and finalizers
to inherit the same effective settings.

Trusted and Untrusted Input
---------------------------

``SigmaPolicy`` is a Python-side control surface, not a trusted YAML feature. pySigma does not
accept policy overrides from nested transformation or finalizer definitions loaded from YAML or
raw dictionaries.

The following keys are sanitized from untrusted nested definitions before object instantiation:

* ``policy``
* ``allow_template_vars``
* ``vars_allowed_paths``
* ``allow_external_sources``
* ``restrict_template_path``

This sanitization happens in these loader paths:

* ``ProcessingItemBase._instantiate_transformation()`` for transformation dictionaries
* ``ProcessingPipeline.from_dict()`` for finalizer dictionaries
* ``NestedFinalizer.from_dict()`` for nested finalizer dictionaries

Top-level pipeline loading is also strict about unknown keys. For example, a top-level
``allow_external_sources`` key in pipeline YAML is rejected instead of being treated as a
runtime opt-in.

Migration Note
--------------

The settings ``allow_template_vars``, ``vars_allowed_paths``, and
``allow_external_sources`` are no longer public per-method loader parameters. They are carried
through ``SigmaPolicy`` instead.

Jinja2 templates (``template`` query postprocessing and finalizer) in pipelines that are loaded
from YAML or dictionaries were available without any setting before. They now require
``allow_jinja_templates=True`` in the policy that is passed to ``ProcessingPipeline.from_yaml()``,
``ProcessingPipeline.from_dict()`` or ``ProcessingPipelineResolver``.
