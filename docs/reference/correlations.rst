Correlations
============

The correlations module handles Sigma correlation rules that combine multiple detection
rules with temporal or statistical conditions.

Query Length Limit
------------------

A correlation rule can reference other correlation rules and their queries are embedded into the
query of the referencing rule, so the query size can double with each nesting level. The total
length of the converted queries of the rules that a correlation rule references is limited by
``max_correlation_query_length`` of the policy of the processing pipeline of the backend (default
10,000,000 characters, ``None`` disables the limit). Exceeding it raises a
``SigmaConversionError`` during conversion. The limit is applied by backends that are based on
``TextQueryBackend`` only, other backends have to implement their own limit.

Condition Depth Limit
---------------------

The operators ``and``, ``or`` and ``not`` of an extended condition may be nested at most
``max_condition_depth`` levels deep. This is a setting of the
:doc:`SigmaPolicy </guides/sigma_policy>` that the correlation rule is parsed with (default 50,
``None`` disables the limit). The depth is counted as in the condition of a rule, see
:doc:`/reference/rules`. Exceeding the limit raises a ``SigmaCorrelationConditionError`` when the
correlation rule is parsed, and so does a condition that is nested too deeply for the parser.

The limit applies to correlation rules that are loaded from YAML or from dicts. A
``SigmaExtendedCorrelationCondition`` that is created directly in Python is trusted and its depth
isn't checked. If it is nested very deeply, further steps like the conversion can raise a
``RecursionError``.

SigmaCorrelationRule
--------------------

.. autoclass:: sigma.correlations.SigmaCorrelationRule
   :members:
   :undoc-members:
   :show-inheritance:

Correlation Types
-----------------

.. autoclass:: sigma.correlations.SigmaCorrelationType
   :members:
   :undoc-members:
   :show-inheritance:

Correlation Conditions
----------------------

Malformed ``percentile`` values that cannot be converted to an integer raise
``SigmaCorrelationConditionError``. This includes null, list, mapping and infinite
values. With ``collect_errors=True``, the error is recorded on the rule and collection
instead of interrupting collection loading. Omitting ``percentile`` still leaves it
unset; accepted integer conversions, including zero, are unchanged.

.. autoclass:: sigma.correlations.SigmaCorrelationCondition
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.correlations.SigmaExtendedCorrelationCondition
   :members:
   :undoc-members:
   :show-inheritance:

Correlation Condition Tree
--------------------------

.. autoclass:: sigma.correlations.CorrelationConditionItem
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.correlations.CorrelationConditionAND
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.correlations.CorrelationConditionOR
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.correlations.CorrelationConditionNOT
   :members:
   :undoc-members:
   :show-inheritance:

Supporting Classes
------------------

.. autoclass:: sigma.correlations.SigmaRuleReference
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.correlations.SigmaCorrelationFieldAliases
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.correlations.SigmaCorrelationTimespan
   :members:
   :undoc-members:
   :show-inheritance:
