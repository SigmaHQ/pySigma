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
