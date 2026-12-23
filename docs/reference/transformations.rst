Transformations
===============

Transformations modify Sigma rules during pipeline processing.

Rule Growth Limits
------------------

Detection item transformations may not grow a rule without bound, because chained transformations
can multiply the number of detection items and values of a rule. A transformation that grows a rule
beyond the limits of the effective :doc:`SigmaPolicy </guides/sigma_policy>` of the processing
pipeline raises a ``SigmaTransformationError``:

* ``max_rule_elements`` (default 100000) limits the number of detection items and values of a
  rule. Field name mappings apply the same limit to the number of entries of the ``fields`` list of
  a rule and the ``group-by`` list of a correlation rule.
* ``max_rule_string_length`` (default 1000000) limits the total number of characters of the string
  values of a rule.

Setting a limit to ``None`` in the policy disables it. If pipelines with different limits are
added, the stricter (smaller) limit of both applies, ``None`` means no limit. The limits are settings of the policy that
an application passes to the pipeline (``SigmaPolicy(max_rule_elements=...)``). They can't be
changed from a pipeline YAML file. Transformations without a pipeline and the transformations of
nested pipelines use the policy of the (enclosing) pipeline or ``sigma.policy.default_policy``.

Details of the limits:

* The limits are absolute limits for the whole rule and no allowance per transformation: every
  transformation starts with the larger one of the limit and the current size of the rule, so
  chaining many transformations can't exceed the limit overall.
* A rule that is already larger than a limit keeps its size, but can't grow further. If a rule
  shrinks during the pipeline and grows again, growth beyond the then smaller size is rejected.
* Only the length of string values is counted. The pattern of a regular expression counts with its
  length, all other value types (e.g. numbers) count as one element with length 0.
* The limits prevent unbounded growth, not slow processing. The character limit doesn't bound the
  CPU time, e.g. ``replace_string`` with ``skip_special: false`` can take about a minute until it
  reaches 1,000,000 characters.
* Transformations from plugins that override ``apply`` or ``apply_detection`` themselves are not
  covered by the limits, unless they use the base class implementations.
* The growth is tracked per thread while a transformation is applied, but sharing pipelines or
  transformation instances between threads is not supported nevertheless.

Base Classes
------------

.. autoclass:: sigma.processing.transformations.base.Transformation
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.processing.transformations.base.PreprocessingTransformation
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.processing.transformations.base.DetectionItemTransformation
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.processing.transformations.base.FieldMappingTransformationBase
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.processing.transformations.base.ValueTransformation
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.processing.transformations.base.StringValueTransformation
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.processing.transformations.base.ConditionTransformation
   :members:
   :undoc-members:
   :show-inheritance:

Field Transformations
---------------------

.. automodule:: sigma.processing.transformations.fields
   :members:
   :undoc-members:
   :show-inheritance:

Value Transformations
---------------------

.. automodule:: sigma.processing.transformations.values
   :members:
   :undoc-members:
   :show-inheritance:

Condition Transformations
-------------------------

.. automodule:: sigma.processing.transformations.condition
   :members:
   :undoc-members:
   :show-inheritance:

Detection Item Transformations
------------------------------

.. automodule:: sigma.processing.transformations.detection_item
   :members:
   :undoc-members:
   :show-inheritance:

Rule Transformations
--------------------

.. automodule:: sigma.processing.transformations.rule
   :members:
   :undoc-members:
   :show-inheritance:

State Transformations
---------------------

.. automodule:: sigma.processing.transformations.state
   :members:
   :undoc-members:
   :show-inheritance:

Placeholder Transformations
----------------------------

.. automodule:: sigma.processing.transformations.placeholder
   :members:
   :undoc-members:
   :show-inheritance:

Failure Transformations
-----------------------

.. automodule:: sigma.processing.transformations.failure
   :members:
   :undoc-members:
   :show-inheritance:

Meta Transformations
--------------------

.. automodule:: sigma.processing.transformations.meta
   :members:
   :undoc-members:
   :show-inheritance:

External Source Transformations
-------------------------------

.. automodule:: sigma.processing.transformations.external
   :members:
   :undoc-members:
   :show-inheritance:
