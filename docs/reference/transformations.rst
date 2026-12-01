Transformations
===============

Transformations modify Sigma rules during pipeline processing.

Detection item transformations may not grow a rule without bound. A transformation that would grow
a rule beyond ``DetectionItemTransformation.max_rule_elements`` detection items and values (default
100000) or beyond ``DetectionItemTransformation.max_rule_string_length`` characters in string values
(default 1000000) raises a ``SigmaTransformationError``. A rule that is already larger keeps its size
but may not grow further. Field name mappings apply the same element limit to the ``fields`` list
of a rule and the ``group-by`` list of a correlation rule. Both limits are class variables and can be
changed by applications that need larger rules.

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
