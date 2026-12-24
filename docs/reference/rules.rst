Rules
=====

The rule module contains classes for parsing and representing Sigma rules.

Condition Size Limit
--------------------

Every reference to a detection in a condition creates condition nodes for all values of the
detection. A rule may create at most ``max_condition_nodes`` condition nodes of the
:doc:`SigmaPolicy </guides/sigma_policy>` that it was parsed with (default 50,000) in addition to
one reference to each referenced detection, e.g. 100 references to a detection with 1,000 values
create about 99,000 additional nodes. A single reference to a detection doesn't count, however many
values the detection has. All conditions of a rule are counted together. Exceeding the limit
raises a ``SigmaConditionError`` when the condition is parsed. ``None`` disables the limit.

Condition Depth Limit
---------------------

The operators ``and``, ``or`` and ``not`` of a condition may be nested at most
``max_condition_depth`` levels deep. This is a setting of the
:doc:`SigmaPolicy </guides/sigma_policy>` that the rule was parsed with (default 50, ``None``
disables the limit). ``sel1 and sel2 and sel3`` has one level, ``sel1 and not (sel2 or sel3)`` has
three. Parentheses alone don't add a level. Each :doc:`filter </guides/filters>` that is applied to
a rule adds one, because it combines the condition of the rule and its own condition with ``and``.

Exceeding the limit raises a ``SigmaConditionError`` when the condition is parsed, e.g. while the
rule is converted. Most versions of the pyparsing library parse nested conditions recursively and
can reach the recursion limit of Python before the depth is known, in some cases at less than 20
levels. This raises a ``SigmaConditionError`` as well.

SigmaRule
---------

.. autoclass:: sigma.rule.SigmaRule
   :members:
   :undoc-members:
   :show-inheritance:

SigmaRuleBase
-------------

.. autoclass:: sigma.rule.base.SigmaRuleBase
   :members:
   :undoc-members:
   :show-inheritance:

SigmaYAMLLoader
----------------

.. autoclass:: sigma.rule.base.SigmaYAMLLoader
   :members:
   :show-inheritance:

Detection Classes
-----------------

SigmaDetections
^^^^^^^^^^^^^^^

.. autoclass:: sigma.rule.detection.SigmaDetections
   :members:
   :undoc-members:
   :show-inheritance:

SigmaDetection
^^^^^^^^^^^^^^

.. autoclass:: sigma.rule.detection.SigmaDetection
   :members:
   :undoc-members:
   :show-inheritance:

SigmaDetectionItem
^^^^^^^^^^^^^^^^^^

.. autoclass:: sigma.rule.detection.SigmaDetectionItem
   :members:
   :undoc-members:
   :show-inheritance:

Log Source
----------

SigmaLogSource
^^^^^^^^^^^^^^

.. autoclass:: sigma.rule.logsource.SigmaLogSource
   :members:
   :undoc-members:
   :show-inheritance:

Rule Attributes
---------------

SigmaStatus
^^^^^^^^^^^^

.. autoclass:: sigma.rule.attributes.SigmaStatus
   :members:
   :undoc-members:
   :show-inheritance:

SigmaLevel
^^^^^^^^^^^

.. autoclass:: sigma.rule.attributes.SigmaLevel
   :members:
   :undoc-members:
   :show-inheritance:

SigmaRuleTag
^^^^^^^^^^^^^

.. autoclass:: sigma.rule.attributes.SigmaRuleTag
   :members:
   :undoc-members:
   :show-inheritance:
