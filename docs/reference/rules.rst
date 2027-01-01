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

SigmaRule
---------

.. autoclass:: sigma.rule.SigmaRule
   :members:
   :undoc-members:
   :show-inheritance:

SigmaRuleBase
-------------

``to_dict()`` preserves the ``license``, non-default ``taxonomy``, and ``related`` entries of
rules, correlation rules, and filters. Related rules are listed in their original order with
each ``id`` and ``type`` as a string. The default taxonomy (``sigma``) is omitted.

Rule metadata is sanitized when a rule is created and when it is exported to prevent structural
injection. In ``description`` and ``falsepositives``, line breaks and tabs are replaced with a
space to preserve word boundaries. Other control characters are removed. The remaining metadata
fields continue to have all control characters removed.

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
