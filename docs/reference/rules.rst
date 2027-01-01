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
three. Parentheses alone don't add a level.

Applying a :doc:`filter </guides/filters>` combines the condition of the rule and the condition of
the filter with ``and``, so the result has one level more than the deeper one of the two. The
``add_condition`` transformation combines conditions in the same way and adds a level as well.

Exceeding the limit raises a ``SigmaConditionError`` when the condition is parsed, e.g. while the
rule is converted. Most versions of the pyparsing library parse nested conditions recursively and
can reach the recursion limit of Python before the depth is known, in some cases at less than 20
levels. This raises a ``SigmaConditionError`` as well. The parser also needs a level for each pair of
nested parentheses, so many of them can be too deep for it although they don't count for the limit.

YAML Nesting Depth Limit
------------------------

The mappings and lists of a rule, correlation rule or filter may be nested at most
``max_yaml_depth`` levels deep, where the document itself is the first level. This is a setting of
the :doc:`SigmaPolicy </guides/sigma_policy>` that the rule is parsed with (default 50, ``None``
disables the limit). A deeper document is rejected with a ``SigmaError`` when it is parsed. With ``collect_errors``,
``SigmaCollection`` adds this error to its errors and loads the other documents.

The YAML parser that ``SigmaCollection.from_yaml`` uses reaches the recursion limit of Python at
several hundred levels. None of the documents of the text can be loaded in this case, and the error
is a ``SigmaCollectionError``. With ``SigmaCollection.load_ruleset`` and ``collect_errors``, the
other files are still loaded.

The definitions of processing pipelines and validators have the same limit, which
is read from the policy they are loaded with. YAML data that a pipeline loads from external sources has no such limit.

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
