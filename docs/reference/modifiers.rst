Modifiers
=========

The modifiers module implements Sigma detection value modifiers that transform values
during rule parsing.

The ``utf16le`` and ``wide`` names both use :class:`~sigma.modifiers.SigmaWideModifier`
to encode values as UTF-16LE without a byte order mark. They can be combined with
``base64`` or ``base64offset``. Serialization continues to use the existing ``wide``
spelling for both names.

Expansion Limits
----------------

Modifiers that encode or expand values can multiply the size of a rule. The following limits
protect against rules that exhaust memory or CPU time:

* The ``windash`` and ``base64offset`` modifiers expand each value into multiple values and can
  only be applied once per value. A repeated modifier raises a ``SigmaModifierError``. ``windash``
  also expands at most ``max_windash_dashes`` dash occurrences per value (setting of the
  :doc:`SigmaPolicy </guides/sigma_policy>`, default 3).
* The modifiers of a detection item may add at most ``max_modifier_growth`` characters to the
  total length of its string values (default 100,000, including the values of expansions). The
  growth is checked while the values are expanded, so that a modifier chain over many values is
  rejected early. Exceeding it raises a ``SigmaModifierError``. Set the limit in the
  :doc:`SigmaPolicy </guides/sigma_policy>` that is passed to the rule parser, ``None`` disables
  it. The largest growth of a detection item in the SigmaHQ rules is below 9,000 characters.
* The modifiers of all detection items of the rules that are parsed together may add at most
  ``max_total_modifier_growth`` characters to their values (default 1,000,000). Rules are parsed
  together if they are in the same call of ``SigmaCollection.from_yaml`` or
  ``SigmaCollection.from_dicts``, which ``SigmaCollection.load_ruleset`` calls for each file. A
  rule, correlation rule or filter that is parsed on its own has the limit for itself. This limit
  rejects a rule with many detection items that each stay below ``max_modifier_growth``.
  Exceeding it raises a ``SigmaModifierError``, ``None`` disables it. Detection items that are
  created outside of rule parsing don't count. The modifiers of all SigmaHQ rules together add
  less than 100,000 characters.

Base Classes
------------

.. autoclass:: sigma.modifiers.SigmaModifier
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.modifiers.SigmaValueModifier
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.modifiers.SigmaListModifier
   :members:
   :undoc-members:
   :show-inheritance:

Modifier Classes
----------------

.. automodule:: sigma.modifiers
   :members:
   :undoc-members:
   :show-inheritance:
   :exclude-members: SigmaModifier, SigmaValueModifier, SigmaListModifier
