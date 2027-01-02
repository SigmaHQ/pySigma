Collection
==========

The collection module manages groups of Sigma rules with loading, merging, and reference
resolution capabilities.

Collection Actions and Expansion Limit
--------------------------------------

The ``global`` and ``repeat`` collection actions merge a document into the following rules or into
the previous rule, which parses the merged content again for every rule. The number of nodes that
merging adds to a collection is limited by ``max_collection_expansion`` of the
:doc:`SigmaPolicy </guides/sigma_policy>` that is passed with the ``policy`` parameter (default
500,000 nodes, ``None`` disables the limit). The nodes are counted from the sizes of the
documents, a ``global`` block of 20 nodes applied to 1,000 rules adds 20,000 nodes. If the limit
is exceeded, a ``SigmaCollectionError`` is raised or, with ``collect_errors``, added to the errors
of the collection and the collection contains an empty rule that carries this error for every
rejected document. Aliased YAML nodes of the merged rule are still limited by the YAML alias
expansion limit of the rule parser.

Lone Surrogates
---------------

A rule, correlation rule or filter with a lone surrogate (a code point from U+D800 to U+DFFF, e.g.
from the YAML escape ``"\uD800"``) in any of its keys or values is rejected when it is parsed,
because such text can't be encoded as UTF-8. The error is a ``SigmaError``. With
``collect_errors``, it is added to the errors of the rule and the collection, and the other rules
are still loaded. A rejected filter isn't applied to any rule. A lone surrogate in a ``global`` or
``repeat`` document affects every rule that the document is merged into. Loading still fails with a
``SigmaRuleNotFoundError`` if a correlation rule refers to a rejected rule by its name or ID.

SigmaCollection
---------------

.. autoclass:: sigma.collection.SigmaCollection
   :members:
   :undoc-members:
   :show-inheritance:
