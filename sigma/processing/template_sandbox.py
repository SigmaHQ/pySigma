"""
Jinja2 sandbox with resource limits for the templates of processing pipelines.

The sandbox of Jinja2 restricts what a template can access, but not how much CPU time and memory
it consumes: a template like ``{{ 'A' * 10**10 }}`` or two nested loops over ``range(100000)``
blocks or crashes the process, partially even when the template is only compiled. The
environment defined here adds the following restrictions:

* Nothing is evaluated when a template is compiled.
* Each rendering has a budget of operations. Loop iterations, calls, filters, tests and
  operators consume it, depending on the size of the data they process.
* Each rendering has a budget of characters (or container elements) that a template may create,
  as output as well as in intermediate values.
* Operations that create a large value in one step, e.g. the multiplication of a string, large
  powers or large widths in format specifications, are checked before they are executed.

This is a mitigation and not a complete resource sandbox: a template can still consume the whole
budget, and the budgets don't cover everything a template can do. Don't render templates from
sources you don't trust at all.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sized
from functools import update_wrapper
from typing import Any, Callable

from jinja2 import nodes, pass_context
from jinja2.runtime import Context, LoopContext
from jinja2.sandbox import SandboxedEnvironment, SandboxedEscapeFormatter, SandboxedFormatter
from jinja2.visitor import NodeTransformer
from markupsafe import Markup

from sigma.exceptions import SigmaConfigurationError, SigmaTransformationError

#: An integer result of a template expression must not exceed this number of bits. This is more
#: than the longest integer that Python converts into a string by default (4,300 digits).
MAX_INTEGER_BITS = 16_384

#: Number of characters that one element of a container counts for in the character budget.
CONTAINER_ELEMENT_SIZE = 8

#: Strings are processed by fast code, so that this number of characters counts as one operation.
CHARACTERS_PER_OPERATION = 1024

#: Factor between the size limit of the result and the characters a template may create in total.
CHARACTER_BUDGET_FACTOR = 10

_CONTAINER_TYPES = (list, tuple, dict, set, frozenset)

# Filters and tests that don't process the content of the value they are applied to.
_CONSTANT_FILTERS = frozenset({"length", "count", "first", "last", "default", "d", "attr"})
_CONSTANT_TESTS = frozenset(
    {
        "defined",
        "undefined",
        "none",
        "boolean",
        "false",
        "true",
        "integer",
        "float",
        "number",
        "string",
        "mapping",
        "iterable",
        "sequence",
        "callable",
        "sameas",
        "odd",
        "even",
        "divisibleby",
        "escaped",
        "filter",
        "test",
    }
)
# Filters that process only the items of the value and not the content of nested containers.
_SHALLOW_FILTERS = frozenset(
    {
        "list",
        "reverse",
        "batch",
        "slice",
        "items",
        "map",
        "select",
        "reject",
        "selectattr",
        "rejectattr",
    }
)
# Methods of lists and tuples that compare their items.
_COMPARING_METHODS = frozenset({"index", "count", "remove", "sort"})

# Conversion specifications of the % operator: %%, or % with optional mapping key, flags, width
# and precision. The width and the precision are captured.
_PERCENT_SPECIFICATION = re.compile(r"%%|%(?:\([^)]*\))?[-+ #0]*(\*|\d+)?(?:\.(\*|\d+))?")


class TemplateBudget:
    """
    Budget of one rendering of a template: the number of operations it may execute and the number
    of characters it may create. ``None`` disables a limit.
    """

    def __init__(
        self,
        max_operations: int | None = None,
        max_characters: int | None = None,
        max_format_spec_number: int | None = None,
        max_json_indent: int | None = None,
    ) -> None:
        self.max_operations = max_operations
        self.max_characters = max_characters
        self.max_format_spec_number = max_format_spec_number
        self.max_json_indent = max_json_indent
        self.operations = 0
        self.characters = 0

    def remaining_operations(self) -> int | None:
        """Operations that are left in the budget or None if they aren't limited."""
        if self.max_operations is None:
            return None
        return max(self.max_operations - self.operations, 0)

    def charge(self, operations: int = 1) -> None:
        """Consume operations and raise an error if the budget is exceeded."""
        self.operations += operations
        if self.max_operations is not None and self.operations > self.max_operations:
            raise SigmaTransformationError(
                f"Template exceeds the limit of {self.max_operations} operations "
                "(max_template_operations)."
            )

    def check_characters(self, characters: int) -> None:
        """Raise an error if the creation of this number of characters exceeds the budget."""
        if self.max_characters is not None and self.characters + characters > self.max_characters:
            raise SigmaTransformationError(
                f"Template exceeds the size limit: it may create {self.max_characters} "
                "characters in total."
            )

    def charge_characters(self, characters: int) -> None:
        """Consume characters and raise an error if the budget is exceeded."""
        self.check_characters(characters)
        self.characters += characters

    def check_format_number(self, number: str, specification: str) -> int:
        """
        Check a width or precision of a format specification against the limit and return it as
        integer.
        """
        limit = self.max_format_spec_number
        if limit is not None and (len(number) > len(str(limit)) or int(number) > limit):
            raise SigmaConfigurationError(
                f"Format specification '{specification}' exceeds the allowed size limit of "
                f"{limit}."
            )
        return int(number)


def _shallow_work(value: Any) -> int:
    """
    Return the number of operations that the processing of the items of *value* counts for: the
    number of items of a container or a fraction of the length of a string.
    """
    if isinstance(value, (str, bytes)):
        return len(value) // CHARACTERS_PER_OPERATION
    if isinstance(value, (range, *_CONTAINER_TYPES)):
        return len(value)
    return 0


def _work(value: Any, limit: int | None = None) -> int:
    """
    Return the number of operations that the processing of the whole content of *value* counts
    for, e.g. if it is converted into a string or compared: the number of elements of containers,
    including nested ones, and a fraction of the length of strings.

    Containers can be nested with shared references, such that their content is much larger than
    the memory they use. Therefore the elements are counted without tracking what was already
    seen, and the count stops if it exceeds *limit*.
    """
    if not isinstance(value, _CONTAINER_TYPES):
        return _shallow_work(value)
    work = 0
    pending: list[Any] = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, (str, bytes)):
            work += len(item) // CHARACTERS_PER_OPERATION
        elif isinstance(item, _CONTAINER_TYPES):
            work += len(item)
            if limit is not None and work > limit:
                break
            pending.extend(item.values() if isinstance(item, dict) else item)
    return work


def _size(value: Any) -> int:
    """Number of characters *value* counts for in the character budget."""
    if isinstance(value, (str, bytes)):
        return len(value)
    if isinstance(value, _CONTAINER_TYPES):
        return len(value) * CONTAINER_ELEMENT_SIZE
    return 0


class _LimitedIterable:
    """Iterable that consumes one operation for each item."""

    def __init__(self, iterable: Any, budget: TemplateBudget) -> None:
        self._iterable = iterable
        self._budget = budget

    def __iter__(self) -> Iterator[Any]:
        for item in self._iterable:
            self._budget.charge()
            yield item

    def __len__(self) -> int:
        # Raises a TypeError for iterables without length like the iterable itself.
        return len(self._iterable)


def _check_format_specification(budget: TemplateBudget, format_spec: str) -> None:
    """Check the widths and precisions of a format specification of str.format()."""
    for number in re.findall(r"\d+", format_spec):
        budget.check_format_number(number, format_spec)


class _LimitedFormatter(SandboxedFormatter):
    """Formatter that limits the widths and precisions of format specifications and counts the
    formatted fields in the character budget."""

    budget: TemplateBudget

    def format_field(self, value: Any, format_spec: str) -> Any:
        _check_format_specification(self.budget, format_spec)
        result = super().format_field(value, format_spec)
        self.budget.charge_characters(_size(result))
        return result


class _LimitedEscapeFormatter(SandboxedEscapeFormatter):
    """The same as _LimitedFormatter for strings that are marked as safe markup."""

    budget: TemplateBudget

    def format_field(self, value: Any, format_spec: str) -> Any:
        _check_format_specification(self.budget, format_spec)
        result = super().format_field(value, format_spec)
        self.budget.charge_characters(_size(result))
        return result


class _LimitedFunction:
    """Wrapper of a filter or test that consumes the budget of the environment."""

    def __init__(
        self,
        environment: LimitedSandboxedEnvironment,
        name: str,
        function: Any,
        is_filter: bool,
    ) -> None:
        self.environment = environment
        self.name = name
        self.function = function
        self.is_filter = is_filter
        # Jinja2 marks functions that get the context, the evaluation context or the environment
        # as first argument with this attribute.
        self.first_value = 0
        if hasattr(function, "jinja_pass_arg"):
            self.jinja_pass_arg = function.jinja_pass_arg
            self.first_value = 1

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        environment = self.environment
        if environment.generating:
            # Jinja2 tries to evaluate filters and tests with constant arguments when it compiles
            # a template and leaves this to the rendering if that fails.
            raise RuntimeError("Templates are not evaluated at compile time.")
        budget = environment.budget
        if budget is None:
            return self.function(*args, **kwargs)
        values = list(args[self.first_value :])
        if self.name in (_CONSTANT_FILTERS if self.is_filter else _CONSTANT_TESTS):
            budget.charge()
        elif self.is_filter and self.name in _SHALLOW_FILTERS:
            budget.charge(1 + _shallow_work(values[0] if values else None))
            environment.charge_work(*values[1:], *kwargs.values())
        else:
            environment.charge_work(*values, *kwargs.values())
        if not self.is_filter:
            return self.function(*args, **kwargs)
        environment.check_filter(budget, self.name, values, kwargs)
        return environment.charge_result(
            self.function(*args[: self.first_value], *values, **kwargs)
        )


@pass_context
def _finalize(context: Context, value: Any) -> Any:
    """
    Called by Jinja2 for the value of each output expression. It counts the size of the value
    in the character budget. As it requires the context, Jinja2 can't evaluate output expressions
    when it compiles a template.
    """
    environment = context.environment
    if not isinstance(environment, LimitedSandboxedEnvironment) or environment.budget is None:
        return value
    budget = environment.budget
    if isinstance(value, str):
        budget.charge_characters(len(value))
    elif isinstance(value, _CONTAINER_TYPES):
        environment.charge_work(value)
        value = str(value)
        budget.charge_characters(len(value))
    elif isinstance(value, int):
        budget.charge_characters(value.bit_length() // 3 + 1)
    else:
        budget.charge_characters(32)
    return value


def _environment_call(name: str, argument: nodes.Node) -> nodes.Call:
    """Node that calls the method *name* of the environment with the value of a node."""
    lineno = argument.lineno
    return nodes.Call(
        nodes.EnvironmentAttribute(name, lineno=lineno), [argument], [], None, None, lineno=lineno
    )


class _LimitTransformer(NodeTransformer):
    """
    Adds calls of the methods of :class:`LimitedSandboxedEnvironment` to the syntax tree of a
    template for everything that Jinja2 doesn't pass to a hook of the environment itself.
    """

    def visit_For(self, node: nodes.For) -> nodes.Node:
        self.generic_visit(node)
        node.iter = _environment_call("limited_iter", node.iter)
        return node

    def visit_Output(self, node: nodes.Output) -> nodes.Node | list[nodes.Node]:
        self.generic_visit(node)
        literal = sum(
            len(child.data) for child in node.nodes if isinstance(child, nodes.TemplateData)
        )
        if literal == 0:
            return node
        charge = nodes.ExprStmt(
            _environment_call("charge_literal", nodes.Const(literal, lineno=node.lineno)),
            lineno=node.lineno,
        )
        return [charge, node]

    def visit_Concat(self, node: nodes.Concat) -> nodes.Node:
        self.generic_visit(node)
        node.nodes = [_environment_call("charge_operand", child) for child in node.nodes]
        return _environment_call("charge_result", node)

    def visit_Compare(self, node: nodes.Compare) -> nodes.Node:
        self.generic_visit(node)
        node.expr = _environment_call("charge_operand", node.expr)
        for operand in node.ops:
            operand.expr = _environment_call("charge_operand", operand.expr)
        return node

    def visit_Getitem(self, node: nodes.Getitem) -> nodes.Node:
        self.generic_visit(node)
        if isinstance(node.arg, nodes.Slice):
            if node.ctx == "load":  # the slice is a copy
                return _environment_call("charge_result", node)
        elif not isinstance(node.arg, nodes.Const):  # the key is hashed
            node.arg = _environment_call("charge_operand", node.arg)
        return node

    def visit_List(self, node: nodes.List) -> nodes.Node:
        self.generic_visit(node)
        return _environment_call("charge_result", node)

    def visit_Dict(self, node: nodes.Dict) -> nodes.Node:
        self.generic_visit(node)
        for item in node.items:
            if not isinstance(item.key, nodes.Const):  # the key is hashed
                item.key = _environment_call("charge_operand", item.key)
        return _environment_call("charge_result", node)

    def visit_Tuple(self, node: nodes.Tuple) -> nodes.Node:
        self.generic_visit(node)
        if node.ctx != "load":  # target of an assignment or a loop
            return node
        return _environment_call("charge_result", node)


class LimitedSandboxedEnvironment(SandboxedEnvironment):
    """
    Sandboxed Jinja2 environment that limits the resources a template consumes, see the
    documentation of this module. The limits apply while :attr:`budget` is set, which
    :meth:`sigma.processing.templates.TemplateBase.render_template` does for each rendering.
    """

    # All binary operators are passed to call_binop and not evaluated at compile time.
    intercepted_binops = frozenset(["+", "-", "*", "/", "//", "%", "**"])

    def __init__(self, **options: Any) -> None:
        super().__init__(optimized=False, finalize=_finalize, **options)
        self.budget: TemplateBudget | None = None
        self.generating = False
        # The text generator takes the number of paragraphs and words as parameters.
        self.globals.pop("lipsum", None)
        filters: dict[str, Any] = {
            name: _LimitedFunction(self, name, function, True)
            for name, function in self.filters.items()
        }
        tests: dict[str, Any] = {
            name: _LimitedFunction(self, name, function, False)
            for name, function in self.tests.items()
        }
        self.filters = filters
        self.tests = tests

    def _generate(
        self,
        source: nodes.Template,
        name: str | None,
        filename: str | None,
        defer_init: bool = False,
    ) -> str:
        self.generating = True
        try:
            return super()._generate(_LimitTransformer().visit(source), name, filename, defer_init)
        finally:
            self.generating = False

    # Methods called by the code that _LimitTransformer adds to templates.

    def limited_iter(self, iterable: Any) -> Any:
        """Count each iteration of a loop as operation."""
        if self.budget is None:
            return iterable
        return _LimitedIterable(iterable, self.budget)

    def charge_literal(self, length: int) -> None:
        """Count the literal text of a template that is added to the output."""
        if self.budget is not None:
            self.budget.charge_characters(length)

    def charge_operand(self, value: Any) -> Any:
        """Count the processing of an operand of a comparison or concatenation."""
        self.charge_work(value)
        return value

    def charge_result(self, value: Any) -> Any:
        """Count a value that was created by the template in the character budget."""
        if self.budget is not None:
            self.budget.charge_characters(_size(value))
        return value

    # Accounting

    def charge_work(self, *values: Any) -> None:
        """
        Consume one operation and the operations for the processing of the whole content of the
        values.
        """
        budget = self.budget
        if budget is None:
            return
        budget.charge()
        for value in values:
            if isinstance(value, (str, bytes, range, *_CONTAINER_TYPES)):
                budget.charge(_work(value, budget.remaining_operations()))

    def check_repetition(self, budget: TemplateBudget, length: int, count: Any) -> None:
        """Check the size of a value that is created by repeating *length* characters."""
        if isinstance(count, int) and count > 0:
            budget.check_characters(length * count)

    def check_percent_format(self, budget: TemplateBudget, template: str) -> None:
        """Check the widths and precisions of a template of the % operator."""
        size = len(template)
        for match in _PERCENT_SPECIFICATION.finditer(template):
            for number in match.groups():
                if number == "*":
                    raise SigmaConfigurationError(
                        f"Format specification '{match.group()}' uses a variable width or "
                        "precision, which is not allowed in templates."
                    )
                elif number is not None:
                    size += budget.check_format_number(number, match.group())
        budget.check_characters(size)

    def check_filter(
        self, budget: TemplateBudget, name: str, values: list[Any], kwargs: dict[str, Any]
    ) -> None:
        """
        Check the parameters of filters that can create an output much larger than their input.
        *values* are the value the filter is applied to followed by the positional parameters. An
        iterable without length can be replaced by a list in it.
        """

        def parameter(position: int, key: str, default: Any = None) -> Any:
            return values[position] if len(values) > position else kwargs.get(key, default)

        value = values[0] if values else None
        if name == "center":
            self.check_repetition(budget, 1, parameter(1, "width", 80))
        elif name == "indent":
            width = parameter(1, "width", 4)
            width = len(width) if isinstance(width, str) else width
            if isinstance(width, int):
                lines = value.count("\n") + 1 if isinstance(value, str) else 1
                self.check_repetition(budget, max(width, 0), lines)
        elif name == "replace":
            old, new = parameter(1, "old"), parameter(2, "new")
            if isinstance(value, str) and isinstance(old, str) and isinstance(new, str):
                self.check_repetition(budget, len(new), value.count(old) if old else len(value) + 1)
        elif name == "join":
            separator = parameter(1, "d", "")
            if values and not isinstance(values[0], Sized):
                values[0] = list(values[0])
            if values and isinstance(separator, str):
                self.check_repetition(budget, len(separator), len(values[0]))
        elif name == "format":
            if isinstance(value, str):
                self.check_percent_format(budget, value)
        elif name == "batch":
            if parameter(2, "fill_with") is not None:
                self.check_repetition(budget, CONTAINER_ELEMENT_SIZE, parameter(1, "linecount"))
        elif name == "slice":
            slices = parameter(1, "slices")
            if isinstance(slices, int) and slices > 0:
                budget.charge(slices)
                self.check_repetition(budget, CONTAINER_ELEMENT_SIZE, slices)
        elif name == "tojson":
            indent = parameter(1, "indent")
            limit = budget.max_json_indent
            if limit is not None and isinstance(indent, int) and indent > limit:
                raise SigmaConfigurationError(
                    f"The indentation {indent} of the tojson filter exceeds the limit of {limit}."
                )
        elif name == "wordwrap":
            wrapstring = parameter(4, "wrapstring")
            width = parameter(1, "width", 79)
            if isinstance(value, str) and isinstance(wrapstring, str) and isinstance(width, int):
                self.check_repetition(
                    budget,
                    len(wrapstring),
                    len(value) // max(width, 1) + value.count("\n") + 1,
                )

    def check_method(
        self, budget: TemplateBudget, owner: Any, name: str, args: tuple[Any, ...], kwargs: Any
    ) -> tuple[Any, ...]:
        """
        Check the call of a method of a string or container that can create a value much larger
        than its input. Returns the arguments, in which an iterable without length can be replaced
        by a list.
        """
        if args and name in ("join", "extend", "update") and not isinstance(args[0], Sized):
            args = (list(args[0]), *args[1:])
        if isinstance(owner, str):
            if name in ("center", "ljust", "rjust", "zfill") and args:
                self.check_repetition(budget, 1, args[0])
            elif name == "expandtabs":
                tabsize = args[0] if args else kwargs.get("tabsize", 8)
                self.check_repetition(budget, owner.count("\t"), tabsize)
            elif name == "replace" and len(args) >= 2:
                old, new = args[0], args[1]
                if isinstance(old, str) and isinstance(new, str):
                    self.check_repetition(
                        budget, len(new), owner.count(old) if old else len(owner) + 1
                    )
            elif name == "join" and args:
                self.check_repetition(budget, len(owner), len(args[0]))
        elif isinstance(owner, (list, set, dict)):
            # These methods don't return what they add to the container.
            if name in ("append", "insert", "add", "setdefault"):
                budget.charge_characters(CONTAINER_ELEMENT_SIZE)
            elif name in ("extend", "update"):
                added = (len(args[0]) if args else 0) + len(kwargs)
                budget.charge_characters(added * CONTAINER_ELEMENT_SIZE)
        return args

    # Hooks of the Jinja2 sandbox

    def call(self, context: Context, obj: Any, /, *args: Any, **kwargs: Any) -> Any:
        budget = self.budget
        owner = getattr(obj, "__self__", None)
        if budget is None or owner is self:  # no limits or a method added by _LimitTransformer
            return super().call(context, obj, *args, **kwargs)
        if isinstance(obj, LoopContext) and args:  # recursive loop
            budget.charge()
            args = (self.limited_iter(args[0]), *args[1:])
        elif isinstance(owner, (str, bytes, LoopContext, *_CONTAINER_TYPES)):
            # Methods of strings and containers convert their arguments into strings or compare
            # them, some of them also the items of the container.
            name = getattr(obj, "__name__", "")
            values = [
                value
                for key, value in kwargs.items()
                if key not in ("_loop_vars", "_block_vars")  # added by Jinja2
            ]
            if isinstance(owner, (str, bytes)) or name in _COMPARING_METHODS:
                values.append(owner)
            self.charge_work(*args, *values)
            args = self.check_method(budget, owner, name, args, kwargs)
        elif obj is dict:  # hashes the keys
            self.charge_work(*args)
        else:  # macros and functions
            budget.charge()
        return self.charge_result(super().call(context, obj, *args, **kwargs))

    def call_binop(self, context: Context, operator: str, left: Any, right: Any) -> Any:
        budget = self.budget
        if budget is None:
            return super().call_binop(context, operator, left, right)
        budget.charge(1 + _shallow_work(left) + _shallow_work(right))
        if operator == "*":
            for sequence, count in ((left, right), (right, left)):
                if isinstance(sequence, (str, bytes, list, tuple)):
                    self.check_repetition(budget, _size(sequence), count)
            if isinstance(left, int) and isinstance(right, int):
                self.check_integer_bits(left.bit_length() + right.bit_length())
        elif operator == "**":
            if isinstance(left, int) and isinstance(right, int) and right > 0 and abs(left) > 1:
                self.check_integer_bits(left.bit_length() * right)
        elif operator == "%" and isinstance(left, str):
            self.charge_work(right)  # the operand is converted into a string
            self.check_percent_format(budget, left)
        return self.charge_result(super().call_binop(context, operator, left, right))

    def check_integer_bits(self, bits: int) -> None:
        """Raise an error if an integer with this number of bits is too large."""
        if bits > MAX_INTEGER_BITS:
            raise SigmaTransformationError(
                f"Template calculates an integer of more than {MAX_INTEGER_BITS} bits."
            )

    def wrap_str_format(self, value: Any) -> Callable[..., str] | None:
        # Jinja2 replaces the format and format_map methods of strings by the function returned
        # here when a template accesses them.
        wrapper = super().wrap_str_format(value)
        if wrapper is None:
            return None
        template: str = value.__self__
        is_format_map = value.__name__ == "format_map"

        def limited_format(*args: Any, **kwargs: Any) -> str:
            budget = self.budget
            if budget is None or (is_format_map and (kwargs or len(args) != 1)):
                return wrapper(*args, **kwargs)  # also raises the error for wrong arguments
            formatter: _LimitedFormatter | _LimitedEscapeFormatter
            if isinstance(template, Markup):
                formatter = _LimitedEscapeFormatter(self, escape=template.escape)
            else:
                formatter = _LimitedFormatter(self)
            formatter.budget = budget
            if is_format_map:
                kwargs = args[0]
                args = ()
            # The arguments are converted into strings.
            self.charge_work(*args, *(kwargs.values() if isinstance(kwargs, dict) else ()))
            budget.check_characters(len(template))
            return type(template)(formatter.vformat(template, args, kwargs))

        return update_wrapper(limited_format, value)
