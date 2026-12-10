# SPDX-FileCopyrightText: Hayden Richards
# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

"""An argparse parser generated from a tree of commands.

A tree of `Group`s and `Command`s becomes the parser and its subparsers; the
fields of each command's model become that command's arguments. argparse only
collects strings; all conversion and validation is left to pydantic.
"""

import argparse
import operator
from collections.abc import Callable, Container, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from functools import cache
from pathlib import PurePath
from types import NoneType, UnionType
from typing import (
    Annotated,
    Any,
    Literal,
    NoReturn,
    Protocol,
    TypeAliasType,
    Union,
    get_args,
    get_origin,
    override,
)

from pydantic import BaseModel, TypeAdapter, ValidationError
from pydantic.fields import FieldInfo
from pydantic_core import ErrorDetails, PydanticUndefined

from parsedantic.fields import Arg, _declaring_classes, resolve_arg

type ExternalDefault = tuple[str, Any]
"""A default from outside the model, e.g. a config file, as (source, value)."""

# Namespace key of the selected command; a field can never be named like this.
_COMMAND = "{command}"


@dataclass(frozen=True, kw_only=True)
class Command[T, M: BaseModel]:
    """A command whose arguments are the fields of `model`.

    :param model: The model describing the arguments.
    :param target: Anything to hand back when the command is selected, e.g. a function.
    :param help: The summary in the parent's list of commands.
    :param description: The text at the top of the command's help; `help` if unset.
    :param epilog: The text at the bottom of the command's help.
    :param aliases: Further names of the command.
    :param defaults: Defaults from other sources by field name; they override the model's.
    """

    model: type[M]
    target: T
    help: str | None = None
    description: str | None = None
    epilog: str | None = None
    aliases: Sequence[str] = ()
    defaults: Mapping[str, ExternalDefault] = field(default_factory=dict)


@dataclass(frozen=True, kw_only=True)
class Group[T, M: BaseModel]:
    """Subcommands, by name; see `Command` for the other parameters."""

    commands: Mapping[str, "Command[T, M] | Group[T, M]"]
    help: str | None = None
    description: str | None = None
    epilog: str | None = None
    aliases: Sequence[str] = ()


class _ArgumentContainer(Protocol):
    """An argparse parser or argument group."""

    def add_argument(self, *args: Any, **kwargs: Any) -> argparse.Action: ...


@dataclass(frozen=True, slots=True)
class _Argument:
    field: str
    display: str
    default: ExternalDefault | None

    def error_prefix(self, value: Any) -> str:
        if self.default is not None and self.default[1] == value:
            return f"default of {self.field} from {self.default[0]}: "
        return f"argument {self.display}: "


def _types(annotation: Any) -> list[Any]:
    """Flattens unions and strips `Annotated` and `None`."""
    origin = get_origin(annotation)
    if origin is Annotated:
        return _types(get_args(annotation)[0])
    if origin is Union or origin is UnionType:
        return [t for arg in get_args(annotation) if arg is not NoneType for t in _types(arg)]
    return [annotation]


def _class(tp: Any) -> Any:
    return get_origin(tp) or tp


def _is_container(tp: Any) -> bool:
    cls = _class(tp)
    return (
        isinstance(cls, type)
        and issubclass(cls, Container)
        and not issubclass(cls, (str, bytes, Enum))
    )


def _is_arg(marker: Any) -> bool:
    # The library's Field() wraps its Arg into a FieldInfo.
    return isinstance(marker, Arg) or (
        isinstance(marker, FieldInfo) and any(isinstance(m, Arg) for m in marker.metadata)
    )


def _contains_arg(tp: Any, seen: set[TypeAliasType]) -> bool:
    """Searches a type for Arg markers, also behind `type` aliases."""
    if isinstance(tp, TypeAliasType):
        # Each alias is searched once; this also stops recursive aliases.
        if tp in seen:
            return False
        seen.add(tp)
        return _contains_arg(tp.__value__, seen)
    if isinstance(tp, list):  # Parameters of Callable
        return any(_contains_arg(t, seen) for t in tp)
    if get_origin(tp) is Annotated and any(_is_arg(m) for m in tp.__metadata__):
        return True
    # The origin of a parametrized generic alias is the alias itself.
    parts = [
        *get_args(tp),
        *([origin] if isinstance(origin := get_origin(tp), TypeAliasType) else []),
    ]
    return any(_contains_arg(part, seen) for part in parts)


def _completions(types: list[Any]) -> tuple[str, ...] | None:
    """The values of Literal and Enum types, if they are all strings."""
    values: list[Any] = []
    for tp in types:
        if get_origin(tp) is Literal:
            values += get_args(tp)
        elif isinstance(tp, type) and issubclass(tp, Enum):
            values += [member.value for member in tp]
        else:
            return None
    # Others are typed differently on the command line, e.g. ints in hex. Literal
    # members of enums only match strings if the enum is a str subclass.
    if not all(isinstance(v, str) for v in values):
        return None
    return tuple(v.value if isinstance(v, Enum) else v for v in values)


@dataclass(frozen=True, slots=True)
class _Completer:
    """An argcomplete completer offering fixed values."""

    values: tuple[str, ...]

    def __call__(self, **kwargs: Any) -> tuple[str, ...]:
        return self.values


def _completer(types: list[Any]) -> _Completer | None:
    """Values of Literals and Enums, argcomplete's default (files) for paths, else nothing."""
    items = [
        item
        for tp in types
        for item in (_types(get_args(tp)[0]) if _is_container(tp) and get_args(tp) else [tp])
    ]
    if any(isinstance(item, type) and issubclass(item, PurePath) for item in items):
        return None
    return _Completer(_completions(items) or ())


def _metavar(name: str, arg: Arg, types: list[Any]) -> str:
    if arg.metavar is not None:
        return arg.metavar
    if literals := [v for tp in types if get_origin(tp) is Literal for v in get_args(tp)]:
        return f"{{{', '.join(str(v) for v in literals)}}}"
    if enums := [tp for tp in types if isinstance(tp, type) and issubclass(tp, Enum)]:
        return enums[0].__name__
    if arg.positional:
        return name.upper()
    return "|".join(getattr(_class(tp), "__name__", str(tp)).upper() for tp in types)


def _help(info: FieldInfo, default: ExternalDefault | None) -> str:
    notes = []
    if not info.is_required():
        value = info.get_default()
        notes.append(f"default: {value.name if isinstance(value, Enum) else value}")
    if default is not None:
        notes.append(f"{default[0]}: {default[1]}")

    text = info.description or ""
    if notes:
        text += f" ({'; '.join(notes)})"
    # argparse expands %-format specifiers in help texts.
    return text.replace("%", "%%")


def _description(node: Command[Any, Any] | Group[Any, Any]) -> str | None:
    return node.help if node.description is None else node.description


def _annotated(info: FieldInfo) -> Any:
    """The field's type with its constraints and validators."""
    if not info.metadata:
        return info.annotation
    # Built at runtime; as a type expression, type checkers would reject it.
    return operator.getitem(Annotated, (info.annotation, *info.metadata))


@cache
def _adapter(model: type[BaseModel], name: str) -> TypeAdapter[Any]:
    """Validates a single field; pass the declaring class, so subclasses share it."""
    return TypeAdapter(_annotated(model.model_fields[name]), config=model.model_config)


def _message(error: ErrorDetails) -> str:
    ctx = error.get("ctx", {})
    return str(ctx["error"]) if "error" in ctx else error["msg"]


def _join(lines: list[str]) -> str:
    if len(lines) == 1:
        return lines[0]
    return f"{len(lines)} errors:\n" + "\n".join(f"  {line}" for line in lines)


class _ExitAction(argparse.Action):
    def __init__(
        self, option_strings: Sequence[str], dest: str, func: Callable[[], object], **kwargs: Any
    ) -> None:
        super().__init__(option_strings, dest, nargs=0, **kwargs)
        self.func = func

    @override
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[Any] | None,
        option_string: str | None = None,
    ) -> None:
        self.func()
        parser.exit()


@dataclass(frozen=True, slots=True)
class _Selected:
    """What a command's parser records in the namespace when it is selected."""

    command: Command[Any, Any]
    parser: argparse.ArgumentParser
    arguments: dict[str, _Argument]
    default_errors: list[str]


class _Parser(argparse.ArgumentParser):
    """A parser exiting with a configurable status on errors."""

    def __init__(self, *args: Any, error_exit_code: int = 2, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.error_exit_code = error_exit_code

    @override
    def error(self, message: str) -> NoReturn:
        # argparse's own error() prints usage and message (themed since 3.15)
        # and exits with 2; only the status is replaced.
        try:
            super().error(message)
        except SystemExit:
            raise SystemExit(self.error_exit_code) from None


class ArgumentParser[T, M: BaseModel](_Parser):
    """An `argparse.ArgumentParser` for a tree of commands.

    The root may be a single `Command`, for a program without subcommands.

    :param root: The commands.
    :param error_exit_code: The exit status on usage errors; argparse uses 2.
    :param kwargs: Passed on to `argparse.ArgumentParser`; description and epilog
        are taken from the root.
    """

    def __init__(
        self,
        root: Command[T, M] | Group[T, M],
        *,
        error_exit_code: int = 2,
        **kwargs: Any,
    ) -> None:
        # Unset arguments are left out, so pydantic applies the model's defaults.
        super().__init__(
            description=_description(root),
            epilog=root.epilog,
            argument_default=argparse.SUPPRESS,
            error_exit_code=error_exit_code,
            **kwargs,
        )
        self._add_node(self, root)

    def add_exit_option(
        self,
        *flags: str,
        func: Callable[[], object],
        help: str | None = None,  # noqa: A002 - as in add_argument
    ) -> None:
        """Adds an option which calls `func` and exits, like `--version`."""
        self.add_argument(*flags, action=_ExitAction, func=func, help=help)

    def parse_typed_args(self, args: Sequence[str] | None = None) -> tuple[Command[T, M], M]:
        """Parses and validates the arguments.

        :param args: The arguments, `sys.argv[1:]` if not given.
        :return: The selected command and its validated model.
        """
        namespace, unknown = self.parse_known_args(args)
        data = vars(namespace)
        selected: _Selected = data.pop(_COMMAND)

        if selected.default_errors:
            self._fail(selected.parser, _join(selected.default_errors))

        # argparse reports these at the root; the selected command is the more
        # likely culprit. argparse returns them as one list, so an option given
        # at a parent level is attributed to the selected command as well.
        if unknown:
            self._fail(selected.parser, f"unrecognized arguments: {' '.join(unknown)}")

        try:
            model = selected.command.model.model_validate(data, by_alias=False, by_name=True)
        except ValidationError as e:
            self._fail(selected.parser, self._format_error(e, selected.arguments))

        return selected.command, model

    def _fail(self, parser: argparse.ArgumentParser, message: str) -> NoReturn:
        # Like argparse: exit_on_error=False raises instead of exiting.
        if not self.exit_on_error:
            raise argparse.ArgumentError(None, message)
        parser.error(message)

    @staticmethod
    def _format_error(error: ValidationError, arguments: Mapping[str, _Argument]) -> str:
        lines = []
        for e in error.errors():
            argument = arguments.get(str(e["loc"][0])) if e["loc"] else None
            prefix = argument.error_prefix(e["input"]) if argument is not None else ""
            lines.append(prefix + _message(e))
        return _join(lines)

    def _add_node(self, parser: argparse.ArgumentParser, node: Command[T, M] | Group[T, M]) -> None:
        if isinstance(node, Command):
            arguments, default_errors = self._add_command(parser, node)
            parser.set_defaults(**{_COMMAND: _Selected(node, parser, arguments, default_errors)})
            return

        subparsers = parser.add_subparsers(title="commands", required=True, parser_class=_Parser)
        for name, child in node.commands.items():
            sub = subparsers.add_parser(
                name,
                aliases=child.aliases,
                help=child.help,
                description=_description(child),
                epilog=child.epilog,
                formatter_class=self.formatter_class,
                argument_default=argparse.SUPPRESS,
                # The subparsers are not reachable for callers, so the
                # root's error handling applies to all of them.
                error_exit_code=self.error_exit_code,
                exit_on_error=self.exit_on_error,
            )
            self._add_node(sub, child)

    def _add_command(
        self, parser: argparse.ArgumentParser, command: Command[T, M]
    ) -> tuple[dict[str, _Argument], list[str]]:
        model = command.model
        arguments: dict[str, _Argument] = {}
        default_errors: list[str] = []
        groups: dict[str, _ArgumentContainer] = {}

        for name, info in model.model_fields.items():
            # pydantic only collects markers annotating the whole field type.
            if _contains_arg(info.annotation, set()):
                raise TypeError(
                    f"{model.__name__}.{name}: Arg must annotate the whole field type, "
                    "e.g. Annotated[int | None, Arg(...)]"
                )

            arg = resolve_arg(model, name)
            if arg.hidden:
                continue

            if any(
                isinstance(tp, type) and issubclass(tp, BaseModel) for tp in _types(info.annotation)
            ):
                raise TypeError(f"{model.__name__}.{name}: nested models are not supported")

            container: _ArgumentContainer = parser
            if arg.group is not None:
                if arg.group not in groups:
                    groups[arg.group] = parser.add_argument_group(arg.group)
                container = groups[arg.group]

            default = command.defaults.get(name)
            pass_default = True
            if default is not None and "action" in arg.argparse and not arg.positional:
                # Actions such as count or append compute with the default, so it
                # must have the field's type already; validators of the field run
                # on it once more with the model. Errors are reported only if the
                # command is selected.
                declaring = next(_declaring_classes(model, name))
                try:
                    value = _adapter(declaring, name).validate_python(default[1])
                except ValidationError as e:
                    default_errors += [
                        f"default of {name} from {default[0]}: {_message(d)}" for d in e.errors()
                    ]
                    pass_default = False
                else:
                    default = (default[0], value)
            names, kwargs = self._argument_spec(name, info, arg, default, pass_default)
            action = container.add_argument(*names, **kwargs)
            # Not argparse's choices: they would bypass validators accepting other
            # spellings, e.g. enum names. argcomplete looks for this attribute.
            if (completer := arg.completer or _completer(_types(info.annotation))) is not None:
                setattr(action, "completer", completer)  # noqa: B010
            # Same spelling as argparse's own errors.
            display = "/".join(action.option_strings) or str(action.metavar or action.dest)
            arguments[name] = _Argument(name, display, default)

        return arguments, default_errors

    @staticmethod
    def _argument_spec(
        name: str, info: FieldInfo, arg: Arg, default: ExternalDefault | None, pass_default: bool
    ) -> tuple[list[str], dict[str, Any]]:
        types = _types(info.annotation)
        kwargs: dict[str, Any] = {"help": _help(info, default)}
        # How the values are collected; replaced as a whole if Arg.argparse sets an action.
        spec: dict[str, Any] = {}

        if arg.positional:
            # A positional's dest is its name; the metavar is what users see.
            names = [name]
        else:
            names = [f"--{name.replace('_', '-')}"]
            if arg.short is not None:
                names.insert(0, f"-{arg.short}")
            kwargs["dest"] = name
            kwargs["required"] = info.is_required() and default is None
            if default is not None and pass_default:
                kwargs["default"] = default[1]
            if bool in types:
                spec["action"] = argparse.BooleanOptionalAction

        if not spec:
            spec["metavar"] = _metavar(name, arg, types)
            if any(_is_container(tp) for tp in types):
                spec["nargs"] = "*"
            if arg.const is not PydanticUndefined:
                spec |= {"nargs": "?", "const": arg.const}

        if "action" in arg.argparse:
            spec = {}
        return names, kwargs | spec | dict(arg.argparse)
