# SPDX-FileCopyrightText: Hayden Richards
# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

"""An argparse parser generated from a pydantic model.

argparse only collects strings; all conversion and validation is left to
pydantic. Every argument gets a dotted dest which spells its path through the
model, e.g. `scan.services.timeout`, so the flat argparse namespace is turned
into the nested input of `model_validate()` without any argparse internals.
"""

import argparse
from collections.abc import Container, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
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

from pydantic import BaseModel, ValidationError
from pydantic.fields import FieldInfo
from pydantic_core import PydanticUndefined

from parsedantic.fields import Arg, BaseCommand, resolve_arg

type ExternalDefault = tuple[str, Any]
"""A default from outside the model, e.g. a config file, as (source, value)."""

type ExternalDefaults = Mapping[type[BaseModel], Mapping[str, ExternalDefault]]
"""External defaults by model and field name."""

_SEP = "."
# Dest key of the selected subcommand; a field can never be named like this.
_COMMAND = "{command}"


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


def _dest(path: Sequence[str], key: str) -> str:
    return _SEP.join((*path, key))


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


def _command_type(annotation: Any) -> type[BaseCommand] | None:
    for tp in _types(annotation):
        if isinstance(tp, type) and issubclass(tp, BaseCommand):
            return tp
    return None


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


class ArgumentParser[T: BaseModel](_Parser):
    """An `argparse.ArgumentParser` whose arguments are the fields of `model`.

    Fields typed as a `BaseCommand` become subcommands; all other fields become
    arguments. Neither field names nor subcommand names may contain a dot.

    :param model: The model describing the CLI.
    :param defaults: Defaults from other sources, which override the model's.
    :param error_exit_code: The exit status on usage errors; argparse uses 2.
    :param kwargs: Passed on to `argparse.ArgumentParser`.
    """

    def __init__(
        self,
        model: type[T],
        *,
        defaults: ExternalDefaults | None = None,
        error_exit_code: int = 2,
        **kwargs: Any,
    ) -> None:
        # Unset arguments are left out, so pydantic applies the model's defaults.
        super().__init__(
            argument_default=argparse.SUPPRESS, error_exit_code=error_exit_code, **kwargs
        )

        self.model = model
        self._external_defaults = defaults if defaults is not None else {}
        self._parsers: dict[tuple[str, ...], argparse.ArgumentParser] = {(): self}
        self._arguments: dict[str, _Argument] = {}
        self._add_model(self, model, ())

    def parse_typed_args(self, args: Sequence[str] | None = None) -> tuple[T, BaseModel]:
        """Parses and validates the arguments.

        :param args: The arguments, `sys.argv[1:]` if not given.
        :return: The root model and the model of the selected subcommand.
        """
        namespace, unknown = self.parse_known_args(args)

        path: tuple[str, ...] = ()
        while (command := getattr(namespace, _dest(path, _COMMAND), None)) is not None:
            path = (*path, command)

        # argparse reports these at the root; the selected command is the more
        # likely culprit. argparse returns them as one list, so an option given
        # at a parent level is attributed to the selected command as well.
        if unknown:
            self._fail(path, f"unrecognized arguments: {' '.join(unknown)}")

        data: dict[str, Any] = {}
        for dest, value in vars(namespace).items():
            *parents, key = dest.split(_SEP)
            node = data
            for parent in parents:
                node = node.setdefault(parent, {})

            if key == _COMMAND:
                node.setdefault(value, {})
            else:
                node[key] = value

        try:
            model = self.model.model_validate(data, by_alias=False, by_name=True)
        except ValidationError as e:
            self._fail(path, self._format_error(e))

        selected: BaseModel = model
        for name in path:
            selected = getattr(selected, name)

        return model, selected

    def _fail(self, path: tuple[str, ...], message: str) -> NoReturn:
        # Like argparse: exit_on_error=False raises instead of exiting.
        if not self.exit_on_error:
            raise argparse.ArgumentError(None, message)
        self._parsers[path].error(message)

    def _format_error(self, error: ValidationError) -> str:
        lines = []
        for e in error.errors():
            loc = [str(part) for part in e["loc"]]
            prefix = next(
                (
                    argument.error_prefix(e["input"])
                    for i in range(len(loc), 0, -1)
                    if (argument := self._arguments.get(_SEP.join(loc[:i]))) is not None
                ),
                "",
            )
            ctx = e.get("ctx", {})
            lines.append(prefix + (str(ctx["error"]) if "error" in ctx else e["msg"]))

        if len(lines) == 1:
            return lines[0]
        return f"{len(lines)} errors:\n" + "\n".join(f"  {line}" for line in lines)

    def _add_model(
        self, parser: argparse.ArgumentParser, model: type[BaseModel], path: tuple[str, ...]
    ) -> None:
        commands: dict[str, tuple[FieldInfo, type[BaseCommand]]] = {}
        groups: dict[str, _ArgumentContainer] = {}
        defaults = self._external_defaults.get(model, {})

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

            if (command := _command_type(info.annotation)) is not None:
                commands[name] = (info, command)
                continue

            if any(
                isinstance(tp, type) and issubclass(tp, BaseModel) for tp in _types(info.annotation)
            ):
                raise TypeError(
                    f"{model.__name__}.{name}: nested models are only supported as BaseCommand"
                )

            container: _ArgumentContainer = parser
            if arg.group is not None:
                if arg.group not in groups:
                    groups[arg.group] = parser.add_argument_group(arg.group)
                container = groups[arg.group]

            dest = _dest(path, name)
            default = defaults.get(name)
            names, kwargs = self._argument_spec(name, dest, info, arg, default)
            action = container.add_argument(*names, **kwargs)
            # Same spelling as argparse's own errors.
            display = "/".join(action.option_strings) or str(action.metavar)
            self._arguments[dest] = _Argument(name, display, default)

        # Last, as the subcommand consumes all remaining arguments, positionals included.
        if commands:
            subparsers = parser.add_subparsers(
                title="commands", required=True, parser_class=_Parser
            )
            for name, (info, command) in commands.items():
                sub = subparsers.add_parser(
                    name,
                    help=info.description,
                    formatter_class=self.formatter_class,
                    argument_default=argparse.SUPPRESS,
                    # The subparsers are not reachable for callers, so the
                    # root's error handling applies to all of them.
                    error_exit_code=self.error_exit_code,
                    exit_on_error=self.exit_on_error,
                )
                # Records the selection without a dest, which would show up in errors.
                sub.set_defaults(**{_dest(path, _COMMAND): name})
                self._parsers[(*path, name)] = sub
                self._add_model(sub, command, (*path, name))

    @staticmethod
    def _argument_spec(
        name: str, dest: str, info: FieldInfo, arg: Arg, default: ExternalDefault | None
    ) -> tuple[list[str], dict[str, Any]]:
        types = _types(info.annotation)
        kwargs: dict[str, Any] = {"help": _help(info, default)}

        if arg.positional:
            # A positional's dest is its name; the metavar is what users see.
            names = [dest]
        else:
            names = [f"--{name.replace('_', '-')}"]
            if arg.short is not None:
                names.insert(0, f"-{arg.short}")
            kwargs["dest"] = dest
            kwargs["required"] = info.is_required() and default is None
            if default is not None:
                kwargs["default"] = default[1]
            if bool in types:
                kwargs["action"] = argparse.BooleanOptionalAction
                return names, kwargs

        kwargs["metavar"] = _metavar(name, arg, types)
        if any(_is_container(tp) for tp in types):
            kwargs["nargs"] = "*"
        if arg.const is not PydanticUndefined:
            kwargs |= {"nargs": "?", "const": arg.const}

        return names, kwargs
