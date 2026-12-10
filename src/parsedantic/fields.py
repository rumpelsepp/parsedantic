# SPDX-FileCopyrightText: Hayden Richards
# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

"""CLI options for pydantic fields.

CLI options are stored as an `Arg` marker in the field's metadata, which is the
same place pydantic keeps `Annotated` markers. Use one of both spellings per field:

    verbose: int = Field(0, short="v", description="...")
    verbose: Annotated[int, Arg(short="v")] = pydantic.Field(0, description="...")

The second form gives access to every `pydantic.Field()` option.
"""

import inspect
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, ClassVar

import pydantic
from pydantic import BaseModel
from pydantic.fields import FieldInfo
from pydantic_core import PydanticUndefined


@dataclass(frozen=True, slots=True, kw_only=True)
class Arg:
    """CLI options of a single field.

    :param positional: Make the argument positional instead of an option.
    :param short: A single-dash alias, given without the dash.
    :param metavar: The value placeholder in the help; inferred from the type if unset.
    :param group: The help section the argument is listed in.
    :param const: The value used if the option is given without a value.
    :param hidden: Leave the field out of the CLI; pydantic still applies its default.
    :param completer: An argcomplete completer for the values. Without one, the
        values of Literals and Enums are offered, files for paths, else nothing.
    :param argparse: Passed on to `add_argument()`, overriding what is inferred from
        the field; for actions such as `count`, `append` or `store_true`. Setting
        `action` drops `metavar`, `nargs` and `const`, also those set here. As in
        argparse, `count` and `append` add to defaults from other sources.
    """

    positional: bool = False
    short: str | None = None
    metavar: str | None = None
    group: str | None = None
    const: Any = PydanticUndefined
    hidden: bool = False
    completer: Callable[..., Iterable[str]] | None = None
    argparse: Mapping[str, Any] = field(default_factory=dict[str, Any], hash=False)


_DEFAULT_ARG = Arg()


def marker_of[M](info: FieldInfo, kind: type[M]) -> M | None:
    """Returns the metadata marker of type `kind` of a field, if any."""
    match [m for m in info.metadata if isinstance(m, kind)]:
        case []:
            return None
        case [marker]:
            return marker
        case _:
            raise TypeError(f"a field may only have one {kind.__name__}")


def _declaring_classes(model: type[BaseModel], name: str) -> Iterator[type[BaseModel]]:
    for cls in model.__mro__:
        if (
            issubclass(cls, BaseModel)
            and name in cls.model_fields
            and name in inspect.get_annotations(cls)
        ):
            yield cls


def field_marker[M](
    model: type[BaseModel], name: str, kind: type[M]
) -> tuple[type[BaseModel], M] | None:
    """Finds the metadata marker of type `kind` of a field and the class declaring it.

    A subclass redeclaring a field without the marker, e.g. only to change the
    default, keeps the marker of its base class.
    """
    for cls in _declaring_classes(model, name):
        if (marker := marker_of(cls.model_fields[name], kind)) is not None:
            return cls, marker
    return None


def resolve_arg(model: type[BaseModel], name: str) -> Arg:
    """Returns the CLI options of a field including inherited ones and the default group."""
    cls, arg = field_marker(model, name, Arg) or (
        next(_declaring_classes(model, name), model),
        _DEFAULT_ARG,
    )
    if arg.group is None:
        arg = replace(arg, group=vars(cls).get("__cli_group__"))
    return arg


def Field(  # noqa: N802, PLR0913 - mirrors pydantic.Field
    default: Any = PydanticUndefined,
    *,
    description: str | None = None,
    positional: bool = False,
    short: str | None = None,
    metavar: str | None = None,
    group: str | None = None,
    const: Any = PydanticUndefined,
    hidden: bool = False,
    completer: Callable[..., Iterable[str]] | None = None,
    argparse: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> Any:
    """A `pydantic.Field()` with CLI options; see `Arg` for their meaning.

    `kwargs` are passed on to `pydantic.Field()`; for type checking of those use
    the `Annotated` spelling.
    """
    info: FieldInfo = pydantic.Field(default, description=description, **kwargs)
    info.metadata.append(
        Arg(
            positional=positional,
            short=short,
            metavar=metavar,
            group=group,
            const=const,
            hidden=hidden,
            completer=completer,
            argparse={} if argparse is None else argparse,
        )
    )
    return info


class ArgModel(BaseModel):
    """Optional base class of command models.

    The class keyword `cli_group` sets the default help section of the fields
    declared in that very class:

        class Logging(ArgModel, cli_group="logging"):
            verbose: int = 0
    """

    __cli_group__: ClassVar[str | None] = None

    def __init_subclass__(cls, /, cli_group: str | None = None, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        cls.__cli_group__ = cli_group
