# SPDX-FileCopyrightText: Hayden Richards
# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

"""Declarative argparse CLIs from pydantic models."""

from parsedantic.fields import (
    Arg,
    ArgModel,
    Field,
    field_marker,
    marker_of,
    resolve_arg,
)
from parsedantic.parser import (
    ArgumentParser,
    Command,
    ExternalDefault,
    Group,
)

__all__ = [
    "Arg",
    "ArgModel",
    "ArgumentParser",
    "Command",
    "ExternalDefault",
    "Field",
    "Group",
    "field_marker",
    "marker_of",
    "resolve_arg",
]
