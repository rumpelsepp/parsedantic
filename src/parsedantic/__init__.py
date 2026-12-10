# SPDX-FileCopyrightText: Hayden Richards
# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

"""Declarative argparse CLIs from pydantic models."""

from parsedantic.fields import (
    Arg,
    BaseCommand,
    Field,
    field_marker,
    marker_of,
    resolve_arg,
)
from parsedantic.parser import (
    ArgumentParser,
    ExternalDefault,
    ExternalDefaults,
)

__all__ = [
    "Arg",
    "ArgumentParser",
    "BaseCommand",
    "ExternalDefault",
    "ExternalDefaults",
    "Field",
    "field_marker",
    "marker_of",
    "resolve_arg",
]
