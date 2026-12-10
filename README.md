<!--
SPDX-FileCopyrightText: AISEC Pentesting Team

SPDX-License-Identifier: CC0-1.0
-->

# parsedantic

Declarative argparse CLIs from pydantic models.
Derived from [pydantic-argparse](https://github.com/SupImDos/pydantic-argparse) by Hayden Richards.

```python
from typing import Annotated

import pydantic
from parsedantic import Arg, ArgumentParser, BaseCommand, Field


class Scan(BaseCommand, cli_group="scan"):
    target: str = Field(positional=True, description="what to scan")
    retries: Annotated[int, Arg(short="r")] = pydantic.Field(3, ge=0)


class Cli(BaseCommand):
    verbose: bool = False
    scan: Scan | None = Field(None, description="run a scan")


cli, command = ArgumentParser(Cli).parse_typed_args()
```

- Fields typed as a `BaseCommand` become subcommands, all others arguments;
  other nested models are rejected.
- argparse only collects strings; pydantic converts and validates them.
- `ArgumentParser(model, defaults={Scan: {"retries": ("config file", 5)}})`
  overrides model defaults from other sources and names them in help and errors.
