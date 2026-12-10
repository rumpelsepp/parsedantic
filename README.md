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
from parsedantic import Arg, ArgModel, ArgumentParser, Command, Field, Group


class Common(ArgModel, cli_group="common"):
    verbose: int = Field(0, short="v", argparse={"action": "count"})


class Scan(Common, cli_group="scan"):
    target: str = Field(positional=True, description="what to scan")
    retries: Annotated[int, Arg(short="r")] = pydantic.Field(3, ge=0)


class ScanJob:
    def __init__(self, config: Scan) -> None: ...

    def run(self) -> None: ...


parser = ArgumentParser(
    Group(commands={"scan": Command(model=Scan, target=ScanJob, help="run a scan")})
)
parser.add_exit_option("--version", func=lambda: print("1.0"), help="show version")
command, config = parser.parse_typed_args()
command.target(config).run()
```

- A `Group` of commands becomes subcommands, a `Command` the arguments of its
  model's fields; the root may be a single `Command`. `target` is handed back
  unchanged, e.g. the class to run. ty takes a function stored there for a
  method, so prefer classes or other callables.
- argparse only collects strings; pydantic converts and validates them.
  argcomplete completes the values of Literal and Enum fields of strings,
  files for paths and nothing else, unless `Arg(completer=...)` is given.
  bash still offers files where nothing is completed if registered with its
  `default` option, as `register-python-argcomplete` does without `--no-defaults`.
- `Arg(argparse={...})` is passed on to `add_argument()`, e.g. for `count`,
  `append` or `store_true` actions.
- `Command(defaults={"retries": ("config file", 5)})` overrides model defaults
  from other sources and names them in help and errors.
- `ArgumentParser(root, error_exit_code=64)` sets the exit status of usage errors.
