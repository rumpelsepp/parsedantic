# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

import argparse
import re
from enum import Enum
from typing import Annotated, Literal

import pydantic
import pytest
from pydantic import BeforeValidator, create_model

from parsedantic import Arg, ArgumentParser, BaseCommand, ExternalDefaults, Field


class Color(Enum):
    RED = "red"
    GREEN = "green"


def _hex(value: object) -> object:
    return int(value, 16) if isinstance(value, str) else value


class Common(BaseCommand, cli_group="common"):
    verbose: int = Field(0, short="v", description="more output")


class Scan(Common, cli_group="scan"):
    target: str = Field(positional=True, description="what to scan")
    retries: Annotated[int, Arg(short="r")] = pydantic.Field(3, ge=0)
    ids: list[Annotated[int, BeforeValidator(_hex)]] = Field([], metavar="ID")
    level: int | None = Field(None, const=1, group="tuning")
    color: Color = Color.RED
    mode: Literal["fast", "slow"] = "fast"
    dry_run: bool = False
    secret: str = Field("s3cret", hidden=True)


class Uds(BaseCommand):
    scan: Scan | None = Field(None, description="scan things")


class Cli(BaseCommand):
    uds: Uds | None = Field(None, description="UDS tools")
    other: Common | None = None


def parse(*args: str) -> Scan:
    model, command = ArgumentParser(Cli).parse_typed_args(["uds", "scan", *args])
    assert isinstance(command, Scan)
    assert model.uds is not None
    assert model.uds.scan is command
    return command


def test_defaults() -> None:
    scan = parse("ecu")
    assert scan == Scan(target="ecu")


def test_values() -> None:
    scan = parse(
        "ecu",
        "-v",
        "2",
        "-r",
        "5",
        "--ids",
        "10",
        "ff",
        "--level",
        "--color",
        "green",
        "--mode",
        "slow",
        "--dry-run",
    )
    assert scan.verbose == 2
    assert scan.retries == 5
    assert scan.ids == [0x10, 0xFF]
    assert scan.level == 1
    assert scan.color is Color.GREEN
    assert scan.mode == "slow"
    assert scan.dry_run is True


def test_const_with_value() -> None:
    assert parse("ecu", "--level", "3").level == 3


def test_negated_bool() -> None:
    assert parse("ecu", "--no-dry-run").dry_run is False


def test_command_without_arguments() -> None:
    model, command = ArgumentParser(Cli).parse_typed_args(["other"])
    assert command == Common()
    assert model.other == command


def test_hidden_field() -> None:
    with pytest.raises(SystemExit):
        parse("ecu", "--secret", "x")


def test_missing_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        ArgumentParser(Cli).parse_typed_args(["uds"])
    assert "the following arguments are required: {scan}" in capsys.readouterr().err


def test_validation_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        parse("ecu", "-r", "-1")
    err = capsys.readouterr().err
    assert err.startswith("usage: ")
    assert " uds scan " in err.splitlines()[0]
    assert "error: argument -r/--retries: Input should be greater than or equal to 0" in err


def test_validation_errors(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        parse("ecu", "-r", "x", "--color", "BLUE")
    err = capsys.readouterr().err
    assert "error: 2 errors:\n  argument -r/--retries: " in err
    assert "\n  argument --color: " in err


def test_external_defaults(capsys: pytest.CaptureFixture[str]) -> None:
    defaults: ExternalDefaults = {
        Scan: {"retries": ("config file", 7), "target": ("config file", "x")}
    }
    parser = ArgumentParser(Cli, defaults=defaults)
    _, scan = parser.parse_typed_args(["uds", "scan", "ecu"])
    assert isinstance(scan, Scan)
    assert scan.retries == 7

    bad = ArgumentParser(Cli, defaults={Scan: {"retries": ("config file", -1)}})
    with pytest.raises(SystemExit):
        bad.parse_typed_args(["uds", "scan", "ecu"])
    assert "error: default of retries from config file: " in capsys.readouterr().err


def test_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        parse("--help")
    out = capsys.readouterr().out
    assert "TARGET                what to scan" in out
    assert "--ids [ID ...]" in out
    assert "--level [INT]" in out
    assert "--color Color" in out
    assert "--mode {fast, slow}" in out
    assert "--dry-run, --no-dry-run" in out
    assert "(default: 3)" in out
    assert "secret" not in out
    # Groups: class default, inherited from the declaring class, or explicit.
    assert "\nscan:\n" in out
    # Python 3.12 lists the metavar after each option string: "-v INT, --verbose INT".
    assert re.search(r"\ncommon:\n  -v[ ,]", out)
    assert "\ntuning:\n  --level [INT]" in out


def test_help_external_default(capsys: pytest.CaptureFixture[str]) -> None:
    parser = ArgumentParser(Cli, defaults={Scan: {"retries": ("config file", 7)}})
    with pytest.raises(SystemExit):
        parser.parse_typed_args(["uds", "scan", "--help"])
    assert "(default: 3; config file: 7)" in capsys.readouterr().out


def test_help_percent(capsys: pytest.CaptureFixture[str]) -> None:
    class Ratio(BaseCommand):
        ratio: float = Field(0.5, description="share in %")

    with pytest.raises(SystemExit):
        ArgumentParser(Ratio).parse_typed_args(["--help"])
    assert "share in % (default: 0.5)" in capsys.readouterr().out


def test_dynamic_model() -> None:
    dynamic = create_model("Dynamic", __base__=Scan)
    root = create_model("Root", __base__=BaseCommand, run=(dynamic, None))
    _, command = ArgumentParser(root).parse_typed_args(["run", "ecu", "-r", "1"])
    assert isinstance(command, dynamic)
    assert command.retries == 1


def test_positional_before_command() -> None:
    class Root(BaseCommand):
        count: int = Field(positional=True)
        other: Common | None = None

    model, command = ArgumentParser(Root).parse_typed_args(["3", "other", "-v", "1"])
    assert model.count == 3
    assert command == Common(verbose=1)


def test_nested_model_rejected() -> None:
    class Inner(pydantic.BaseModel):
        x: int = 0

    class Root(BaseCommand):
        inner: Inner = Inner()

    with pytest.raises(TypeError, match=r"Root\.inner: nested models"):
        ArgumentParser(Root)


def test_multiple_args_rejected() -> None:
    class Root(BaseCommand):
        n: Annotated[int, Arg(short="n")] = Field(0, metavar="N")

    with pytest.raises(TypeError, match="only have one Arg"):
        ArgumentParser(Root)


def test_redeclared_field_keeps_arg(capsys: pytest.CaptureFixture[str]) -> None:
    class Base(BaseCommand, cli_group="base"):
        n: int = Field(1, short="n")
        secret: str = Field("x", hidden=True)

    class Child(Base, cli_group="child"):
        n: int = 2
        secret: str = "y"

    _, command = ArgumentParser(Child).parse_typed_args(["-n", "3"])
    assert command == Child(n=3)

    with pytest.raises(SystemExit):
        ArgumentParser(Child).parse_typed_args(["--help"])
    out = capsys.readouterr().out
    assert re.search(r"\nbase:\n  -n[ ,]", out)
    assert "(default: 2)" in out
    assert "secret" not in out


def test_field_kwargs() -> None:
    class Root(BaseCommand):
        items: list[int] = Field(default_factory=list, short="i")

    _, command = ArgumentParser(Root).parse_typed_args([])
    assert command == Root(items=[])


@pytest.mark.parametrize("marker", [Arg(short="o"), Field(short="o")], ids=["Arg", "Field"])
def test_arg_inside_union_rejected(marker: object) -> None:
    class Root(BaseCommand):
        opt: Annotated[int, marker] | None = None

    with pytest.raises(TypeError, match=r"Root\.opt: Arg must annotate the whole field type"):
        ArgumentParser(Root)


type _Short = Annotated[int, Arg(short="s")]
type _Recursive = list[_Recursive] | int


def test_arg_inside_type_alias_rejected() -> None:
    class Root(BaseCommand):
        s: _Short = 1

    with pytest.raises(TypeError, match=r"Root\.s: Arg must annotate the whole field type"):
        ArgumentParser(Root)


def test_recursive_type_alias() -> None:
    class Root(BaseCommand):
        r: _Recursive = 0

    _, command = ArgumentParser(Root).parse_typed_args(["--r", "1"])
    assert command == Root(r=1)


def test_unknown_option_reported_by_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as e:
        parse("ecu", "--zzz")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert err.splitlines()[0].startswith("usage: ")
    assert " uds scan " in err.splitlines()[0]
    assert "uds scan: error: unrecognized arguments: --zzz" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["bogus"],
        ["uds"],
        ["uds", "scan"],
        ["uds", "scan", "ecu", "-r", "x"],
        ["uds", "scan", "ecu", "--zzz"],
    ],
    ids=["choice", "missing-command", "missing-argument", "validation", "unknown"],
)
def test_error_exit_code(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as e:
        ArgumentParser(Cli, error_exit_code=64).parse_typed_args(argv)
    assert e.value.code == 64
    assert "error: " in capsys.readouterr().err


def test_help_exit_code() -> None:
    with pytest.raises(SystemExit) as e:
        ArgumentParser(Cli, error_exit_code=64).parse_typed_args(["uds", "--help"])
    assert e.value.code == 0


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["uds", "scan", "ecu", "--zzz"], "unrecognized arguments: --zzz"),
        (["uds", "scan", "ecu", "-r", "-1"], "argument -r/--retries: Input should be greater"),
        (["uds", "scan"], "the following arguments are required: TARGET"),
        (["uds"], "the following arguments are required: {scan}"),
    ],
    ids=["unknown", "validation", "missing-argument", "missing-command"],
)
def test_no_exit_on_error(argv: list[str], message: str) -> None:
    with pytest.raises(argparse.ArgumentError, match=message):
        ArgumentParser(Cli, exit_on_error=False).parse_typed_args(argv)
