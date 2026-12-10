# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: MIT

import argparse
import re
from collections.abc import Mapping
from enum import Enum, StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, get_origin

import argcomplete
import pydantic
import pytest
from argcomplete.completers import ChoicesCompleter
from pydantic import BeforeValidator, create_model

from parsedantic import (
    Arg,
    ArgModel,
    ArgumentParser,
    Command,
    ExternalDefault,
    Field,
    Group,
)


class Color(Enum):
    RED = "red"
    GREEN = "green"


def _hex(value: object) -> object:
    return int(value, 16) if isinstance(value, str) else value


class Common(ArgModel, cli_group="common"):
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


def cli(defaults: Mapping[str, ExternalDefault] | None = None) -> Group[str, Common]:
    scan = Command(model=Scan, target="scan", help="scan things", defaults=defaults or {})
    return Group(
        commands={
            "uds": Group(commands={"scan": scan}, help="UDS tools"),
            "other": Command(model=Common, target="other", aliases=["o"]),
        }
    )


def single[M: pydantic.BaseModel](model: type[M]) -> ArgumentParser[None, M]:
    return ArgumentParser(Command(model=model, target=None))


def parse(*args: str) -> Scan:
    command, model = ArgumentParser(cli()).parse_typed_args(["uds", "scan", *args])
    assert command.target == "scan"
    assert isinstance(model, Scan)
    return model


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


@pytest.mark.parametrize("name", ["other", "o"])
def test_command_without_arguments(name: str) -> None:
    command, model = ArgumentParser(cli()).parse_typed_args([name])
    assert command.target == "other"
    assert model == Common()


def test_hidden_field() -> None:
    with pytest.raises(SystemExit):
        parse("ecu", "--secret", "x")


def test_missing_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        ArgumentParser(cli()).parse_typed_args(["uds"])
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
        parse("ecu", "-r", "x", "-v", "y")
    err = capsys.readouterr().err
    assert "error: 2 errors:\n" in err
    assert "\n  argument -r/--retries: " in err
    assert "\n  argument -v/--verbose: " in err


def test_external_defaults(capsys: pytest.CaptureFixture[str]) -> None:
    parser = ArgumentParser(cli({"retries": ("config file", 7), "target": ("config file", "x")}))
    _, scan = parser.parse_typed_args(["uds", "scan", "ecu"])
    assert isinstance(scan, Scan)
    assert scan.retries == 7

    bad = ArgumentParser(cli({"retries": ("config file", -1)}))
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
    parser = ArgumentParser(cli({"retries": ("config file", 7)}))
    with pytest.raises(SystemExit):
        parser.parse_typed_args(["uds", "scan", "--help"])
    assert "(default: 3; config file: 7)" in capsys.readouterr().out


def test_help_percent(capsys: pytest.CaptureFixture[str]) -> None:
    class Ratio(ArgModel):
        ratio: float = Field(0.5, description="share in %")

    with pytest.raises(SystemExit):
        single(Ratio).parse_typed_args(["--help"])
    assert "share in % (default: 0.5)" in capsys.readouterr().out


def test_dynamic_model() -> None:
    dynamic = create_model("Dynamic", __base__=Scan)
    _, model = single(dynamic).parse_typed_args(["ecu", "-r", "1"])
    assert isinstance(model, dynamic)
    assert model.retries == 1


def test_nested_model_rejected() -> None:
    class Inner(pydantic.BaseModel):
        x: int = 0

    class Root(ArgModel):
        inner: Inner = Inner()

    with pytest.raises(TypeError, match=r"Root\.inner: nested models are not supported"):
        single(Root)


def test_multiple_args_rejected() -> None:
    class Root(ArgModel):
        n: Annotated[int, Arg(short="n")] = Field(0, metavar="N")

    with pytest.raises(TypeError, match="only have one Arg"):
        single(Root)


def test_redeclared_field_keeps_arg(capsys: pytest.CaptureFixture[str]) -> None:
    class Base(ArgModel, cli_group="base"):
        n: int = Field(1, short="n")
        secret: str = Field("x", hidden=True)

    class Child(Base, cli_group="child"):
        n: int = 2
        secret: str = "y"

    _, model = single(Child).parse_typed_args(["-n", "3"])
    assert model == Child(n=3)

    with pytest.raises(SystemExit):
        single(Child).parse_typed_args(["--help"])
    out = capsys.readouterr().out
    assert re.search(r"\nbase:\n  -n[ ,]", out)
    assert "(default: 2)" in out
    assert "secret" not in out


def test_field_kwargs() -> None:
    class Root(ArgModel):
        items: list[int] = Field(default_factory=list, short="i")

    _, model = single(Root).parse_typed_args([])
    assert model == Root(items=[])


@pytest.mark.parametrize("marker", [Arg(short="o"), Field(short="o")], ids=["Arg", "Field"])
def test_arg_inside_union_rejected(marker: object) -> None:
    class Root(ArgModel):
        opt: Annotated[int, marker] | None = None

    with pytest.raises(TypeError, match=r"Root\.opt: Arg must annotate the whole field type"):
        single(Root)


type _Short = Annotated[int, Arg(short="s")]
type _Recursive = list[_Recursive] | int


def test_arg_inside_type_alias_rejected() -> None:
    class Root(ArgModel):
        s: _Short = 1

    with pytest.raises(TypeError, match=r"Root\.s: Arg must annotate the whole field type"):
        single(Root)


def test_recursive_type_alias() -> None:
    class Root(ArgModel):
        r: _Recursive = 0

    _, model = single(Root).parse_typed_args(["--r", "1"])
    assert model == Root(r=1)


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
        ArgumentParser(cli(), error_exit_code=64).parse_typed_args(argv)
    assert e.value.code == 64
    assert "error: " in capsys.readouterr().err


def test_help_exit_code() -> None:
    with pytest.raises(SystemExit) as e:
        ArgumentParser(cli(), error_exit_code=64).parse_typed_args(["uds", "--help"])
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
        ArgumentParser(cli(), exit_on_error=False).parse_typed_args(argv)


def test_command_help(capsys: pytest.CaptureFixture[str]) -> None:
    root = Group(
        commands={
            "run": Command(model=Common, target=None, help="short", epilog="the end"),
            "go": Command(model=Common, target=None, help="short", description="long"),
        },
        description="the program",
    )
    for argv, expected in [
        ([], ["the program", "run", "short"]),
        (["run"], ["short", "the end"]),
        (["go"], ["long"]),
    ]:
        with pytest.raises(SystemExit):
            ArgumentParser(root).parse_typed_args([*argv, "--help"])
        out = capsys.readouterr().out
        assert all(text in out for text in expected), out


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("--mode ", ["fast", "slow"]),
        ("--color g", ["green"]),
        ("-r ", []),
    ],
)
def test_completion(line: str, expected: list[str]) -> None:
    text = f"uds scan ecu {line}"
    finder = argcomplete.CompletionFinder(
        ArgumentParser(cli()),
        append_space=False,
        # Instead of file names, for fields without values to offer.
        default_completer=ChoicesCompleter([]),
    )
    matches: list[str] = []
    while (match := finder.rl_complete(text, len(matches))) is not None:
        matches.append(match)
    assert sorted(m.rpartition(" ")[2] for m in matches) == expected


class Plain(Enum):
    A = "a"


class Text(StrEnum):
    A = "a"


class Number(Enum):
    ONE = 1


@pytest.mark.parametrize(
    ("annotation", "expected"),
    [
        (Plain, ["a"]),
        (Literal[Text.A, "b"], ["a", "b"]),
        (Literal[Text.A, "b"] | None, ["a", "b"]),
        (list[Literal["a", "b"]], ["a", "b"]),
        (Literal[Plain.A, "b"], []),
        (Number, []),
        (Literal["a", 1], []),
        (str | Literal["a"], []),
        (int, []),
        (Path | None, None),
        (list[Path], None),
        (Annotated[int, Arg(completer=ChoicesCompleter(["1", "2"]))], ["1", "2"]),
    ],
)
def test_completion_values(annotation: Any, expected: list[str] | None) -> None:
    model = create_model("Root", __base__=ArgModel, x=(annotation, None))
    finder = argcomplete.CompletionFinder(
        single(model),
        append_space=False,
        default_completer=ChoicesCompleter(["DEFAULT"]),
    )
    matches: list[str] = []
    while (match := finder.rl_complete("--x ", len(matches))) is not None:
        matches.append(match.removeprefix("--x "))
    if get_origin(annotation) is list:
        # Further values are optional, so the options are offered too.
        matches = [m for m in matches if not m.startswith("-")]
    assert sorted(matches) == (["DEFAULT"] if expected is None else expected)


def test_validators_see_other_spellings() -> None:
    class Root(ArgModel):
        mode: Annotated[Literal["fast", "slow"], BeforeValidator(str.lower)] = "fast"

    assert single(Root).parse_typed_args(["--mode", "SLOW"])[1] == Root(mode="slow")


def test_argparse_kwargs(capsys: pytest.CaptureFixture[str]) -> None:
    class Root(ArgModel):
        verbose: int = Field(0, short="v", argparse={"action": "count"})
        force: bool = Field(False, argparse={"action": "store_true"})
        tags: list[str] = Field([], argparse={"action": "append"})
        limit: int = Field(1, argparse={"help": argparse.SUPPRESS})

    _, model = single(Root).parse_typed_args(
        ["-vvv", "--force", "--tags", "a", "--tags", "b", "--limit", "2"]
    )
    assert model == Root(verbose=3, force=True, tags=["a", "b"], limit=2)
    assert single(Root).parse_typed_args([])[1] == Root()

    with pytest.raises(SystemExit):
        single(Root).parse_typed_args(["--help"])
    assert "--limit" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("value", "argv", "expected"),
    [
        ("2", ["-v"], 3),
        (2, [], 2),
        (-1, ["-v"], "default of verbose from config: Input should be greater than or equal to 0"),
        ("x", ["-v"], "default of verbose from config: Input should be a valid integer"),
    ],
)
def test_argparse_kwargs_external_default(value: object, argv: list[str], expected: object) -> None:
    class Root(ArgModel):
        verbose: int = Field(0, short="v", ge=0, argparse={"action": "count"})

    root = Command(model=Root, target=None, defaults={"verbose": ("config", value)})
    parser = ArgumentParser(root, exit_on_error=False)
    if isinstance(expected, int):
        assert parser.parse_typed_args(argv)[1] == Root(verbose=expected)
    else:
        with pytest.raises(argparse.ArgumentError, match=re.escape(str(expected))):
            parser.parse_typed_args(argv)


class Opaque:
    pass


def test_argparse_kwargs_external_default_cases() -> None:
    class Root(ArgModel):
        model_config = pydantic.ConfigDict(arbitrary_types_allowed=True)

        # Unhashable metadata and a type needing the model's config.
        tags: list[int] = Field([], const=[1], argparse={"action": "append"})
        objs: list[Opaque] = Field([], argparse={"action": "append", "type": Opaque})
        n: int = Field(short="n", argparse={"action": "count"})

    objs = [Opaque()]
    defaults: dict[str, ExternalDefault] = {"tags": ("cfg", ["1"]), "objs": ("cfg", objs)}
    root = Command(model=Root, target=None, defaults={**defaults, "n": ("cfg", 1)})
    model = ArgumentParser(root).parse_typed_args(["--tags", "2", "-n"])[1]
    assert (model.tags, model.objs, model.n) == ([1, 2], objs, 2)

    # A bad default of a required field is reported as such, not as missing.
    bad = Command(model=Root, target=None, defaults={**defaults, "n": ("cfg", "x")})
    with pytest.raises(argparse.ArgumentError, match="default of n from cfg: "):
        ArgumentParser(bad, exit_on_error=False).parse_typed_args([])


def test_argparse_kwargs_positional(capsys: pytest.CaptureFixture[str]) -> None:
    class Root(ArgModel):
        items: list[int] = Field(positional=True, argparse={"action": "extend", "nargs": "+"})

    assert single(Root).parse_typed_args(["1", "2"])[1] == Root(items=[1, 2])
    with pytest.raises(SystemExit):
        single(Root).parse_typed_args(["x"])
    assert "error: argument items: " in capsys.readouterr().err


def test_exit_option(capsys: pytest.CaptureFixture[str]) -> None:
    parser = ArgumentParser(cli())
    parser.add_exit_option("--hello", func=lambda: print("hello"), help="greet")
    with pytest.raises(SystemExit) as e:
        parser.parse_typed_args(["--hello"])
    assert e.value.code == 0
    assert capsys.readouterr().out == "hello\n"
