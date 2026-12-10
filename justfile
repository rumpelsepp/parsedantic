# SPDX-FileCopyrightText: AISEC Pentesting Team
#
# SPDX-License-Identifier: CC0-1.0

default:
    @just --list

lint:
    reuse lint
    ruff check
    ruff format --check
    mypy --pretty
    ty check

fmt:
    ruff check --fix-only
    ruff format

test:
    python -m pytest -v

check: lint test
