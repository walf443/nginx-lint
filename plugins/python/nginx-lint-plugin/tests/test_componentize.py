"""The componentize-py flags: derived from the WIT, so they follow its
package version and interfaces without an edit."""

from pathlib import Path

import pytest

from nginx_lint_plugin import wit_dir
from nginx_lint_plugin.componentize import bindings_flags


def renames(flags):
    return [flags[i + 1] for i, f in enumerate(flags) if f == "--import-interface-name"]


def test_bundled_wit_maps_every_imported_interface():
    flags = bindings_flags(wit_dir())
    assert flags[:2] == ["--bindings-module", "wit_world"]
    targets = {r.split("=", 1)[1] for r in renames(flags)}
    # what rules.py, builders.py, config_builder.py and testing.py import
    assert {"types", "data_types", "config_api", "parser_types"} <= targets


def test_follows_the_package_version(tmp_path: Path):
    (tmp_path / "x.wit").write_text(
        "package nginx-lint:plugin@5.1.0;\n\ninterface config-api {\n}\n"
    )
    assert renames(bindings_flags(tmp_path)) == [
        "nginx-lint:plugin/config-api@5.1.0=config_api"
    ]


def test_unversioned_package(tmp_path: Path):
    (tmp_path / "x.wit").write_text("package a:b;\ninterface types {}\n")
    assert renames(bindings_flags(tmp_path)) == ["a:b/types=types"]


def test_no_wit(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        bindings_flags(tmp_path)
