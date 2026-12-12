"""The componentize-py flags a plugin is built with.

componentize-py (0.26 and later) names the bindings module ``wit`` and nests
each interface under its fully-qualified WIT name, e.g.
``wit.imports.nginx_lint.plugin_v4.types``. The SDK and the plugins built on
it import ``wit_world.imports.<interface>`` instead, so both ``make
bindings`` here and every plugin's componentize step must pass the same
renames. They are derived from the WIT's ``package`` line and interfaces, so
a new WIT version or interface needs no edit anywhere.

A plugin's build gets them from the installed SDK::

    componentize-py -d "$(python -c 'import nginx_lint_plugin as p; print(p.wit_dir())')" \\
        -w plugin-rules \\
        $(python -m nginx_lint_plugin.componentize) \\
        componentize app -o plugin.wasm --stub-wasi ...

This module imports nothing from the package, so the SDK's Makefile can run
it as a script against the repository's WIT before the bindings the package
imports exist: ``python componentize.py <wit-dir>``.
"""

import re
import shlex
import sys
from pathlib import Path
from typing import List

BINDINGS_MODULE = "wit_world"

_PACKAGE = re.compile(r"^\s*package\s+([\w-]+:[\w-]+)(@[\w.+-]+)?\s*;", re.MULTILINE)
_INTERFACE = re.compile(r"^\s*interface\s+([\w-]+)\s*\{", re.MULTILINE)


def bindings_flags(wit_dir: Path) -> List[str]:
    """Return the componentize-py options (placed before its subcommand)
    that lay the bindings out as ``wit_world.imports.<interface>``, for the
    WIT package in ``wit_dir``."""
    files = sorted(Path(wit_dir).glob("*.wit"))
    if not files:
        raise FileNotFoundError(f"no .wit file in {wit_dir}")
    source = "\n".join(f.read_text(encoding="utf-8") for f in files)
    package = _PACKAGE.search(source)
    if package is None:
        raise ValueError(f"no package declaration in the WIT under {wit_dir}")
    name, version = package.group(1), package.group(2) or ""
    flags = ["--bindings-module", BINDINGS_MODULE]
    # componentize-py accepts a rename for an interface the world does not
    # import, so every interface in the package can be listed.
    for interface in _INTERFACE.findall(source):
        flags += [
            "--import-interface-name",
            f"{name}/{interface}{version}={interface.replace('-', '_')}",
        ]
    return flags


def main(argv: List[str]) -> None:
    if len(argv) > 1:
        wit = Path(argv[1])
    else:
        # Run as `python -m nginx_lint_plugin.componentize`: the WIT the
        # installed SDK ships
        from nginx_lint_plugin import wit_dir

        wit = wit_dir()
    print(shlex.join(bindings_flags(wit)))


if __name__ == "__main__":
    main(sys.argv)
