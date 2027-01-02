"""Loads a script of packaging/ by its path, as their names and folders are no Python packages."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

PACKAGING = Path(__file__).resolve().parents[1]
ROOT = PACKAGING.parent


def load(script: str) -> ModuleType:
    name = "asya_connect_" + script.replace("/", "_").replace("-", "_").removesuffix(".py")
    spec = importlib.util.spec_from_file_location(name, PACKAGING / script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # No __pycache__ beside the scripts.
    sys.dont_write_bytecode = True
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
