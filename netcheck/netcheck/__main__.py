import sys

from ._version import __version__

# Run from the repo root, the project folder "netcheck/" can shadow this package as a
# namespace package (no __init__ attributes). Make __version__ available either way.
_pkg = sys.modules.get(__package__)
if _pkg is not None and not hasattr(_pkg, "__version__"):
    _pkg.__version__ = __version__

from .cli import main  # noqa: E402

raise SystemExit(main())
