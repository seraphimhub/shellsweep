"""Entry point for ``python -m shellsweep``.

The console script installed by pip and this module run the same code, so the
two ways of starting the tool cannot drift apart.
"""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
