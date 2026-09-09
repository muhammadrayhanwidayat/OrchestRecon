#!/usr/bin/env python3
"""OrchestRecon entry point.

Thin shim over ``orchestrecon.cli``. Kept as a top-level module so the existing
``console_scripts`` entry (`OrchestRecon = main:main`) keeps working.
"""

import sys


def main() -> int:
    from orchestrecon.cli import main as _main
    return _main()


if __name__ == "__main__":
    sys.exit(main())
