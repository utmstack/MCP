"""Frozen-binary entry point.

PyInstaller executes its entry script as a top-level module, which breaks the
relative imports inside ``utmstack_mcp.__main__``. This shim imports the
package absolutely so the package context exists.
"""

import sys

from utmstack_mcp.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
