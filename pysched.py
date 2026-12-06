#!/usr/bin/env python3
# Compatibilidad: `python3 pysched.py` sigue funcionando. Preferí `python3 -m timenebule`.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from timenebule.server import main  # noqa: E402

if __name__ == "__main__":
    main()
