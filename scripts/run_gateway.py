#!/usr/bin/env python3
"""Thin entrypoint -> gateway.service.main (so `python scripts/run_gateway.py` works)."""
import sys
from gateway.service import main
if __name__ == "__main__":
    sys.exit(main())
