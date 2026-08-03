#!/usr/bin/env python3
"""Convenience entry point so the tool runs without package install:

    python main.py fixtures/trojan_agent_card.json --context fixtures/trojan_context.json
"""

from __future__ import annotations

import sys

from herald.cli import main

if __name__ == "__main__":
    sys.exit(main())
