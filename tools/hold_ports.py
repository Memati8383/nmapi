#!/usr/bin/env python3
"""Hold TCP listeners on a port range for GUI/scanner tests.

Usage:
    python tools/hold_ports.py --start 1 --end 1024
"""

from __future__ import annotations

import argparse
import sys
import time

from test_all_ports import Listener


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--end", type=int, default=1024)
    args = parser.parse_args()

    listeners: list[Listener] = []
    held = 0
    skipped = 0
    for port in range(args.start, args.end + 1):
        listener = Listener(port)
        if listener.open(args.host):
            listeners.append(listener)
            held += 1
        else:
            skipped += 1

    print(f"READY held={held} skipped={skipped} range={args.start}-{args.end}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for listener in listeners:
            listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())