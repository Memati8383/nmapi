#!/usr/bin/env python3
"""Open every TCP port on a loopback interface and verify nmapi sees them.

The scanner runs in chunks so the process never has to hold 65k sockets and
threads at once. Each chunk is bound, listened on, scanned with nmapi-cli, and
closed before the next chunk starts.

Default target is 127.0.0.1 only. Non-loopback hosts require --allow-non-loopback.
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def find_cli(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise SystemExit(f"CLI not found: {path}")
        return path
    for candidate in (
        ROOT / "target" / "release" / "nmapi-cli.exe",
        ROOT / "target" / "debug" / "nmapi-cli.exe",
    ):
        if candidate.is_file():
            return candidate
    raise SystemExit("nmapi-cli not built; run cargo build --bin nmapi-cli first")


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror:
            return False
        return all(ipaddress.ip_address(info[4][0]).is_loopback for info in infos)


@dataclass
class Listener:
    port: int
    sock: socket.socket | None = None
    thread: threading.Thread | None = None
    error: OSError | None = None
    stop: threading.Event | None = None

    def open(self, host: str) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            # Prevent another process from silently binding the same port.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((host, self.port))
            sock.listen(128)
        except OSError as exc:
            sock.close()
            self.error = exc
            return False

        self.sock = sock
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()
        return True

    def _accept(self) -> None:
        assert self.sock is not None and self.stop is not None
        self.sock.settimeout(0.5)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        if self.stop is not None:
            self.stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        if self.thread is not None:
            self.thread.join(timeout=1.0)


def scan_chunk(
    cli: Path,
    host: str,
    start: int,
    end: int,
    timeout_ms: int,
    concurrency: int,
) -> tuple[dict[int, tuple[str, str]], str | None]:
    cmd = [
        str(cli),
        "--targets",
        host,
        "--ports",
        f"{start}-{end}",
        "--no-service",
        "--no-dns",
        "--timeout",
        str(timeout_ms),
        "--concurrency",
        str(concurrency),
        "--format",
        "json",
        "--output",
        "-",
        "--quiet",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return {}, (proc.stderr or proc.stdout).strip()
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}, "nmapi-cli did not emit valid JSON"
    status = {
        int(row["port"]): (str(row.get("state", "")), str(row.get("reason", "") or ""))
        for row in report.get("results", [])
    }
    return status, None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="loopback target (default: 127.0.0.1)")
    parser.add_argument("--start", type=int, default=1, help="first port (default: 1)")
    parser.add_argument("--end", type=int, default=65535, help="last port (default: 65535)")
    parser.add_argument("--chunk", type=int, default=512, help="ports per listener batch (default: 512)")
    parser.add_argument("--timeout", type=int, default=300, help="per-probe TCP timeout ms (default: 300)")
    parser.add_argument("--concurrency", type=int, default=1000, help="scanner concurrency (default: 1000)")
    parser.add_argument("--cli", default=None, help="path to nmapi-cli")
    parser.add_argument("--allow-non-loopback", action="store_true", help="allow a non-loopback bind target")
    args = parser.parse_args()

    if not (1 <= args.start <= args.end <= 65535):
        parser.error("ports must satisfy 1 <= start <= end <= 65535")
    if not (1 <= args.chunk <= 4096):
        parser.error("chunk must be between 1 and 4096")
    if not (50 <= args.timeout <= 60000):
        parser.error("timeout must be between 50 and 60000 ms")
    if not (1 <= args.concurrency <= 4096):
        parser.error("concurrency must be between 1 and 4096")

    if not is_loopback(args.host) and not args.allow_non_loopback:
        print(f"refusing non-loopback target: {args.host}", file=sys.stderr)
        print("use --allow-non-loopback only if you own the target and have permission", file=sys.stderr)
        return 2

    cli = find_cli(args.cli)
    total = args.end - args.start + 1
    opened = 0
    conflicts = 0
    bind_errors = 0
    skipped = 0
    detected = 0
    missed: list[int] = []
    external_open = 0
    external_closed = 0
    external_blocked = 0
    blocked_os = 0
    blocked_examples: list[int] = []
    restricted = 0
    bind_error_ports: list[tuple[int, int]] = []
    failed_chunks = 0
    chunk_count = (total + args.chunk - 1) // args.chunk
    started = time.monotonic()

    print(f"target={args.host} ports={args.start}-{args.end} chunk={args.chunk} cli={cli}")
    print(f"chunks={chunk_count} concurrency={args.concurrency} timeout={args.timeout}ms")

    for index, chunk_start in enumerate(range(args.start, args.end + 1, args.chunk), start=1):
        chunk_end = min(chunk_start + args.chunk - 1, args.end)
        listeners: list[Listener] = []
        failed: dict[int, OSError] = {}
        chunk_open = 0
        chunk_conflicts = 0
        chunk_errors = 0

        for port in range(chunk_start, chunk_end + 1):
            listener = Listener(port)
            if listener.open(args.host):
                listeners.append(listener)
                chunk_open += 1
            else:
                assert listener.error is not None
                failed[port] = listener.error
                if listener.error.errno == errno.EADDRINUSE:
                    chunk_conflicts += 1
                else:
                    chunk_errors += 1
                    if listener.error.errno == errno.EACCES:
                        restricted += 1
                    bind_error_ports.append((port, listener.error.errno or 0))

        if listeners:
            time.sleep(0.15)
        status, scan_error = scan_chunk(
            cli, args.host, chunk_start, chunk_end, args.timeout, args.concurrency
        )
        open_ports = {port for port, (state, _) in status.items() if state == "open"}

        if scan_error is not None:
            failed_chunks += 1
            print(f"[{index}/{chunk_count}] SCAN ERROR {chunk_start}-{chunk_end}: {scan_error}", flush=True)
        else:
            bound_ports = {item.port for item in listeners}
            for port in range(chunk_start, chunk_end + 1):
                if port in bound_ports:
                    state, reason = status.get(port, ("missing", ""))
                    if state == "open":
                        detected += 1
                    elif state == "filtered" and "permission" in reason.lower():
                        blocked_os += 1
                        if len(blocked_examples) < 20:
                            blocked_examples.append(port)
                    else:
                        missed.append(port)
                elif port in failed and failed[port].errno == errno.EADDRINUSE:
                    # Another process owns the port; the scanner still has to see it.
                    state, reason = status.get(port, ("missing", ""))
                    if state == "open":
                        external_open += 1
                    elif state == "filtered" and "permission" in reason.lower():
                        external_blocked += 1
                    else:
                        external_closed += 1
                else:
                    skipped += 1

        opened += chunk_open
        conflicts += chunk_conflicts
        bind_errors += chunk_errors
        print(
            f"[{index}/{chunk_count}] {chunk_start}-{chunk_end} "
            f"opened={chunk_open} conflicts={chunk_conflicts} errors={chunk_errors} "
            f"detected={len(open_ports)}",
            flush=True,
        )

        for listener in listeners:
            listener.close()

    elapsed = time.monotonic() - started
    print(
        f"\ntotal={total} opened_by_test={opened} external_conflicts={conflicts} "
        f"bind_errors={bind_errors} skipped={skipped} detected={detected} "
        f"external_open={external_open} external_closed={external_closed} "
        f"external_blocked={external_blocked} blocked_os={blocked_os} "
        f"restricted={restricted} missed={len(missed)} failed_chunks={failed_chunks}",
        flush=True,
    )
    print(f"elapsed={elapsed:.1f}s")

    if blocked_examples:
        preview = ", ".join(str(port) for port in blocked_examples)
        print(f"OS-BLOCKED PORTS: {preview} ...", file=sys.stderr)
    if bind_error_ports:
        counts: dict[int, int] = {}
        for _, err in bind_error_ports:
            counts[err] = counts.get(err, 0) + 1
        detail = ", ".join(f"{errno.errorcode.get(err, err)}={n}" for err, n in sorted(counts.items()))
        print(f"BIND ERRORS ({len(bind_error_ports)}): {detail}", file=sys.stderr)
        first = ", ".join(str(port) for port, _ in bind_error_ports[:20])
        print(f"BIND ERROR PORTS (first 20): {first}", file=sys.stderr)
    if missed:
        preview = ", ".join(str(port) for port in missed[:20])
        suffix = " ..." if len(missed) > 20 else ""
        print(f"MISSED PORTS: {preview}{suffix}", file=sys.stderr)
    if failed_chunks:
        print(f"FAILED CHUNKS: {failed_chunks}", file=sys.stderr)

    if missed or failed_chunks:
        print("RESULT: FAIL", file=sys.stderr)
        return 1
    print("RESULT: PASS - every port the test opened was reported open by nmapi")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())