#!/usr/bin/env python3
"""Minimal eBPF per-function latency monitor.

Usage:
    sudo /usr/bin/python3 monitor.py --fn fast=8080 --fn slow=8081 --interval 1
"""
import argparse
import ctypes as ct
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

from bcc import BPF


def pct(sorted_vals: list[float], q: float) -> float:
    idx = min(len(sorted_vals) - 1, int(q * len(sorted_vals)))
    return sorted_vals[idx]


def parse_fn(spec: str) -> tuple[int, str]:
    name, port = spec.split("=", 1) if "=" in spec else (f"port:{spec}", spec)
    return int(port), name


def main() -> int:
    ap = argparse.ArgumentParser(description="Simple eBPF per-function latency monitor")
    ap.add_argument("--fn", action="append", required=True, metavar="NAME=PORT",
                    help="function to watch, e.g. --fn fast=8080 (repeatable)")
    ap.add_argument("--interval", type=float, default=1.0,
                    help="reporting interval in seconds (default: 1.0)")
    args = ap.parse_args()

    if os.geteuid() != 0:
        print("Needs root: run with sudo /usr/bin/python3 monitor.py ...", file=sys.stderr)
        return 1

    functions = dict(parse_fn(s) for s in args.fn)

    # Compile and attach the eBPF program
    bpf_src = Path(__file__).with_name("bpf_monitor.c")
    bpf = BPF(src_file=str(bpf_src), cflags=["-fms-extensions", "-w"])

    # Tell the kernel which local TCP ports belong to our functions
    watched = bpf["watched_ports"]
    for port in functions:
        watched[ct.c_uint16(port)] = ct.c_uint8(1)

    # Collect per-port latency samples (in ms) from the kernel ring buffer
    samples: dict[int, list[float]] = defaultdict(list)

    def on_event(ctx, data, size):
        ev = bpf["events"].event(data)
        samples[ev.port].append(ev.latency_ns / 1e6)

    bpf["events"].open_ring_buffer(on_event)

    print(f"Monitoring {functions} every {args.interval}s (Ctrl-C to stop)...", flush=True)
    last_tick = time.monotonic()
    next_tick = last_tick + args.interval

    try:
        while True:
            wait_ms = max(0, int((next_tick - time.monotonic()) * 1000))
            bpf.ring_buffer_poll(timeout=wait_ms)

            now = time.monotonic()
            if now >= next_tick:
                elapsed = now - last_tick
                last_tick = now
                next_tick = now + args.interval

                for port, name in sorted(functions.items()):
                    vals = sorted(samples.pop(port, []))
                    if not vals:
                        continue
                    mean = sum(vals) / len(vals)
                    rps = len(vals) / elapsed
                    print(
                        f"{name:<10} (:{port}) | "
                        f"req={len(vals):4d} rps={rps:7.1f} | "
                        f"mean={mean:6.2f} p50={pct(vals, 0.50):6.2f} "
                        f"p95={pct(vals, 0.95):6.2f} p99={pct(vals, 0.99):6.2f} ms",
                        flush=True,
                    )
    except KeyboardInterrupt:
        print(f"\nStopped. Active tracked flows: {len(bpf['flow_ts'])}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
