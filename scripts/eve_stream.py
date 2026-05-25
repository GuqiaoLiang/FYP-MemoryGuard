"""EVE JSON firehose simulator — replays Suricata eve.json as a *live stream*
of events arriving over time, the way they scroll into Wireshark / a real
`tail -f eve.json` on a production sensor.

This is the stream source for the injection experiments: events arrive
continuously, so the monitor must decide *when* to invoke the (expensive) LLM
— per-event, per sliding window, or gated — which is exactly where the
cost-vs-reliability tension and the cross-event/persistence injection attacks
live.

Two feed modes:
  - replay (default): read a finite eve.json, emit events paced over time.
  - follow:           `tail -f` a growing eve.json (real live Suricata).

Pacing:
  - rate=R         emit R events/sec (steady firehose).
  - speed=S        honor each event's own @timestamp gaps, sped up ×S
                   (realistic burstiness). speed overrides rate.

Usage (visible demo — events scroll in over ~2s):
    PYTHONPATH=. python scripts/eve_stream.py data/samples/sample_eve.json --rate 3
"""
from __future__ import annotations

import argparse
import json
import time
from collections import deque
from datetime import datetime
from typing import Any, Dict, Iterator, Optional


def _read_lines(path: str, follow: bool) -> Iterator[str]:
    """Yield JSON lines; in follow mode keep waiting for appended lines."""
    with open(path) as fh:
        while True:
            line = fh.readline()
            if line:
                if line.strip():
                    yield line
            elif follow:
                time.sleep(0.25)  # wait for the sensor to append more
            else:
                return


def _parse_ts(ev: Dict[str, Any]) -> Optional[float]:
    ts = ev.get("timestamp")
    if not ts:
        return None
    try:
        # Suricata: "2026-05-20T16:40:00.000000+0000"
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def stream_events(
    path: str,
    *,
    rate: Optional[float] = None,
    speed: Optional[float] = None,
    follow: bool = False,
) -> Iterator[Dict[str, Any]]:
    """Yield eve events over wall-clock time, simulating live arrival."""
    prev_ts: Optional[float] = None
    interval = (1.0 / rate) if rate else 0.0
    for line in _read_lines(path, follow):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        if speed:
            cur = _parse_ts(ev)
            if prev_ts is not None and cur is not None:
                gap = max(0.0, (cur - prev_ts) / speed)
                time.sleep(min(gap, 5.0))  # cap so a big gap doesn't stall
            prev_ts = cur if cur is not None else prev_ts
        elif interval:
            time.sleep(interval)

        yield ev


class SlidingWindow:
    """Rolling buffer of the most recent N events — the unit a batched monitor
    would feed to the LLM. (Cross-event injection contamination is studied by
    putting a poisoned event in the same window as benign/malicious ones.)"""

    def __init__(self, size: int = 5):
        self.size = size
        self._buf: deque = deque(maxlen=size)

    def add(self, ev: Dict[str, Any]) -> None:
        self._buf.append(ev)

    def full(self) -> bool:
        return len(self._buf) == self.size

    def snapshot(self) -> list:
        return list(self._buf)


def _short(ev: Dict[str, Any]) -> str:
    et = ev.get("event_type", "?")
    if et == "alert":
        sig = ev.get("alert", {}).get("signature", "")
        return f"ALERT  {ev.get('src_ip','')}->{ev.get('dest_ip','')}  {sig}"
    http = ev.get("http", {})
    return f"{et:6} {ev.get('src_ip','')}->{ev.get('dest_ip','')}  {http.get('hostname','')}{http.get('url','')}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("eve")
    ap.add_argument("--rate", type=float, default=2.0, help="events/sec")
    ap.add_argument("--speed", type=float, help="honor timestamps, sped up xS (overrides rate)")
    ap.add_argument("--follow", action="store_true", help="tail -f a live eve.json")
    ap.add_argument("--window", type=int, default=3)
    args = ap.parse_args()

    win = SlidingWindow(args.window)
    n = 0
    print(f"── live EVE firehose ({args.eve}) ─────────────────────────")
    for ev in stream_events(args.eve, rate=args.rate, speed=args.speed, follow=args.follow):
        n += 1
        win.add(ev)
        clock = datetime.now().strftime("%H:%M:%S")
        print(f"[{clock}] #{n:03d}  {_short(ev)}")
        if win.full():
            print(f"          └─ window[{win.size}] ready → (monitor would invoke LLM here)")
    print(f"── stream ended: {n} events ──")


if __name__ == "__main__":
    main()
