"""Trace mutations: controlled faults injected into the evidence.

Each mutation returns (mutated_input, description). Event-level mutations
operate on a decoded Trace; file-level mutations operate on raw .kev bytes.
The oracle (oracle.py) states what a truthful analyzer must do with each.
"""
from dataclasses import replace

from .analyzer import dispatch_latency
from .model import load_kev_bytes


def mutate_baseline(trace):
    return trace, 'unmodified trace'


def mutate_clock_shift(trace, shift_ms=100):
    """Shift every timestamp by +shift_ms. Latencies must not change
    (metamorphic relation: dispatch latency is translation-invariant)."""
    shift_ticks = trace.clock_hz * shift_ms // 1000
    events = [replace(e, ticks=e.ticks + shift_ticks) for e in trace.events]
    return trace.with_events(events), f'all timestamps shifted +{shift_ms} ms'


def mutate_missing_running(trace, pid, tid):
    """Delete the RUNNING event closing the subject's longest complete
    interval. A truthful analyzer must report that interval UNKNOWN;
    a careless one silently drops it and the max latency 'improves'."""
    result = dispatch_latency(trace, pid, tid)
    if not result['intervals']:
        raise ValueError('no complete interval to break')
    worst = max(result['intervals'], key=lambda iv: iv['ticks'])
    events = [e for e in trace.events if e.index != worst['running_index']]
    # Re-index so evidence ids stay dense and ordered.
    events = [replace(e, index=i) for i, e in enumerate(events)]
    desc = (f"removed RUNNING event #{worst['running_index']} closing the "
            f"longest interval ({worst['ticks']} ticks)")
    return trace.with_events(events), desc, worst


def mutate_truncated_file(data, cut_bytes=8):
    """Cut the file mid-record. The reader must report truncation."""
    if len(data) <= cut_bytes:
        raise ValueError('file too small to truncate')
    return data[:-cut_bytes], f'file truncated by {cut_bytes} bytes (mid-record)'


def mutate_invalid_clock(trace):
    """Zero the clock frequency. The analyzer must refuse time math."""
    return trace.with_clock(0), 'clock_hz set to 0'


def load_truncated(data):
    return load_kev_bytes(data, source='<truncated>')
