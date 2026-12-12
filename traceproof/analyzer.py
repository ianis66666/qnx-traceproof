"""The single diagnostic under test: scheduling dispatch latency.

L = (t_RUNNING - t_READY) / clock_hz for one thread, with strict pairing:
  * READY and RUNNING must belong to the same (pid, tid);
  * RUNNING must be the thread's next state transition after READY;
  * a second READY before RUNNING makes the first interval ambiguous
    (counted UNKNOWN, never silently overwritten);
  * any other transition (blocking, reply, ...) before RUNNING, or the end
    of the trace, leaves the interval UNKNOWN -- reported as unknown,
    never as zero latency and never dropped from the count.

An invalid clock (clock_hz <= 0) refuses all time math: precise-looking
numbers from a broken timebase are exactly the failure TraceProof exists
to catch.
"""
from .model import STATES

READY = 2
RUNNING = 1
MIN_PAIRS_FOR_SUBJECT = 5

# Seeded analyzer defects for mutation scoring. These are deliberately
# planted bugs in THIS analyzer, used to test whether the campaign suite
# catches them. They are not claims about any other tool or entrant.
BUGS = {
    'B01': 'wrong clock frequency (assumes 1 GHz ticks, ignores header)',
    'B02': 'pairs READY->RUNNING by CPU ID instead of (pid, tid)',
    'B03': 'silently drops incomplete intervals (unknown reported as 0)',
    'B04': 'uses absolute RUNNING timestamp as the latency',
}
WRONG_CLOCK_HZ = 1_000_000_000


class InvalidClockError(ValueError):
    """clock_hz is missing/invalid; refusing to compute times."""


def _require_clock(trace):
    if not trace.clock_hz or trace.clock_hz <= 0:
        raise InvalidClockError(
            f'invalid clock_hz={trace.clock_hz!r}: refusing time math')


def dispatch_latency(trace, pid, tid, bug=None):
    """Dispatch-latency result for one thread. See module docstring.

    bug: optional seeded-defect id from BUGS (mutation scoring only).
    """
    if bug is not None and bug not in BUGS:
        raise ValueError(f'unknown bug mode {bug!r}')
    if bug != 'B01':
        _require_clock(trace)
    clock_hz = WRONG_CLOCK_HZ if bug == 'B01' else trace.clock_hz
    intervals = []
    unknown = 0
    ambiguous = 0
    ready_count = 0
    pending = None      # correct mode: READY event awaiting RUNNING
    pending_cpu = {}    # B02: pending READY keyed by CPU only
    for e in trace.events:
        if e.cls != 4 or e.event not in STATES:
            continue
        if bug == 'B02':
            # Seeded defect: identity is the CPU, thread is ignored.
            if e.event == READY:
                ready_count += 1
                if e.cpu in pending_cpu:
                    unknown += 1
                    ambiguous += 1
                pending_cpu[e.cpu] = e
            elif e.event == RUNNING:
                p = pending_cpu.pop(e.cpu, None)
                if p is not None:
                    ticks = e.ticks - p.ticks
                    if ticks < 0:
                        unknown += 1
                    else:
                        intervals.append(_interval(p, e, ticks, clock_hz, bug))
            else:
                if e.cpu in pending_cpu:
                    unknown += 1
                    del pending_cpu[e.cpu]
            continue
        if e.pid != pid or e.tid != tid:
            continue
        if e.event == READY:
            ready_count += 1
            if pending is not None:
                unknown += 1
                ambiguous += 1
            pending = e
        elif e.event == RUNNING:
            if pending is not None:
                ticks = e.ticks - pending.ticks
                if ticks < 0:
                    unknown += 1
                else:
                    intervals.append(_interval(pending, e, ticks, clock_hz, bug))
                pending = None
        else:
            if pending is not None:
                unknown += 1
                pending = None
    if bug == 'B02':
        unknown += len(pending_cpu)
    elif pending is not None:
        unknown += 1
    if bug == 'B03':
        # Seeded defect: incomplete intervals vanish from the report.
        unknown = 0
        ambiguous = 0
    lat_ns = [iv['ns'] for iv in intervals]
    return {
        'pid': pid,
        'tid': tid,
        'label': trace.thread_label(pid, tid),
        'clock_hz': clock_hz,
        'ready_count': ready_count,
        'complete_intervals': len(intervals),
        'unknown_intervals': unknown,
        'ambiguous_intervals': ambiguous,
        'latencies_ns': lat_ns,
        'mean_ns': (sum(lat_ns) // len(lat_ns)) if lat_ns else None,
        'max_ns': max(lat_ns) if lat_ns else None,
        'intervals': intervals,
    }


def _interval(ready, running, ticks, clock_hz, bug):
    # B04 seeded defect: absolute timestamp instead of the delta.
    basis = running.ticks if bug == 'B04' else ticks
    return {
        'ready_index': ready.index,
        'running_index': running.index,
        'ready_cpu': ready.cpu,
        'running_cpu': running.cpu,
        'ticks': ticks,
        'ns': basis * 1_000_000_000 // clock_hz,
    }


def budget_verdict(result, budget_ns):
    """PASS / FAIL / UNKNOWN against a dispatch-latency budget.

    Any measured interval over budget -> FAIL. No over-budget interval but
    incomplete evidence (unknown intervals) -> UNKNOWN, never PASS: the
    missing interval might be the one that broke the budget.
    """
    if result['max_ns'] is not None and result['max_ns'] > budget_ns:
        return 'FAIL'
    if result['unknown_intervals'] > 0 or result['complete_intervals'] == 0:
        return 'UNKNOWN'
    return 'PASS'


def pairing_counts(trace):
    """Complete READY->RUNNING pair count per named/observed thread."""
    keys = set()
    for e in trace.events:
        if e.cls == 4 and e.event in STATES and e.pid is not None:
            keys.add((e.pid, e.tid))
    counts = {}
    for pid, tid in sorted(keys):
        counts[(pid, tid)] = dispatch_latency(trace, pid, tid)['complete_intervals']
    return counts


def select_subject(trace):
    """Pick the diagnostic subject thread.

    Preference: a thread named 'brake_loop' with >= MIN_PAIRS_FOR_SUBJECT
    complete pairs; else the non-idle thread with the most complete pairs;
    else None (caller falls back / reports no subject).
    Returns (pid, tid) or None.
    """
    _require_clock(trace)
    counts = pairing_counts(trace)
    for (pid, tid), n in counts.items():
        if trace.threads.get((pid, tid)) == 'brake_loop' and n >= MIN_PAIRS_FOR_SUBJECT:
            return (pid, tid)
    best, best_n = None, 0
    for (pid, tid), n in sorted(counts.items()):
        name = trace.threads.get((pid, tid), '')
        if name.startswith('idle'):
            continue
        if n > best_n:
            best, best_n = (pid, tid), n
    if best is not None and best_n >= MIN_PAIRS_FOR_SUBJECT:
        return best
    return None
