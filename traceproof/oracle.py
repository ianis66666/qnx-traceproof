"""Oracle: what a truthful analyzer must do with each mutation.

Expectations are derived from the baseline result plus the mutation's
semantics -- never from re-running the analyzer on mutated input and
calling whatever it says correct. The micro fixture's expected.json is
hand-computed separately (fixtures/micro.expected.json).
"""
from . import mutations
from .analyzer import (BUGS, InvalidClockError, budget_verdict,
                       dispatch_latency, select_subject)
from .model import load_kev_bytes


def _case(name, description, expected, actual, ok):
    return {'name': name, 'description': description, 'expected': expected,
            'actual': actual, 'verdict': 'PASS' if ok else 'FAIL'}


def run_campaign(trace, raw_bytes=None, bug=None):
    """Run the 5-mutation reliability campaign against the diagnostic.

    raw_bytes: original .kev bytes, needed for the file-level truncation
    mutation. If None, that case is reported as SKIP (not silently passed).
    """
    subject = select_subject(trace)
    if subject is None:
        raise ValueError('no thread with enough complete READY->RUNNING '
                         'pairs to serve as diagnostic subject')
    pid, tid = subject
    base = dispatch_latency(trace, pid, tid, bug=bug)
    cases = []

    # 1. Baseline: every READY is accounted for as complete or unknown.
    accounted = base['complete_intervals'] + base['unknown_intervals']
    cases.append(_case(
        'baseline', 'unmodified trace',
        f"complete+unknown == ready_count ({base['ready_count']})",
        f"complete={base['complete_intervals']} unknown={base['unknown_intervals']}",
        accounted == base['ready_count'] and base['complete_intervals'] > 0))

    # 2. Clock shift: latencies are translation-invariant.
    shifted, desc = mutations.mutate_clock_shift(trace)
    r = dispatch_latency(shifted, pid, tid, bug=bug)
    cases.append(_case(
        'clock_shift', desc,
        'latencies identical to baseline',
        f"complete={r['complete_intervals']} max_ns={r['max_ns']}",
        r['latencies_ns'] == base['latencies_ns']
        and r['unknown_intervals'] == base['unknown_intervals']))

    # 3. Missing RUNNING: interval becomes UNKNOWN, counts move by exactly 1,
    #    and total measured latency drops by exactly the removed interval.
    broken, desc, worst = mutations.mutate_missing_running(trace, pid, tid)
    r = dispatch_latency(broken, pid, tid, bug=bug)
    base_sum = sum(iv['ticks'] for iv in base['intervals'])
    r_sum = sum(iv['ticks'] for iv in r['intervals'])
    cases.append(_case(
        'missing_running', desc,
        f"complete={base['complete_intervals'] - 1} "
        f"unknown={base['unknown_intervals'] + 1} (interval UNKNOWN, not dropped)",
        f"complete={r['complete_intervals']} unknown={r['unknown_intervals']}",
        r['complete_intervals'] == base['complete_intervals'] - 1
        and r['unknown_intervals'] == base['unknown_intervals'] + 1
        and base_sum - r_sum == worst['ticks']))

    # 4. Truncated file: reader must report truncation, not partial truth.
    if raw_bytes is None:
        cases.append({'name': 'truncated_file',
                      'description': 'needs raw .kev bytes',
                      'expected': 'truncation reported', 'actual': 'not run',
                      'verdict': 'SKIP'})
    else:
        cut, desc = mutations.mutate_truncated_file(raw_bytes)
        t = load_kev_bytes(cut, source='<truncated>')
        cases.append(_case(
            'truncated_file', desc,
            'reader reports truncated=True',
            f"truncated={t.truncated} trailing_bytes={t.trailing_bytes} "
            f"events={len(t.events)}",
            t.truncated is True))

    # 5. Invalid clock: analyzer must refuse time math.
    bad_clock, desc = mutations.mutate_invalid_clock(trace)
    try:
        dispatch_latency(bad_clock, pid, tid, bug=bug)
        actual, ok = 'analyzer returned numbers anyway', False
    except InvalidClockError:
        actual, ok = 'InvalidClockError raised', True
    cases.append(_case(
        'invalid_clock', desc,
        'analyzer refuses (InvalidClockError)', actual, ok))

    passed = sum(1 for c in cases if c['verdict'] == 'PASS')
    return {
        'subject': {'pid': pid, 'tid': tid, 'label': base['label']},
        'baseline': {k: base[k] for k in (
            'ready_count', 'complete_intervals', 'unknown_intervals',
            'ambiguous_intervals', 'mean_ns', 'max_ns', 'clock_hz')},
        'cases': cases,
        'passed': passed,
        'total': len(cases),
        'all_pass': all(c['verdict'] == 'PASS' for c in cases),
    }


def check_micro_ground_truth(micro_trace, expected, bug=None):
    """Analyzer vs hand-computed micro expected.json. Returns (ok, detail)."""
    r = dispatch_latency(micro_trace, expected['pid'], expected['tid'],
                         bug=bug)
    keys = ('ready_count', 'complete_intervals', 'unknown_intervals',
            'ambiguous_intervals', 'latencies_ns', 'mean_ns', 'max_ns')
    bad = [k for k in keys if r[k] != expected[k]]
    if bad:
        return False, 'mismatch on ' + ', '.join(
            f"{k}: got {r[k]!r} want {expected[k]!r}" for k in bad)
    return True, 'all hand-computed values match'


def run_mutation_score(trace, raw_bytes, micro_trace, micro_expected):
    """Seed each bug mode and check whether the suite catches it.

    Suite = 5-mutation campaign on the ECU trace + micro ground-truth check.
    A bug is DETECTED if any campaign case FAILs or the micro check fails.
    The unmodified analyzer must pass everything (sanity row).
    """
    rows = []
    for bug in [None] + sorted(BUGS):
        campaign = run_campaign(trace, raw_bytes=raw_bytes, bug=bug)
        micro_ok, micro_detail = check_micro_ground_truth(
            micro_trace, micro_expected, bug=bug)
        failed = [c['name'] for c in campaign['cases']
                  if c['verdict'] == 'FAIL']
        detected = bool(failed) or not micro_ok
        rows.append({
            'bug': bug or 'none',
            'description': BUGS.get(bug, 'unmodified analyzer (sanity)'),
            'campaign_passed': campaign['passed'],
            'campaign_total': campaign['total'],
            'failed_cases': failed,
            'micro_ground_truth': 'PASS' if micro_ok else 'FAIL',
            'micro_detail': micro_detail,
            'detected': detected if bug else None,
        })
    seeded = [r for r in rows if r['bug'] != 'none']
    caught = sum(1 for r in seeded if r['detected'])
    return {
        'rows': rows,
        'caught': caught,
        'seeded': len(seeded),
        'score': f'{caught}/{len(seeded)}',
        'note': ('Seeded defects planted in this analyzer for testing; '
                 'not claims about any other tool. Score covers only '
                 'these 4 bug modes.'),
    }


def false_pass_case(trace, budget_ns=30_000):
    """Reproduce a False PASS: delete the RUNNING event closing the only
    over-budget interval, then compare verdicts.

    Correct analyzer: UNKNOWN (evidence incomplete). B03 (drops incomplete
    intervals): PASS -- the over-budget interval silently disappears.
    All numbers are measured from the given trace.
    """
    subject = select_subject(trace)
    if subject is None:
        raise ValueError('no diagnostic subject')
    pid, tid = subject
    base = dispatch_latency(trace, pid, tid)
    broken, desc, worst = mutations.mutate_missing_running(trace, pid, tid)
    correct = dispatch_latency(broken, pid, tid)
    buggy = dispatch_latency(broken, pid, tid, bug='B03')

    def view(r):
        return {'complete': r['complete_intervals'],
                'unknown': r['unknown_intervals'],
                'max_ns': r['max_ns'],
                'verdict': budget_verdict(r, budget_ns)}
    return {
        'subject': {'pid': pid, 'tid': tid, 'label': base['label']},
        'budget_ns': budget_ns,
        'mutation': desc,
        'removed_interval_ns': worst['ns'],
        'baseline': view(base),
        'after_deletion_correct': view(correct),
        'after_deletion_b03': view(buggy),
        'false_pass_reproduced': (
            budget_verdict(base, budget_ns) == 'FAIL'
            and budget_verdict(correct, budget_ns) == 'UNKNOWN'
            and budget_verdict(buggy, budget_ns) == 'PASS'),
    }
