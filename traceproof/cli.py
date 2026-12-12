"""CLI: python3 -m traceproof inspect|campaign|score|report <trace.kev>

Output is deterministic: sorted keys, no wall-clock timestamps.
"""
import argparse
import json
import sys
from collections import Counter

from .analyzer import dispatch_latency, pairing_counts, select_subject
from .model import TraceFormatError, load_kev, load_micro_json
from .oracle import false_pass_case, run_campaign, run_mutation_score
from .report import build_report, report_html, report_json


def _inspect(trace):
    by_class = Counter(e.class_name for e in trace.events)
    ticks = [e.ticks for e in trace.events]
    span_ms = ((max(ticks) - min(ticks)) / trace.clock_hz * 1000
               if ticks and trace.clock_hz else None)
    subject = select_subject(trace) if trace.clock_hz else None
    diag = None
    if subject:
        r = dispatch_latency(trace, *subject)
        diag = {k: r[k] for k in ('label', 'ready_count', 'complete_intervals',
                                  'unknown_intervals', 'ambiguous_intervals',
                                  'mean_ns', 'max_ns')}
    return {
        'source': trace.source,
        'header': {k: trace.header.get(k) for k in (
            'SYSNAME', 'SYS_RELEASE', 'MACHINE', 'CPU_NUM', 'NODENAME',
            'CYCLES_PER_SEC', 'SYSPAGE_LEN') if k in trace.header},
        'clock_hz': trace.clock_hz,
        'events': len(trace.events),
        'span_ms': round(span_ms, 3) if span_ms is not None else None,
        'by_class': dict(sorted(by_class.items())),
        'processes': {str(k): v for k, v in sorted(trace.processes.items())},
        'threads': {f'{p}/{t}': n for (p, t), n in sorted(trace.threads.items())},
        'truncated': trace.truncated,
        'trailing_bytes': trace.trailing_bytes,
        'pairing_counts': {trace.thread_label(p, t): n
                           for (p, t), n in sorted(pairing_counts(trace).items())
                           if trace.clock_hz},
        'diagnostic_subject': diag,
    }


def _print_inspect(info):
    print(f"trace: {info['source']}")
    h = info['header']
    print(f"  sys: {h.get('SYSNAME')} {h.get('SYS_RELEASE')} {h.get('MACHINE')} "
          f"{h.get('CPU_NUM')} CPU(s), clock {info['clock_hz']} Hz, "
          f"SYSPAGE_LEN={h.get('SYSPAGE_LEN')}")
    print(f"  logical events: {info['events']}, span: {info['span_ms']} ms, "
          f"truncated: {info['truncated']}")
    print(f"  by class: {info['by_class']}")
    print(f"  processes ({len(info['processes'])}): "
          f"{list(info['processes'].values())}")
    d = info['diagnostic_subject']
    if d:
        print(f"  diagnostic subject: {d['label']}")
        print(f"    READY={d['ready_count']} complete={d['complete_intervals']} "
              f"unknown={d['unknown_intervals']} ambiguous={d['ambiguous_intervals']}")
        print(f"    dispatch latency mean={d['mean_ns']} ns max={d['max_ns']} ns")


def _print_campaign(result):
    s, b = result['subject'], result['baseline']
    print(f"TraceProof campaign — subject: {s['label']} (pid {s['pid']}, tid {s['tid']})")
    print(f"  baseline: READY={b['ready_count']} complete={b['complete_intervals']} "
          f"unknown={b['unknown_intervals']} mean={b['mean_ns']} ns max={b['max_ns']} ns")
    for c in result['cases']:
        print(f"  [{c['verdict']}] {c['name']}: {c['description']}")
        print(f"         expected: {c['expected']}")
        print(f"         actual:   {c['actual']}")
    print(f"  result: {result['passed']}/{result['total']} PASS")


def main(argv=None):
    parser = argparse.ArgumentParser(prog='traceproof')
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('inspect', 'campaign', 'score', 'report'):
        p = sub.add_parser(name)
        p.add_argument('trace')
        p.add_argument('--json', action='store_true')
        if name in ('score', 'report'):
            p.add_argument('--micro', default=None,
                           help='micro fixture JSON (default: fixtures/micro.json)')
            p.add_argument('--micro-expected', default=None)
        if name == 'report':
            p.add_argument('--output', default='report.html')
            p.add_argument('--json-output', default='report.json')
    args = parser.parse_args(argv)

    try:
        with open(args.trace, 'rb') as f:
            raw = f.read()
        from .model import load_kev_bytes
        trace = load_kev_bytes(raw, source=args.trace)
    except (OSError, TraceFormatError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 2

    if args.command == 'inspect':
        info = _inspect(trace)
        if args.json:
            print(json.dumps(info, indent=2, sort_keys=True))
        else:
            _print_inspect(info)
        return 0

    if args.command == 'campaign':
        result = run_campaign(trace, raw_bytes=raw)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            _print_campaign(result)
        return 0 if result['all_pass'] else 1

    micro, expected = _load_micro(args)
    if micro is None:
        print('error: micro fixture not found; pass --micro', file=sys.stderr)
        return 2
    if args.command == 'score':
        score = run_mutation_score(trace, raw, micro, expected)
        fp = false_pass_case(trace)
        if args.json:
            print(json.dumps({'mutation_score': score, 'false_pass': fp},
                             indent=2, sort_keys=True))
        else:
            for r in score['rows']:
                det = ('DETECTED' if r['detected'] else
                       'sanity' if r['detected'] is None else 'MISSED')
                print(f"  {r['bug']}: {r['description']}")
                print(f"      campaign {r['campaign_passed']}/"
                      f"{r['campaign_total']} failed={r['failed_cases']} "
                      f"micro={r['micro_ground_truth']} -> {det}")
            print(f"  Analyzer Mutation Score: {score['score']}")
            print(f"  False PASS reproduced: {fp['false_pass_reproduced']} "
                  f"(budget {fp['budget_ns']} ns, baseline "
                  f"{fp['baseline']['verdict']} -> correct "
                  f"{fp['after_deletion_correct']['verdict']} / B03 "
                  f"{fp['after_deletion_b03']['verdict']})")
        return 0 if score['caught'] == score['seeded'] else 1

    report = build_report(trace, raw, micro, expected)
    with open(args.output, 'w') as f:
        f.write(report_html(report))
    with open(args.json_output, 'w') as f:
        f.write(report_json(report))
    print(f'wrote {args.output} and {args.json_output}')
    print(f"campaign {report['campaign']['passed']}/"
          f"{report['campaign']['total']} PASS, mutation score "
          f"{report['mutation_score']['score']}, false PASS reproduced: "
          f"{report['false_pass']['false_pass_reproduced']}")
    return 0


def _load_micro(args):
    import os
    candidates = []
    if args.micro:
        candidates.append(args.micro)
    candidates += ['fixtures/micro.json',
                   os.path.join(os.path.dirname(__file__), '..',
                                'fixtures', 'micro.json')]
    for path in candidates:
        if os.path.exists(path):
            exp_path = args.micro_expected or path.replace(
                'micro.json', 'micro.expected.json')
            with open(exp_path) as f:
                return load_micro_json(path), json.load(f)
    return None, None


if __name__ == '__main__':
    sys.exit(main())
