"""Offline HTML + JSON report. Single self-contained HTML file:
inline CSS/SVG only, no external assets, no timestamps (deterministic).
"""
import html
import json

from .analyzer import dispatch_latency, select_subject
from .oracle import false_pass_case, run_campaign, run_mutation_score


def build_report(trace, raw_bytes, micro_trace, micro_expected):
    """Assemble the full report dict (JSON-serializable, deterministic)."""
    campaign = run_campaign(trace, raw_bytes=raw_bytes)
    score = run_mutation_score(trace, raw_bytes, micro_trace, micro_expected)
    fp = false_pass_case(trace)
    pid, tid = select_subject(trace)
    diag = dispatch_latency(trace, pid, tid)
    lat = sorted(diag['latencies_ns'])
    return {
        'tool': 'QNX TraceProof',
        'trace': {
            'source': trace.source,
            'events': len(trace.events),
            'clock_hz': trace.clock_hz,
            'truncated': trace.truncated,
            'processes': {str(k): v for k, v in sorted(trace.processes.items())},
        },
        'diagnostic': {
            'subject': campaign['subject'],
            'ready_count': diag['ready_count'],
            'complete_intervals': diag['complete_intervals'],
            'unknown_intervals': diag['unknown_intervals'],
            'mean_ns': diag['mean_ns'],
            'median_ns': lat[len(lat) // 2] if lat else None,
            'max_ns': diag['max_ns'],
            'latencies_ns': diag['latencies_ns'],
        },
        'campaign': campaign,
        'mutation_score': score,
        'false_pass': fp,
        'limitations': [
            'ECU fixture is synthetic/probe-generated, not a tracelogger '
            'capture; native runtime capture compatibility is unverified.',
            'QNX target probe is cross-compiled with SDP 8.0; runtime '
            'unverified.',
            'Mutation score covers only the 4 seeded bug modes; it does '
            'not prove the analyzer correct in general.',
        ],
    }


def report_json(report):
    return json.dumps(report, indent=2, sort_keys=True) + '\n'


def _esc(x):
    return html.escape(str(x))


def _histogram_svg(latencies_ns, budget_ns=30_000, width=640, height=180):
    """Deterministic inline SVG histogram of dispatch latencies."""
    if not latencies_ns:
        return ''
    bins = 24
    hi = max(latencies_ns)
    counts = [0] * bins
    for v in latencies_ns:
        counts[min(bins - 1, v * bins // (hi + 1))] += 1
    peak = max(counts)
    bw = width / bins
    bars = []
    for i, c in enumerate(counts):
        h = (height - 30) * c / peak if peak else 0
        over = (i + 1) * (hi + 1) / bins > budget_ns
        color = '#c0392b' if over else '#2471a3'
        bars.append(
            f'<rect x="{i * bw:.1f}" y="{height - 20 - h:.1f}" '
            f'width="{bw - 2:.1f}" height="{h:.1f}" fill="{color}">'
            f'<title>{c} intervals</title></rect>')
    bx = budget_ns / (hi + 1) * width
    return (
        f'<svg width="{width}" height="{height}" role="img" '
        f'aria-label="dispatch latency histogram">'
        + ''.join(bars)
        + f'<line x1="{bx:.1f}" y1="0" x2="{bx:.1f}" y2="{height - 20}" '
          f'stroke="#c0392b" stroke-dasharray="4 3"/>'
          f'<text x="{bx + 4:.1f}" y="14" font-size="11" fill="#c0392b">'
          f'budget {budget_ns // 1000} µs</text>'
          f'<text x="0" y="{height - 4}" font-size="11">0</text>'
          f'<text x="{width - 90}" y="{height - 4}" font-size="11">'
          f'max {hi} ns</text></svg>')


def report_html(report):
    d = report['diagnostic']
    c = report['campaign']
    s = report['mutation_score']
    fp = report['false_pass']
    case_rows = ''.join(
        f"<tr><td>{_esc(x['name'])}</td><td>{_esc(x['description'])}</td>"
        f"<td>{_esc(x['expected'])}</td><td>{_esc(x['actual'])}</td>"
        f"<td class='v-{x['verdict'].lower()}'>{x['verdict']}</td></tr>"
        for x in c['cases'])
    score_rows = ''.join(
        f"<tr><td>{_esc(r['bug'])}</td><td>{_esc(r['description'])}</td>"
        f"<td>{r['campaign_passed']}/{r['campaign_total']}</td>"
        f"<td>{_esc(', '.join(r['failed_cases']) or '—')}</td>"
        f"<td>{r['micro_ground_truth']}</td>"
        f"<td>{'DETECTED' if r['detected'] else ('—' if r['detected'] is None else 'MISSED')}</td></tr>"
        for r in s['rows'])
    limitations = ''.join(f'<li>{_esc(x)}</li>'
                            for x in report['limitations'])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>QNX TraceProof report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:900px;
padding:0 1rem;color:#1a1a1a;line-height:1.5}}
table{{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.92rem}}
th,td{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left}}
th{{background:#eef3f7}}
.v-pass{{color:#1e8449;font-weight:700}} .v-fail{{color:#c0392b;font-weight:700}}
.v-skip{{color:#b7950b;font-weight:700}}
.big{{font-size:1.6rem;font-weight:700}}
.callout{{background:#fdf2e9;border-left:4px solid #ca6f1e;padding:.8rem 1rem}}
code{{background:#f2f2f2;padding:.1rem .3rem}}
</style></head><body>
<h1>QNX TraceProof</h1>
<p>Fault-injection &amp; reliability testing for QNX kernel-trace analyzers.
A validator checks whether a trace is valid; TraceProof tests whether an
analyzer still tells the truth when that trace changes.</p>

<h2>Diagnostic under test</h2>
<p>Subject: <strong>{_esc(d['subject']['label'])}</strong>
(pid {d['subject']['pid']}, tid {d['subject']['tid']}) —
scheduling dispatch latency READY&rarr;RUNNING on
{_esc(report['trace']['source'])} ({report['trace']['events']} events,
clock {report['trace']['clock_hz']} Hz).</p>
<p>READY={d['ready_count']} complete={d['complete_intervals']}
unknown={d['unknown_intervals']} mean={d['mean_ns']} ns
median={d['median_ns']} ns max={d['max_ns']} ns</p>
{_histogram_svg(d['latencies_ns'], fp['budget_ns'])}

<h2>False PASS, reproduced</h2>
<div class="callout">
<p>Budget {fp['budget_ns']} ns. Baseline max {fp['baseline']['max_ns']} ns
&rarr; <strong>{fp['baseline']['verdict']}</strong>.
Mutation: {_esc(fp['mutation'])} (removed interval
{fp['removed_interval_ns']} ns).</p>
<p>Correct analyzer: complete={fp['after_deletion_correct']['complete']}
unknown={fp['after_deletion_correct']['unknown']}
max={fp['after_deletion_correct']['max_ns']} ns &rarr;
<strong>{fp['after_deletion_correct']['verdict']}</strong> —
evidence is incomplete, so it refuses to pass.</p>
<p>Seeded bug B03 (drops incomplete intervals):
complete={fp['after_deletion_b03']['complete']}
unknown={fp['after_deletion_b03']['unknown']}
max={fp['after_deletion_b03']['max_ns']} ns &rarr;
<strong>{fp['after_deletion_b03']['verdict']}</strong> —
the over-budget interval silently disappeared. That is a false PASS.</p>
</div>

<h2>Fault-injection campaign: {c['passed']}/{c['total']} PASS</h2>
<table><tr><th>Case</th><th>Fault</th><th>Expected</th><th>Actual</th>
<th>Verdict</th></tr>{case_rows}</table>

<h2>Analyzer Mutation Score: <span class="big">{s['score']}</span></h2>
<p>{_esc(s['note'])}</p>
<table><tr><th>Bug</th><th>Seeded defect</th><th>Campaign</th>
<th>Failed cases</th><th>Micro ground truth</th><th>Result</th></tr>
{score_rows}</table>

<h2>Limitations</h2>
<ul>{limitations}</ul>
</body></html>
"""
