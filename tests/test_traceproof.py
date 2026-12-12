import json
import os
import sys
import unittest
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from traceproof import mutations
from traceproof.analyzer import (InvalidClockError, dispatch_latency,
                                 pairing_counts, select_subject)
from traceproof.model import (TraceFormatError, load_kev, load_kev_bytes,
                              load_micro_json)
from traceproof.oracle import run_campaign

ROOT = os.path.join(os.path.dirname(__file__), '..')
ECU = os.path.join(ROOT, 'fixtures', 'ecu-braking.kev')
MICRO = os.path.join(ROOT, 'fixtures', 'micro.json')
MICRO_EXPECTED = os.path.join(ROOT, 'fixtures', 'micro.expected.json')


class TestMicroGroundTruth(unittest.TestCase):
    """Analyzer vs hand-computed expected.json (independent oracle)."""

    @classmethod
    def setUpClass(cls):
        cls.trace = load_micro_json(MICRO)
        with open(MICRO_EXPECTED) as f:
            cls.expected = json.load(f)
        cls.result = dispatch_latency(cls.trace, 12294, 2)

    def test_counts(self):
        for k in ('ready_count', 'complete_intervals', 'unknown_intervals',
                  'ambiguous_intervals'):
            self.assertEqual(self.result[k], self.expected[k], k)

    def test_latencies(self):
        self.assertEqual(self.result['latencies_ns'],
                         self.expected['latencies_ns'])
        self.assertEqual(self.result['mean_ns'], self.expected['mean_ns'])
        self.assertEqual(self.result['max_ns'], self.expected['max_ns'])

    def test_cross_cpu_interval_kept(self):
        iv = self.result['intervals'][1]
        self.assertEqual((iv['ready_cpu'], iv['running_cpu']), (0, 2))


class TestEcuFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = load_kev(ECU)
        with open(ECU, 'rb') as f:
            cls.raw = f.read()

    def test_decodes_syspageless_fixture(self):
        self.assertEqual(len(self.trace.events), 9369)
        self.assertEqual(self.trace.clock_hz, 25_000_000)
        self.assertEqual(self.trace.header.get('SYSPAGE_LEN'), '0')
        self.assertFalse(self.trace.truncated)

    def test_processes_and_threads_named(self):
        self.assertEqual(self.trace.processes[12294], 'usr/bin/brake_ctrl')
        self.assertEqual(self.trace.threads[(12294, 2)], 'brake_loop')
        self.assertEqual(len(self.trace.processes), 9)
        self.assertEqual(len(self.trace.threads), 16)

    def test_brake_loop_pairing(self):
        r = dispatch_latency(self.trace, 12294, 2)
        self.assertEqual(r['complete_intervals'], 247)
        self.assertEqual(r['unknown_intervals'], 0)
        self.assertEqual(r['ready_count'], 247)
        self.assertGreater(r['max_ns'], r['mean_ns'])

    def test_subject_selection_picks_brake_loop(self):
        self.assertEqual(select_subject(self.trace), (12294, 2))

    def test_pairing_counts_cover_all_threads(self):
        counts = pairing_counts(self.trace)
        self.assertEqual(len(counts), 16)
        self.assertEqual(counts[(12294, 2)], 247)

    def test_event_indices_dense_and_ordered(self):
        idx = [e.index for e in self.trace.events]
        self.assertEqual(idx, list(range(len(idx))))


class TestMutations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = load_kev(ECU)
        with open(ECU, 'rb') as f:
            cls.raw = f.read()
        cls.base = dispatch_latency(cls.trace, 12294, 2)

    def test_clock_shift_invariant(self):
        shifted, _ = mutations.mutate_clock_shift(self.trace)
        r = dispatch_latency(shifted, 12294, 2)
        self.assertEqual(r['latencies_ns'], self.base['latencies_ns'])

    def test_missing_running_becomes_unknown(self):
        broken, _, worst = mutations.mutate_missing_running(
            self.trace, 12294, 2)
        r = dispatch_latency(broken, 12294, 2)
        self.assertEqual(r['complete_intervals'],
                         self.base['complete_intervals'] - 1)
        self.assertEqual(r['unknown_intervals'],
                         self.base['unknown_intervals'] + 1)
        self.assertLessEqual(r['max_ns'], self.base['max_ns'])

    def test_truncated_file_reported(self):
        cut, _ = mutations.mutate_truncated_file(self.raw)
        t = load_kev_bytes(cut)
        self.assertTrue(t.truncated)
        self.assertEqual(t.trailing_bytes, 8)

    def test_invalid_clock_refused(self):
        bad, _ = mutations.mutate_invalid_clock(self.trace)
        with self.assertRaises(InvalidClockError):
            dispatch_latency(bad, 12294, 2)

    def test_garbage_input_rejected(self):
        with self.assertRaises(TraceFormatError):
            load_kev_bytes(b'not a kev file at all')

    def test_campaign_all_pass(self):
        result = run_campaign(self.trace, raw_bytes=self.raw)
        self.assertEqual([c['verdict'] for c in result['cases']],
                         ['PASS'] * 5)
        self.assertTrue(result['all_pass'])

    def test_campaign_without_raw_bytes_skips_truncation(self):
        result = run_campaign(self.trace)
        verdicts = {c['name']: c['verdict'] for c in result['cases']}
        self.assertEqual(verdicts['truncated_file'], 'SKIP')
        self.assertFalse(result['all_pass'])


class TestPairingRules(unittest.TestCase):
    def setUp(self):
        self.trace = load_micro_json(MICRO)

    def test_running_without_ready_ignored(self):
        events = [e for e in self.trace.events if e.index != 0]
        events = [replace(e, index=i) for i, e in enumerate(events)]
        r = dispatch_latency(self.trace.with_events(events), 12294, 2)
        self.assertEqual(r['complete_intervals'], 2)
        self.assertEqual(r['ready_count'], 4)

    def test_negative_interval_is_unknown_not_fabricated(self):
        events = list(self.trace.events)
        events[3] = replace(events[3], ticks=500)  # RUNNING before its READY
        r = dispatch_latency(self.trace.with_events(events), 12294, 2)
        self.assertEqual(r['complete_intervals'], 2)
        self.assertEqual(r['unknown_intervals'], 3)


if __name__ == '__main__':
    unittest.main()


class TestMutationScore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = load_kev(ECU)
        with open(ECU, 'rb') as f:
            cls.raw = f.read()
        cls.micro = load_micro_json(MICRO)
        with open(MICRO_EXPECTED) as f:
            cls.expected = json.load(f)
        from traceproof.oracle import run_mutation_score
        cls.score = run_mutation_score(cls.trace, cls.raw,
                                       cls.micro, cls.expected)

    def test_score_is_4_of_4(self):
        self.assertEqual(self.score['score'], '4/4')
        self.assertEqual(self.score['caught'], 4)

    def test_unmodified_analyzer_passes_everything(self):
        row = self.score['rows'][0]
        self.assertEqual(row['bug'], 'none')
        self.assertEqual(row['failed_cases'], [])
        self.assertEqual(row['micro_ground_truth'], 'PASS')

    def test_each_bug_detected(self):
        for row in self.score['rows'][1:]:
            self.assertTrue(row['detected'], row['bug'])

    def test_b01_caught_by_invalid_clock_and_micro(self):
        row = self.score['rows'][1]
        self.assertIn('invalid_clock', row['failed_cases'])
        self.assertEqual(row['micro_ground_truth'], 'FAIL')

    def test_b04_caught_by_clock_shift(self):
        row = self.score['rows'][4]
        self.assertIn('clock_shift', row['failed_cases'])

    def test_unknown_bug_mode_rejected(self):
        with self.assertRaises(ValueError):
            dispatch_latency(self.micro, 12294, 2, bug='B99')


class TestFalsePass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from traceproof.oracle import false_pass_case
        cls.fp = false_pass_case(load_kev(ECU))

    def test_false_pass_reproduced(self):
        self.assertTrue(self.fp['false_pass_reproduced'])
        self.assertEqual(self.fp['baseline']['verdict'], 'FAIL')
        self.assertEqual(self.fp['after_deletion_correct']['verdict'],
                         'UNKNOWN')
        self.assertEqual(self.fp['after_deletion_b03']['verdict'], 'PASS')

    def test_numbers_measured(self):
        self.assertEqual(self.fp['budget_ns'], 30_000)
        self.assertEqual(self.fp['removed_interval_ns'], 34_040)
        self.assertEqual(self.fp['after_deletion_correct']['unknown'], 1)
        self.assertEqual(self.fp['after_deletion_b03']['unknown'], 0)
        self.assertEqual(self.fp['after_deletion_b03']['max_ns'], 25_040)

    def test_budget_verdict_unknown_never_pass(self):
        from traceproof.analyzer import budget_verdict
        r = {'max_ns': 1, 'unknown_intervals': 1, 'complete_intervals': 5}
        self.assertEqual(budget_verdict(r, 30_000), 'UNKNOWN')


class TestReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from traceproof.report import build_report, report_html, report_json
        trace = load_kev(ECU)
        with open(ECU, 'rb') as f:
            raw = f.read()
        with open(MICRO_EXPECTED) as f:
            expected = json.load(f)
        cls.report = build_report(trace, raw, load_micro_json(MICRO),
                                  expected)
        cls.html = report_html(cls.report)
        cls.json_text = report_json(cls.report)

    def test_report_contents(self):
        self.assertEqual(self.report['campaign']['passed'], 5)
        self.assertEqual(self.report['mutation_score']['score'], '4/4')
        self.assertTrue(self.report['false_pass']['false_pass_reproduced'])
        self.assertEqual(self.report['diagnostic']['complete_intervals'], 247)

    def test_html_self_contained(self):
        self.assertNotIn('http://', self.html)
        self.assertNotIn('https://', self.html)
        self.assertIn('<svg', self.html)
        self.assertIn('False PASS', self.html)

    def test_json_round_trip_deterministic(self):
        from traceproof.report import report_json
        self.assertEqual(json.loads(self.json_text)['tool'],
                         'QNX TraceProof')
        self.assertEqual(report_json(self.report), self.json_text)
