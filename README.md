# QNX TraceProof

Fault-injection & reliability testing for QNX kernel-trace analyzers.

> A validator checks whether a trace is valid; TraceProof tests whether an
> analyzer still tells the truth when that trace changes.

Existing `.kev` tools answer "which thread is late?". TraceProof asks the
prior question: when the trace evidence is incomplete — a missing event, a
truncated file, a broken clock — does the analyzer say UNKNOWN, or does it
print a precise-looking wrong number? It injects controlled faults into
trace evidence, seeds known defects into the analyzer itself, and checks
every result against an oracle whose expectations come from the mutation
semantics and hand-computed ground truth — never from the analyzer's own
output.

## The demo in one paragraph

On the bundled ECU fixture, `brake_loop` (brake_ctrl, pid 12294 tid 2) has
247 complete READY→RUNNING dispatch intervals: mean 5,411 ns, max
34,040 ns. Against a 30 µs budget that is a **FAIL** — exactly one interval
is over budget. Delete the single RUNNING event that closes that interval
and re-run: a correct analyzer reports **UNKNOWN** (246 complete, 1
unknown, remaining max 25,040 ns — the missing interval might be the one
that broke the budget). An analyzer with the seeded B03 defect (silently
drop incomplete intervals) reports **PASS**. Same trace, same budget: the
buggy analyzer passes a system it can no longer see. TraceProof reproduces
that false PASS on demand and scores whether its test suite catches each
seeded defect.

## Results (measured on the bundled fixture)

- Fault-injection campaign: **5/5 PASS** (baseline accounting, clock-shift
  invariance, missing RUNNING → UNKNOWN, truncated file reported, invalid
  clock refused).
- Analyzer Mutation Score: **4/4** seeded defects detected —
  B01 wrong clock frequency, B02 pairing by CPU instead of (pid, tid),
  B03 dropping incomplete intervals, B04 absolute timestamp as latency.
  Each is caught by at least one campaign case and by the hand-computed
  micro-fixture ground truth. These are defects planted in *this*
  analyzer for testing; they are not claims about any other tool, and the
  score covers only these four bug modes.
- False PASS reproduced with measured numbers (above).
- 30 unit tests, all passing. All outputs deterministic (byte-identical
  across runs; no wall-clock timestamps).

## Quickstart

Python 3, standard library only. No install step.

```sh
python3 -m traceproof inspect fixtures/ecu-braking.kev
python3 -m traceproof campaign fixtures/ecu-braking.kev
python3 -m traceproof score fixtures/ecu-braking.kev
python3 -m traceproof report fixtures/ecu-braking.kev \
    --output report.html --json-output report.json
python3 -m unittest discover -s tests
```

`inspect` decodes the trace and shows the diagnostic subject.
`campaign` runs the 5 fault injections. `score` seeds the 4 analyzer
defects and reports the mutation score plus the false-PASS case.
`report` writes a single self-contained HTML file (inline CSS/SVG, works
offline) and a JSON twin. Add `--json` to inspect/campaign/score for
machine-readable output (CI-friendly; exit code is non-zero on failure).

## How it works

```
.kev bytes ──► model.py      syspage-less reader: text header + 16-byte
                             traceevent_t slots (QNX SDP 8.0 sys/trace.h),
                             combine-event reassembly, 64-bit timestamp
                             reconstruction, truncation reported
           ──► analyzer.py   the one diagnostic under test: scheduling
                             dispatch latency READY→RUNNING, strict
                             (pid, tid) pairing, incomplete intervals
                             UNKNOWN, invalid clock refused
           ──► mutations.py  5 controlled faults in the evidence
           ──► oracle.py     expectations from mutation semantics +
                             hand-computed micro ground truth;
                             mutation score; false-PASS case
           ──► report.py     deterministic HTML/JSON report
qnx/probe.c                  QNX 8.0 target probe (TraceEvent BEGIN/END
                             markers), cross-compiled with SDP 8.0 qcc
                             for ntox86_64 and ntoaarch64le
```

Key design choices:

- **One diagnostic, done honestly.** Dispatch latency
  `L = (t_RUNNING − t_READY) / clock_hz` with strict pairing: same
  (pid, tid), RUNNING must be the next transition, a repeated READY makes
  the first interval ambiguous/UNKNOWN, anything else leaves it UNKNOWN.
  Unknown is a first-class result, never zero and never dropped.
- **Independent ground truth.** `fixtures/micro.json` is a 13-event
  hand-authored trace; `fixtures/micro.expected.json` was computed by
  hand (3 complete / 2 unknown / 1 ambiguous; 200/800/200 µs), not by
  running the analyzer. Campaign expectations likewise come from what
  each mutation *means*, not from re-running the code.
- **Metamorphic checks.** Shifting every timestamp by +100 ms must not
  change any latency; deleting the longest interval's RUNNING must move
  exactly one interval from complete to unknown and drop total measured
  latency by exactly that interval.
- **Syspage-less ingestion.** QNX `traceprinter` rejects the bundled
  fixture (error 13, `SYSPAGE_LEN=0`) because it is synthetic/
  probe-generated. TraceProof's reader decodes it anyway — and the
  campaign then tests whether the *diagnosis* on such evidence stays
  honest. Being able to parse is not the same as being able to conclude.

## QNX 8.0 evidence

- Host tool targeting QNX 8.0 kernel traces (`.kev` layout per SDP 8.0
  `sys/trace.h` / `sys/states.h`), built and verified against a real
  SDP 8.0 installation.
- `qnx/probe.c`: small target program emitting sequenced
  `TraceEvent()` BEGIN/END markers, **cross-compiled clean
  (`-Wall -Wextra -Werror`) for ntox86_64 and ntoaarch64le** with SDP 8.0
  `qcc`; ELF interpreter is `ldqnx-64.so.2` on both. See
  `evidence/build-log.txt` and `qnx/Makefile`.
  **Cross-compiled, runtime unverified** — it has not been run on a QNX
  target or QEMU guest.

## Limitations (read before trusting any number here)

- The bundled ECU fixture is **synthetic/probe-generated**, not a
  tracelogger capture from a running QNX system. Native runtime capture
  compatibility is **not yet verified**; the reader follows the SDP 8.0
  documented layout and reproduces the fixture author's published event
  count (9,369 events / 249.9 ms), but that is not proof against a real
  capture.
- The mutation score covers **only the 4 seeded bug modes**. 4/4 means
  the suite catches those defects, not that the analyzer is correct in
  general. Not every missing event is detectable: if deleting an event
  leaves a superficially legal state sequence with no independent
  evidence, no tool can prove the loss — TraceProof only claims the
  cases it can demonstrate.
- One diagnostic (dispatch latency) for one subject thread. No priority
  inversion, deadlock, WCET, or end-to-end chain analysis.
- The 30 µs budget in the false-PASS case is a demonstration setting
  chosen so exactly one measured interval exceeds it, not a safety
  requirement. Nothing here certifies automotive safety.

## Fixture attribution

`fixtures/ecu-braking.kev` is the public ECU braking-inversion fixture
from the NeutrinoLens project (github.com/khanglvm/neutrinolens),
redistributed under its MIT license — see `THIRD_PARTY_NOTICES.md`.
It is synthetic/probe-generated test data, not a tracelogger capture.

## License

MIT — see `LICENSE`.
