"""Normalized event model + syspage-less .kev reader.

The binary .kev layout follows QNX SDP 8.0 sys/trace.h: a text header of
concatenated TRACE_<KEY>::<value> entries, then 16-byte traceevent_t slots
(header u32, timestamp-LSB u32, data u32 x2). Header bits: struct type
30-31 (S/CB/CC/CE), CPU 24-29, class 10-14, event 0-9. Combine events share
one timestamp across CB/CC/CE slots; name payloads ride in CC/CE data words.

Unlike QNX traceprinter, this reader does not require an embedded syspage
(SYSPAGE_LEN may be 0), so synthetic / probe-generated traces still decode.
Truncation is reported, never silently swallowed: a partial final record or
an unterminated combine event sets Trace.truncated.
"""
import json
import re
import struct
from dataclasses import dataclass, field, replace

CLASSES = {0: 'EMPTY', 1: 'CONTROL', 2: 'KER_CALL', 3: 'INT', 4: 'PR_TH',
           5: 'SYSTEM', 6: 'USER', 7: 'COMM', 8: 'QUIP', 9: 'SEC',
           10: 'QVM', 11: 'PMU'}
# PR_TH simple thread-state events use STATE_* numbers (sys/states.h)
STATES = {1: 'RUNNING', 2: 'READY', 3: 'STOPPED', 4: 'SEND', 5: 'RECEIVE',
          6: 'REPLY', 7: 'STACK', 8: 'WAITPAGE', 9: 'SIGSUSPEND',
          10: 'SIGWAITINFO', 11: 'NANOSLEEP', 12: 'MUTEX', 13: 'CONDVAR',
          14: 'JOIN', 15: 'INTR', 16: 'SEM', 17: 'WAITCTX', 18: 'NET_SEND',
          19: 'NET_REPLY', 21: 'DEAD', 22: 'WAITTHREAD', 23: 'WAITFOR'}
PR_TH_COMBINE = {
    64: ('PROCCREATE', ('pid',)),
    128: ('PROCDESTROY', ('pid',)),
    192: ('PROCCREATE_NAME', ('ppid', 'pid', 'name')),
    256: ('PROCDESTROY_NAME', ('ppid', 'pid', 'name')),
    320: ('THNAME', ('pid', 'tid', 'name')),
}
HEADER_RE = re.compile(rb'TRACE_([A-Z_]+)::')


class TraceFormatError(ValueError):
    """Input is not a decodable .kev trace at all."""


@dataclass(frozen=True)
class TraceEvent:
    index: int          # position in the logical event stream (evidence id)
    cpu: int
    cls: int
    event: int
    ticks: int          # 64-bit reconstructed timestamp, in clock ticks
    d0: int = 0
    d1: int = 0
    pid: int = None     # set for PR_TH events (d0)
    tid: int = None     # set for PR_TH state/name events (d1)
    name: str = None    # PROCCREATE_NAME / THNAME payload

    @property
    def class_name(self):
        return CLASSES.get(self.cls, str(self.cls))

    @property
    def state(self):
        """Thread-state name for PR_TH simple events, else None."""
        if self.cls == 4:
            return STATES.get(self.event)
        return None


@dataclass
class Trace:
    header: dict
    clock_hz: int
    events: list
    processes: dict = field(default_factory=dict)   # pid -> name
    threads: dict = field(default_factory=dict)     # (pid, tid) -> name
    truncated: bool = False
    trailing_bytes: int = 0
    source: str = ''

    def thread_label(self, pid, tid):
        proc = self.processes.get(pid, f'pid{pid}')
        name = self.threads.get((pid, tid), f'tid{tid}')
        return f'{proc} / {name}'

    def with_events(self, events):
        return replace(self, events=list(events))

    def with_clock(self, clock_hz):
        return replace(self, clock_hz=clock_hz)


def _parse_header(data):
    end = data.find(b'TRACE_HEADER_END::')
    if end < 0:
        raise TraceFormatError('no TRACE_HEADER_END found: not a .kev trace')
    body_off = end + len(b'TRACE_HEADER_END::')
    raw = data[:body_off]
    header = {}
    for m in HEADER_RE.finditer(raw):
        key = m.group(1).decode()
        vstart = m.end()
        nxt = HEADER_RE.search(raw, vstart)
        vend = nxt.start() if nxt else len(raw)
        header[key] = raw[vstart:vend].decode('utf-8', 'replace')
    return header, body_off


def _words_to_str(words):
    b = b''.join(struct.pack('<I', w) for w in words)
    return b.split(b'\x00', 1)[0].decode('utf-8', 'replace')


def load_kev_bytes(data, source='<bytes>'):
    """Decode .kev bytes into a Trace. Raises TraceFormatError if undecodable.

    A partial final record or unterminated combine event does not raise; it
    sets truncated=True so callers must acknowledge the evidence is incomplete.
    """
    header, body_off = _parse_header(data)
    body_len = len(data) - body_off
    trailing = body_len % 16
    n_slots = body_len // 16

    raw_events = []   # (cpu, cls, event, ts_lsb, d0, d1, name)
    pending = None
    unterminated_combine = False
    for i in range(n_slots):
        h, ts, d0, d1 = struct.unpack_from('<IIII', data, body_off + i * 16)
        stype = (h >> 30) & 3
        cpu = (h >> 24) & 0x3F
        cls = (h >> 10) & 0x1F
        ev = h & 0x3FF
        if stype == 0:  # simple
            raw_events.append((cpu, cls, ev, ts, d0, d1, None))
        elif stype == 1:  # CB
            pending = (cpu, cls, ev, ts, [d0, d1])
        elif stype in (2, 3):  # CC / CE
            if pending is None:
                continue
            p_cpu, p_cls, p_ev, p_ts, words = pending
            words = words + [d0, d1]
            if stype == 3:  # CE: complete
                name = None
                if p_cls == 4 and p_ev in PR_TH_COMBINE:
                    _, layout = PR_TH_COMBINE[p_ev]
                    if 'name' in layout:
                        name = _words_to_str(words[2:])
                raw_events.append((p_cpu, p_cls, p_ev, p_ts,
                                   words[0], words[1], name))
                pending = None
            else:
                pending = (p_cpu, p_cls, p_ev, p_ts, words)
    if pending is not None:
        unterminated_combine = True

    # 64-bit timestamp reconstruction per CPU (CONTROL TIME gives the MSB base)
    base_msb = 0
    msb, last_ts = {}, {}
    for cpu, cls, ev, ts, d0, d1, _ in raw_events:
        if cls == 1 and ev == 1:  # CONTROL TIME: d0=msb, d1=lsb base
            base_msb = d0
            msb[cpu] = d0
            last_ts[cpu] = d1
    events = []
    processes, threads = {}, {}
    for idx, (cpu, cls, ev, ts, d0, d1, name) in enumerate(raw_events):
        m = msb.get(cpu, base_msb)
        prev = last_ts.get(cpu)
        if prev is not None and ts < prev and prev - ts > 0x80000000:
            m += 1
            msb[cpu] = m
        last_ts[cpu] = ts
        pid = d0 if cls == 4 else None
        tid = d1 if cls == 4 and (ev in STATES or ev == 320) else None
        events.append(TraceEvent(index=idx, cpu=cpu, cls=cls, event=ev,
                                 ticks=(m << 32) | ts, d0=d0, d1=d1,
                                 pid=pid, tid=tid, name=name))
        if cls == 4 and ev == 192 and name:
            processes[d1] = name
        if cls == 4 and ev == 320 and name:
            threads[(d0, d1)] = name

    try:
        clock_hz = int(header.get('CYCLES_PER_SEC', '0') or 0)
    except ValueError:
        clock_hz = 0
    return Trace(header=header, clock_hz=clock_hz, events=events,
                 processes=processes, threads=threads,
                 truncated=bool(trailing or unterminated_combine),
                 trailing_bytes=trailing, source=source)


def load_kev(path):
    with open(path, 'rb') as f:
        return load_kev_bytes(f.read(), source=str(path))


def load_micro_json(path):
    """Load a hand-authored micro fixture (independent ground-truth schema).

    Format: {"clock_hz": int, "processes": {"<pid>": name},
             "threads": {"<pid>/<tid>": name},
             "events": [{"ticks": int, "cpu": int, "pid": int, "tid": int,
                         "state": "READY"|"RUNNING"|...}, ...]}
    """
    with open(path) as f:
        doc = json.load(f)
    state_ids = {v: k for k, v in STATES.items()}
    events = []
    for idx, e in enumerate(doc['events']):
        ev = state_ids[e['state']]
        events.append(TraceEvent(index=idx, cpu=e.get('cpu', 0), cls=4,
                                 event=ev, ticks=e['ticks'],
                                 d0=e['pid'], d1=e['tid'],
                                 pid=e['pid'], tid=e['tid']))
    processes = {int(k): v for k, v in doc.get('processes', {}).items()}
    threads = {}
    for k, v in doc.get('threads', {}).items():
        pid, tid = k.split('/')
        threads[(int(pid), int(tid))] = v
    return Trace(header={'FORMAT': 'traceproof-micro-json'},
                 clock_hz=int(doc['clock_hz']), events=events,
                 processes=processes, threads=threads, source=str(path))
