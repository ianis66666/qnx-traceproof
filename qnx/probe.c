/*
 * traceproof-probe: QNX 8.0 target-side marker emitter.
 *
 * Emits sequenced user-string trace events (BEGIN/END per control cycle)
 * via TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, ...), so a tracelogger
 * capture of this workload carries exactly the kind of pairable evidence
 * TraceProof's reliability campaign mutation-tests on the host: delete an
 * END marker and a truthful analyzer must report the cycle UNKNOWN.
 *
 * Status: cross-compiled with QNX SDP 8.0 (see ../evidence/build-log.txt).
 * Runtime on a QNX 8.0 target/QEMU guest is UNVERIFIED as of Day 1.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/trace.h>
#include <time.h>
#include <unistd.h>

#define CYCLES 10
#define PERIOD_MS 2

static void emit_marker(const char *kind, int seq)
{
    char buf[64];
    (void)snprintf(buf, sizeof(buf), "traceproof:%s:%d", kind, seq);
    (void)TraceEvent((int)_NTO_TRACE_INSERTUSRSTREVENT, buf);
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int main(void)
{
    /* A real QNX IPC channel, as a brake-loop-style server would own. */
    int chid = ChannelCreate(0);
    if (chid == -1) {
        fprintf(stderr, "ChannelCreate failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }

    printf("traceproof-probe: pid=%d chid=%d cycles=%d period=%dms\n",
           (int)getpid(), chid, CYCLES, PERIOD_MS);

    for (int seq = 0; seq < CYCLES; seq++) {
        uint64_t t0 = now_ns();
        emit_marker("BEGIN", seq);

        /* Stand-in for one control-cycle computation. */
        volatile uint32_t acc = 0;
        for (uint32_t i = 0; i < 20000u; i++) {
            acc += i ^ (acc << 1);
        }

        emit_marker("END", seq);
        uint64_t elapsed_us = (now_ns() - t0) / 1000ull;
        printf("cycle %d: %llu us (acc=%u)\n", seq,
               (unsigned long long)elapsed_us, (unsigned)acc);

        struct timespec req = {0, PERIOD_MS * 1000000L};
        (void)nanosleep(&req, NULL);
    }

    (void)ChannelDestroy(chid);
    printf("traceproof-probe: done\n");
    return EXIT_SUCCESS;
}
