# Cross-compile the TraceProof QNX 8.0 probe with SDP 8.0.
# Requires: source ~/qnx/sdp800/qnxsdp-env.sh  (sets QNX_HOST/QNX_TARGET, PATH)
CFLAGS := -Wall -Wextra -Werror -O2

all: probe-x86_64 probe-aarch64

probe-x86_64: probe.c
	qcc -Vgcc_ntox86_64 $(CFLAGS) probe.c -o $@

probe-aarch64: probe.c
	qcc -Vgcc_ntoaarch64le $(CFLAGS) probe.c -o $@

clean:
	rm -f probe-x86_64 probe-aarch64

.PHONY: all clean
