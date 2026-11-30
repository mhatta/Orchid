package com.subgraph.orchid.circuits;

/**
 * The rate at which the application reads a stream, as advice in XON
 * cells: a port of Tor's flow_control_decide_xon() and its helpers
 * (congestion_control_flow.c), with the application's unread data in
 * place of the edge connection's output buffer.
 *
 * Tor sends this rate (kilobytes per second, an EWMA) in every XON, and
 * sends an "advisory" XON without a preceding XOFF when the rate changes
 * by more than cc_xon_change_pct.  2.10.0 always sent a rate of 0 and only
 * after XOFF, which the exit could see.
 *
 * Not thread safe: the stream calls it with its window lock held.
 */
final class DrainRate {
    /* In normal operation Tor gets a burst of up to 32 cells before it flushes */
    final static int MAX_EXPECTED_CELL_BURST = 32;

    interface Clock {
        long nowMicros();
    }

    final static Clock SYSTEM_CLOCK = new Clock() {
        public long nowMicros() {
            return System.nanoTime() / 1000;
        }
    };

    private final CongestionControlParameters params;
    private final Clock clock;

    private long drainStartMicros;
    private long drainedBytes;
    private long prevDrainedBytes;
    private long ewmaDrainRate;
    private long ewmaRateLastSent;

    DrainRate(CongestionControlParameters params, Clock clock) {
        this.params = params;
        this.clock = clock;
    }

    /* For tests */
    long getEwmaDrainRate() {
        return ewmaDrainRate;
    }

    /** XOFF was sent: the rate is considered wrong if it came to that. */
    void xoffSent() {
        ewmaDrainRate = 0;
    }

    /**
     * The application read <code>nRead</code> bytes (0 when called because
     * data accumulates), and <code>buffered</code> are left unread.
     *
     * @return the rate (KB/s) to send in an XON now, or -1 for no XON: an
     *         XON is due after XOFF once everything was read, or without
     *         XOFF when the rate changed enough.  The caller must send it.
     */
    long decideXon(long nRead, long buffered, boolean xoffSent) {
        if(drainedBytes >= Integer.MAX_VALUE - nRead) {
            drainedBytes /= 2;
            if(drainStartMicros != 0) {
                final long now = clock.nowMicros();
                drainStartMicros = now - (now - drainStartMicros) / 2;
            }
        }
        drainedBytes += nRead;

        if(drainStartMicros == 0 && buffered > 0) {
            drainStartMicros = clock.nowMicros();
            drainedBytes = 0;
        }

        if(drainStartMicros != 0 && drainedBytes > params.xonRateBytes) {
            if(prevDrainedBytes == 0) {
                prevDrainedBytes = drainedBytes;
            }
            final long rate = computeDrainRate();
            prevDrainedBytes = drainedBytes;
            if(rate != 0) {
                ewmaDrainRate = nCountEwma(rate, ewmaDrainRate, params.xonEwmaCnt);
                drainedBytes = 0;
                drainStartMicros = 0;
            }
        }

        long send = -1;
        if((!xoffSent && rateChanged()) || (xoffSent && buffered == 0)) {
            send = ewmaDrainRate;
            ewmaRateLastSent = ewmaDrainRate;
        }

        if(buffered == 0) {
            drainStartMicros = 0;
            if(drainedBytes >= params.xonRateBytes && ewmaRateLastSent != 0) {
                ewmaDrainRate = Math.min(Integer.MAX_VALUE, 2 * ewmaDrainRate);
                prevDrainedBytes = drainedBytes;
                drainedBytes = 0;
            }
        }
        return send;
    }

    /* KB/s = bytes/us * 1000 */
    private long computeDrainRate() {
        final long delta = clock.nowMicros() - drainStartMicros;
        if(delta <= 0) {
            return 0;
        }
        if(prevDrainedBytes > Integer.MAX_VALUE / 1000 || prevDrainedBytes / delta > Integer.MAX_VALUE / 1000) {
            return Integer.MAX_VALUE;
        }
        return Math.max(1, (prevDrainedBytes * 1000) / delta);
    }

    private boolean rateChanged() {
        if(ewmaRateLastSent == 0) {
            return false;
        }
        final long pct = params.xonChangePct;
        return ewmaDrainRate > (100 + pct) * ewmaRateLastSent / 100
                || ewmaDrainRate < (100 - pct) * ewmaRateLastSent / 100;
    }

    static long nCountEwma(long curr, long prev, long n) {
        if(prev == 0) {
            return curr;
        }
        return (2 * curr + (n - 1) * prev) / (n + 1);
    }
}
