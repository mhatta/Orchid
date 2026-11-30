package com.subgraph.orchid.circuits;

import com.subgraph.orchid.ConsensusDocument;

/**
 * The consensus parameters of congestion control (proposal 324, section
 * 6.5) and of stream flow control (XON/XOFF), with Tor's defaults and
 * bounds (congestion_control_common.c, congestion_control_vegas.c and
 * congestion_control_flow.c).  Read once for each circuit, when its exit
 * hop is created.
 */
public final class CongestionControlParameters {
	/* cc_alg values */
	public final static int CC_ALG_SENDME = 0;
	public final static int CC_ALG_WESTWOOD = 1;
	public final static int CC_ALG_VEGAS = 2;
	public final static int CC_ALG_NOLA = 3;

	/** The largest number of cells that fit in a TLS record (16 KB / 514). */
	final static int TLS_RECORD_MAX_CELLS = 31;
	private final static int OUTBUF_CELLS = 2 * TLS_RECORD_MAX_CELLS;
	/** The payload of a relay cell. */
	final static int RELAY_PAYLOAD_SIZE = 498;

	final int ccAlg;
	final int sendmeInc;
	final int cwndInit;
	final int cwndMin;
	final long cwndMax;
	final int cwndInc;
	final int cwndIncPctSs;
	final int cwndIncRate;
	final int bweSendmeMin;
	final int ewmaCwndPct;
	final int ewmaMax;
	final int ewmaSs;
	final int rttResetPct;

	/* Vegas, for exit circuits */
	final int vegasAlpha;
	final int vegasBeta;
	final int vegasGamma;
	final int vegasDelta;
	final int ssCwndCap;
	final int ssCwndMax;
	final int cwndFullGap;
	final int cwndFullMinPct;
	final boolean cwndFullPerCwnd;

	/* Flow control: bytes */
	final int xoffClient;
	final int xonChangePct;
	final int xonEwmaCnt;
	final int xoffExit;
	final int xonRateBytes;

	public final static CongestionControlParameters DEFAULTS = new CongestionControlParameters(null);

	private CongestionControlParameters(ConsensusDocument c) {
		this(c, -1, false);
	}

	private CongestionControlParameters(ConsensusDocument c, int ccAlgOverride) {
		this(c, ccAlgOverride, false);
	}

	/*
	 * onionPath: the Vegas parameters of an onion service circuit (Tor's
	 * CC_PATH_ONION) rather than of an exit circuit.
	 */
	private CongestionControlParameters(ConsensusDocument c, int ccAlgOverride, boolean onionPath) {
		this.consensus = c;
		this.onionPath = onionPath;
		// With a consensus, Vegas whatever cc_alg says: Tor clients no longer
		// let the consensus turn congestion control down (Tor 0.4.9.12,
		// tor#41361), and one that obeyed would stand out if it did.
		ccAlg = (ccAlgOverride >= 0) ? ccAlgOverride : ((c != null) ? CC_ALG_VEGAS : CC_ALG_SENDME);
		sendmeInc = param(c, "cc_sendme_inc", TLS_RECORD_MAX_CELLS, 1, 255);
		cwndInit = param(c, "cc_cwnd_init", 4 * TLS_RECORD_MAX_CELLS, TLS_RECORD_MAX_CELLS, 10000);
		cwndMin = param(c, "cc_cwnd_min", 2 * TLS_RECORD_MAX_CELLS, TLS_RECORD_MAX_CELLS, 1000);
		cwndMax = param(c, "cc_cwnd_max", Integer.MAX_VALUE, 500, Integer.MAX_VALUE);
		cwndInc = param(c, "cc_cwnd_inc", TLS_RECORD_MAX_CELLS, 1, 1000);
		cwndIncPctSs = param(c, "cc_cwnd_inc_pct_ss", 100, 1, 500);
		cwndIncRate = param(c, "cc_cwnd_inc_rate", 1, 1, 250);
		bweSendmeMin = param(c, "cc_bwe_min", 5, 2, 20);
		ewmaCwndPct = param(c, "cc_ewma_cwnd_pct", 50, 1, 255);
		ewmaMax = param(c, "cc_ewma_max", 10, 2, Integer.MAX_VALUE);
		ewmaSs = param(c, "cc_ewma_ss", 2, 2, Integer.MAX_VALUE);
		rttResetPct = param(c, "cc_rtt_reset_pct", 100, 0, 100);

		if(onionPath) {
			vegasAlpha = param(c, "cc_vegas_alpha_onion", 3 * OUTBUF_CELLS, 0, 1000);
			vegasBeta = param(c, "cc_vegas_beta_onion", 7 * OUTBUF_CELLS, 0, 1000);
			vegasGamma = param(c, "cc_vegas_gamma_onion", 5 * OUTBUF_CELLS, 0, 1000);
			vegasDelta = param(c, "cc_vegas_delta_onion", 9 * OUTBUF_CELLS, 0, Integer.MAX_VALUE);
			ssCwndCap = param(c, "cc_sscap_onion", 600, 100, Integer.MAX_VALUE);
		} else {
			vegasAlpha = param(c, "cc_vegas_alpha_exit", 2 * OUTBUF_CELLS, 0, 1000);
			vegasBeta = param(c, "cc_vegas_beta_exit", 4 * OUTBUF_CELLS, 0, 1000);
			vegasGamma = param(c, "cc_vegas_gamma_exit", 3 * OUTBUF_CELLS, 0, 1000);
			vegasDelta = param(c, "cc_vegas_delta_exit", 6 * OUTBUF_CELLS, 0, Integer.MAX_VALUE);
			ssCwndCap = param(c, "cc_sscap_exit", 500, 100, Integer.MAX_VALUE);
		}
		ssCwndMax = param(c, "cc_ss_max", 5000, 500, Integer.MAX_VALUE);
		cwndFullGap = param(c, "cc_cwnd_full_gap", 1, 0, Short.MAX_VALUE);
		cwndFullMinPct = param(c, "cc_cwnd_full_minpct", 75, 0, 100);
		cwndFullPerCwnd = param(c, "cc_cwnd_full_per_cwnd", 1, 0, 1) != 0;

		xoffClient = param(c, "cc_xoff_client", 500, 1, 10000) * RELAY_PAYLOAD_SIZE;
		xoffExit = param(c, "cc_xoff_exit", 500, 1, 10000) * RELAY_PAYLOAD_SIZE;
		xonRateBytes = param(c, "cc_xon_rate", 500, 1, 5000) * RELAY_PAYLOAD_SIZE;
		xonChangePct = param(c, "cc_xon_change_pct", 25, 1, 99);
		xonEwmaCnt = param(c, "cc_xon_ewma_cnt", 2, 2, 100);
	}

	private final ConsensusDocument consensus;
	private final boolean onionPath;

	/**
	 * The parameters for the virtual hop to an onion service: Tor's onion
	 * path Vegas parameters, or the exit ones for a single onion service,
	 * as Tor does (CC_PATH_ONION and CC_PATH_ONION_SOS).
	 */
	public CongestionControlParameters forOnionService(boolean singleOnionService) {
		return new CongestionControlParameters(consensus, ccAlg, !singleOnionService);
	}

	/** Whether these are the parameters of an onion service path. */
	boolean isOnionPath() {
		return onionPath;
	}

	/* For tests: the defaults, with Vegas turned on as on the current network */
	static CongestionControlParameters vegasDefaults() {
		return new CongestionControlParameters(null, CC_ALG_VEGAS);
	}

	public static CongestionControlParameters fromConsensus(ConsensusDocument consensus) {
		return (consensus == null) ? DEFAULTS : new CongestionControlParameters(consensus);
	}

	private static int param(ConsensusDocument c, String name, int dflt, int min, int max) {
		if(c == null) {
			return dflt;
		}
		return c.getIntegerParameter(name, dflt, min, max);
	}

	/**
	 * Whether to ask for congestion control (with Vegas): with a consensus,
	 * always, since 2.11.0; without one, never.  The consensus' cc_alg is
	 * ignored, as by Tor 0.4.9.12 and later clients.
	 */
	public boolean isVegasEnabled() {
		return ccAlg == CC_ALG_VEGAS;
	}

	/**
	 * Whether a sendme_inc given by an exit in its ntor-v3 reply is within a
	 * factor of 2 of the consensus value, as Tor requires.
	 */
	public boolean isAcceptableSendmeIncrement(int value) {
		return value > 0 && value <= 2 * sendmeInc && value >= sendmeInc / 2;
	}
}
