package com.subgraph.orchid.circuits.hs;

import java.util.concurrent.TimeUnit;

import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.pow.PowPuzzle;
import com.subgraph.orchid.pow.PowSolution;
import com.subgraph.orchid.pow.PowSolver;
import com.subgraph.orchid.pow.PowSolvers;

/*
 * The client's side of onion service proof of work (hspow-spec, 3.5.0),
 * as Tor's consider_sending_introduce1(): when the descriptor has
 * "pow-params v1", solve the puzzle at the suggested effort, raised after
 * failed introductions, and capped by OnionServicePowMaxEffort.
 */
final class HSV3ProofOfWork {
	private static final Logger logger = Logger.getInstance(HSV3ProofOfWork.class);

	/* hs_client.c */
	static final int CLIENT_MIN_RETRY_POW_EFFORT = 8;
	static final int CLIENT_POW_EFFORT_DOUBLE_UNTIL = 1000;
	static final float CLIENT_POW_RETRY_MULTIPLIER = 1.5f;

	/*
	 * How long solving may take at most, whatever the effort, for all the
	 * attempts to open one circuit: a service that asks for much and then
	 * does not answer would otherwise get this much for each of them.
	 */
	static final long MAX_SOLVE_MILLIS = 3 * 60 * 1000;

	private static volatile boolean warnedNoSolver;

	static final String TESTING_EFFORT_PROPERTY = "com.subgraph.orchid.testing.powEffort";

	private HSV3ProofOfWork() {}

	/*
	 * The effort to solve at: the suggested one, capped, then raised for
	 * each failed introduction as Tor does (doubling from at least 8 up to
	 * 1000, then by half), never above the cap.  0: no puzzle.
	 */
	static long effortFor(long suggested, int failures, long cap) {
		long effort = Math.min(suggested, cap);
		for(int n = 0; n < failures; n++) {
			if(effort >= cap) {
				break;
			}
			if(effort < CLIENT_POW_EFFORT_DOUBLE_UNTIL) {
				effort <<= 1;
			} else {
				effort = (long) (CLIENT_POW_RETRY_MULTIPLIER * effort);
			}
			effort = Math.max(CLIENT_MIN_RETRY_POW_EFFORT, effort);
			effort = Math.min(cap, effort);
		}
		return effort;
	}

	/*
	 * The body of the PoW extension of INTRODUCE1 for this descriptor, or
	 * null to introduce without a proof (no pow-params, effort 0, no
	 * solver, or the solve gave up).
	 */
	static byte[] solveFor(HSV3Descriptor descriptor, int failures, TorConfig config, String serviceForLogging)
			throws InterruptedException {
		return solveFor(descriptor, failures, config, serviceForLogging, newDeadline());
	}

	/* The System.nanoTime() at which to give up, from now */
	static long newDeadline() {
		return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(MAX_SOLVE_MILLIS);
	}

	static byte[] solveFor(HSV3Descriptor descriptor, int failures, TorConfig config, String serviceForLogging, long deadline)
			throws InterruptedException {
		final HSV3PowParams params = descriptor.getPowParams();
		final byte[] blinded = descriptor.getBlindedPublicKey();
		if(params == null || blinded == null) {
			return null;
		}
		long effort = effortFor(params.getSuggestedEffort(), failures, config.getOnionServicePowMaxEffort());
		// On a test network only: an effort to solve at even when the service asks for none (ChutneyCheck)
		final Long testing = Long.getLong(TESTING_EFFORT_PROPERTY);
		if(testing != null && config.getTestingTorNetwork()) {
			effort = Math.max(effort, testing.longValue());
		}
		if(effort <= 0) {
			return null;
		}
		final PowSolver solver = PowSolvers.find(config.getOnionServicePowSolver(), PowPuzzle.TYPE_V1);
		if(solver == null) {
			if(!warnedNoSolver) {
				warnedNoSolver = true;
				logger.warn("An onion service asks for proof of work and no solver is installed (org.mhatta:orchid-pow): "
						+ "introducing without it, which a service under attack serves last");
			}
			return null;
		}
		if(params.isExpired(System.currentTimeMillis() / 1000)) {
			logger.info("The proof of work seed of "+ serviceForLogging +" has expired; solving with it anyway");
		}
		final PowPuzzle puzzle = new PowPuzzle(blinded, params.getSeed(), (int) effort, new TorRandom().getBytes(16), deadline);
		logger.info("Solving proof of work for "+ serviceForLogging +" (effort "+ effort +")");
		final long t0 = System.nanoTime();
		final PowSolution s = solver.solve(puzzle);
		if(s == null) {
			logger.info("Gave up the proof of work for "+ serviceForLogging +": "+ MAX_SOLVE_MILLIS / 1000 +" seconds of solving were not enough");
			return null;
		}
		logger.info("Proof of work for "+ serviceForLogging +" (effort "+ effort +") found in "
				+ TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) +" ms");
		return s.encodeExtensionBody();
	}
}
