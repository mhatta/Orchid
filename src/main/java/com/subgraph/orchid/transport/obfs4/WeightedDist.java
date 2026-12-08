package com.subgraph.orchid.transport.obfs4;

import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Arrays;

/**
 * obfs4's distributions of padding lengths and of delays
 * (common/probdist): a seed picks up to 100 values in [min, max] and a
 * weight for each, and samples are drawn with Vose's alias method.  The
 * bridge sends its seed in the handshake, so that all its clients pad
 * alike; the tables are built here exactly as obfs4proxy builds them, with
 * Go's math/rand over the {@link HashDrbg} of the seed.  Samples are drawn
 * with a cryptographic random generator, as obfs4proxy draws them.
 *
 * <p>Only the uniform weights (obfs4proxy's default); the biased ones of
 * ScrambleSuit are a server option.</p>
 */
final class WeightedDist {
	private static final int MAX_VALUES = 100;

	private final int minValue;
	private final int maxValue;
	private final SecureRandom random;
	private int[] values;
	private double[] prob;
	private int[] alias;

	WeightedDist(byte[] seed, int min, int max, SecureRandom random) {
		if(max <= min) {
			throw new IllegalArgumentException("min >= max");
		}
		this.minValue = min;
		this.maxValue = max;
		this.random = random;
		reset(seed);
	}

	/** New tables from a seed (the bridge's, when its seed packet comes). */
	synchronized void reset(byte[] seed) {
		final GoRand rng = new GoRand(new HashDrbg(seed));
		// genValues
		int n = (maxValue + 1) - minValue;
		final int[] perm = rng.perm(n);
		n = Math.max(1, Math.min(n, MAX_VALUES));
		n = rng.intn(n) + 1;
		values = Arrays.copyOf(perm, n);
		// genUniformWeights
		final double[] weights = new double[n];
		for(int i = 0; i < n; i++) {
			weights[i] = rng.float64();
		}
		genTables(weights);
	}

	private void genTables(double[] weights) {
		final int n = weights.length;
		double sum = 0;
		for(double w: weights) {
			sum += w;
		}
		final int[] newAlias = new int[n];
		final double[] newProb = new double[n];
		final double[] scaled = new double[n];
		final ArrayDeque<Integer> small = new ArrayDeque<Integer>();
		final ArrayDeque<Integer> large = new ArrayDeque<Integer>();
		for(int i = 0; i < n; i++) {
			scaled[i] = weights[i] * n / sum;
			if(scaled[i] < 1.0) {
				small.addLast(i);
			} else {
				large.addLast(i);
			}
		}
		while(!small.isEmpty() && !large.isEmpty()) {
			final int l = small.removeFirst();
			final int g = large.removeFirst();
			newProb[l] = scaled[l];
			newAlias[l] = g;
			scaled[g] = (scaled[g] + scaled[l]) - 1.0;
			if(scaled[g] < 1.0) {
				small.addLast(g);
			} else {
				large.addLast(g);
			}
		}
		while(!large.isEmpty()) {
			newProb[large.removeFirst()] = 1.0;
		}
		while(!small.isEmpty()) {
			newProb[small.removeFirst()] = 1.0;
		}
		prob = newProb;
		alias = newAlias;
	}

	synchronized int sample() {
		final int i = random.nextInt(values.length);
		final int idx = (random.nextDouble() <= prob[i]) ? i : alias[i];
		return minValue + values[idx];
	}

	/* For tests */
	synchronized int[] values() {
		return values.clone();
	}

	synchronized double[] probabilities() {
		return prob.clone();
	}

	/**
	 * The methods of Go's math/rand.Rand that obfs4proxy uses, over the
	 * DRBG as its Source (Int63), drawing exactly as Go 1 draws.
	 */
	static final class GoRand {
		private final HashDrbg source;

		GoRand(HashDrbg source) {
			this.source = source;
		}

		private static final double TWO_TO_THE_63 = 9223372036854775808.0;

		long int63() {
			return source.int63();
		}

		int int31() {
			return (int) (int63() >>> 32);
		}

		int int31n(int n) {
			if((n & (n - 1)) == 0) {
				return int31() & (n - 1);
			}
			final int max = (int) ((1L << 31) - 1 - ((1L << 31) % n));
			int v = int31();
			while(v > max) {
				v = int31();
			}
			return v % n;
		}

		int intn(int n) {
			if(n <= 0) {
				throw new IllegalArgumentException("invalid argument to intn");
			}
			return int31n(n);
		}

		double float64() {
			while(true) {
				final double f = (double) int63() / TWO_TO_THE_63;
				if(f != 1.0) {
					return f;
				}
			}
		}

		int[] perm(int n) {
			final int[] m = new int[n];
			for(int i = 0; i < n; i++) {
				final int j = intn(i + 1);
				m[i] = m[j];
				m[j] = i;
			}
			return m;
		}
	}
}
