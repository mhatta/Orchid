package com.subgraph.orchid.circuits.hs;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.pow.PowPuzzle;
import com.subgraph.orchid.pow.PowSolution;
import com.subgraph.orchid.pow.PowSolver;

public class HSV3ProofOfWorkTest {
	/* Tor's consider_sending_introduce1() */
	@Test
	public void testEffortLikeTor() {
		assertEquals(0, HSV3ProofOfWork.effortFor(0, 0, 10000));
		assertEquals(8, HSV3ProofOfWork.effortFor(0, 1, 10000));		// doubling 0 gives at least 8
		assertEquals(16, HSV3ProofOfWork.effortFor(0, 2, 10000));
		assertEquals(400, HSV3ProofOfWork.effortFor(100, 2, 10000));
		assertEquals(1024, HSV3ProofOfWork.effortFor(512, 1, 10000));
		assertEquals(1536, HSV3ProofOfWork.effortFor(1024, 1, 10000));	// then by half
		assertEquals(10000, HSV3ProofOfWork.effortFor(9000, 5, 10000));
		assertEquals(10000, HSV3ProofOfWork.effortFor(50000, 0, 10000));	// a larger request at the cap
		assertEquals(0, HSV3ProofOfWork.effortFor(500, 3, 0));			// 0: never
		assertEquals(4000, HSV3ProofOfWork.effortFor(100, 9, 4000));
	}

	private static HSV3Descriptor descriptor(long effort) {
		final HSV3DescriptorParser parser = new HSV3DescriptorParser(new byte[32], new byte[32], null, 1700000000L, 1);
		final HSV3Descriptor d = parser.parseInnerLayer(("create2-formats 2\npow-params v1 hvsKz0kyzaRNu0USgvQVR5Ri3RDLl/9efo4qU8N2en8= "
				+ effort +" 2099-01-01T00:00:00\n").getBytes(HSV3TestServiceEncoder.ASCII), 180, null, 1, new byte[32]);
		return d;
	}

	@Test
	public void testTheSolverGetsThePuzzle() throws Exception {
		final PowPuzzle[] seen = new PowPuzzle[1];
		final TorConfigImpl config = new TorConfigImpl();
		config.setOnionServicePowSolver(new PowSolver() {
			public String getName() { return "test"; }
			public boolean supports(String type) { return "v1".equals(type); }
			public PowSolution solve(PowPuzzle p) {
				seen[0] = p;
				return new PowSolution(p.getFirstNonce(), p.getEffort(), new byte[] { (byte) 0x86, (byte) 0xfb, 0x0a, (byte) 0xcf }, new byte[16]);
			}
		});
		final byte[] ext = HSV3ProofOfWork.solveFor(descriptor(300), 1, config, "x");
		assertEquals(600, seen[0].getEffort());
		assertEquals((byte) 0x86, seen[0].getSeed()[0]);
		assertEquals(41, ext.length);
		assertEquals(1, ext[0]);
		assertEquals(600, ((ext[17] & 0xFF) << 24) | ((ext[18] & 0xFF) << 16) | ((ext[19] & 0xFF) << 8) | (ext[20] & 0xFF));
		assertEquals((byte) 0x86, ext[21]);
		// No puzzle: no pow-params, effort 0, or the cap at 0
		final HSV3DescriptorParser parser = new HSV3DescriptorParser(new byte[32], new byte[32], null, 1700000000L, 1);
		assertNull(HSV3ProofOfWork.solveFor(parser.parseInnerLayer("create2-formats 2\n".getBytes(HSV3TestServiceEncoder.ASCII), 180, null, 1, new byte[32]), 3, config, "x"));
		assertNull(HSV3ProofOfWork.solveFor(descriptor(0), 0, config, "x"));
		config.setOnionServicePowMaxEffort(0);
		assertNull(HSV3ProofOfWork.solveFor(descriptor(300), 0, config, "x"));
	}

	@Test
	public void testNoSolverNoProof() throws Exception {
		// The test class path has no orchid-pow
		assertNull(HSV3ProofOfWork.solveFor(descriptor(300), 0, new TorConfigImpl(), "x"));
	}

	/* All attempts for one circuit share the time that solving may take */
	@Test
	public void testTheDeadlineIsTheCallers() throws Exception {
		final PowPuzzle[] seen = new PowPuzzle[1];
		final TorConfigImpl config = new TorConfigImpl();
		config.setOnionServicePowSolver(new PowSolver() {
			public String getName() { return "test"; }
			public boolean supports(String type) { return true; }
			public PowSolution solve(PowPuzzle p) {
				seen[0] = p;
				return null;
			}
		});
		assertNull(HSV3ProofOfWork.solveFor(descriptor(300), 0, config, "x", 12345));
		assertEquals(12345, seen[0].getDeadlineNanos());
	}
}
