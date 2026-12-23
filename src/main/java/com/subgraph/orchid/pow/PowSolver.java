package com.subgraph.orchid.pow;

/**
 * Solves the client puzzles of onion services (proof of work, proposal
 * 327; Tor's hspow-spec): an onion service under a flood of introductions
 * asks for work, and serves first the clients that did more.
 *
 * <p>Orchid itself has no solver: the v1 puzzle is Equi-X, whose
 * implementations are under the LGPL, and Orchid is not.  The solver is a
 * separate jar, <code>org.mhatta:orchid-pow</code> (LGPL-3.0), found by
 * {@link java.util.ServiceLoader} when it is on the class path, or given
 * with {@code TorConfig#setOnionServicePowSolver(PowSolver)}.
 * Without one, Orchid introduces itself without a proof, as Tor built
 * without its PoW module does: a service under attack then serves it last.
 *
 * @since 3.5.0
 */
public interface PowSolver {
	/** A short name for logs ("Equi-X (Java)"). */
	String getName();

	/** Whether this solver can solve puzzles of this type ("v1"). */
	boolean supports(String type);

	/**
	 * Solve the puzzle: try nonces from {@link PowPuzzle#getFirstNonce()},
	 * each the last plus one (little-endian, as Tor), until a solution
	 * reaches the effort.
	 *
	 * @return the solution, or null if the deadline passed first
	 * @throws InterruptedException if the thread was interrupted; a solver
	 *         checks between nonces, at least every few hundred milliseconds
	 */
	PowSolution solve(PowPuzzle puzzle) throws InterruptedException;
}
