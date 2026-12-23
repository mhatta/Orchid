package com.subgraph.orchid.pow;

import java.util.Iterator;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;

import com.subgraph.orchid.logging.Logger;

/**
 * Finds a {@link PowSolver}: the one in the configuration, else the first
 * on the class path (ServiceLoader), else none.  For Orchid's own use.
 *
 * @since 3.5.0
 */
public final class PowSolvers {
	private static final Logger logger = Logger.getInstance(PowSolvers.class);
	private static volatile PowSolver found;
	private static volatile boolean searched;

	private PowSolvers() {}

	/** The solver to use for puzzles of this type, or null. */
	public static PowSolver find(PowSolver configured, String type) {
		if(configured != null) {
			return configured.supports(type) ? configured : null;
		}
		final PowSolver s = loaded();
		return (s != null && s.supports(type)) ? s : null;
	}

	private static PowSolver loaded() {
		if(!searched) {
			synchronized(PowSolvers.class) {
				if(!searched) {
					found = load();
					searched = true;
				}
			}
		}
		return found;
	}

	private static PowSolver load() {
		try {
			final Iterator<PowSolver> it = ServiceLoader.load(PowSolver.class, PowSolvers.class.getClassLoader()).iterator();
			if(it.hasNext()) {
				final PowSolver s = it.next();
				logger.info("Onion service proof of work: "+ s.getName());
				return s;
			}
		} catch (ServiceConfigurationError e) {
			logger.warn("Could not load a proof of work solver: "+ e.getMessage());
		}
		return null;
	}
}
