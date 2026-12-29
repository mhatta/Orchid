package com.subgraph.orchid.circuits.path;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.subgraph.orchid.Directory;
import com.subgraph.orchid.GuardInfo;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.guards.EntryGuards;
import com.subgraph.orchid.circuits.guards.VanguardsLite;
import com.subgraph.orchid.circuits.path.CircuitNodeChooser.WeightRule;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.data.exitpolicy.ExitTarget;

public class CircuitPathChooser {
	
	public static CircuitPathChooser create(TorConfig config, Directory directory) {
		return new CircuitPathChooser(config, directory, new CircuitNodeChooser(config, directory));
	}

	private final TorConfig config;
	private final Directory directory;
	private final CircuitNodeChooser nodeChooser;
	
	private EntryGuards entryGuards;
	private boolean useEntryGuards;
	private VanguardsLite vanguards;
	
	CircuitPathChooser(TorConfig config, Directory directory, CircuitNodeChooser nodeChooser) {
		this.config = config;
		this.directory = directory;
		this.nodeChooser = nodeChooser;
		this.entryGuards = null;
		this.useEntryGuards = false;
	}

	/** See {@link EntryGuards#networkChanged()}. */
	public void networkChanged() {
		if(entryGuards != null) {
			entryGuards.networkChanged();
		}
	}

	/** See {@link EntryGuards#getGuardInfo()}; an empty list without entry guards. */
	public List<GuardInfo> getEntryGuardInfo() {
		final EntryGuards guards = entryGuards;
		if(guards == null || !useEntryGuards) {
			return Collections.emptyList();
		}
		return guards.getGuardInfo();
	}

	public void enableEntryGuards(EntryGuards entryGuards) {
		this.entryGuards = entryGuards;
		this.useEntryGuards = true;
	}

	/** Use layer-2 guards (vanguards-lite) on onion service circuits. */
	public void enableVanguardsLite(VanguardsLite vanguards) {
		this.vanguards = vanguards;
	}

	/*
	 * One-hop directory requests go to a primary guard (directory guards,
	 * as in Tor), or to a bridge.  Before there is a consensus, or with
	 * entry guards off, to a directory cache, fallback directory or
	 * authority.
	 */
	public List<Router> chooseDirectoryPath() throws InterruptedException, PathSelectionFailedException {
		if(useEntryGuards && entryGuards.isUsingBridges()) {
			final Router bridge = entryGuards.chooseDirectoryGuard();
			if(bridge == null) {
				// A failed build, not an unexpected exception (3.3.0)
				throw new PathSelectionFailedException("No bridge can be used for directory requests");
			}
			return Arrays.asList(bridge);
		}
		if(useEntryGuards) {
			final Router guard = entryGuards.chooseDirectoryGuard();
			if(guard != null) {
				return Arrays.asList(guard);
			}
		}
		final Router dir = nodeChooser.chooseDirectory();
		return Arrays.asList(dir);
	}

	/*
	 * A circuit for onion service use: guard, layer-2 guard (with
	 * vanguards-lite), middle.  The middle is the rendezvous point, or the
	 * circuit is extended from it to an introduction point or HSDir.
	 */
	public List<Router> chooseInternalPath() throws InterruptedException, PathSelectionFailedException {
		return chooseInternalPath(null);
	}

	/**
	 * An internal path to be extended to <code>target</code> (an HSDir or
	 * an introduction point): none of its relays is the target or related
	 * to it, as Tor chooses the path of a circuit it cannot cannibalize.
	 * The entry guard is another one if the target is the guard or related
	 * to it.
	 *
	 * @since 3.2.0
	 */
	public List<Router> chooseInternalPathAvoiding(Router target) throws InterruptedException, PathSelectionFailedException {
		return chooseInternalPath(target);
	}

	private List<Router> chooseInternalPath(Router avoid) throws InterruptedException, PathSelectionFailedException {
		final Set<Router> excluded = new HashSet<Router>();
		if(avoid != null) {
			excludeChosenRouterAndRelated(avoid, excluded);
		}
		if(vanguards == null) {
			final Router finalRouter = chooseFinalNode(excluded);
			if(finalRouter == null) {
				throw new PathSelectionFailedException("Failed to select suitable final node for internal circuit");
			}
			return choosePathWithFinal(finalRouter, excluded);
		}
		final Router entryRouter = chooseEntryNode(excluded);
		if(entryRouter == null) {
			throw new PathSelectionFailedException("Failed to select suitable entry node");
		}
		excludeChosenRouterAndRelated(entryRouter, excluded);
		final Router layer2 = vanguards.chooseLayer2(excluded);
		if(layer2 == null) {
			throw new PathSelectionFailedException("No layer-2 guard can be used with the guard "+ com.subgraph.orchid.logging.SafeLogging.relay(entryRouter));
		}
		excludeChosenRouterAndRelated(layer2, excluded);
		final Router finalRouter = chooseFinalNode(excluded);
		if(finalRouter == null) {
			throw new PathSelectionFailedException("Failed to select suitable final node for internal circuit");
		}
		return Arrays.asList(entryRouter, layer2, finalRouter);
	}

	/* Feedback for guard selection (guard-spec 4.7, 4.8). */

	/**
	 * The first hop of a circuit failed: the connection could not be made,
	 * or the router did not create the hop (no answer, DESTROY, a bad
	 * reply).
	 */
	public void firstHopConnectionFailed(Router firstHop) {
		if(useEntryGuards) {
			entryGuards.guardConnectionFailed(firstHop);
		}
	}

	/** The attempt to make the first hop of a circuit ended, whether or not that said anything about the router. */
	public void firstHopGivenUp(Router firstHop) {
		if(useEntryGuards) {
			entryGuards.guardGivenUp(firstHop);
		}
	}

	/** The first hop of a circuit was created. */
	public void firstHopCreated(Router firstHop) {
		if(useEntryGuards) {
			entryGuards.guardReachable(firstHop);
		}
	}

	/**
	 * A circuit that will carry user traffic (not a directory request) was
	 * built.  Returns false if it should not be used, because a better
	 * guard may be reachable (guard-spec 4.9).
	 */
	public boolean circuitBuiltForUse(Router firstHop) {
		if(useEntryGuards) {
			return entryGuards.circuitBuilt(firstHop);
		}
		return true;
	}

	public List<Router> choosePathWithExit(Router exitRouter) throws InterruptedException, PathSelectionFailedException {
		return choosePathWithFinal(exitRouter);
	}

	public List<Router> choosePathWithFinal(Router finalRouter) throws InterruptedException, PathSelectionFailedException {
		return choosePathWithFinal(finalRouter, Collections.<Router>emptySet());
	}

	private List<Router> choosePathWithFinal(Router finalRouter, Set<Router> alsoExcluded) throws InterruptedException, PathSelectionFailedException {
		if(finalRouter == null) {
			throw new PathSelectionFailedException("No final node given for circuit path");
		}
		final Set<Router> excluded = new HashSet<Router>(alsoExcluded);
		excludeChosenRouterAndRelated(finalRouter, excluded);

		final Router middleRouter = chooseMiddleNode(excluded);
		if(middleRouter == null) {
			throw new PathSelectionFailedException("Failed to select suitable middle node");
		}
		excludeChosenRouterAndRelated(middleRouter, excluded);

		final Router entryRouter = chooseEntryNode(excluded);
		if(entryRouter == null) {
			throw new PathSelectionFailedException("Failed to select suitable entry node");
		}
		return Arrays.asList(entryRouter, middleRouter, finalRouter);
	}

	/**
	 * The path of a leg of a conflux set (3.5.0): to <code>exitRouter</code>,
	 * through a middle relay not in <code>avoidMiddles</code> and an entry
	 * not in <code>avoidGuards</code>, the relays of the set's other legs,
	 * as Tor chooses them.  The usual rules for relays of one circuit
	 * (families, /16 networks) hold too.
	 */
	public List<Router> choosePathForConfluxLeg(Router exitRouter, Set<Router> avoidGuards, Set<Router> avoidMiddles) throws InterruptedException, PathSelectionFailedException {
		if(exitRouter == null) {
			throw new PathSelectionFailedException("No final node given for circuit path");
		}
		final Set<Router> excluded = new HashSet<Router>();
		excludeChosenRouterAndRelated(exitRouter, excluded);
		final Set<Router> forMiddle = new HashSet<Router>(excluded);
		forMiddle.addAll(avoidMiddles);
		final Router middleRouter = chooseMiddleNode(forMiddle);
		if(middleRouter == null) {
			throw new PathSelectionFailedException("Failed to select a middle node for a conflux leg");
		}
		excludeChosenRouterAndRelated(middleRouter, excluded);
		final Set<Router> forEntry = new HashSet<Router>(excluded);
		forEntry.addAll(avoidGuards);
		Router entryRouter = chooseEntryNode(forEntry);
		if(entryRouter == null && config.getUseBridges()) {
			// Of several bridges only one works: both legs through it, as with one bridge line
			entryRouter = chooseEntryNode(excluded);
		}
		if(entryRouter == null) {
			throw new PathSelectionFailedException("Failed to select an entry node for a conflux leg");
		}
		return Arrays.asList(entryRouter, middleRouter, exitRouter);
	}

	public Router chooseEntryNode(final Set<Router> excludedRouters) throws InterruptedException {
		if(useEntryGuards) {
			return entryGuards.chooseRandomGuard(excludedRouters);
		}

		return nodeChooser.chooseRandomNode(WeightRule.WEIGHT_FOR_GUARD, new RouterFilter() {
			public boolean filter(Router router) {
				return router.isPossibleGuard() && !excludedRouters.contains(router)
						&& com.subgraph.orchid.connections.OrAddressChooser.isReachable(router, config);
			}
		});
	}

	/*
	 * The last relay of an internal circuit, which may become a rendezvous
	 * point: not one that the authorities flagged MiddleOnly (3.5.0; Tor
	 * since 0.4.9.14, TROVE-2026-067).  They take the other flags from such
	 * relays themselves, but this role needs none.
	 */
	private Router chooseFinalNode(Set<Router> excludedRouters) {
		final Set<Router> excluded = new HashSet<Router>(excludedRouters);
		while(true) {
			final Router r = chooseMiddleNode(excluded);
			if(r == null || !r.isMiddleOnly()) {
				return r;
			}
			excluded.add(r);
		}
	}

	Router chooseMiddleNode(final Set<Router> excludedRouters) {
		return nodeChooser.chooseRandomNode(WeightRule.WEIGHT_FOR_MID, new RouterFilter() {
			public boolean filter(Router router) {
				return router.isFast() && !excludedRouters.contains(router);
			}
		});
	}

	/*
	 * Of the exits that ExitNodes and ExcludeExitNodes allow, one of those
	 * that serve the most of the targets.  In 3.6.0 the exits that serve the
	 * most were found first, among all of them, and those lists applied to
	 * the result: one target that only other exits serve then left none.
	 */
	public Router chooseExitNodeForTargets(List<ExitTarget> targets) {
		final List<Router> routers = filterForExitTargets(
				nodeChooser.filterAllowedExits(getUsableExitRouters()), targets);
		return nodeChooser.chooseExitNode(routers);
	}

	/**
	 * Those of the targets that some exit allowed by ExitNodes and
	 * ExcludeExitNodes serves.  A circuit built for another could not carry
	 * it, and would be built again and again.
	 *
	 * @since 3.6.1
	 */
	public List<ExitTarget> withPossibleExit(List<ExitTarget> targets) {
		final List<ExitTarget> result = new ArrayList<ExitTarget>();
		if(targets.isEmpty()) {
			return result;
		}
		final List<Router> exits = nodeChooser.filterAllowedExits(getUsableExitRouters());
		for(ExitTarget t: targets) {
			for(Router r: exits) {
				if(routerSupportsTarget(r, t)) {
					result.add(t);
					break;
				}
			}
		}
		return result;
	}
	
	/**
	 * An exit for requests that all carry the same constraint
	 * (StreamOptions, 3.5.0): among the relays it accepts, one of those
	 * whose policy allows the most of the targets, chosen by bandwidth as
	 * other exits and through ExitNodes, ExcludeExitNodes and StrictNodes.
	 * A relay pinned by fingerprint need not have the Exit flag, as with
	 * Tor's ExitNodes; a country alone takes relays with the flag.  Null if
	 * none allows any target: the requests must then fail rather than leave
	 * from another exit.
	 *
	 * Up to 3.6.0 it had to allow all of them: a request that no single
	 * exit could take together with the others made them all fail.
	 */
	public Router chooseExitNodeForConstraint(List<ExitTarget> targets, java.util.function.Predicate<Router> constraint, boolean pinned) {
		final List<Router> best = new ArrayList<Router>();
		int most = targets.isEmpty() ? 0 : 1;
		for(Router r: getConstrainedExits(constraint, pinned)) {
			int n = 0;
			for(ExitTarget t: targets) {
				if(routerSupportsTarget(r, t)) {
					n++;
				}
			}
			if(n > most) {
				best.clear();
				most = n;
			}
			if(n == most) {
				best.add(r);
			}
		}
		if(best.isEmpty()) {
			return null;
		}
		return nodeChooser.chooseExitNode(best);
	}

	/**
	 * Those of the targets that no relay the constraint accepts serves.
	 *
	 * @since 3.6.1
	 */
	public List<ExitTarget> withoutPossibleExit(List<ExitTarget> targets, java.util.function.Predicate<Router> constraint, boolean pinned) {
		final List<ExitTarget> result = new ArrayList<ExitTarget>(targets);
		for(Router r: getConstrainedExits(constraint, pinned)) {
			for(java.util.Iterator<ExitTarget> it = result.iterator(); it.hasNext();) {
				if(routerSupportsTarget(r, it.next())) {
					it.remove();
				}
			}
			if(result.isEmpty()) {
				break;
			}
		}
		return result;
	}

	private List<Router> getConstrainedExits(java.util.function.Predicate<Router> constraint, boolean pinned) {
		final List<Router> result = new ArrayList<Router>();
		for(Router r: nodeChooser.getUsableRouters(true)) {
			if(!r.isBadExit() && constraint.test(r) && (pinned || r.isExit())) {
				result.add(r);
			}
		}
		return nodeChooser.filterAllowedExits(result);
	}

	private List<Router> getUsableExitRouters() {
		final List<Router> result = new ArrayList<Router>();
		for(Router r: nodeChooser.getUsableRouters(true)) {
			if(r.isExit() && !r.isBadExit()) {
				result.add(r);
			}
		}
		return result;
	}

	private void excludeChosenRouterAndRelated(Router router, Set<Router> excludedRouters) {
		excludedRouters.add(router);
		for(Router r: directory.getAllRouters()) {
			if(areInSameSlash16(router, r) || shareFamilyId(router, r)) {
				excludedRouters.add(r);
			}
		}
		
		for(String s: router.getFamilyMembers()) {
			Router r = directory.getRouterByName(s);
			if(r != null) {
				// Is mutual?
				if(isFamilyMember(r.getFamilyMembers(), router)) {
					excludedRouters.add(r);
				}
			}
		}
	}

	/**
	 * Whether two routers must not be on the same circuit: the same router,
	 * routers in the same family, or routers in the same /16 network, as in
	 * Tor (nodes_in_same_family()).
	 *
	 * Two routers are in the same family if each lists the other in its
	 * <code>family</code> line, or, with Happy Families (proposal 321), if
	 * they share a family ID.  Tor 0.4.9 relays prove their family with a
	 * family key, and the <code>family</code> lines are to be dropped once
	 * enough clients understand family IDs; without them, two relays of
	 * one operator would no longer be kept apart.
	 */
	public boolean areRelated(Router r1, Router r2) {
		if(r1 == null || r2 == null) {
			return false;
		}
		if(r1.equals(r2) || areInSameSlash16(r1, r2) || shareFamilyId(r1, r2)) {
			return true;
		}
		return isFamilyMember(r1.getFamilyMembers(), r2) && isFamilyMember(r2.getFamilyMembers(), r1);
	}

	static boolean shareFamilyId(Router r1, Router r2) {
		final Set<String> ids1 = r1.getFamilyIds();
		final Set<String> ids2 = r2.getFamilyIds();
		if(ids1 == null || ids2 == null || ids1.isEmpty() || ids2.isEmpty()) {
			return false;
		}
		for(String id: ids1) {
			if(ids2.contains(id)) {
				return true;
			}
		}
		return false;
	}
	
	private boolean isFamilyMember(Collection<String> familyMemberNames, Router r) {
		if(familyMemberNames == null) {
			return false;
		}
		for(String s: familyMemberNames) {
			Router member = directory.getRouterByName(s);
			if(member != null && member.equals(r)) {
				return true;
			}
		}
		return false;
	}

	/*
	 * Are routers r1 and r2 in the same network: the same IPv4 /16, or
	 * (since 3.4.0) the same IPv6 /32, as Tor's EnforceDistinctSubnets
	 * (router_addrs_in_same_network).
	 */
	private boolean areInSameSlash16(Router r1, Router r2) {
		if(config != null && !config.getEnforceDistinctSubnets()) {
			return false;
		}
		return inSameIPv4Slash16(r1.getAddress(), r2.getAddress())
				|| inSameIPv6Slash32(r1.getIPv6OrAddress(), r2.getIPv6OrAddress());
	}

	static boolean inSameIPv4Slash16(IPv4Address a1, IPv4Address a2) {
		if(a1 == null || a2 == null) {
			return false;
		}
		final int mask = 0xFFFF0000;
		return (a1.getAddressData() & mask) == (a2.getAddressData() & mask);
	}

	static boolean inSameIPv6Slash32(java.net.InetSocketAddress a1, java.net.InetSocketAddress a2) {
		if(a1 == null || a2 == null || a1.getAddress() == null || a2.getAddress() == null) {
			return false;
		}
		final byte[] b1 = a1.getAddress().getAddress();
		final byte[] b2 = a2.getAddress().getAddress();
		if(b1.length != 16 || b2.length != 16) {
			return false;
		}
		return b1[0] == b2[0] && b1[1] == b2[1] && b1[2] == b2[2] && b1[3] == b2[3];
	}
	
	private List<Router> filterForExitTargets(List<Router> routers, List<ExitTarget> exitTargets) {
		int bestSupport = 0;
		if(exitTargets.isEmpty()) {
			return routers;
		}
		
		final int[] nSupport = new int[routers.size()];
		
		for(int i = 0; i < routers.size(); i++) {
			final Router r = routers.get(i);
			nSupport[i] = countTargetSupport(r, exitTargets);
			if(nSupport[i] > bestSupport) {
				bestSupport = nSupport[i];
			}
		}
		
		if(bestSupport == 0) {
			return routers;
		}

		final List<Router> results = new ArrayList<Router>();
		for(int i = 0; i < routers.size(); i++) {
			if(nSupport[i] == bestSupport) {
				results.add(routers.get(i));
			}
		}
		return results;
	}

	private int countTargetSupport(Router router, List<ExitTarget> targets) {
		int count = 0;
		for(ExitTarget t: targets) {
			if(routerSupportsTarget(router, t)) {
				count += 1;
			}
		}
		return count;
	}

	private boolean routerSupportsTarget(Router router, ExitTarget target) {
		if(target.isIPv6Target()) {
			return router.exitPolicyAcceptsIPv6(target.getPort());
		} else if(target.isAddressTarget()) {
			return router.exitPolicyAccepts(target.getAddress(), target.getPort());
		} else {
			return router.exitPolicyAccepts(target.getPort());
		}
	}
}
