package com.subgraph.orchid;

/**
 * What an onion service's descriptor says about it, for a check of the
 * service: see {@link TorClient#getOnionServiceInfo(String, long)}.  The
 * introduction points themselves (their relays and keys) are left out.
 *
 * @since 3.5.0
 */
public final class OnionServiceInfo {
	private final boolean singleOnionService;
	private final boolean clientAuthUsed;
	private final boolean introAuthRequired;
	private final int introductionPointCount;
	private final boolean congestionControl;
	private final int sendmeIncrement;
	private final boolean proofOfWork;
	private final long powSuggestedEffort;
	private final long revisionCounter;
	private final long lifetimeMinutes;

	/** For Orchid's own use. */
	public OnionServiceInfo(boolean singleOnionService, boolean clientAuthUsed, boolean introAuthRequired,
			int introductionPointCount, boolean congestionControl, int sendmeIncrement,
			boolean proofOfWork, long powSuggestedEffort, long revisionCounter, long lifetimeMinutes) {
		this.singleOnionService = singleOnionService;
		this.clientAuthUsed = clientAuthUsed;
		this.introAuthRequired = introAuthRequired;
		this.introductionPointCount = introductionPointCount;
		this.congestionControl = congestionControl;
		this.sendmeIncrement = sendmeIncrement;
		this.proofOfWork = proofOfWork;
		this.powSuggestedEffort = powSuggestedEffort;
		this.revisionCounter = revisionCounter;
		this.lifetimeMinutes = lifetimeMinutes;
	}

	/**
	 * Whether the service is a single onion service (Tor's
	 * HiddenServiceSingleHopMode): it gives up its own anonymity for speed,
	 * which its operator should know of.
	 */
	public boolean isSingleOnionService() {
		return singleOnionService;
	}

	/**
	 * Whether the service uses client authorization (restricted discovery)
	 * and the descriptor was read with this client's key.  A service with
	 * client authorization whose descriptor this client cannot read fails
	 * with {@link OnionServiceConnectException.Stage#CLIENT_AUTHORIZATION_REQUIRED}
	 * or {@link OnionServiceConnectException.Stage#CLIENT_AUTHORIZATION_FAILED} instead.
	 */
	public boolean isClientAuthUsed() {
		return clientAuthUsed;
	}

	/** Whether the service asks for authentication at its introduction points ("intro-auth-required"), which Orchid does not do. */
	public boolean isIntroAuthRequired() {
		return introAuthRequired;
	}

	/** How many introduction points the descriptor lists (Tor services list 3 by default, at most 20). */
	public int getIntroductionPointCount() {
		return introductionPointCount;
	}

	/** Whether the service offers congestion control (a "flow-control" line with FlowCtrl=2). */
	public boolean supportsCongestionControl() {
		return congestionControl;
	}

	/** The SENDME increment of the "flow-control" line, or 0. */
	public int getSendmeIncrement() {
		return sendmeIncrement;
	}

	/** Whether the service asks for proof of work ("pow-params v1"), as it does under its DoS defenses. */
	public boolean hasProofOfWork() {
		return proofOfWork;
	}

	/** The effort the service suggests, 0 without proof of work. */
	public long getPowSuggestedEffort() {
		return powSuggestedEffort;
	}

	/** The descriptor's revision counter. */
	public long getRevisionCounter() {
		return revisionCounter;
	}

	/** How long the descriptor is valid for, in minutes. */
	public long getLifetimeMinutes() {
		return lifetimeMinutes;
	}

	@Override
	public String toString() {
		return "OnionServiceInfo["+ introductionPointCount +" introduction points"
				+ (singleOnionService ? ", single onion" : "")
				+ (clientAuthUsed ? ", client authorization" : "")
				+ (congestionControl ? ", congestion control" : "")
				+ (proofOfWork ? ", proof of work "+ powSuggestedEffort : "") +"]";
	}
}
