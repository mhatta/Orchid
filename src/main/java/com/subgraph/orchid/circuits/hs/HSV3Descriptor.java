package com.subgraph.orchid.circuits.hs;

import com.subgraph.orchid.data.ProtocolVersions;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.subgraph.orchid.crypto.Ed25519Certificate;
import com.subgraph.orchid.crypto.TorRandom;

/**
 * A decoded and decrypted version 3 onion service descriptor
 * (rend-spec-v3 section 2.4 [DESC-OUTER] and 2.5 [HS-DESC-ENC]).
 */
public final class HSV3Descriptor {
	private final long lifetimeMinutes;
	private final Ed25519Certificate signingKeyCert;
	private final long revisionCounter;
	private final boolean singleOnionService;
	private final boolean introAuthRequired;
	private final List<Integer> create2Formats;
	private final List<HSV3IntroductionPoint> introductionPoints;
	private final long receivedTimeSeconds;
	private final long timePeriodNumber;
	/* The "flow-control" line: the FlowCtrl versions and SENDME increment, or null and 0 */
	private volatile ProtocolVersions flowControlVersions;
	private volatile int flowControlSendmeInc;

	HSV3Descriptor(long lifetimeMinutes, Ed25519Certificate signingKeyCert, long revisionCounter, boolean singleOnionService,
			boolean introAuthRequired, List<Integer> create2Formats, List<HSV3IntroductionPoint> introductionPoints,
			long receivedTimeSeconds, long timePeriodNumber) {
		this.lifetimeMinutes = lifetimeMinutes;
		this.signingKeyCert = signingKeyCert;
		this.revisionCounter = revisionCounter;
		this.singleOnionService = singleOnionService;
		this.introAuthRequired = introAuthRequired;
		this.create2Formats = Collections.unmodifiableList(new ArrayList<Integer>(create2Formats));
		this.introductionPoints = Collections.unmodifiableList(new ArrayList<HSV3IntroductionPoint>(introductionPoints));
		this.receivedTimeSeconds = receivedTimeSeconds;
		this.timePeriodNumber = timePeriodNumber;
	}

	public long getLifetimeMinutes() {
		return lifetimeMinutes;
	}

	public Ed25519Certificate getSigningKeyCert() {
		return signingKeyCert;
	}

	/** The short term descriptor signing key (certified by the blinded key). */
	public byte[] getDescriptorSigningKey() {
		return signingKeyCert.getCertifiedKey();
	}

	public long getRevisionCounter() {
		return revisionCounter;
	}

	private volatile boolean clientAuthUsed;

	/* 3.5.0: whether the inner layer was decrypted with the descriptor cookie of our client authorization key */
	void setClientAuthUsed(boolean used) {
		this.clientAuthUsed = used;
	}

	/** Whether the service uses client authorization and our key is one of its clients'. */
	public boolean isClientAuthUsed() {
		return clientAuthUsed;
	}

	private volatile HSV3PowParams powParams;
	private volatile byte[] blindedPublicKey;

	/* 3.5.0: the "pow-params v1" line, or null, and the blinded key the descriptor was fetched with (the puzzle's id) */
	void setPowParams(HSV3PowParams params, byte[] blindedKey) {
		this.powParams = params;
		this.blindedPublicKey = (blindedKey == null) ? null : blindedKey.clone();
	}

	HSV3PowParams getPowParams() {
		return powParams;
	}

	byte[] getBlindedPublicKey() {
		return (blindedPublicKey == null) ? null : blindedPublicKey.clone();
	}

	void setFlowControl(ProtocolVersions versions, int sendmeInc) {
		this.flowControlVersions = versions;
		this.flowControlSendmeInc = sendmeInc;
	}

	/**
	 * Whether the service supports congestion control: its descriptor has
	 * a "flow-control" line listing FlowCtrl version 2 (proposal 324,
	 * section 9.1).
	 */
	public boolean supportsCongestionControl() {
		final ProtocolVersions v = flowControlVersions;
		return v != null && flowControlSendmeInc > 0 && v.supports(ProtocolVersions.FLOW_CTRL, ProtocolVersions.FLOW_CTRL_CC);
	}

	/** The service's SENDME increment from its "flow-control" line, or 0. */
	public int getFlowControlSendmeIncrement() {
		return flowControlSendmeInc;
	}

	public boolean isSingleOnionService() {
		return singleOnionService;
	}

	/** True if the service requires client authentication at the introduction point ("intro-auth-required"). */
	public boolean isIntroAuthRequired() {
		return introAuthRequired;
	}

	public List<Integer> getCreate2Formats() {
		return create2Formats;
	}

	public List<HSV3IntroductionPoint> getIntroductionPoints() {
		return introductionPoints;
	}

	public List<HSV3IntroductionPoint> getShuffledIntroductionPoints() {
		final List<HSV3IntroductionPoint> list = new ArrayList<HSV3IntroductionPoint>(introductionPoints);
		final TorRandom r = new TorRandom();
		for(int i = list.size() - 1; i > 0; i--) {
			final int j = r.nextInt(i + 1);
			final HSV3IntroductionPoint tmp = list.get(i);
			list.set(i, list.get(j));
			list.set(j, tmp);
		}
		return list;
	}

	/** The time period number this descriptor was fetched for. */
	public long getTimePeriodNumber() {
		return timePeriodNumber;
	}

	/**
	 * A descriptor is considered usable for its advertised lifetime after it
	 * was received (the signing key certificate is checked at parse time).
	 */
	public boolean isExpired() {
		final long now = System.currentTimeMillis() / 1000;
		return now > receivedTimeSeconds + lifetimeMinutes * 60;
	}

	@Override
	public String toString() {
		return "HSV3Descriptor(revision="+ revisionCounter + ", lifetime="+ lifetimeMinutes + "min, intro points="+ introductionPoints.size() + ")";
	}
}
