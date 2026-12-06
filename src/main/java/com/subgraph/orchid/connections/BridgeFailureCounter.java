package com.subgraph.orchid.connections;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

import com.subgraph.orchid.BridgeConnectionFailure;

/*
 * Failed connections to bridges, by reason, since the last connection to a
 * bridge that succeeded.  No addresses: only the counts.
 */
final class BridgeFailureCounter {
	private final Map<BridgeConnectionFailure, Integer> counts =
			new EnumMap<BridgeConnectionFailure, Integer>(BridgeConnectionFailure.class);

	synchronized void failed(BridgeConnectionFailure failure) {
		final Integer n = counts.get(failure);
		counts.put(failure, (n == null) ? 1 : n + 1);
	}

	synchronized void succeeded() {
		counts.clear();
	}

	synchronized Map<BridgeConnectionFailure, Integer> snapshot() {
		final Map<BridgeConnectionFailure, Integer> copy =
				new EnumMap<BridgeConnectionFailure, Integer>(BridgeConnectionFailure.class);
		copy.putAll(counts);
		return Collections.unmodifiableMap(copy);
	}
}
