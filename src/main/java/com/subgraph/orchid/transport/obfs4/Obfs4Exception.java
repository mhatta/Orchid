package com.subgraph.orchid.transport.obfs4;

import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.transport.TransportException;

/**
 * The obfs4 handshake or framing failed: the bridge's answer is not what
 * its bridge line promises, or the data was changed on the way.  Counted
 * as a failure of the transport.  The message names neither the bridge
 * nor its arguments.
 */
final class Obfs4Exception extends TransportException {
	private static final long serialVersionUID = 1L;

	Obfs4Exception(String message) {
		super(BridgeConnectionFailure.TRANSPORT, message);
	}
}
