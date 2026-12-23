package com.subgraph.orchid.circuits.hs;

import com.subgraph.orchid.TorParsingException;

/**
 * The encrypted layer of a descriptor, whose signature and first layer
 * are good, could not be decrypted: the service uses client authorization
 * (restricted discovery) and the client is not one of its clients, either
 * because it has no key for the service or because its key is not listed.
 *
 * @since 3.5.0
 */
public class HSV3ClientAuthException extends TorParsingException {
	private static final long serialVersionUID = 2214876042093871655L;

	private final boolean keyConfigured;

	HSV3ClientAuthException(String message, boolean keyConfigured) {
		super(message);
		this.keyConfigured = keyConfigured;
	}

	/** Whether a client authorization key was configured for the service. */
	public boolean isKeyConfigured() {
		return keyConfigured;
	}
}
