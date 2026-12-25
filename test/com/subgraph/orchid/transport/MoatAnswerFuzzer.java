package com.subgraph.orchid.transport;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import com.subgraph.orchid.fuzz.FuzzSupport;

/**
 * Fuzz target: the HTTP replies that Moat's requests get, from the front
 * and from Moat itself, and the JSON in them.
 */
public class MoatAnswerFuzzer {
	public static void fuzzerTestOneInput(byte[] data) {
		FuzzSupport.quietLogging();
		try {
			final Object json = MoatClient.parseAnswer(HttpReply.read(new ByteArrayInputStream(data), 1 << 16));
			try {
				MoatClient.parseBuiltin(json, MoatClient.DEFAULT_TRANSPORTS);
			} catch(IOException e) {
				// refused
			}
			MoatClient.parseSettings(json, MoatClient.DEFAULT_TRANSPORTS);
		} catch(IOException e) {
			// refused
		}
	}
}
