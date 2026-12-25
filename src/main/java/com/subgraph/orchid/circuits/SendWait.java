package com.subgraph.orchid.circuits;

/**
 * What a wait for a circuit's (or a conflux set's) window is for: a cell of
 * a stream, which no longer needs to be sent once the stream has ended.
 * Without it (up to 3.5.0) an exit that acknowledged nothing kept the
 * sending thread, and the proxy's place for the client, even after the
 * stream was closed.
 */
interface SendWait {
	/**
	 * How long to wait at most, in milliseconds; 0 for no limit, and less
	 * than 0 if the cell is not to be sent any more.
	 */
	long millisLeft();
}
