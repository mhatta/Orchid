package com.subgraph.orchid;

/**
 * A stream to an onion service, or a look at its descriptor, failed, and
 * {@link #getStage()} says where: the address, the descriptor, the
 * introduction and rendezvous, or the stream itself, which the service
 * refused with {@link #getEndReason()}.  The message says the same in
 * words, for a log.
 *
 * <p>The stages follow the extended SOCKS errors of Tor (proposal 304,
 * Tor's ExtendedErrors): {@link #getSocksExtendedError()} gives the code
 * Tor would send for the same failure.
 *
 * <p>Through {@link TorClient#getSocketFactory()} it is the cause of the
 * {@link java.net.ConnectException}.  A timeout is still a
 * {@link java.util.concurrent.TimeoutException}, since 3.6.0 an
 * {@link OnionServiceTimeoutException}, which says at which step.
 *
 * @since 3.5.0
 */
public class OnionServiceConnectException extends OpenFailedException {

	private static final long serialVersionUID = 3150289624318761743L;

	/** Where the attempt failed, in the order the steps are taken. */
	public enum Stage {
		/** The onion address is not a valid version 3 address (Tor: 0xF6). */
		ADDRESS(0xF6),
		/** There is no consensus yet to find the service's directories in. */
		NO_CONSENSUS(-1),
		/** No directory that should hold the descriptor could be reached (Tor: 0xF0). */
		DESCRIPTOR_UNREACHABLE(0xF0),
		/** The directories that answered have no descriptor: the service is not running, or the address is wrong (Tor: 0xF0). */
		DESCRIPTOR_NOT_FOUND(0xF0),
		/** A descriptor came but is invalid: bad signature, malformed, expired (Tor: 0xF1). */
		DESCRIPTOR_INVALID(0xF1),
		/** The service uses client authorization and no key for it is configured (Tor: 0xF4). */
		CLIENT_AUTHORIZATION_REQUIRED(0xF4),
		/** The service uses client authorization and the configured key is not one of its clients' (Tor: 0xF5). */
		CLIENT_AUTHORIZATION_FAILED(0xF5),
		/**
		 * The descriptor lists no usable introduction point, or asks for
		 * something Orchid does not do (introduction point
		 * authentication) (Tor: 0xF2).
		 */
		NO_INTRODUCTION_POINTS(0xF2),
		/** No introduction point could be reached, or every one refused the introduction (Tor: 0xF2). */
		INTRODUCTION_FAILED(0xF2),
		/** The introduction went through but the service never came to the rendezvous point (Tor: 0xF3). */
		RENDEZVOUS_FAILED(0xF3),
		/**
		 * The circuit to the service was made, and the service ended the
		 * stream: see {@link OnionServiceConnectException#getEndReason()}.
		 * Tor's services answer DONE (6) for a port they do not have.  When
		 * the server behind a port they have cannot be reached, MISC (1) is
		 * usual (tor 0.4.9.11, checked in chutney), but INTERNAL (10) has
		 * been seen on the Tor network too: tor derives the reason from the
		 * error of the connection.  So take any reason but DONE as a server
		 * that did not answer, and not its value as the cause.
		 */
		STREAM(-1);

		private final int socksExtendedError;

		Stage(int socksExtendedError) {
			this.socksExtendedError = socksExtendedError;
		}
	}

	private final Stage stage;
	private final int endReason;

	public OnionServiceConnectException(String message, Stage stage) {
		this(message, stage, -1);
	}

	public OnionServiceConnectException(String message, Stage stage, int endReason) {
		super(message);
		if(stage == null) {
			throw new IllegalArgumentException("stage");
		}
		this.stage = stage;
		this.endReason = endReason;
	}

	public Stage getStage() {
		return stage;
	}

	/**
	 * At {@link Stage#STREAM}, the reason of the service's RELAY_END
	 * (RelayCell.REASON_*), or {@link RelayCell#REASON_DESTROY} if the
	 * circuit closed without one; -1 at the other stages.
	 */
	public int getEndReason() {
		return endReason;
	}

	/**
	 * The code of the extended SOCKS error that Tor sends for this failure
	 * (0xF0 to 0xF6), or -1 if Tor sends an ordinary SOCKS error.
	 */
	public int getSocksExtendedError() {
		return stage.socksExtendedError;
	}
}
