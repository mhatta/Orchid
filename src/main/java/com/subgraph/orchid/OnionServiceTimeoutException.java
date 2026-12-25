package com.subgraph.orchid;

import java.util.concurrent.TimeoutException;

/**
 * A stream to an onion service, or a look at its descriptor, took too
 * long, and {@link #getStep()} says what Orchid was waiting for then.  The
 * counterpart of {@link OnionServiceConnectException}, for failures.
 *
 * <p>Through {@link TorClient#getSocketFactory()} it is the cause of the
 * {@link java.net.SocketTimeoutException}.
 *
 * @since 3.6.0
 */
public class OnionServiceTimeoutException extends TimeoutException {
	private static final long serialVersionUID = 1L;

	/** What was not done in time, in the order the steps are taken. */
	public enum Step {
		/** The descriptor, from the directories that hold it. */
		DESCRIPTOR(OnionServiceConnectException.Stage.DESCRIPTOR_UNREACHABLE, "waiting for its descriptor"),
		/** Orchid's own circuit to the rendezvous point: says nothing about the service. */
		RENDEZVOUS_POINT(OnionServiceConnectException.Stage.RENDEZVOUS_FAILED, "making a circuit to a rendezvous point"),
		/** A circuit to an introduction point, or its answer to the introduction. */
		INTRODUCTION(OnionServiceConnectException.Stage.INTRODUCTION_FAILED, "reaching an introduction point"),
		/** The proof of work that the service asks for: Orchid was still computing. */
		PROOF_OF_WORK(OnionServiceConnectException.Stage.INTRODUCTION_FAILED, "computing its proof of work"),
		/** The introduction went through; the service has not come to the rendezvous point. */
		RENDEZVOUS(OnionServiceConnectException.Stage.RENDEZVOUS_FAILED, "waiting for it at the rendezvous point"),
		/** The circuit to the service is open; the service has not answered the request for a stream. */
		STREAM(OnionServiceConnectException.Stage.STREAM, "waiting for it to open the stream");

		private final OnionServiceConnectException.Stage stage;
		private final String description;

		Step(OnionServiceConnectException.Stage stage, String description) {
			this.stage = stage;
			this.description = description;
		}
	}

	private final Step step;

	public OnionServiceTimeoutException(Step step) {
		super("The onion service did not answer in time: "+ step.description);
		this.step = step;
	}

	/**
	 * What Orchid was waiting for when the time was up.  Failed attempts are
	 * repeated until then, so earlier ones may have ended at other steps.
	 */
	public Step getStep() {
		return step;
	}

	/** The nearest stage of {@link OnionServiceConnectException}, to treat timeouts and failures alike. */
	public OnionServiceConnectException.Stage getStage() {
		return step.stage;
	}
}
