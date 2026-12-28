package com.subgraph.orchid.circuits;

import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.ExitCircuit;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.logging.Logger;

public class OpenExitStreamTask implements Runnable {
    private static final Logger logger = Logger.getInstance(OpenExitStreamTask.class);
    private final ExitCircuit circuit;
    private final StreamExitRequest exitRequest;

    OpenExitStreamTask(ExitCircuit circuit, StreamExitRequest exitRequest) {
        this.circuit = circuit;
        this.exitRequest = exitRequest;
    }

    @Override
    public void run() {
        logger.debug("Attempting to open stream to "+ exitRequest);
        try {
            if(exitRequest.isResolveRequest()) {
                resolve();
                return;
            }
            exitRequest.setCompletedSuccessfully(tryOpenExitStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            exitRequest.setInterrupted();
        } catch (TimeoutException e) {
            circuit.markForClose();
            exitRequest.setCompletedTimeout();
        } catch (StreamConnectFailedException e) {
            if(!e.isReasonRetryable()) {
                exitRequest.setExitFailed(e.getReason());
                circuit.recordFailedExitTarget(exitRequest);
            } else {
                circuit.markForClose();
                exitRequest.setStreamOpenFailure(e.getReason());
            }
        } catch (RuntimeException e) {
            /*
             * A bug.  Uncaught, it would leave the request waiting for its
             * deadline and end the thread, and on Android the application.
             */
            logger.warn("Unexpected exception while opening a stream: "+ e, e);
            circuit.markForClose();
            if(!exitRequest.isCompleted()) {
                exitRequest.setStreamOpenFailure(com.subgraph.orchid.RelayCell.REASON_INTERNAL);
            }
        }
    }

    /*
     * RELAY_RESOLVE (3.2.0).  A transient failure of the exit's resolver is
     * retried on another circuit, as RESOLVEFAILED for a stream; the circuit
     * stays usable.
     */
    private void resolve() throws InterruptedException, TimeoutException, StreamConnectFailedException {
        if(!(circuit instanceof ExitCircuitImpl)) {
            exitRequest.setExitFailed();
            return;
        }
        final ResolveAnswer answer;
        try {
            answer = ((ExitCircuitImpl) circuit).resolve(exitRequest.getHostname(), exitRequest.getStreamTimeout());
        } catch (com.subgraph.orchid.TorParsingException e) {
            logger.info("Malformed RELAY_RESOLVED from an exit: "+ e.getMessage());
            circuit.markForClose();
            exitRequest.setStreamOpenFailure(com.subgraph.orchid.RelayCell.REASON_TORPROTOCOL);
            return;
        }
        if(answer.isTransientError()) {
            exitRequest.setStreamOpenFailure(com.subgraph.orchid.RelayCell.REASON_RESOLVEFAILED);
        } else {
            exitRequest.setCompletedResolved(answer.fromExit(((ExitCircuitImpl) circuit).getExitRouter()));
        }
    }

    private Stream tryOpenExitStream() throws InterruptedException, TimeoutException, StreamConnectFailedException {
        if(exitRequest.isAddressTarget()) {
            return circuit.openExitStream(exitRequest.getAddress(), exitRequest.getPort(), exitRequest.getStreamTimeout());
        } else {
            return circuit.openExitStream(exitRequest.getHostname(), exitRequest.getPort(), exitRequest.getStreamTimeout());
        }
    }
}