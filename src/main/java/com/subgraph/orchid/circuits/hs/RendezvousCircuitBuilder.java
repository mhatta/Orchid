package com.subgraph.orchid.circuits.hs;

import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceTimeoutException.Step;

import java.util.concurrent.Callable;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.InternalCircuit;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.CircuitManagerImpl;
import com.subgraph.orchid.circuits.CongestionControlParameters;
import com.subgraph.orchid.crypto.HSNtorKeyAgreement;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.logging.Logger;

/**
 * Opens a rendezvous circuit to a version 3 onion service:
 * <ol>
 *   <li>pick a rendezvous point and send ESTABLISH_RENDEZVOUS,</li>
 *   <li>build a circuit to one of the service's introduction points and send
 *       INTRODUCE1 carrying the rendezvous point and the hs-ntor client key,</li>
 *   <li>wait for RENDEZVOUS2 on the rendezvous circuit and complete the
 *       handshake.</li>
 * </ol>
 */
public class RendezvousCircuitBuilder implements Callable<HiddenServiceCircuit>{
    private static final Logger logger = Logger.getInstance(RendezvousCircuitBuilder.class);

    private final Directory directory;
    private final CircuitManagerImpl circuitManager;
    private final HiddenService hiddenService;
    private final HSV3Descriptor serviceDescriptor;

    /* When to stop solving puzzles for this circuit, all attempts together (System.nanoTime()) */
    private final long powDeadline;

    public RendezvousCircuitBuilder(Directory directory, CircuitManagerImpl circuitManager, HiddenService hiddenService, HSV3Descriptor descriptor) {
        this(directory, circuitManager, hiddenService, descriptor, HSV3ProofOfWork.newDeadline());
    }

    RendezvousCircuitBuilder(Directory directory, CircuitManagerImpl circuitManager, HiddenService hiddenService, HSV3Descriptor descriptor, long powDeadline) {
        this.powDeadline = powDeadline;
        this.directory = directory;
        this.circuitManager = circuitManager;
        this.hiddenService = hiddenService;
        this.serviceDescriptor = descriptor;
    }

    /* Why the attempt failed, once call() returned null or threw (3.5.0) */
    private volatile OnionServiceConnectException.Stage failure = OnionServiceConnectException.Stage.RENDEZVOUS_FAILED;

    OnionServiceConnectException.Stage getFailureStage() {
        return failure;
    }

    @Override
    public HiddenServiceCircuit call() throws Exception {

        logger.debug("Opening rendezvous circuit for "+ logServiceName());
        final CongestionControlParameters congestionControl = congestionControlFor(serviceDescriptor);
        if(congestionControl == INVALID) {
            failure = OnionServiceConnectException.Stage.DESCRIPTOR_INVALID;
            return null;
        }

        hiddenService.setStep(Step.RENDEZVOUS_POINT);
        final InternalCircuit rendezvous = circuitManager.getCleanInternalCircuit(HiddenServiceManager.INTERNAL_CIRCUIT_WAIT_MS);
        logger.debug("Establishing rendezvous for "+ logServiceName());
        final HSV3RendezvousProcessor rp = new HSV3RendezvousProcessor(rendezvous);
        if(!rp.establishRendezvous()) {
            rendezvous.markForClose();
            return null;
        }
        final Router rendezvousRouter = rp.getRendezvousRouter();
        if(rendezvousRouter == null || rendezvousRouter.getNTorOnionKey() == null) {
            logger.info("Rendezvous point has no ntor onion key");
            rendezvous.markForClose();
            return null;
        }

        hiddenService.setStep(Step.INTRODUCTION);
        logger.debug("Opening introduction circuit for "+ logServiceName());
        final HSV3IntroductionProcessor introductionProcessor = openIntroduction();
        if(introductionProcessor == null) {
            failure = OnionServiceConnectException.Stage.INTRODUCTION_FAILED;
            logger.info("Failed to open connection to any introduction point of "+ logServiceName());
            rendezvous.markForClose();
            return null;
        }
        final HSV3IntroductionPoint ip = introductionProcessor.getIntroductionPoint();
        final HSNtorKeyAgreement kex = new HSNtorKeyAgreement(ip.getAuthKey(), ip.getEncKey(), hiddenService.getSubcredential());

        // Both circuits are ready: solve the service's puzzle, if it has one (3.5.0)
        hiddenService.setStep(Step.PROOF_OF_WORK);
        final byte[] pow;
        try {
            pow = HSV3ProofOfWork.solveFor(serviceDescriptor, hiddenService.getIntroductionFailures(), hiddenService.getConfig(), logServiceName(), powDeadline);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            introductionProcessor.markCircuitForClose(false);
            rendezvous.markForClose();
            return null;
        }

        hiddenService.setStep(Step.INTRODUCTION);
        logger.debug("Sending INTRODUCE1 for "+ logServiceName());
        final boolean icResult = introductionProcessor.sendIntroduce(kex, rp.getCookie(), rendezvousRouter, congestionControl != null, pow);
        introductionProcessor.markCircuitForClose(icResult);
        if(!icResult) {
            failure = OnionServiceConnectException.Stage.INTRODUCTION_FAILED;
            hiddenService.noteIntroductionFailed();
            rendezvous.markForClose();
            return null;
        }
        hiddenService.setStep(Step.RENDEZVOUS);
        logger.debug("Processing RENDEZVOUS2 for "+ logServiceName());
        final HiddenServiceCircuit hsc = rp.processRendezvous2(kex, congestionControl, serviceDescriptor.getFlowControlSendmeIncrement());
        if(hsc == null) {
            // No RENDEZVOUS2: the service did not answer, as a service under attack does to the requests it drops
            hiddenService.noteIntroductionFailed();
            rendezvous.markForClose();
            return null;
        }
        hiddenService.noteIntroductionSucceeded();
        logger.debug("Rendezvous circuit opened for "+ logServiceName() +", "+ describeCongestionControl(congestionControl));
        return hsc;
    }

    /* For the debug log: whether the circuit to the service uses congestion control, and if not, why */
    private String describeCongestionControl(CongestionControlParameters congestionControl) {
        if(congestionControl != null) {
            return "congestion control with the service, SENDME every "+ serviceDescriptor.getFlowControlSendmeIncrement() +" cells";
        } else if(!serviceDescriptor.supportsCongestionControl()) {
            return "no congestion control (the descriptor offers none)";
        } else {
            return "no congestion control (none in the consensus)";
        }
    }

    /* Marks a descriptor whose SENDME increment Tor would refuse */
    private final static CongestionControlParameters INVALID = CongestionControlParameters.DEFAULTS;

    /*
     * Congestion control with the service, as Tor does: when it is on and
     * the descriptor lists FlowCtrl=2.  A SENDME increment more than a
     * factor of 2 from the consensus value makes Tor refuse the descriptor;
     * then INVALID.
     */
    private CongestionControlParameters congestionControlFor(HSV3Descriptor descriptor) {
        if(descriptor == null || !descriptor.supportsCongestionControl()) {
            return null;
        }
        final CongestionControlParameters params = circuitManager.getOnionServiceCongestionControl(descriptor.isSingleOnionService());
        if(params == null) {
            return null;
        }
        if(!params.isAcceptableSendmeIncrement(descriptor.getFlowControlSendmeIncrement())) {
            logger.info("Descriptor of "+ logServiceName() +" has a flow-control SENDME increment of "
                    + descriptor.getFlowControlSendmeIncrement() +", too far from the consensus value");
            return INVALID;
        }
        return params;
    }

    private String logServiceName() {
        return hiddenService.getOnionAddressForLogging();
    }

    private HSV3IntroductionProcessor openIntroduction() {
        for(HSV3IntroductionPoint ip: serviceDescriptor.getShuffledIntroductionPoints()) {
            final Circuit circuit = attemptOpenIntroductionCircuit(ip);
            if(circuit != null) {
                return new HSV3IntroductionProcessor(hiddenService, circuit, ip);
            }
        }
        return null;
    }

    private Circuit attemptOpenIntroductionCircuit(HSV3IntroductionPoint ip) {
        final Router r = lookupIntroductionRouter(ip);
        if(r == null) {
            logger.debug("Introduction point "+ ip + " not found in directory");
            return null;
        }
        InternalCircuit circuit = null;
        try {
            circuit = circuitManager.getCleanInternalCircuitFor(r, HiddenServiceManager.INTERNAL_CIRCUIT_WAIT_MS);
            return circuit.cannibalizeToIntroductionPoint(r);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (TimeoutException e) {
            logger.debug("No internal circuit for introduction point "+ ip +": "+ e.getMessage());
            return null;
        } catch (OpenFailedException e) {
            logger.debug("No internal circuit for introduction point "+ ip +": "+ e.getMessage());
            return null;
        } catch (TorException e) {
            logger.debug("cannibalizeTo() failed : "+ e.getMessage());
            if(circuit != null) {
                circuit.markForClose();
            }
            return null;
        }
    }

    /**
     * Find the relay named by the introduction point's link specifiers.  The
     * legacy (RSA) identity is the lookup key; when the descriptor also carries
     * an ed25519 identity it must match the relay's.
     */
    private Router lookupIntroductionRouter(HSV3IntroductionPoint ip) {
        final HexDigest legacyId = ip.getLegacyIdentity();
        if(legacyId == null) {
            return null;
        }
        final Router r = directory.getRouterByIdentity(legacyId);
        if(r == null) {
            return null;
        }
        final byte[] edId = ip.getEd25519Identity();
        final byte[] routerEdId = r.getEd25519Identity();
        if(edId != null && routerEdId != null && !java.util.Arrays.equals(edId, routerEdId)) {
            logger.info("Introduction point ed25519 identity does not match directory information for "+ r);
            return null;
        }
        return r;
    }
}
