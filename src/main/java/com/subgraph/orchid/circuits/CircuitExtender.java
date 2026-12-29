package com.subgraph.orchid.circuits;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.CellImpl;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;
import com.subgraph.orchid.crypto.TorCreateFastKeyAgreement;
import com.subgraph.orchid.crypto.TorKeyAgreement;
import com.subgraph.orchid.crypto.TorMessageDigest;
import com.subgraph.orchid.crypto.TorNTorKeyAgreement;
import com.subgraph.orchid.crypto.TorNTorV3KeyAgreement;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SafeLogging;

/**
 * Builds a circuit hop by hop.
 *
 * Every hop is created with the ntor handshake, or with ntor-v3 to ask the
 * relay for congestion control: the first one with a CREATE2 cell, the
 * others with RELAY_EXTEND2.  The TAP handshake (CREATE, EXTEND) is
 * no longer accepted by relays (proposal 350) and is not implemented.  The
 * only exception is a first hop whose ntor onion key is not known yet, such
 * as a fallback directory or a bridge contacted before its descriptor is
 * available; that hop is created with CREATE_FAST, as Tor does.
 */
public class CircuitExtender {
    private static final Logger logger = Logger.getInstance(CircuitExtender.class);

    /** The handshake type of ntor in CREATE2 and EXTEND2 cells. */
    final static int HANDSHAKE_TYPE_NTOR = 0x0002;
    /** The handshake type of ntor-v3 (proposal 332). */
    final static int HANDSHAKE_TYPE_NTOR_V3 = 0x0003;

    private final CircuitImpl circuit;
    /* For tests: the consensus parameters to use instead of the circuit manager's */
    private CongestionControlParameters congestionControlOverride;

    CircuitExtender(CircuitImpl circuit) {
        this.circuit = circuit;
    }

    /* For tests: whether to ask for CGO, instead of the configuration's choice */
    private Boolean cgoOverride;

    /* For tests */
    void setCongestionControlParameters(CongestionControlParameters params) {
        this.congestionControlOverride = params;
    }

    /* For tests */
    void setCounterGaloisOnion(boolean cgo) {
        this.cgoOverride = cgo;
    }

    /**
     * Create the first hop of the circuit, over the connection the circuit
     * is bound to.
     */
    CircuitNode createFirstHop(Router targetRouter) {
        if(targetRouter.getNTorOnionKey() != null) {
            return createNtorTo(targetRouter);
        } else {
            logger.debug("No ntor onion key known for "+ targetRouter + ", creating the first hop with CREATE_FAST");
            return createFastTo(targetRouter);
        }
    }

    private CircuitNode createNtorTo(Router targetRouter) {
        final CongestionControlParameters cc = congestionControlFor(targetRouter);
        final boolean cgo = counterGaloisOnionFor(targetRouter, cc);
        final TorKeyAgreement kex;
        if(cc != null) {
            logger.debug("Creating first hop to "+ targetRouter + " with CREATE2 (ntor-v3"+ (cgo ? ", CGO" : "") +")");
            kex = new TorNTorV3KeyAgreement(targetRouter.getEd25519Identity(), targetRouter.getNTorOnionKey(),
                    TorNTorV3KeyAgreement.CIRCUIT_EXTEND_VERIFICATION, CircuitExtensions.clientRequest(cgo));
        } else {
            logger.debug("Creating first hop to "+ targetRouter + " with CREATE2 (ntor)");
            kex = new TorNTorKeyAgreement(targetRouter.getIdentityHash(), targetRouter.getNTorOnionKey());
        }
        final byte[] onionskin = kex.createOnionSkin();
        final Cell cell = CellImpl.createCell(circuit.getCircuitId(), Cell.CREATE2);
        cell.putShort((cc != null) ? HANDSHAKE_TYPE_NTOR_V3 : HANDSHAKE_TYPE_NTOR);
        cell.putShort(onionskin.length);
        cell.putByteArray(onionskin);
        circuit.sendCell(cell);

        final Cell response = receiveCreateResponse(Cell.CREATED2, targetRouter);
        final int length = response.getShort();
        if(length > response.cellBytesRemaining()) {
            throw new TorException("Incorrect handshake length in CREATED2 cell from "+ targetRouter);
        }
        final byte[] reply = new byte[length];
        response.getByteArray(reply);
        final byte[] keyMaterial = new byte[NTorCircuitExtender.keyMaterialSize(cgo)];
        final byte[] verifyHash = new byte[TorMessageDigest.TOR_DIGEST_SIZE];
        if(!kex.deriveKeysFromHandshakeResponse(reply, keyMaterial, verifyHash)) {
            throw new TorException("Handshake with "+ targetRouter + " failed: bad authentication in reply");
        }
        final int sendmeInc = NTorCircuitExtender.negotiatedSendmeIncrement(kex, cc, targetRouter);
        NTorCircuitExtender.checkCounterGaloisOnion(cgo, sendmeInc, targetRouter);
        final CircuitNode node = cgo
                ? CircuitNodeImpl.createCgoNode(targetRouter, null, keyMaterial)
                : CircuitNodeImpl.createFirstHop(targetRouter, keyMaterial, verifyHash);
        java.util.Arrays.fill(keyMaterial, (byte) 0);
        circuit.appendNode(node);
        NTorCircuitExtender.enableCongestionControl(node, cc, sendmeInc, targetRouter);
        return node;
    }

    private CircuitNode createFastTo(Router targetRouter) {
        final TorCreateFastKeyAgreement kex = new TorCreateFastKeyAgreement();
        final Cell cell = CellImpl.createCell(circuit.getCircuitId(), Cell.CREATE_FAST);
        cell.putByteArray(kex.createOnionSkin());
        circuit.sendCell(cell);

        final Cell response = receiveCreateResponse(Cell.CREATED_FAST, targetRouter);
        final byte[] reply = new byte[TorMessageDigest.TOR_DIGEST_SIZE * 2];
        response.getByteArray(reply);
        return appendFirstHop(targetRouter, kex, reply);
    }

    private Cell receiveCreateResponse(int expectedCommand, Router targetRouter) {
        final String expected = (expectedCommand == Cell.CREATED2) ? "CREATED2" : "CREATED_FAST";
        final Cell cell = circuit.receiveControlCellResponse();
        if(cell == null) {
            throw noResponseException("waiting for "+ expected + " response from "+ targetRouter);
        }
        if(cell.getCommand() != expectedCommand) {
            throw new TorException("Expecting "+ expected + " from "+ targetRouter + " and received cell command "+ cell.getCommand());
        }
        return cell;
    }

    private CircuitNode appendFirstHop(Router targetRouter, TorKeyAgreement kex, byte[] reply) {
        final byte[] keyMaterial = new byte[CircuitNodeCryptoState.KEY_MATERIAL_SIZE];
        final byte[] verifyHash = new byte[TorMessageDigest.TOR_DIGEST_SIZE];
        if(!kex.deriveKeysFromHandshakeResponse(reply, keyMaterial, verifyHash)) {
            throw new TorException("Handshake with "+ targetRouter + " failed: bad authentication in reply");
        }
        final CircuitNode node = CircuitNodeImpl.createFirstHop(targetRouter, keyMaterial, verifyHash);
        circuit.appendNode(node);
        return node;
    }

    CircuitNode extendTo(Router targetRouter) {
        return extendTo(targetRouter, false);
    }

    /**
     * Extend the circuit to <code>targetRouter</code>.
     *
     * Since 2.11.0 every hop, not only the exit, is asked for congestion
     * control (with ntor-v3) when the relay supports it (Relay=4 and
     * FlowCtrl=2, and an Ed25519 identity), as Tor does since 0.4.9.12
     * (TROVE-2026-033): a client that used ntor-v3 with the exit only
     * stood out to its guards and middle relays.
     *
     * @param exitHop Whether this hop is the exit of a circuit for the
     *        applications' streams; no longer used.
     */
    CircuitNode extendTo(Router targetRouter, boolean exitHop) {
        if(circuit.getCircuitLength() == 0) {
            throw new TorException("Cannot EXTEND an empty circuit");
        }
        if(targetRouter.getNTorOnionKey() == null) {
            throw new TorException("Cannot extend to "+ SafeLogging.relay(targetRouter) + ": no ntor onion key known");
        }
        final CongestionControlParameters cc = congestionControlFor(targetRouter);
        final NTorCircuitExtender nce = new NTorCircuitExtender(this, targetRouter, cc, counterGaloisOnionFor(targetRouter, cc));
        return nce.extendTo();
    }

    /*
     * Whether to ask targetRouter for Counter Galois Onion: when congestion
     * control is asked for too (CGO needs it), the configuration allows it,
     * and the relay supports the subprotocol request (Relay=5) and CGO
     * (Relay=6).  As Tor and Arti decide: a relay that supports CGO
     * refuses the circuit if CGO is asked for without congestion control.
     */
    private boolean counterGaloisOnionFor(Router targetRouter, CongestionControlParameters cc) {
        if(cc == null) {
            return false;
        }
        final boolean wanted = (cgoOverride != null) ? cgoOverride.booleanValue() : circuit.useCounterGaloisOnion();
        if(!wanted) {
            return false;
        }
        final ProtocolVersions protocols = targetRouter.getProtocols();
        return protocols != null
                && protocols.supports(ProtocolVersions.RELAY, ProtocolVersions.RELAY_NEGOTIATE_SUBPROTO)
                && protocols.supports(ProtocolVersions.RELAY, ProtocolVersions.RELAY_CRYPT_CGO);
    }

    /* The parameters to ask targetRouter for congestion control with, or null not to */
    private CongestionControlParameters congestionControlFor(Router targetRouter) {
        final CongestionControlParameters params = (congestionControlOverride != null)
                ? congestionControlOverride : circuit.getCongestionControlParameters();
        if(params == null || !params.isVegasEnabled()) {
            return null;
        }
        if(targetRouter.getEd25519Identity() == null) {
            return null;
        }
        final ProtocolVersions protocols = targetRouter.getProtocols();
        if(protocols == null
                || !protocols.supports(ProtocolVersions.RELAY, ProtocolVersions.RELAY_NTOR_V3)
                || !protocols.supports(ProtocolVersions.FLOW_CTRL, ProtocolVersions.FLOW_CTRL_CC)) {
            return null;
        }
        return params;
    }

    /* No reply arrived: see noResponseException() */
    static final class NoResponseException extends TorException {
        private static final long serialVersionUID = 6143387016263517741L;

        NoResponseException(String message) {
            super(message);
        }
    }

    /*
     * No reply arrived: either the circuit was destroyed (a DESTROY cell from
     * a relay, or the connection closed) or the build timed out.
     */
    private TorException noResponseException(String context) {
        final String reason = circuit.getDestroyReason();
        if(reason != null) {
            return new NoResponseException("Circuit "+ reason +" while "+ context);
        }
        return new NoResponseException("Timeout building circuit "+ context);
    }

    private void logProtocolViolation(String sourceName, Router targetRouter) {
        final String version = (targetRouter == null) ? "(none)" : targetRouter.getVersion();
        final String targetName = (targetRouter == null) ? "(none)" : SafeLogging.relay(targetRouter);
        logger.warn("Protocol error extending circuit from ("+ sourceName +") to ("+ targetName +") [version: "+ version +"]");
    }

    private String nodeToName(CircuitNode node) {
        if(node == null || node.getRouter() == null) {
            return "(null)";
        }
        final Router router = node.getRouter();
        return SafeLogging.relay(router);
    }


    public void sendRelayCell(RelayCell cell) {
        circuit.sendRelayCell(cell);
    }


    public RelayCell receiveRelayResponse(int expectedCommand, Router extendTarget) {
        final RelayCell cell = circuit.receiveRelayCell();
        if(cell == null) {
            final String target = (extendTarget == null) ? "" : (" extending to "+ SafeLogging.relay(extendTarget));
            throw noResponseException("waiting for "+ RelayCellImpl.commandToDescription(expectedCommand) + target);
        }
        final int command = cell.getRelayCommand();
        if(command == RelayCell.RELAY_TRUNCATED) {
            final int code = (cell.cellBytesRemaining() > 0) ? cell.getByte() : Cell.ERROR_NONE;
            final String msg = CellImpl.errorToDescription(code);
            final String source = nodeToName(cell.getCircuitNode());
            if(code == Cell.ERROR_PROTOCOL) {
                    logProtocolViolation(source, extendTarget);
            }
            throw new TorException("Error from ("+ source +") while extending to ("+ SafeLogging.relay(extendTarget) + "): "+ msg);
        } else if(command != expectedCommand) {
            final String expected = RelayCellImpl.commandToDescription(expectedCommand);
            final String received = RelayCellImpl.commandToDescription(command);
            throw new TorException("Received incorrect extend response, expecting "+ expected + " but received "+ received);
        } else {
            return cell;
        }
    }


    public CircuitNode createNewNode(Router r, byte[] keyMaterial, byte[] verifyDigest) {
        return createNewNode(r, keyMaterial, verifyDigest, false);
    }

    CircuitNode createNewNode(Router r, byte[] keyMaterial, byte[] verifyDigest, boolean cgo) {
        final CircuitNode node = cgo
                ? CircuitNodeImpl.createCgoNode(r, circuit.getFinalCircuitNode(), keyMaterial)
                : CircuitNodeImpl.createNode(r, circuit.getFinalCircuitNode(), keyMaterial, verifyDigest);
        logger.debug("Adding new circuit node for "+ SafeLogging.relay(r));
        circuit.appendNode(node);
        return node;
    }

    public RelayCell createRelayCell(int command) {
        // CircuitIO sends EXTEND2 as RELAY_EARLY
        return new RelayCellImpl(circuit.getFinalCircuitNode(), circuit.getCircuitId(), 0, command);
    }

    Router getFinalRouter() {
        final CircuitNode node = circuit.getFinalCircuitNode();
        if(node != null) {
            return node.getRouter();
        } else {
            return null;
        }
    }
}
