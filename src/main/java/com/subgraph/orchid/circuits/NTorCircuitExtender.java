package com.subgraph.orchid.circuits;

import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.hs.LinkSpecifier;
import com.subgraph.orchid.crypto.TorKeyAgreement;
import com.subgraph.orchid.crypto.TorMessageDigest;
import com.subgraph.orchid.crypto.TorNTorKeyAgreement;
import com.subgraph.orchid.crypto.TorNTorV3KeyAgreement;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SafeLogging;

/**
 * Extends a circuit with RELAY_EXTEND2, with the ntor handshake or, when
 * there are extensions to send (the request for congestion control), with
 * ntor-v3: tor-spec says to use ntor only when there are none.
 */
public class NTorCircuitExtender {
    private static final Logger logger = Logger.getInstance(NTorCircuitExtender.class);
	
    private final CircuitExtender extender;
    private final Router router;
    private final TorKeyAgreement kex;
    private final int handshakeType;
    /* Non null when congestion control is asked for */
    private final CongestionControlParameters congestionControl;
    /* Whether CGO is asked for (only with congestion control) */
    private final boolean cgo;

    public NTorCircuitExtender(CircuitExtender extender, Router router) {
        this(extender, router, null);
    }

    /**
     * @param congestionControl The consensus parameters, to ask the relay
     *        for congestion control (with ntor-v3), or null.
     */
    NTorCircuitExtender(CircuitExtender extender, Router router, CongestionControlParameters congestionControl) {
        this(extender, router, congestionControl, false);
    }

    /**
     * @param cgo Whether to ask for Counter Galois Onion too (only with
     *        congestion control).
     */
    NTorCircuitExtender(CircuitExtender extender, Router router, CongestionControlParameters congestionControl, boolean cgo) {
        this.extender = extender;
        this.router = router;
        this.congestionControl = congestionControl;
        this.cgo = cgo && congestionControl != null;
        if(congestionControl != null) {
            this.kex = new TorNTorV3KeyAgreement(router.getEd25519Identity(), router.getNTorOnionKey(),
                    TorNTorV3KeyAgreement.CIRCUIT_EXTEND_VERIFICATION, CircuitExtensions.clientRequest(this.cgo));
            this.handshakeType = CircuitExtender.HANDSHAKE_TYPE_NTOR_V3;
        } else {
            this.kex = new TorNTorKeyAgreement(router.getIdentityHash(), router.getNTorOnionKey());
            this.handshakeType = CircuitExtender.HANDSHAKE_TYPE_NTOR;
        }
    }

    CircuitNode extendTo() {
        final byte[] onion = kex.createOnionSkin();
        logger.debug("Extending circuit to "+ SafeLogging.relay(router) + " with "+ handshakeName() + (cgo ? " (CGO)" : "") +" inside RELAY_EXTEND2");
        final RelayCell cell = createExtend2Cell(onion);
        extender.sendRelayCell(cell);
        final RelayCell response = extender.receiveRelayResponse(RelayCell.RELAY_EXTENDED2, router);
        return processExtended2(response);
    }

    private String handshakeName() {
        return (handshakeType == CircuitExtender.HANDSHAKE_TYPE_NTOR_V3) ? "ntor-v3" : "ntor";
    }

    /*
     * EXTEND2 (tor-spec section 5.1.2): the link specifiers name the target
     * by its IPv4 address and ORPort, its RSA identity and, when it is
     * known, its Ed25519 identity, which the extending relay then checks.
     */
    RelayCell createExtend2Cell(byte[] onionskin) {
        final RelayCell cell = extender.createRelayCell(RelayCell.RELAY_EXTEND2);
        final byte[] ed25519Identity = router.getEd25519Identity();

        cell.putByte((ed25519Identity != null) ? 3 : 2);

        cell.putByte(LinkSpecifier.TYPE_IPV4);
        cell.putByte(6);
        cell.putByteArray(router.getAddress().getAddressDataBytes());
        cell.putShort(router.getOnionPort());

        cell.putByte(LinkSpecifier.TYPE_LEGACY_ID);
        cell.putByte(20);
        cell.putByteArray(router.getIdentityHash().getRawBytes());

        if(ed25519Identity != null) {
            cell.putByte(LinkSpecifier.TYPE_ED25519_ID);
            cell.putByte(ed25519Identity.length);
            cell.putByteArray(ed25519Identity);
        }

        cell.putShort(handshakeType);
        cell.putShort(onionskin.length);
        cell.putByteArray(onionskin);
        return cell;
    }

    private CircuitNode processExtended2(RelayCell cell) {
        final int payloadLength = cell.getShort();
        if(payloadLength > cell.cellBytesRemaining()) {
            throw new TorException("Incorrect payload length value in RELAY_EXTENDED2 cell");
        }
        byte[] payload = new byte[payloadLength];
        cell.getByteArray(payload);

        return processPayload(payload);
    }

    private CircuitNode processPayload(byte[] payload) {
        final byte[] keyMaterial = new byte[keyMaterialSize(cgo)];
        final byte[] verifyDigest = new byte[TorMessageDigest.TOR_DIGEST_SIZE];
        if(!kex.deriveKeysFromHandshakeResponse(payload, keyMaterial, verifyDigest)) {
            throw new TorException("Handshake with "+ SafeLogging.relay(router) + " failed: bad authentication in RELAY_EXTENDED2");
        }
        final int sendmeInc = negotiatedSendmeIncrement(kex, congestionControl, router);
        checkCounterGaloisOnion(cgo, sendmeInc, router);
        final CircuitNode node = extender.createNewNode(router, keyMaterial, verifyDigest, cgo);
        java.util.Arrays.fill(keyMaterial, (byte) 0);
        enableCongestionControl(node, congestionControl, sendmeInc, router);
        return node;
    }

    /*
     * The KDF's output before KH: Df | Db | Kf | Kb (72 bytes), or with
     * CGO the forward and backward states K | N (2 x 80 bytes), as Tor and
     * Arti split it.
     */
    static int keyMaterialSize(boolean cgo) {
        return cgo ? CircuitNodeImpl.CGO_KEY_MATERIAL_SIZE : CircuitNodeCryptoState.KEY_MATERIAL_SIZE;
    }

    /*
     * A relay that accepted the request for CGO uses it; CGO without
     * congestion control is a protocol violation (the relay should have
     * refused the circuit), and no relay cell could be read.
     */
    static void checkCounterGaloisOnion(boolean cgo, int sendmeInc, Router router) {
        if(cgo && sendmeInc == 0) {
            throw new TorException("Relay "+ SafeLogging.relay(router) +" accepted CGO but not congestion control");
        }
    }

    static void enableCongestionControl(CircuitNode node, CongestionControlParameters params, int sendmeInc, Router router) {
        if(sendmeInc > 0) {
            ((CircuitNodeImpl) node).enableCongestionControl(params, sendmeInc);
            logger.debug("Congestion control with "+ SafeLogging.relay(router) +", SENDME every "+ sendmeInc +" cells"
                    + (node.usesCounterGaloisOnion() ? ", relay cells with CGO" : ""));
        }
    }

    /*
     * The relay's answer to the request for congestion control: its
     * SENDME_INC, or 0 if it did not turn congestion control on (the
     * circuit then uses the fixed window).  A value too far from the
     * consensus fails the circuit, as in Tor.
     */
    static int negotiatedSendmeIncrement(TorKeyAgreement kex, CongestionControlParameters congestionControl, Router router) {
        if(congestionControl == null) {
            return 0;
        }
        final byte[] message = ((TorNTorV3KeyAgreement) kex).getServerMessage();
        final int sendmeInc = CircuitExtensions.congestionControlSendmeInc(message);
        if(sendmeInc == 0) {
            logger.debug(SafeLogging.relay(router) +" did not turn congestion control on");
            return 0;
        }
        if(!congestionControl.isAcceptableSendmeIncrement(sendmeInc)) {
            throw new TorException("Relay "+ SafeLogging.relay(router) +" asks for a SENDME every "+ sendmeInc
                    +" cells, too far from the consensus value "+ congestionControl.sendmeInc);
        }
        return sendmeInc;
    }
}
