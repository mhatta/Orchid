package com.subgraph.orchid.circuits;

import java.util.List;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitInfo;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.DirectoryCircuit;
import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.InternalCircuit;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.circuits.path.PathSelectionFailedException;
import com.subgraph.orchid.logging.SafeLogging;

public class InternalCircuitImpl extends CircuitImpl implements InternalCircuit, DirectoryCircuit, HiddenServiceCircuit {

	private enum InternalType { UNUSED, HS_INTRODUCTION, HS_DIRECTORY, HS_CIRCUIT }
	
	private InternalType type;
	
	InternalCircuitImpl(CircuitManagerImpl circuitManager, List<Router> prechosenPath) {
		super(circuitManager, prechosenPath);
		this.type = InternalType.UNUSED;
	}
	
	protected InternalCircuitImpl(CircuitManagerImpl circuitManager) {
		this(circuitManager, null);
	}
	
	@Override
	protected List<Router> choosePathForCircuit(CircuitPathChooser pathChooser)
			throws InterruptedException, PathSelectionFailedException {
		return pathChooser.chooseInternalPath();
	}
	

	public Circuit cannibalizeToIntroductionPoint(Router target) {
		cannibalizeTo(target);
		type = InternalType.HS_INTRODUCTION;
		return this;
	}

	private void cannibalizeTo(Router target) {
		if(type != InternalType.UNUSED) {
			throw new IllegalStateException("Cannot cannibalize internal circuit with type "+ type);
			
		}
		checkNotRelatedToCircuit(target);
		final CircuitExtender extender = new CircuitExtender(this);
		extender.extendTo(target);
	}

	/*
	 * The introduction point or HSDir is chosen by the onion service (or by
	 * the hash ring), not by us, so it may be related to a relay already on
	 * the circuit: the same relay, or one in its family or /16.  Tor does
	 * not cannibalize such a circuit (circuit_find_to_cannibalize()); Orchid
	 * used to extend it anyway, which could put two relays of one operator
	 * on the circuit.
	 */
	private void checkNotRelatedToCircuit(Router target) {
		final CircuitPathChooser pathChooser = getPathChooser();
		if(pathChooser == null) {
			return;
		}
		for(CircuitNode node: getNodeList()) {
			if(pathChooser.areRelated(node.getRouter(), target)) {
				throw new TorException("Cannot extend circuit to "+ SafeLogging.relay(target) +": it is related to "+ SafeLogging.relay(node.getRouter()) +", already on the circuit");
			}
		}
	}
	
	public Stream openDirectoryStream(long timeout, boolean autoclose) throws InterruptedException, TimeoutException, StreamConnectFailedException {
		if(type != InternalType.HS_DIRECTORY) {
			throw new IllegalStateException("Cannot open directory stream on internal circuit with type "+ type);
		}
		final StreamImpl stream = createStreamToOpen(false);
		try {
			stream.openDirectory(timeout);
			return stream;
		} catch (Exception e) {
			removeStream(stream);
			return processStreamOpenException(e);
		}
	}

	
	public DirectoryCircuit cannibalizeToDirectory(Router target) {
		cannibalizeTo(target);
		type = InternalType.HS_DIRECTORY;
		return this;
	}


	public HiddenServiceCircuit connectHiddenService(CircuitNode node) {
		if(type != InternalType.UNUSED) {
			throw new IllegalStateException("Cannot connect hidden service from internal circuit type "+ type);
		}
		appendNode(node);
		type = InternalType.HS_CIRCUIT;
		return this;
	}

	public Stream openStream(int port, long timeout) 
			throws InterruptedException, TimeoutException, StreamConnectFailedException {
		if(type != InternalType.HS_CIRCUIT) {
			throw new IllegalStateException("Cannot open stream to hidden service from internal circuit type "+ type);
		}
		final StreamImpl stream = createStreamToOpen(false);
		try {
			stream.openExit("", port, timeout);
			return stream;
		} catch (Exception e) {
			removeStream(stream);
			return processStreamOpenException(e);
		}
	}


	@Override
	protected CircuitInfo.Purpose getInfoPurpose() {
		switch(type) {
		case HS_INTRODUCTION:
			return CircuitInfo.Purpose.ONION_SERVICE_INTRODUCTION;
		case HS_DIRECTORY:
			return CircuitInfo.Purpose.ONION_SERVICE_DIRECTORY;
		case HS_CIRCUIT:
			return CircuitInfo.Purpose.ONION_SERVICE;
		default:
			return CircuitInfo.Purpose.INTERNAL;
		}
	}

	@Override
	protected String getCircuitTypeLabel() {
		switch(type) {
		case HS_CIRCUIT:
			return "Hidden Service";
		case HS_DIRECTORY:
			return "HS Directory";
		case HS_INTRODUCTION:
			return "HS Introduction";
		case UNUSED:
			return "Internal";
		default:
			return "(null)";
		}
	}
}
