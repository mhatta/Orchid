package com.subgraph.orchid.circuits;

import static org.easymock.EasyMock.anyBoolean;
import static org.easymock.EasyMock.anyObject;
import static org.easymock.EasyMock.anyString;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.expectLastCall;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;
import static org.junit.Assert.assertEquals;

import java.util.ArrayList;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.logging.LogHandler;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SysLog;

/*
 * A circuit whose build is still under way when the client stops finds the
 * connection cache closed.  3.2.0 logged that as an unexpected exception,
 * a warning with a stack trace for every such circuit (directory circuits
 * at start-up above all); from 3.3.0 it is a failed build, at debug.
 */
public class CircuitBuildTaskStopTest {
	private final List<String> warnings = new ArrayList<String>();

	@Before
	public void before() {
		Logger.setHandler(new LogHandler() {
			public void log(SysLog level, String name, String message, Throwable throwable) {
				if(level.getValue() <= SysLog.WARNING.getValue()) {
					synchronized (warnings) {
						warnings.add(message);
					}
				}
			}
		});
	}

	@After
	public void after() {
		Logger.setHandler(null);
	}

	private void build(boolean cacheClosed) throws Exception {
		final CircuitImpl circuit = createNiceMock(CircuitImpl.class);
		final Router router = createNiceMock(Router.class);
		final CircuitCreationRequest request = createNiceMock(CircuitCreationRequest.class);
		expect(request.getCircuit()).andReturn(circuit).anyTimes();
		expect(request.getPathElement(0)).andReturn(router).anyTimes();
		expect(request.isDirectoryCircuit()).andReturn(true).anyTimes();
		request.circuitBuildFailed(anyString());
		expectLastCall().once();
		final ConnectionCache cache = createNiceMock(ConnectionCache.class);
		expect(cache.isClosed()).andReturn(cacheClosed).anyTimes();
		expect(cache.getConnectionTo(anyObject(Router.class), anyBoolean()))
				.andThrow(new IllegalStateException("ConnectionCache has been closed")).anyTimes();
		replay(circuit, router, request, cache);
		new CircuitBuildTask(request, cache).run();
		verify(request);
	}

	@Test
	public void testAClosedCacheIsNotAWarning() throws Exception {
		build(true);
		assertEquals(new ArrayList<String>(), warnings);
	}

	@Test
	public void testAnUnexpectedExceptionStillIs() throws Exception {
		build(false);
		assertEquals(1, warnings.size());
	}

	/*
	 * No answer at the first hop (3.5.0).  Whether the guard is blamed for
	 * it: not if the connection was dead, nor if we closed the circuit.
	 */
	private void firstHopFails(String destroyReason, boolean onOurSide, boolean silent, long minWait, boolean blamed) throws Exception {
		firstHopFails(destroyReason, onOurSide, silent, minWait, false, false, blamed);
	}

	private void firstHopFails(String destroyReason, boolean onOurSide, boolean silent, long minWait,
			boolean connectionClosed, boolean closedByOrchid, boolean blamed) throws Exception {
		final CircuitImpl circuit = createNiceMock(CircuitImpl.class);
		expect(circuit.getDestroyReason()).andStubReturn(destroyReason);
		expect(circuit.isClosedOnOurSide()).andStubReturn(onOurSide);
		final Router router = createNiceMock(Router.class);
		final CircuitCreationRequest request = createNiceMock(CircuitCreationRequest.class);
		expect(request.getCircuit()).andStubReturn(circuit);
		expect(request.getPathElement(0)).andStubReturn(router);
		expect(request.getPath()).andStubReturn(new ArrayList<Router>());
		request.firstHopConnectionFailed(router);
		if(blamed) {
			expectLastCall().once();
		} else {
			expectLastCall().andThrow(new AssertionError("the guard is blamed")).anyTimes();
		}
		final com.subgraph.orchid.Connection connection = createNiceMock(com.subgraph.orchid.Connection.class);
		expect(connection.isClosed()).andStubReturn(connectionClosed);
		expect(connection.isClosedByOrchid()).andStubReturn(closedByOrchid);
		final ConnectionCache cache = createNiceMock(ConnectionCache.class);
		expect(cache.getConnectionTo(anyObject(Router.class), anyBoolean())).andStubReturn(connection);
		expect(cache.replaceIfSilent(org.easymock.EasyMock.eq(connection), org.easymock.EasyMock.anyLong())).andStubReturn(silent);
		// The nice mock of the circuit gives no answer to the first hop
		replay(circuit, router, request, connection, cache);
		final CircuitBuildTask task = new CircuitBuildTask(request, cache);
		task.setMinWaitForTests(minWait);
		task.run();
		verify(request);
		assertEquals(new ArrayList<String>(), warnings);
	}

	@Test
	public void testAGuardThatDoesNotAnswerIsBlamed() throws Exception {
		firstHopFails(null, false, false, 0, true);
		firstHopFails("destroyed by relay", false, false, 0, true);
	}

	@Test
	public void testADeadConnectionIsNotTheGuardsFault() throws Exception {
		firstHopFails(null, false, true, 0, false);
	}

	/* A conflux set that an exit makes fail closes its other legs while they are built */
	@Test
	public void testACircuitThatWeCloseIsNotTheGuardsFault() throws Exception {
		firstHopFails("closed", true, false, 0, false);
	}

	@Test
	public void testACircuitWithNoTimeLeftIsNotTheGuardsFault() throws Exception {
		firstHopFails(null, false, false, CircuitBuildTask.MIN_WAIT_MILLIS, false);
	}

	/* The network changed, or the connection was idle (3.6.0) */
	@Test
	public void testAConnectionThatWeCloseIsNotTheGuardsFault() throws Exception {
		firstHopFails("closed", true, false, 0, true, true, false);
		firstHopFails(null, false, false, 0, true, true, false);
	}

	@Test
	public void testAConnectionThatTheGuardClosesIs() throws Exception {
		firstHopFails("closed", true, false, 0, true, false, true);
	}

	private void connectionFails(Exception e, boolean blamed) throws Exception {
		final CircuitImpl circuit = createNiceMock(CircuitImpl.class);
		final Router router = createNiceMock(Router.class);
		final CircuitCreationRequest request = createNiceMock(CircuitCreationRequest.class);
		expect(request.getCircuit()).andStubReturn(circuit);
		expect(request.getPathElement(0)).andStubReturn(router);
		expect(request.getPath()).andStubReturn(new ArrayList<Router>());
		request.firstHopConnectionFailed(router);
		if(blamed) {
			expectLastCall().once();
		} else {
			expectLastCall().andThrow(new AssertionError("the guard is blamed")).anyTimes();
		}
		request.connectionFailed(anyString());
		expectLastCall().once();
		final ConnectionCache cache = createNiceMock(ConnectionCache.class);
		expect(cache.getConnectionTo(anyObject(Router.class), anyBoolean())).andThrow(e);
		replay(circuit, router, request, cache);
		new CircuitBuildTask(request, cache).run();
		verify(request);
	}

	@Test
	public void testAConnectionThatWeGiveUpIsNotTheGuardsFault() throws Exception {
		connectionFails(new com.subgraph.orchid.ConnectionAbandonedException("closed"), false);
		connectionFails(new com.subgraph.orchid.ConnectionFailedException("refused"), true);
	}

	/* The guard is free again before anyone hears that the build failed, and may choose one */
	@Test
	public void testAGuardGivenUpIsFreeBeforeTheFailureIsKnown() throws Exception {
		final CircuitImpl circuit = createNiceMock(CircuitImpl.class);
		final Router router = createNiceMock(Router.class);
		final CircuitCreationRequest request = org.easymock.EasyMock.createStrictMock(CircuitCreationRequest.class);
		expect(request.getCircuit()).andStubReturn(circuit);
		expect(request.getPathElement(0)).andStubReturn(router);
		expect(request.getPath()).andStubReturn(new ArrayList<Router>());
		expect(request.isDirectoryCircuit()).andStubReturn(false);
		request.choosePath();
		request.firstHopGivenUp(router);
		request.connectionFailed(anyString());
		final ConnectionCache cache = createNiceMock(ConnectionCache.class);
		expect(cache.getConnectionTo(anyObject(Router.class), anyBoolean()))
				.andThrow(new com.subgraph.orchid.ConnectionAbandonedException("network changed"));
		replay(circuit, router, request, cache);
		new CircuitBuildTask(request, cache).run();
		verify(request);
	}

	/* The relays keep the part that was built until they get a DESTROY (3.6.1) */
	@Test(timeout = 20000)
	public void testAFailedBuildIsDestroyed() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		circuit.sendDestroyIfOpen();
		relay.drain();
		assertEquals(1, java.util.Collections.frequency(relay.controlCommands, com.subgraph.orchid.Cell.DESTROY));
		circuit.destroyCircuit();
		circuit.sendDestroyIfOpen();
		relay.drain();
		assertEquals(1, java.util.Collections.frequency(relay.controlCommands, com.subgraph.orchid.Cell.DESTROY));
	}
}
