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
}
