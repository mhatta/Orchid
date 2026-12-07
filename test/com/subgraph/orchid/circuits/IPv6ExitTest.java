package com.subgraph.orchid.circuits;

import static org.easymock.EasyMock.anyInt;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.eq;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Router;

/**
 * Streams to IPv6 destinations, and the flags of BEGIN, which follow C tor:
 * "IPv6 OK" to an exit whose policy allows IPv6 on the port, and no flags
 * field at all otherwise.
 */
public class IPv6ExitTest {
	private final static int EXIT = 2;
	private final ExecutorService caller = Executors.newSingleThreadExecutor();

	@After
	public void after() {
		caller.shutdownNow();
	}

	@Test
	public void testIPv6LiteralsAreNormalized() throws OpenFailedException {
		assertEquals("[2001:db8::1]", CircuitManagerImpl.normalizeHostname("2001:DB8:0:0:0:0:0:1"));
		assertEquals("[2001:db8::1]", CircuitManagerImpl.normalizeHostname("[2001:db8::1]"));
		for(String bad: new String[] { "[2001:db8::1", "2001:db8:::1", "[fe80::1%eth0]", "a:b" }) {
			try {
				CircuitManagerImpl.normalizeHostname(bad);
				fail("accepted "+ bad);
			} catch(OpenFailedException expected) {
			}
		}
	}

	@Test
	public void testIPv6TargetsNeedAnExitThatAllowsIPv6() {
		final StreamExitRequest v6 = new StreamExitRequest(new Object(), "[2001:db8::1]", 443, null);
		final StreamExitRequest name = new StreamExitRequest(new Object(), "example.com", 443, null);
		assertTrue(v6.isIPv6Target());
		assertFalse(name.isIPv6Target());

		final ExitCircuitImpl v6Exit = new ExitCircuitImpl(null, exitRouter(true));
		final ExitCircuitImpl v4Exit = new ExitCircuitImpl(null, exitRouter(false));
		assertTrue(v6Exit.canHandleExitTo(v6));
		assertFalse(v4Exit.canHandleExitTo(v6));
		assertTrue(v4Exit.canHandleExitTo(name));
	}

	@Test
	public void testBeginFlagsFollowTheIPv6Policy() {
		assertEquals(StreamImpl.BEGIN_FLAG_IPV6_OK, new ExitCircuitImpl(null, exitRouter(true)).beginFlags(443));
		assertEquals(0, new ExitCircuitImpl(null, exitRouter(true)).beginFlags(25));
		assertEquals(0, new ExitCircuitImpl(null, exitRouter(false)).beginFlags(443));
	}

	@Test(timeout = 20000)
	public void testBeginCarriesFlagsOnlyWhenSet() throws Exception {
		assertArrayEquals(concat("[2001:db8::1]:443\0".getBytes("ISO-8859-1"), new byte[] { 0, 0, 0, 1 }),
				beginPayload("[2001:db8::1]", StreamImpl.BEGIN_FLAG_IPV6_OK));
		assertArrayEquals("example.com:443\0".getBytes("ISO-8859-1"), beginPayload("example.com", 0));
	}

	private byte[] beginPayload(final String target, final int flags) throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		caller.submit(new java.util.concurrent.Callable<Void>() {
			public Void call() throws Exception {
				circuit.createNewStream().openExit(target, 443, flags, 5000);
				return null;
			}
		});
		for(int i = 0; i < 500; i++) {
			relay.drain();
			synchronized(relay.hops.get(EXIT).received) {
				for(RelayCell c: relay.hops.get(EXIT).received) {
					if(c.getRelayCommand() == RelayCell.RELAY_BEGIN) {
						final byte[] body = new byte[c.cellBytesRemaining()];
						c.getByteArray(body);
						return trimPadding(body, target.length() + 5);
					}
				}
			}
			Thread.sleep(10);
		}
		throw new AssertionError("no BEGIN");
	}

	/* The payload up to its length: "host:port\0" and the flags, if any */
	private static byte[] trimPadding(byte[] body, int stringLength) {
		int end = stringLength;
		for(int i = stringLength; i < Math.min(body.length, stringLength + 4); i++) {
			if(body[i] != 0) {
				end = stringLength + 4;
			}
		}
		return Arrays.copyOf(body, end);
	}

	private static byte[] concat(byte[] a, byte[] b) {
		final byte[] r = Arrays.copyOf(a, a.length + b.length);
		System.arraycopy(b, 0, r, a.length, b.length);
		return r;
	}

	private static Router exitRouter(boolean ipv6On443) {
		final Router r = createNiceMock(Router.class);
		expect(r.exitPolicyAccepts(anyInt())).andStubReturn(true);
		expect(r.exitPolicyAcceptsIPv6(eq(443))).andStubReturn(ipv6On443);
		expect(r.exitPolicyAcceptsIPv6(eq(25))).andStubReturn(false);
		replay(r);
		return r;
	}
}
