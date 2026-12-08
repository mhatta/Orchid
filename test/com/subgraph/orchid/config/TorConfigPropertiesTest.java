package com.subgraph.orchid.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.StringReader;
import java.io.StringWriter;
import java.io.File;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

import com.subgraph.orchid.TorConfig.AutoBoolValue;

public class TorConfigPropertiesTest {
	private static final String FP = "4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E";

	/* The options of the I2P plugin's orchid.config */
	@Test
	public void testI2pPluginProperties() {
		final Properties p = new Properties();
		p.setProperty("circuitBuildTimeout", "60 seconds");
		p.setProperty("maxCircuitDirtiness", "10 minutes");
		p.setProperty("clientRejectInternalAddress", "true");
		p.setProperty("excludeExitNodes", "{us},{gb}");
		p.setProperty("firewallPorts", "80,443");
		p.setProperty("useMicrodescriptors", "0");
		p.setProperty("useNTorHandshake", "auto");
		p.setProperty("useBridges", "1");
		p.setProperty("bridges", "192.0.2.1:443 "+ FP +",webtunnel 192.0.2.2:443 "+ FP +" url=https://example.com/x");
		p.setProperty("handshakeV2Enabled", "false");
		p.setProperty("noSuchOption", "1");
		final TorConfigImpl c = new TorConfigImpl();
		final List<String> problems = TorConfigProperties.apply(c, p);
		assertEquals(problems.toString(), 2, problems.size());
		assertTrue(problems.toString(), problems.contains("obsolete option handshakeV2Enabled, ignored"));
		assertTrue(problems.toString(), problems.contains("unknown option noSuchOption"));
		assertEquals(TimeUnit.SECONDS.toMillis(60), c.getCircuitBuildTimeout());
		assertEquals(TimeUnit.MINUTES.toMillis(10), c.getMaxCircuitDirtiness());
		assertTrue(c.getClientRejectInternalAddress());
		assertEquals(Arrays.asList("{us}", "{gb}"), c.getExcludeExitNodes());
		assertEquals(Arrays.asList(80, 443), c.getFirewallPorts());
		assertEquals(AutoBoolValue.FALSE, c.getUseMicrodescriptors());
		assertEquals(AutoBoolValue.AUTO, c.getUseNTorHandshake());
		assertTrue(c.getUseBridges());
		assertEquals(2, c.getBridges().size());
		assertEquals("webtunnel", c.getBridges().get(1).getTransport());
	}

	@Test
	public void testTorrc() throws Exception {
		final String torrc = "# comment\n"
				+ "UseBridges 1\n"
				+ "Bridge 192.0.2.1:443 "+ FP +"\n"
				+ "Bridge obfs4 192.0.2.2:443 "+ FP +" cert=abc iat-mode=0   # trailing comment\n"
				+ "\n"
				+ "SafeSocks 1\n"
				+ "CongestionControl 0\n"
				+ "CounterGaloisOnion 0\n"
				+ "ClientRejectInternalAddresses 0\n"
				+ "SocksTimeout 30\n"
				+ "NewCircuitPeriod 15 sec\n"
				+ "MaxUnreadBytes 1048576\n"
				+ "StrictNodes maybe\n";
		final TorConfigImpl c = new TorConfigImpl();
		final List<String> problems = TorConfigProperties.applyTorrc(c, new StringReader(torrc));
		assertEquals(problems.toString(), 1, problems.size());
		assertTrue(problems.get(0), problems.get(0).startsWith("line 13: bad value for StrictNodes"));
		assertEquals(2, c.getBridges().size());
		assertEquals("obfs4", c.getBridges().get(1).getTransport());
		assertEquals("abc", c.getBridges().get(1).getArguments().get("cert"));
		assertTrue(c.getSafeSocks());
		assertFalse(c.getCongestionControl());
		assertFalse(c.getCounterGaloisOnion());
		assertTrue(new TorConfigImpl().getCounterGaloisOnion());
		assertFalse(c.getClientRejectInternalAddress());
		assertEquals(30000, c.getSocksTimeout());
		assertEquals(15000, c.getNewCircuitPeriod());
		assertEquals(1048576, c.getMaxUnreadBytes());
	}

	@Test
	public void testNumberedBridgesAndSecretsNotEchoed() {
		final Properties p = new Properties();
		p.setProperty("bridge.1", "192.0.2.1:443");
		p.setProperty("bridge.2", "192.0.2.9:not-a-port");
		final TorConfigImpl c = new TorConfigImpl();
		final List<String> problems = TorConfigProperties.apply(c, p);
		assertEquals(1, c.getBridges().size());
		assertEquals(Arrays.asList("bad value for bridge.2"), problems);
	}

	/* Written back (3.2.0): what is written reads back as the same configuration. */
	private static TorConfigImpl changed() {
		final TorConfigImpl c = new TorConfigImpl();
		c.setUseBridges(true);
		c.addBridge("obfs4 192.0.2.3:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0");
		c.addBridge("webtunnel [2001:db8::5]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/x");
		c.setCircuitBuildTimeout(90, TimeUnit.SECONDS);
		c.setCircuitIdleTimeout(2, TimeUnit.HOURS);
		c.setSocksTimeout(1500);
		c.setExcludeNodes(Arrays.asList("{ru}", "{by}"));
		c.setLongLivedPorts(Arrays.asList(22, 6667));
		c.setIPv6Traffic(false);
		c.setGeoipFile(new File("/tmp/geoip"));
		c.setUseMicrodescriptors(AutoBoolValue.FALSE);
		c.setSocksPassword("secret");
		return c;
	}

	@Test
	public void testPropertiesRoundTrip() {
		final TorConfigImpl c = changed();
		final Properties p = TorConfigProperties.toProperties(c, false);
		assertEquals("90 seconds", p.getProperty("circuitBuildTimeout"));
		assertEquals("2 hours", p.getProperty("circuitIdleTimeout"));
		assertEquals("1500 msec", p.getProperty("socksTimeout"));
		assertEquals("0", p.getProperty("ipv6Traffic"));
		assertEquals("obfs4 192.0.2.3:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0", p.getProperty("bridge.1"));
		assertEquals("webtunnel [2001:db8:0:0:0:0:0:5]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/x", p.getProperty("bridge.2"));
		assertFalse("defaults are left out", p.containsKey("safeLogging"));

		final TorConfigImpl back = new TorConfigImpl();
		assertEquals(Arrays.asList(), TorConfigProperties.apply(back, p));
		assertEquals(p, TorConfigProperties.toProperties(back, false));
		assertEquals(TorConfigProperties.toProperties(c, true), TorConfigProperties.toProperties(back, true));
		assertEquals(TorConfigProperties.toProperties(new TorConfigImpl(), false), new Properties());
	}

	@Test
	public void testTorrcRoundTrip() throws Exception {
		final TorConfigImpl c = changed();
		final StringWriter w = new StringWriter();
		TorConfigProperties.writeTorrc(c, w, true);
		assertTrue(w.toString(), w.toString().contains("\nCircuitBuildTimeout 90 seconds\n"));
		assertTrue(w.toString().contains("# How long a circuit may take to build before it is given up.\n"));
		final TorConfigImpl back = new TorConfigImpl();
		assertEquals(Arrays.asList(), TorConfigProperties.applyTorrc(back, new StringReader(w.toString())));
		assertEquals(TorConfigProperties.toProperties(c, true), TorConfigProperties.toProperties(back, true));
	}

	@Test
	public void testOptionsDescribeThemselves() {
		for(TorConfigProperties.Option o: TorConfigProperties.getOptions()) {
			assertFalse(o.getName(), o.getDescription().isEmpty());
			assertTrue(o.getName(), o.isDefault(new TorConfigImpl()));
		}
		final TorConfigProperties.Option timeout = option("CircuitBuildTimeout");
		assertEquals("circuitBuildTimeout", timeout.getPropertyName());
		assertFalse(timeout.isSecret());
		assertTrue(option("SocksPassword").isSecret());
		assertTrue(option("Bridge").isSecret());
		assertEquals("1", option("SafeLogging").getDefaultValue());
	}

	private static TorConfigProperties.Option option(String name) {
		for(TorConfigProperties.Option o: TorConfigProperties.getOptions()) {
			if(o.getName().equals(name)) {
				return o;
			}
		}
		throw new AssertionError(name);
	}

	/* B3 (3.3.0): a line break in a value would be another option when the torrc is read back */
	@Test
	public void testLineBreaksAreRefused() throws Exception {
		final TorConfigImpl c = new TorConfigImpl();
		for(String bad: new String[] { "secret\nUseBridges 0", "secret\r", "a\u0000b" }) {
			try {
				c.setSocksPassword(bad);
				org.junit.Assert.fail("accepted "+ bad);
			} catch(IllegalArgumentException expected) {
				org.junit.Assert.assertFalse(expected.getMessage(), expected.getMessage().contains("secret"));
			}
		}
		try {
			c.setExitNodes(java.util.Arrays.asList("{de}", "{nl}\nStrictNodes 0"));
			org.junit.Assert.fail("accepted a node list with a line break");
		} catch(IllegalArgumentException expected) {
		}
		try {
			c.setSocksListenAddress("127.0.0.1\nSocksListenAddress 0.0.0.0");
			org.junit.Assert.fail("accepted an address with a line break");
		} catch(IllegalArgumentException expected) {
		}
		try {
			c.setSocksPasswords(java.util.Collections.singletonMap("p", "x\ny"));
			org.junit.Assert.fail("accepted a profile password with a line break");
		} catch(IllegalArgumentException expected) {
		}
		// Values without line breaks are unchanged
		c.setSocksPassword("pass word");
		org.junit.Assert.assertEquals("pass word", c.getSocksPassword());
	}

	/* A TorConfig of another implementation is checked when it is written */
	@Test
	public void testWriteTorrcRefusesLineBreaks() throws Exception {
		final TorConfigImpl c = new TorConfigImpl() {
			@Override
			public String getSocksPassword() {
				return "x\nUseBridges 0";
			}
		};
		final java.io.StringWriter w = new java.io.StringWriter();
		try {
			TorConfigProperties.writeTorrc(c, w, true);
			org.junit.Assert.fail("wrote a value with a line break");
		} catch(IllegalArgumentException expected) {
		}
		org.junit.Assert.assertEquals("", w.toString());
	}
}
