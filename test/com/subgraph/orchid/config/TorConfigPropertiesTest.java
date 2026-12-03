package com.subgraph.orchid.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.StringReader;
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
}
