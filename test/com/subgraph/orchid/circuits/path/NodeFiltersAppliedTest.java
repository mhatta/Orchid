package com.subgraph.orchid.circuits.path;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.Test;

import com.subgraph.orchid.Directory;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.IPv4Address;

/**
 * ExitNodes and the lists like it take effect when they are set after the
 * path chooser was made, as an application must (TorClient makes it in its
 * constructor, before getConfig() can be called), and ExcludeNodes applies
 * to every position.  Up to 3.5.0 neither was so.
 */
public class NodeFiltersAppliedTest {
	private static final int TRIES = 300;

	private final TorConfigImpl config = new TorConfigImpl();
	private final List<Router> relays = Arrays.asList(relay("DE", 1), relay("US", 2), relay("FR", 3), relay("NL", 4), relay("US", 5));
	private final CircuitPathChooser chooser = CircuitPathChooser.create(config, directory(relays));

	@Test
	public void testExitNodesSetAfterTheChooserWasMade() {
		assertEquals(countries("DE", "FR", "NL", "US"), exits());
		config.setExitNodes(Arrays.asList("{de}", "{nl}"));
		assertEquals(countries("DE", "NL"), exits());
		config.setExcludeExitNodes(Arrays.asList("{nl}"));
		assertEquals(countries("DE"), exits());
		config.setExitNodes(Collections.<String>emptyList());
		assertEquals(countries("DE", "FR", "US"), exits());
	}

	@Test
	public void testNoOtherExitWhenNoneFits() {
		config.setExitNodes(Arrays.asList("{jp}"));
		assertNull(chooser.chooseExitNodeForTargets(Collections.<com.subgraph.orchid.data.exitpolicy.ExitTarget>emptyList()));
	}

	@Test
	public void testExcludeNodesAppliesToExitsAndMiddles() {
		config.setExcludeNodes(Arrays.asList("{us}"));
		assertEquals(countries("DE", "FR", "NL"), exits());
		assertEquals(countries("DE", "FR", "NL"), middles());
	}

	@Test
	public void testExcludeNodesAppliesToInternalPaths() throws Exception {
		config.setExcludeNodes(Arrays.asList("{us}"));
		for(int i = 0; i < TRIES; i++) {
			for(Router r: chooser.chooseInternalPath()) {
				assertEquals(r.getCountryCode(), false, "US".equals(r.getCountryCode()));
			}
		}
	}

	@Test
	public void testAListChangedInPlaceIsReadAgain() {
		final List<String> list = new ArrayList<String>(Arrays.asList("{de}"));
		config.setExitNodes(list);
		assertEquals(countries("DE"), exits());
		list.set(0, "{fr}");
		assertEquals(countries("FR"), exits());
	}

	/* Only entries that cannot be read: no exit, rather than any (3.6.0) */
	@Test
	public void testAListThatCannotBeReadIsNotAnEmptyOne() {
		config.setExitNodes(Arrays.asList("{deu}"));
		assertNull(chooser.chooseExitNodeForTargets(Collections.<com.subgraph.orchid.data.exitpolicy.ExitTarget>emptyList()));
	}

	private Set<String> exits() {
		final Set<String> seen = new TreeSet<String>();
		for(int i = 0; i < TRIES; i++) {
			seen.add(chooser.chooseExitNodeForTargets(Collections.<com.subgraph.orchid.data.exitpolicy.ExitTarget>emptyList()).getCountryCode());
		}
		return seen;
	}

	private Set<String> middles() {
		final Set<String> seen = new TreeSet<String>();
		for(int i = 0; i < TRIES; i++) {
			seen.add(chooser.chooseMiddleNode(Collections.<Router>emptySet()).getCountryCode());
		}
		return seen;
	}

	private static Set<String> countries(String... codes) {
		return new TreeSet<String>(Arrays.asList(codes));
	}

	private static Directory directory(final List<Router> relays) {
		return proxy(Directory.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				return m.getName().equals("getAllRouters") ? relays : none(m);
			}
		});
	}

	/* A usable relay with every flag but the bad ones */
	private static Router relay(final String country, final int network) {
		final RouterDescriptor descriptor = proxy(RouterDescriptor.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				return none(m);
			}
		});
		return proxy(Router.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				final String n = m.getName();
				if(n.equals("equals")) {
					return proxy == args[0];
				} else if(n.equals("hashCode")) {
					return network;
				} else if(n.equals("toString") || n.equals("getNickname")) {
					return country + network;
				} else if(n.equals("getCountryCode")) {
					return country;
				} else if(n.equals("getAddress")) {
					return IPv4Address.createFromString("20."+ network +".0.1");
				} else if(n.equals("getEstimatedBandwidth")) {
					return 1000;
				} else if(n.equals("getCurrentDescriptor")) {
					return descriptor;
				} else if(n.equals("getFamilyMembers")) {
					return Collections.emptySet();
				} else if(m.getReturnType() == boolean.class) {
					return !Arrays.asList("isBadExit", "isHibernating", "isMiddleOnly", "isDirectoryAuthority").contains(n);
				}
				return none(m);
			}
		});
	}

	private static Object none(Method m) {
		final Class<?> t = m.getReturnType();
		if(t == boolean.class) {
			return false;
		} else if(t == int.class) {
			return 0;
		} else if(t == long.class) {
			return 0L;
		} else if(t == Set.class) {
			return Collections.emptySet();
		}
		return null;
	}

	private static <T> T proxy(Class<T> type, InvocationHandler handler) {
		return type.cast(Proxy.newProxyInstance(NodeFiltersAppliedTest.class.getClassLoader(), new Class<?>[] { type }, handler));
	}
}
