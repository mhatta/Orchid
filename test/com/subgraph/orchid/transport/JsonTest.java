package com.subgraph.orchid.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;

import org.junit.Test;

public class JsonTest {
	@Test
	public void testValues() throws IOException {
		assertNull(Json.parse(" null "));
		assertEquals(Boolean.TRUE, Json.parse("true"));
		assertEquals(Double.valueOf(-12.5e2), Json.parse("-12.5E+2"));
		assertEquals(Double.valueOf(0), Json.parse("0"));
		assertEquals("a\"\\/\b\f\n\r\t\u00e9\ud83d\ude00", Json.parse("\"a\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00E9\\ud83d\\ude00\""));
		assertEquals(Collections.emptyList(), Json.parse("[ ]"));
		assertEquals(Collections.emptyMap(), Json.parse("{ }"));
		assertEquals(Arrays.<Object>asList(1.0, "b", null, Arrays.asList(false)), Json.parse("[1, \"b\",null ,[false]]"));
		assertEquals(Collections.singletonMap("a", Collections.singletonMap("b", 2.0)), Json.parse("{\"a\":{\"b\" : 2}}\r\n"));
	}

	@Test
	public void testRefused() {
		final String deep = new String(new char[100000]).replace('\0', '[');
		for(String s: new String[] { "", " ", "nul", "tru", "[", "]", "[1", "[1,]", "[1 2]", "{", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{a:1}", "{1:2}",
				"\"", "\"a", "\"\\", "\"\\x\"", "\"\\u12\"", "\"\\u12G4\"", "\"\\u\uff11\uff12\uff13\uff14\"", "\"\n\"", "01", "-", "1.", ".5", "1e", "1e+", "+1", "--1", "1 1",
				"NaN", "'a'", "[1]]", deep }) {
			try {
				Json.parse(s);
				fail(s);
			} catch(IOException e) {
				// refused
			}
		}
	}
}
