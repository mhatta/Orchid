package com.subgraph.orchid.transport;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads JSON (RFC 8259) into Map, List, String, Double, Boolean and null:
 * just enough for the answers of Moat.  Whatever is not JSON, or nested
 * deeper than those are, is an IOException.
 */
final class Json {
	private final static int MAX_DEPTH = 32;

	private final String text;
	private int pos;

	private Json(String text) {
		this.text = text;
	}

	static Object parse(String text) throws IOException {
		final Json p = new Json(text);
		final Object value = p.value(0);
		p.skipSpace();
		if(p.pos != text.length()) {
			throw p.malformed();
		}
		return value;
	}

	private IOException malformed() {
		return new IOException("malformed JSON at character "+ pos);
	}

	private void skipSpace() {
		while(pos < text.length() && " \t\r\n".indexOf(text.charAt(pos)) >= 0) {
			pos++;
		}
	}

	private char next() throws IOException {
		if(pos >= text.length()) {
			throw malformed();
		}
		return text.charAt(pos++);
	}

	/* Skip space, and take c if it comes next */
	private boolean take(char c) {
		skipSpace();
		if(pos < text.length() && text.charAt(pos) == c) {
			pos++;
			return true;
		}
		return false;
	}

	private void expect(char c) throws IOException {
		if(!take(c)) {
			throw malformed();
		}
	}

	private Object value(int depth) throws IOException {
		if(depth > MAX_DEPTH) {
			throw new IOException("JSON nested too deep");
		}
		skipSpace();
		if(pos >= text.length()) {
			throw malformed();
		}
		switch(text.charAt(pos)) {
		case '{':
			pos++;
			return object(depth);
		case '[':
			pos++;
			return array(depth);
		case '"':
			pos++;
			return string();
		case 't':
			return word("true", Boolean.TRUE);
		case 'f':
			return word("false", Boolean.FALSE);
		case 'n':
			return word("null", null);
		default:
			return number();
		}
	}

	private Object word(String word, Object value) throws IOException {
		if(!text.startsWith(word, pos)) {
			throw malformed();
		}
		pos += word.length();
		return value;
	}

	private Map<String, Object> object(int depth) throws IOException {
		final Map<String, Object> map = new LinkedHashMap<String, Object>();
		if(take('}')) {
			return map;
		}
		do {
			expect('"');
			final String name = string();
			expect(':');
			map.put(name, value(depth + 1));
		} while(take(','));
		expect('}');
		return map;
	}

	private List<Object> array(int depth) throws IOException {
		final List<Object> list = new ArrayList<Object>();
		if(take(']')) {
			return list;
		}
		do {
			list.add(value(depth + 1));
		} while(take(','));
		expect(']');
		return list;
	}

	/* After the opening quote */
	private String string() throws IOException {
		final StringBuilder sb = new StringBuilder();
		while(true) {
			final char c = next();
			if(c == '"') {
				return sb.toString();
			}
			if(c < 0x20) {
				throw malformed();
			}
			if(c != '\\') {
				sb.append(c);
				continue;
			}
			final char e = next();
			switch(e) {
			case '"':
			case '\\':
			case '/':
				sb.append(e);
				break;
			case 'b':
				sb.append('\b');
				break;
			case 'f':
				sb.append('\f');
				break;
			case 'n':
				sb.append('\n');
				break;
			case 'r':
				sb.append('\r');
				break;
			case 't':
				sb.append('\t');
				break;
			case 'u':
				int code = 0;
				for(int i = 0; i < 4; i++) {
					final char h = next();
					final int digit = (h < 0x80) ? Character.digit(h, 16) : -1;
					if(digit < 0) {
						throw malformed();
					}
					code = code * 16 + digit;
				}
				sb.append((char) code);
				break;
			default:
				throw malformed();
			}
		}
	}

	private Double number() throws IOException {
		final int start = pos;
		while(pos < text.length() && "+-.0123456789eE".indexOf(text.charAt(pos)) >= 0) {
			pos++;
		}
		final String s = text.substring(start, pos);
		// The grammar by hand, since a regular expression could overflow the stack on a long one
		int i = 0;
		if(i < s.length() && s.charAt(i) == '-') {
			i++;
		}
		final int integer = i;
		i = digits(s, i);
		if(i == integer || (i - integer > 1 && s.charAt(integer) == '0')) {
			throw malformed();
		}
		if(i < s.length() && s.charAt(i) == '.') {
			final int fraction = ++i;
			i = digits(s, i);
			if(i == fraction) {
				throw malformed();
			}
		}
		if(i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
			i++;
			if(i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
				i++;
			}
			final int exponent = i;
			i = digits(s, i);
			if(i == exponent) {
				throw malformed();
			}
		}
		if(i != s.length()) {
			throw malformed();
		}
		return Double.valueOf(s);
	}

	private static int digits(String s, int i) {
		while(i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
			i++;
		}
		return i;
	}
}
