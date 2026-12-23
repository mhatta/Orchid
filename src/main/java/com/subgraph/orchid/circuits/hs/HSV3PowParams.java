package com.subgraph.orchid.circuits.hs;

import java.util.Calendar;
import java.util.TimeZone;

import com.subgraph.orchid.TorParsingException;

/*
 * The "pow-params v1" line of a descriptor's encrypted layer (hspow-spec):
 * the seed of the service's puzzle, the effort it suggests, and when the
 * seed expires.  3.5.0.
 */
final class HSV3PowParams {
	private final byte[] seed;
	private final long suggestedEffort;	// unsigned 32 bits
	private final long expirationSeconds;

	HSV3PowParams(byte[] seed, long suggestedEffort, long expirationSeconds) {
		this.seed = seed;
		this.suggestedEffort = suggestedEffort;
		this.expirationSeconds = expirationSeconds;
	}

	byte[] getSeed() {
		return seed.clone();
	}

	long getSuggestedEffort() {
		return suggestedEffort;
	}

	long getExpirationSeconds() {
		return expirationSeconds;
	}

	boolean isExpired(long nowSeconds) {
		return nowSeconds >= expirationSeconds;
	}

	/* "v1" SP seed-b64 SP suggested-effort SP expiration-time, as Tor's decode_pow_params() */
	static HSV3PowParams parseV1(java.util.List<String> args) {
		if(args.size() < 4) {
			throw new TorParsingException("Insufficient arguments for v1 PoW entry");
		}
		final byte[] seed;
		try {
			String b64 = args.get(1);
			while(b64.length() % 4 != 0) {
				b64 += "=";
			}
			seed = com.subgraph.orchid.encoders.Base64.decode(b64);
		} catch (RuntimeException e) {
			throw new TorParsingException("Unparseable seed in PoW params");
		}
		if(seed.length != 32) {
			throw new TorParsingException("Unparseable seed in PoW params");
		}
		final long effort;
		try {
			effort = Long.parseLong(args.get(2));
		} catch (NumberFormatException e) {
			throw new TorParsingException("Unparseable suggested effort in PoW params");
		}
		if(effort < 0 || effort > 0xFFFFFFFFL || !args.get(2).matches("[0-9]+")) {
			throw new TorParsingException("Unparseable suggested effort in PoW params");
		}
		return new HSV3PowParams(seed, effort, parseIsoTime(args.get(3)));
	}

	/* "YYYY-MM-DDTHH:MM:SS", UTC (Tor's parse_iso_time_nospace()) */
	static long parseIsoTime(String s) {
		if(!s.matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}")) {
			throw new TorParsingException("Unparseable expiration time in PoW params");
		}
		final int year = Integer.parseInt(s.substring(0, 4)), month = Integer.parseInt(s.substring(5, 7)),
				day = Integer.parseInt(s.substring(8, 10)), hour = Integer.parseInt(s.substring(11, 13)),
				minute = Integer.parseInt(s.substring(14, 16)), second = Integer.parseInt(s.substring(17, 19));
		if(month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 || year < 1970) {
			throw new TorParsingException("Unparseable expiration time in PoW params");
		}
		final Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
		c.clear();
		c.setLenient(false);
		c.set(year, month - 1, day, hour, minute, Math.min(second, 59));
		try {
			return c.getTimeInMillis() / 1000;
		} catch (IllegalArgumentException e) {
			throw new TorParsingException("Unparseable expiration time in PoW params");
		}
	}
}
