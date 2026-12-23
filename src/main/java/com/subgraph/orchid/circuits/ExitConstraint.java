package com.subgraph.orchid.circuits;

import java.util.Locale;
import java.util.Set;

import com.subgraph.orchid.Router;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.data.HexDigest;

/*
 * Which relays may be the exit of a stream (StreamOptions, 3.5.0): by
 * country of the relay's address, by fingerprint, or both.  Two requests
 * with equal constraints may share a circuit built for either.
 */
final class ExitConstraint {
	private final Set<String> countries;
	private final String fingerprint;

	private ExitConstraint(Set<String> countries, String fingerprint) {
		this.countries = countries;
		this.fingerprint = fingerprint;
	}

	/* null when the options leave the exit free */
	static ExitConstraint of(StreamOptions options) {
		if(options == null || !options.hasExitConstraint()) {
			return null;
		}
		return new ExitConstraint(options.getExitCountries(), options.getExitFingerprint());
	}

	boolean accepts(Router router) {
		if(router == null || router.isBadExit()) {
			return false;
		}
		if(fingerprint != null) {
			final HexDigest id = router.getIdentityHash();
			if(id == null || !id.toString().toUpperCase(Locale.ROOT).equals(fingerprint)) {
				return false;
			}
		}
		if(!countries.isEmpty()) {
			final String cc = router.getCountryCode();
			if(cc == null || !countries.contains(cc.toUpperCase(Locale.ROOT))) {
				return false;
			}
		}
		return true;
	}

	boolean isPinned() {
		return fingerprint != null;
	}

	/* For the message when no relay matches; no fingerprint, which would name the relay in a log */
	String describe() {
		if(fingerprint != null && !countries.isEmpty()) {
			return "the requested exit relay in "+ countries;
		} else if(fingerprint != null) {
			return "the requested exit relay";
		}
		return "an exit relay in "+ countries;
	}

	@Override
	public boolean equals(Object o) {
		if(!(o instanceof ExitConstraint)) {
			return false;
		}
		final ExitConstraint other = (ExitConstraint) o;
		return countries.equals(other.countries)
				&& (fingerprint == null ? other.fingerprint == null : fingerprint.equals(other.fingerprint));
	}

	@Override
	public int hashCode() {
		return countries.hashCode() * 31 + (fingerprint == null ? 0 : fingerprint.hashCode());
	}
}
