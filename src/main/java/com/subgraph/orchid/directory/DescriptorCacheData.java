package com.subgraph.orchid.directory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.subgraph.orchid.Descriptor;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.misc.GuardedBy;



public class DescriptorCacheData <T extends Descriptor> {

	/** 7 days */
	private final static long EXPIRY_PERIOD = 7 * 24 * 60 * 60 * 1000;
	
	@GuardedBy("this")
	private final Map<HexDigest, T> descriptorMap;
	
	@GuardedBy("this")
	private final List<T> allDescriptors;
	
	public DescriptorCacheData() {
		this.descriptorMap = new HashMap<HexDigest, T>();
		this.allDescriptors = new ArrayList<T>();
	}
	
	synchronized T findByDigest(HexDigest digest) {
		return descriptorMap.get(digest);
	}
	
	synchronized List<T> getAllDescriptors() {
		return new ArrayList<T>(allDescriptors);
	}

	synchronized boolean addDescriptor(T d) {
		if(descriptorMap.containsKey(d.getDescriptorDigest())) {
			return false;
		}
		descriptorMap.put(d.getDescriptorDigest(), d);
		allDescriptors.add(d);
		return true;
	}
	
	synchronized void clear() {
		descriptorMap.clear();
		allDescriptors.clear();
	}
	
	/**
	 * Drop the descriptors that no consensus has listed for a week, and
	 * return their length in bytes.  With unlistedToo, also those that no
	 * consensus has listed since they were loaded from the disk.
	 */
	synchronized int cleanExpired(boolean unlistedToo) {
		final long now = System.currentTimeMillis();
		int dropped = 0;
		// A copy: clear() empties the list itself
		final List<T> all = new ArrayList<T>(allDescriptors);
		clear();
		for(T d: all) {
			if(isExpired(d, now, unlistedToo)) {
				dropped += d.getBodyLength();
			} else {
				addDescriptor(d);
			}
		}
		return dropped;
	}

	private boolean isExpired(T d, long now, boolean unlistedToo) {
		if(d.getLastListed() == 0) {
			return unlistedToo;
		}
		return d.getLastListed() < (now - EXPIRY_PERIOD);
	}
}
