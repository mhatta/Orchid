package com.subgraph.orchid.http;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Collections;

import org.junit.Test;

/* 3.2.0: only GET is sent again, and only after a server error (Z4). */
@SuppressWarnings("deprecation")
public class TorRequestRetryTest {

    @Test
    public void getIsRetriedAfterAServerErrorOnly() {
        final TorRequest get = TorRequest.getInstance("http://example.com/");
        assertTrue(get.isRetryable(500));
        assertTrue(get.isRetryable(503));
        assertFalse(get.isRetryable(404));
        assertFalse(get.isRetryable(403));
        assertFalse(get.isRetryable(200));
    }

    @Test
    public void postIsNeverRetried() {
        final TorRequest post = TorRequest.getInstance("http://example.com/", Collections.<NameValuePair>emptyList());
        assertFalse(post.isRetryable(500));
        assertFalse(post.isRetryable(503));
        assertFalse(post.isRetryable(404));
    }
}
