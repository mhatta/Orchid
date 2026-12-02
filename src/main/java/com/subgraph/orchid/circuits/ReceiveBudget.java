package com.subgraph.orchid.circuits;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

import com.subgraph.orchid.TorConfig;

/**
 * The data that streams of one TorClient hold unread, for the streams on
 * circuits with congestion control.
 *
 * Without congestion control, the stream and circuit windows bound what a
 * relay may send before the application reads it.  With congestion
 * control the client only asks the exit to stop (XOFF), and an exit that
 * does not stop could fill the heap.  Tor closes the circuits with the
 * largest queues when it is short of memory (MaxMemInQueues); Orchid
 * keeps a budget for the unread data in all and, when it is exceeded,
 * closes the circuit of the stream holding the most.
 */
final class ReceiveBudget {
    private final TorConfig config;
    private final Map<StreamImpl, Long> unread = new HashMap<StreamImpl, Long>();
    private long total;

    ReceiveBudget(TorConfig config) {
        this.config = config;
    }

    /** Record what a stream now holds unread; 0 forgets the stream. */
    synchronized void update(StreamImpl stream, long bytes) {
        final Long old = (bytes <= 0) ? unread.remove(stream) : unread.put(stream, bytes);
        total += Math.max(bytes, 0) - ((old == null) ? 0 : old);
    }

    /**
     * The stream holding the most data unread if the budget is exceeded,
     * else null.  The stream is forgotten, so that it is not chosen again
     * while its circuit is being closed.  Streams already closed are
     * forgotten first: they hold nothing, and their circuits may carry
     * other streams.
     */
    synchronized StreamImpl takeLargestIfOver() {
        if(total <= limit()) {
            return null;
        }
        final Iterator<Map.Entry<StreamImpl, Long>> it = unread.entrySet().iterator();
        while(it.hasNext()) {
            final Map.Entry<StreamImpl, Long> e = it.next();
            if(e.getKey().isClosedStream()) {
                total -= e.getValue();
                it.remove();
            }
        }
        if(total <= limit()) {
            return null;
        }
        StreamImpl largest = null;
        long most = -1;
        for(Map.Entry<StreamImpl, Long> e: unread.entrySet()) {
            if(e.getValue() > most) {
                most = e.getValue();
                largest = e.getKey();
            }
        }
        if(largest != null) {
            unread.remove(largest);
            total -= most;
        }
        return largest;
    }

    synchronized long getTotal() {
        return total;
    }

    private long limit() {
        return (config == null) ? TorConfig.DEFAULT_MAX_UNREAD_BYTES : config.getMaxUnreadBytes();
    }
}
