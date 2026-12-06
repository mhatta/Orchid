package com.subgraph.orchid.crypto;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Random;

import org.junit.Test;

/*
 * 3.1.1: POLYVAL with 64-bit carry-less multiplications, against the
 * bitwise one of 3.1.0 and RFC 8452.
 */
public class PolyvalTest {

    private static byte[] hex(String s) {
        final byte[] b = new byte[s.length() / 2];
        for(int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

    /* RFC 8452, appendix A */
    @Test
    public void rfc8452() {
        final Polyval p = new Polyval(hex("25629347589242761d31f826ba4b757b"));
        p.update(hex("4f4f95668c83dfb6401762bb2d01a262"));
        p.update(hex("d1a24ddd2721d006bbe45f20d3c9f362"));
        assertArrayEquals(hex("f7a3b47b846119fae5b7866cf5e5b77e"), p.digest());
    }

    private static void sameAsTheReference(byte[] key, byte[] data) {
        final byte[] expected = new PolyvalReference(key).update(data).digest();
        assertArrayEquals(expected, new Polyval(key).update(data).digest());
    }

    @Test
    public void randomKeysAndInputs() {
        final Random r = new Random(311);
        final byte[] key = new byte[16];
        for(int n = 0; n < 2000; n++) {
            r.nextBytes(key);
            final byte[] data = new byte[r.nextInt(80)];
            r.nextBytes(data);
            sameAsTheReference(key, data);
        }
    }

    /* Where the integer products carry most: many bits set */
    @Test
    public void denseKeysAndInputs() {
        final byte[] ones = new byte[64];
        Arrays.fill(ones, (byte) 0xFF);
        sameAsTheReference(Arrays.copyOf(ones, 16), ones);
        final Random r = new Random(17);
        for(int n = 0; n < 500; n++) {
            final byte[] key = Arrays.copyOf(ones, 16);
            final byte[] data = ones.clone();
            key[r.nextInt(16)] ^= (byte) (1 << r.nextInt(8));
            data[r.nextInt(64)] ^= (byte) (1 << r.nextInt(8));
            sameAsTheReference(key, data);
        }
        final byte[] single = new byte[16];
        for(int i = 0; i < 128; i++) {
            final byte[] key = new byte[16];
            key[i / 8] = (byte) (1 << (i % 8));
            for(int j = 0; j < 128; j += 7) {
                Arrays.fill(single, (byte) 0);
                single[j / 8] = (byte) (1 << (j % 8));
                sameAsTheReference(key, single);
            }
        }
    }

    /* The length CGO hashes: 16 + 16 + 494 bytes, a partial last block */
    @Test
    public void cellSizedInputs() {
        final Random r = new Random(509);
        final byte[] key = new byte[16];
        final byte[] data = new byte[526];
        for(int n = 0; n < 50; n++) {
            r.nextBytes(key);
            r.nextBytes(data);
            sameAsTheReference(key, data);
        }
    }

    @Test
    public void resetForgetsTheInput() {
        final byte[] key = hex("25629347589242761d31f826ba4b757b");
        final Polyval p = new Polyval(key).update(hex("4f4f95668c83dfb6401762bb2d01a262"));
        p.reset().update(hex("d1a24ddd2721d006bbe45f20d3c9f362"));
        assertArrayEquals(new Polyval(key).update(hex("d1a24ddd2721d006bbe45f20d3c9f362")).digest(), p.digest());
    }

    /*
     * Not a benchmark (see the release notes for the numbers), but a guard:
     * the new multiplication must be clearly faster than the bitwise one.
     */
    @Test
    public void fasterThanTheBitwiseMultiplication() {
        final byte[] key = new byte[16];
        final byte[] data = new byte[526];
        new Random(1).nextBytes(key);
        new Random(2).nextBytes(data);
        final Polyval p = new Polyval(key);
        final PolyvalReference q = new PolyvalReference(key);
        long best = Long.MAX_VALUE, bestRef = Long.MAX_VALUE;
        for(int round = 0; round < 15; round++) {
            long t = System.nanoTime();
            for(int i = 0; i < 300; i++) {
                p.update(data);
            }
            best = Math.min(best, System.nanoTime() - t);
            t = System.nanoTime();
            for(int i = 0; i < 300; i++) {
                q.update(data);
            }
            bestRef = Math.min(bestRef, System.nanoTime() - t);
        }
        System.out.println("POLYVAL, 526 bytes: "+ (best / 300) +" ns (bitwise: "+ (bestRef / 300) +" ns)");
        assertTrue("new "+ best +" ns, bitwise "+ bestRef +" ns", best * 2 < bestRef);
    }
}
