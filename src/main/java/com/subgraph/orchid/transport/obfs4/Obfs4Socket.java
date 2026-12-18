package com.subgraph.orchid.transport.obfs4;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * A connection to an obfs4 bridge, after the handshake: what is written is
 * sent in obfs4 frames, with the padding and (for iat-mode 1 and 2) the
 * timing of obfs4proxy's client, and what is read comes out of the
 * bridge's frames.  Orchid runs the TLS of the Tor link over it.
 */
final class Obfs4Socket extends Socket {
	static final int IAT_NONE = 0;
	static final int IAT_ENABLED = 1;
	static final int IAT_PARANOID = 2;
	/* In units of 100 microseconds */
	static final int MAX_IAT_DELAY = 100;

	private final Socket tcp;
	private final InputStream tcpIn;
	private final OutputStream tcpOut;
	private final Obfs4Framing.Encoder encoder;
	private final Obfs4Framing.Decoder decoder;
	private final WeightedDist lengthDist;
	private final WeightedDist iatDist;
	private final int iatMode;
	private final Input input = new Input();
	private final Output output = new Output();

	/* Bytes received and not yet decoded (after the handshake: the server's seed frame, perhaps more) */
	private byte[] received = new byte[0];

	private Obfs4Socket(Socket tcp, Obfs4Framing.Encoder encoder, Obfs4Framing.Decoder decoder,
			WeightedDist lengthDist, WeightedDist iatDist, int iatMode, byte[] leftover) throws IOException {
		this.tcp = tcp;
		this.tcpIn = tcp.getInputStream();
		this.tcpOut = tcp.getOutputStream();
		this.encoder = encoder;
		this.decoder = decoder;
		this.lengthDist = lengthDist;
		this.iatDist = iatDist;
		this.iatMode = iatMode;
		this.received = leftover;
	}

	/*
	 * Two ends whose keys are already agreed, without a handshake: for the
	 * tests, which join two of these with crossed keys.
	 */
	static Obfs4Socket withKeys(Socket tcp, byte[] encoderKey, byte[] decoderKey, SecureRandom random)
			throws IOException {
		final byte[] seed = new byte[HashDrbg.SEED_LENGTH];
		random.nextBytes(seed);
		return new Obfs4Socket(tcp, new Obfs4Framing.Encoder(encoderKey), new Obfs4Framing.Decoder(decoderKey, random),
				new WeightedDist(seed, 0, Obfs4Framing.MAXIMUM_SEGMENT_LENGTH, random), null, IAT_NONE, new byte[0]);
	}

	/**
	 * Run the client's handshake over <code>tcp</code>, which is connected
	 * and has the handshake's timeout as its read timeout.
	 */
	static Obfs4Socket handshake(Socket tcp, byte[] nodeId, byte[] identityKey, int iatMode,
			SecureRandom random) throws IOException {
		// The client's own distributions until the bridge sends its seed, as obfs4proxy
		final byte[] seed = new byte[HashDrbg.SEED_LENGTH];
		random.nextBytes(seed);
		final WeightedDist lengthDist = new WeightedDist(seed, 0, Obfs4Framing.MAXIMUM_SEGMENT_LENGTH, random);
		final WeightedDist iatDist = (iatMode == IAT_NONE) ? null
				: new WeightedDist(sha256(seed), 0, MAX_IAT_DELAY, random);

		final Obfs4Handshake hs = new Obfs4Handshake(nodeId, identityKey, Obfs4Handshake.KeyPair.generate(random), random);
		final OutputStream out = tcp.getOutputStream();
		out.write(hs.clientHandshake(random, System.currentTimeMillis()));
		out.flush();

		final InputStream in = tcp.getInputStream();
		final byte[] buf = new byte[Obfs4Handshake.MAX_HANDSHAKE_LENGTH + Obfs4Framing.MAXIMUM_SEGMENT_LENGTH * 4];
		int length = 0;
		while(true) {
			final int n = in.read(buf, length, buf.length - length);
			if(n < 0) {
				throw new Obfs4Exception("obfs4: the bridge closed the connection during the handshake");
			}
			length += n;
			final int used = hs.parseServerHandshake(buf, length);
			if(used != Obfs4Handshake.NEED_MORE) {
				final byte[] okm = Obfs4Handshake.kdf(hs.getKeySeed(), 2 * Obfs4Framing.KEY_LENGTH);
				final Obfs4Framing.Encoder encoder = new Obfs4Framing.Encoder(Arrays.copyOfRange(okm, 0, Obfs4Framing.KEY_LENGTH));
				final Obfs4Framing.Decoder decoder = new Obfs4Framing.Decoder(
						Arrays.copyOfRange(okm, Obfs4Framing.KEY_LENGTH, 2 * Obfs4Framing.KEY_LENGTH), random);
				return new Obfs4Socket(tcp, encoder, decoder, lengthDist, iatDist, iatMode,
						Arrays.copyOfRange(buf, used, length));
			}
			if(length == buf.length) {
				throw new Obfs4Exception("obfs4: no handshake from the bridge (wrong cert= or not obfs4)");
			}
		}
	}

	/* Reading: frames in, payload out */
	private final class Input extends InputStream {
		private byte[] decoded = new byte[0];
		private int decodedPos;
		private boolean eof;
		/*
		 * decoded.length - decodedPos, for available(), which must not wait
		 * for the lock while another thread is blocked reading (audit D1).
		 */
		private volatile int ready;

		@Override
		public int read() throws IOException {
			final byte[] one = new byte[1];
			final int n = read(one, 0, 1);
			return (n < 0) ? -1 : (one[0] & 0xFF);
		}

		@Override
		public int read(byte[] b, int off, int len) throws IOException {
			if(len == 0) {
				return 0;
			}
			synchronized (this) {
				while(decodedPos == decoded.length) {
					if(eof) {
						return -1;
					}
					fill();
				}
				final int n = Math.min(len, decoded.length - decodedPos);
				System.arraycopy(decoded, decodedPos, b, off, n);
				decodedPos += n;
				ready = decoded.length - decodedPos;
				return n;
			}
		}

		@Override
		public int available() {
			return ready;
		}

		/* Decode what has been received; read more from the bridge when that gives nothing */
		private void fill() throws IOException {
			final ByteArrayOutputStream payload = new ByteArrayOutputStream();
			while(payload.size() == 0) {
				int pos = 0;
				while(pos < received.length) {
					final Obfs4Framing.Decoder.Result r = decoder.decode(received, pos, received.length - pos);
					if(r == null) {
						break;
					}
					pos += r.consumed;
					if(r.packet != null) {
						handlePacket(r.packet, payload);
					}
				}
				received = Arrays.copyOfRange(received, pos, received.length);
				if(payload.size() > 0) {
					break;
				}
				final byte[] chunk = new byte[Obfs4Framing.MAXIMUM_SEGMENT_LENGTH * 16];
				final int n = tcpIn.read(chunk);
				if(n < 0) {
					eof = true;
					if(received.length > 0) {
						throw new EOFException("obfs4: the connection ended within a frame");
					}
					break;
				}
				received = concat(received, chunk, n);
			}
			decoded = payload.toByteArray();
			decodedPos = 0;
			ready = decoded.length;
		}

		@Override
		public void close() throws IOException {
			Obfs4Socket.this.close();
		}
	}

	private void handlePacket(byte[] packet, ByteArrayOutputStream payload) throws Obfs4Exception {
		if(packet.length < Obfs4Framing.PACKET_OVERHEAD) {
			throw new Obfs4Exception("obfs4: a packet from the bridge is too short");
		}
		final int type = packet[0] & 0xFF;
		final int payloadLength = ((packet[1] & 0xFF) << 8) | (packet[2] & 0xFF);
		if(payloadLength > packet.length - Obfs4Framing.PACKET_OVERHEAD) {
			throw new Obfs4Exception("obfs4: a packet from the bridge has a wrong length");
		}
		switch(type) {
		case Obfs4Framing.PACKET_TYPE_PAYLOAD:
			payload.write(packet, Obfs4Framing.PACKET_OVERHEAD, payloadLength);
			break;
		case Obfs4Framing.PACKET_TYPE_PRNG_SEED:
			// The bridge's distributions, so that its clients all pad alike
			if(payloadLength == Obfs4Framing.SEED_PACKET_PAYLOAD_LENGTH) {
				final byte[] seed = Arrays.copyOfRange(packet, Obfs4Framing.PACKET_OVERHEAD,
						Obfs4Framing.PACKET_OVERHEAD + payloadLength);
				lengthDist.reset(seed);
				if(iatDist != null) {
					iatDist.reset(sha256(seed));
				}
			}
			break;
		default:
			// Types of the future are skipped, as obfs4proxy does
			break;
		}
	}

	/* Writing: payload in, frames out */
	private final class Output extends OutputStream {
		@Override
		public void write(int b) throws IOException {
			write(new byte[] { (byte) b }, 0, 1);
		}

		@Override
		public void write(byte[] b, int off, int len) throws IOException {
			if(len == 0) {
				return;
			}
			synchronized (this) {
				final ByteArrayOutputStream burst = new ByteArrayOutputStream();
				for(int done = 0; done < len; ) {
					final int n = Math.min(Obfs4Framing.MAX_PACKET_PAYLOAD_LENGTH, len - done);
					makePacket(burst, Obfs4Framing.PACKET_TYPE_PAYLOAD, b, off + done, n, 0);
					done += n;
				}
				if(iatMode != IAT_PARANOID) {
					padBurst(burst, lengthDist.sample());
				}
				if(iatMode == IAT_NONE) {
					tcpOut.write(burst.toByteArray());
					return;
				}
				writeWithDelays(burst);
			}
		}

		@Override
		public void flush() throws IOException {
			tcpOut.flush();
		}

		@Override
		public void close() throws IOException {
			Obfs4Socket.this.close();
		}
	}

	/*
	 * iat-mode 1: in segments of the largest size, iat-mode 2: in segments
	 * of lengths from the distribution, padded to fit; a delay from the
	 * delay distribution after each (in units of 100 microseconds).
	 */
	private void writeWithDelays(ByteArrayOutputStream burstBytes) throws IOException {
		byte[] burst = burstBytes.toByteArray();
		int pos = 0;
		while(pos < burst.length) {
			int segment;
			if(iatMode == IAT_ENABLED) {
				segment = Math.min(Obfs4Framing.MAXIMUM_SEGMENT_LENGTH, burst.length - pos);
			} else {
				final int target = lengthDist.sample();
				if(burst.length - pos < target) {
					final ByteArrayOutputStream rest = new ByteArrayOutputStream();
					rest.write(burst, pos, burst.length - pos);
					padBurst(rest, target);
					burst = rest.toByteArray();
					pos = 0;
					if(burst.length != target) {
						continue;
					}
				}
				segment = Math.min(target, Obfs4Framing.MAXIMUM_SEGMENT_LENGTH);
				if(segment == 0) {
					continue;
				}
			}
			tcpOut.write(burst, pos, segment);
			pos += segment;
			sleepMicros(iatDist.sample() * 100L);
		}
	}

	private static void sleepMicros(long micros) throws InterruptedIOException {
		try {
			Thread.sleep(micros / 1000, (int) ((micros % 1000) * 1000));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new InterruptedIOException("obfs4: interrupted");
		}
	}

	/* padBurst() of obfs4proxy: pad the burst so that its last segment is toPadTo bytes long */
	private void padBurst(ByteArrayOutputStream burst, int toPadTo) throws IOException {
		final int tailLength = burst.size() % Obfs4Framing.MAXIMUM_SEGMENT_LENGTH;
		final int padLength = (toPadTo >= tailLength) ? toPadTo - tailLength
				: (Obfs4Framing.MAXIMUM_SEGMENT_LENGTH - tailLength) + toPadTo;
		if(padLength > Obfs4Framing.HEADER_LENGTH) {
			makePacket(burst, Obfs4Framing.PACKET_TYPE_PAYLOAD, null, 0, 0, padLength - Obfs4Framing.HEADER_LENGTH);
		} else if(padLength > 0) {
			makePacket(burst, Obfs4Framing.PACKET_TYPE_PAYLOAD, null, 0, 0, Obfs4Framing.MAX_PACKET_PAYLOAD_LENGTH);
			makePacket(burst, Obfs4Framing.PACKET_TYPE_PAYLOAD, null, 0, 0, padLength);
		}
	}

	private void makePacket(ByteArrayOutputStream out, int type, byte[] data, int off, int length, int padLength)
			throws IOException {
		final byte[] packet = new byte[Obfs4Framing.PACKET_OVERHEAD + length + padLength];
		packet[0] = (byte) type;
		packet[1] = (byte) (length >>> 8);
		packet[2] = (byte) length;
		if(length > 0) {
			System.arraycopy(data, off, packet, Obfs4Framing.PACKET_OVERHEAD, length);
		}
		final byte[] frame;
		synchronized (encoder) {
			frame = encoder.encode(packet, 0, packet.length);
		}
		out.write(frame);
	}

	private static byte[] concat(byte[] a, byte[] b, int bLength) {
		final byte[] out = Arrays.copyOf(a, a.length + bLength);
		System.arraycopy(b, 0, out, a.length, bLength);
		return out;
	}

	static byte[] sha256(byte[] in) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(in);
		} catch (java.security.GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	/* The socket itself: the streams above, the rest as the TCP connection */

	@Override
	public InputStream getInputStream() throws IOException {
		if(isClosed()) {
			throw new SocketException("Socket is closed");
		}
		return input;
	}

	@Override
	public OutputStream getOutputStream() throws IOException {
		if(isClosed()) {
			throw new SocketException("Socket is closed");
		}
		return output;
	}

	@Override
	public synchronized void close() throws IOException {
		tcp.close();
	}

	@Override
	public boolean isConnected() {
		return tcp.isConnected();
	}

	@Override
	public boolean isClosed() {
		return tcp.isClosed();
	}

	@Override
	public boolean isBound() {
		return tcp.isBound();
	}

	@Override
	public boolean isInputShutdown() {
		return tcp.isInputShutdown();
	}

	@Override
	public boolean isOutputShutdown() {
		return tcp.isOutputShutdown();
	}

	@Override
	public void shutdownInput() throws IOException {
		tcp.shutdownInput();
	}

	@Override
	public void shutdownOutput() throws IOException {
		tcp.shutdownOutput();
	}

	@Override
	public synchronized void setSoTimeout(int timeout) throws SocketException {
		tcp.setSoTimeout(timeout);
	}

	@Override
	public synchronized int getSoTimeout() throws SocketException {
		return tcp.getSoTimeout();
	}

	@Override
	public void setTcpNoDelay(boolean on) throws SocketException {
		tcp.setTcpNoDelay(on);
	}

	@Override
	public boolean getTcpNoDelay() throws SocketException {
		return tcp.getTcpNoDelay();
	}

	@Override
	public void setKeepAlive(boolean on) throws SocketException {
		tcp.setKeepAlive(on);
	}

	@Override
	public boolean getKeepAlive() throws SocketException {
		return tcp.getKeepAlive();
	}

	@Override
	public void setSoLinger(boolean on, int linger) throws SocketException {
		tcp.setSoLinger(on, linger);
	}

	@Override
	public int getSoLinger() throws SocketException {
		return tcp.getSoLinger();
	}

	@Override
	public InetAddress getInetAddress() {
		return tcp.getInetAddress();
	}

	@Override
	public int getPort() {
		return tcp.getPort();
	}

	@Override
	public InetAddress getLocalAddress() {
		return tcp.getLocalAddress();
	}

	@Override
	public int getLocalPort() {
		return tcp.getLocalPort();
	}

	@Override
	public SocketAddress getRemoteSocketAddress() {
		return tcp.getRemoteSocketAddress();
	}

	@Override
	public SocketAddress getLocalSocketAddress() {
		return tcp.getLocalSocketAddress();
	}

	@Override
	public void connect(SocketAddress endpoint, int timeout) throws IOException {
		throw new SocketException("An obfs4 socket is connected when it is made");
	}

	@Override
	public void bind(SocketAddress bindpoint) throws IOException {
		throw new SocketException("An obfs4 socket is connected when it is made");
	}

	@Override
	public String toString() {
		return "Obfs4Socket";
	}
}
