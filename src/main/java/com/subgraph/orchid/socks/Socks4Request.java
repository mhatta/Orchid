package com.subgraph.orchid.socks;

import java.net.Socket;

import com.subgraph.orchid.TorConfig;

public class Socks4Request extends SocksRequest {
	final static int SOCKS_COMMAND_CONNECT = 1;
	final static int SOCKS_COMMAND_RESOLV = 0xF0;
	private final static int SOCKS_STATUS_SUCCESS = 0x5a;
	private final static int SOCKS_STATUS_FAILURE = 0x5b;
	private int command;

	Socks4Request(TorConfig config, Socket socket) {
		super(config, socket);
	}

	public boolean isConnectRequest() {
		return command == SOCKS_COMMAND_CONNECT;
	}

	boolean isResolveRequest() {
		return command == SOCKS_COMMAND_RESOLV;
	}

	/* SOCKS 4a: the address in DSTIP, so IPv4 only */
	boolean sendResolved(byte[] address) throws SocksRequestException {
		if(address.length != 4) {
			return false;
		}
		final byte[] response = new byte[8];
		response[1] = (byte) SOCKS_STATUS_SUCCESS;
		System.arraycopy(address, 0, response, 4, 4);
		socketWrite(response);
		return true;
	}

	public int getCommandCode() {
		return command;
	}

	public void sendConnectionRefused() throws SocksRequestException {
		sendError(false);
	}

	public void sendError(boolean isUnsupportedCommand) throws SocksRequestException  {
		sendResponse(SOCKS_STATUS_FAILURE);
	}

	public void sendSuccess() throws SocksRequestException {
		sendResponse(SOCKS_STATUS_SUCCESS);
	}

	public void readRequest() throws SocksRequestException {
		command = readByte();
		setPortData(readPortData());
		byte[] ipv4Data = readIPv4AddressData();
		final String userId = readNullTerminatedString();
		if(ProxyAuthentication.isRequired(getConfig())) {
			// SOCKS 4 has no password, so it cannot authenticate.
			throw new SocksRequestException("SOCKS 4 refused: the SOCKS port requires a password (use SOCKS 5)");
		}
		if(!userId.isEmpty()) {
			setIsolationKey("socks4", userId.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
		}
		if(isVersion4aHostname(ipv4Data))
			setHostname(readNullTerminatedString());
		else
			setIPv4AddressData(ipv4Data);
	}

	private boolean isVersion4aHostname(byte[] data) {
		/*
		 * For version 4A, if the client cannot resolve the destination host's
		 * domain name to find its IP address, it should set the first three bytes
         * of DSTIP to NULL and the last byte to a non-zero value. (This corresponds
         * to IP address 0.0.0.x, with x nonzero.
		 */
		if(data.length != 4)
			return false;
		for(int i = 0; i < 3; i++)
			if(data[i] != 0)
				return false;
		return data[3] != 0;
	}

	private void sendResponse(int code) throws SocksRequestException {
		final byte[] responseBuffer = new byte[8];
		responseBuffer[0] = 0;
		responseBuffer[1] = (byte) code;
		socketWrite(responseBuffer);
	}
}
