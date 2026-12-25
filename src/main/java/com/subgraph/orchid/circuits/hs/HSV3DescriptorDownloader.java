package com.subgraph.orchid.circuits.hs;

import com.subgraph.orchid.OnionServiceConnectException;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.DirectoryCircuit;
import com.subgraph.orchid.InternalCircuit;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.TorParsingException;
import com.subgraph.orchid.circuits.CircuitManagerImpl;
import com.subgraph.orchid.directory.downloader.DirectoryRequestFailedException;
import com.subgraph.orchid.directory.downloader.HttpConnection;
import com.subgraph.orchid.encoders.Base64;
import com.subgraph.orchid.logging.Logger;

/**
 * Fetches a version 3 onion service descriptor from the responsible HSDirs
 * over an anonymous directory stream:
 * <pre>
 *   GET /tor/hs/3/&lt;base64 blinded public key&gt;
 * </pre>
 * (rend-spec-v3 section 2.2.4 and 2.2.5).
 */
public class HSV3DescriptorDownloader {
	private static final Logger logger = Logger.getInstance(HSV3DescriptorDownloader.class);
	private static final int DIRECTORY_STREAM_TIMEOUT = 15000;
	/* A silent HSDir must leave time for the others: streams wait for the descriptor (3.6.0) */
	private static final int DESCRIPTOR_STALL_MILLIS = 15000;
	private static final int DESCRIPTOR_TOTAL_MILLIS = 45000;
	/*
	 * The largest v3 descriptor accepted from an HSDir, in bytes: Tor's own
	 * limit (HS_DESC_MAX_LEN), which HSDirs also apply to uploads.
	 */
	static final int MAX_DESCRIPTOR_SIZE = 50000;

	private final HiddenService hiddenService;
	private final CircuitManagerImpl circuitManager;
	private final List<Router> directories;

	public HSV3DescriptorDownloader(HiddenService hiddenService, CircuitManagerImpl circuitManager, List<Router> directories) {
		this.hiddenService = hiddenService;
		this.circuitManager = circuitManager;
		this.directories = directories;
	}

	/*
	 * Why no descriptor came (3.5.0), the most telling answer of all the
	 * HSDirs: a descriptor for clients other than us, then one that is
	 * invalid, then "not found", then no answer at all.
	 */
	private OnionServiceConnectException.Stage failure = OnionServiceConnectException.Stage.DESCRIPTOR_UNREACHABLE;

	private void noteFailure(OnionServiceConnectException.Stage stage) {
		if(rank(stage) > rank(failure)) {
			failure = stage;
		}
	}

	private static int rank(OnionServiceConnectException.Stage stage) {
		switch(stage) {
		case CLIENT_AUTHORIZATION_FAILED:
		case CLIENT_AUTHORIZATION_REQUIRED:
			return 4;
		case DESCRIPTOR_INVALID:
			return 3;
		case DESCRIPTOR_NOT_FOUND:
			return 2;
		default:
			return 1;
		}
	}

	/** After downloadDescriptor() returned null: at which stage the download failed. */
	public OnionServiceConnectException.Stage getFailureStage() {
		return failure;
	}

	public HSV3Descriptor downloadDescriptor() {
		for(Router d: directories) {
			final HSV3Descriptor descriptor = downloadDescriptorFrom(d);
			if(descriptor != null && !hiddenService.isRevisionAcceptable(descriptor)) {
				/* An older descriptor than one already seen: try another HSDir. */
				logger.info("HSDir "+ d +" returned an old descriptor (revision "+ descriptor.getRevisionCounter()
						+") for "+ hiddenService.getOnionAddressForLogging() +"; trying another");
				noteFailure(OnionServiceConnectException.Stage.DESCRIPTOR_INVALID);
				continue;
			}
			if(descriptor != null) {
				return descriptor;
			}
		}
		return null;
	}

	static String descriptorPath(byte[] blindedPublicKey) {
		String b64 = new String(Base64.encode(blindedPublicKey));
		while(b64.endsWith("=")) {
			b64 = b64.substring(0, b64.length() - 1);
		}
		return "/tor/hs/3/"+ b64;
	}

	private HSV3Descriptor downloadDescriptorFrom(Router dir) {
		logger.debug("Downloading v3 descriptor for "+ hiddenService.getOnionAddressForLogging() + " from "+ dir);
		Stream stream = null;
		try {
			stream = openHSDirectoryStream(dir);
			/* The ".z" compression suffix is not supported for HS descriptors (rend-spec-v3 2.2.4) */
			final HttpConnection http = new HttpConnection(stream, false, MAX_DESCRIPTOR_SIZE);
			http.setTimeLimits(DESCRIPTOR_STALL_MILLIS, DESCRIPTOR_TOTAL_MILLIS);
			http.sendGetRequest(descriptorPath(hiddenService.getBlindedPublicKey()));
			http.readResponse();
			if(http.getStatusCode() == 200) {
				return parseDocument(dir, http.getMessageBody());
			} else {
				logger.debug("v3 descriptor download for "+ hiddenService.getOnionAddressForLogging() + " from "+ dir + " failed with status "+ http.getStatusCode());
				noteFailure(OnionServiceConnectException.Stage.DESCRIPTOR_NOT_FOUND);
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		} catch (TimeoutException e) {
			logger.debug("Timeout downloading v3 descriptor from "+ dir);
		} catch (IOException e) {
			logger.info("IOException downloading v3 descriptor from "+ dir + " : "+ e);
		} catch (OpenFailedException e) {
			logger.info("Failed to open stream to HSDir "+ dir + " : "+ e.getMessage());
		} catch (DirectoryRequestFailedException e) {
			logger.info("Directory request to HSDir "+ dir + " failed: "+ e.getMessage());
		} finally {
			if(stream != null) {
				stream.close();
				stream.getCircuit().markForClose();
			}
		}
		return null;
	}

	private Stream openHSDirectoryStream(Router directory) throws TimeoutException, InterruptedException, OpenFailedException {
		final InternalCircuit circuit = circuitManager.getCleanInternalCircuitFor(directory, HiddenServiceManager.INTERNAL_CIRCUIT_WAIT_MS);
		try {
			final DirectoryCircuit dc = circuit.cannibalizeToDirectory(directory);
			return dc.openDirectoryStream(DIRECTORY_STREAM_TIMEOUT, true);
		} catch (StreamConnectFailedException e) {
			circuit.markForClose();
			throw new OpenFailedException("Failed to open directory stream");
		} catch (TorException e) {
			circuit.markForClose();
			throw new OpenFailedException("Failed to extend circuit to HSDir: "+ e.getMessage());
		}
	}

	private HSV3Descriptor parseDocument(Router dir, ByteBuffer body) {
		final byte[] bytes = new byte[body.remaining()];
		body.get(bytes);
		final HSV3DescriptorParser parser = new HSV3DescriptorParser(
				hiddenService.getBlindedPublicKey(),
				hiddenService.getSubcredential(),
				hiddenService.getClientAuthPrivateKey(),
				System.currentTimeMillis() / 1000,
				hiddenService.getTimePeriod().getPeriodNumber());
		try {
			final HSV3Descriptor descriptor = parser.parse(bytes);
			logger.debug("Parsed "+ descriptor + " for "+ hiddenService.getOnionAddressForLogging());
			return descriptor;
		} catch (HSV3ClientAuthException e) {
			logger.info(e.getMessage() +" ("+ hiddenService.getOnionAddressForLogging() +")");
			noteFailure(e.isKeyConfigured() ? OnionServiceConnectException.Stage.CLIENT_AUTHORIZATION_FAILED
					: OnionServiceConnectException.Stage.CLIENT_AUTHORIZATION_REQUIRED);
			return null;
		} catch (TorParsingException e) {
			noteFailure(OnionServiceConnectException.Stage.DESCRIPTOR_INVALID);
			logger.info("Failed to parse v3 descriptor received from "+ dir + " for "+ hiddenService.getOnionAddressForLogging() + " : "+ e.getMessage());
			return null;
		}
	}
}
