package com.subgraph.orchid.transport.obfs4;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.Test;

import com.subgraph.orchid.crypto.Elligator2;
import com.subgraph.orchid.crypto.XSalsa20Poly1305;

/*
 * obfs4 (3.3.0) against obfs4proxy 0.0.14: the vectors were made with its
 * own code (common/drbg, common/probdist, common/ntor, internal/x25519ell2,
 * over Go's math/rand) and, for secretbox, with libsodium (PyNaCl).
 */
public class Obfs4VectorsTest {

	static byte[] h(String s) {
		if(s.equals("-")) {
			return new byte[0];
		}
		final byte[] b = new byte[s.length() / 2];
		for(int i = 0; i < b.length; i++) {
			b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
		}
		return b;
	}

	static String hex(byte[] b) {
		final StringBuilder sb = new StringBuilder();
		for(byte v: b) {
			sb.append(Character.forDigit((v >> 4) & 0xF, 16)).append(Character.forDigit(v & 0xF, 16));
		}
		return sb.toString();
	}

	/* length, key, nonce, message, box: PyNaCl's crypto_secretbox */
	private static final String[] SECRETBOX = {
		"0 a819408ce5010ca2e09ef59ac3d89f5ff8595d02b524e61bf8afa894a95d594f 648f8e193a06c30767e71fb32a4ab2abee2dc640da96782b - b2e9eb3e3da9ad25f99cb7c2cf9ed809",
		"17 aa9289d9eb73a66807b3df01bdc5dd9cef06ee67798469aa03111fa679fd6fff a14f2c44eca3fc13f6801f82ed1b69b8fd328c082e14cdd4 9f493947dddcd31f0be3625a2669b01ea3 988fb5d01c1ee9d538f4166591d115f921f2a15fd0cb16117917788382eadc3d77",
		"65 db0f0c08a28c2f3be70618477cdc9050f885e36630ffd9ff771f22eb24964b80 31cf90def41cd82590326cc096af01b6cbc9d28b8a275f54 4374f3a4b82efef259a8f4263fdded96afeb71bb52162b8bd09bddc7e3f6cb642e7961756ed076aa10f5abcabc4ea6da040186639c6d472c888595f2cfee4eb82a 984a91d8bcacf9623fbdeb176ef1f2bb76a7110aac461f96e74ed2157e87624014c2644f2f28e7b611af8f99b3c9815f17642c61285bc3aad20192224f2f8e3f4166449175d6d7b7f6f14181e43994ea01"
	};

	@Test
	public void testSecretbox() {
		for(String line: SECRETBOX) {
			final String[] f = line.split(" ");
			final byte[] key = h(f[1]), nonce = h(f[2]), message = h(f[3]);
			final byte[] box = XSalsa20Poly1305.seal(key, nonce, message, 0, message.length);
			assertEquals(f[4], hex(box));
			assertArrayEquals(message, XSalsa20Poly1305.open(key, nonce, box, 0, box.length));
			box[box.length - 1] ^= 1;
			assertNull(XSalsa20Poly1305.open(key, nonce, box, 0, box.length));
		}
	}

	/* seed, then the first four blocks */
	private static final String[] DRBG = {
		"drbg bd4ac6ed81fa388ac5aac124ce2567f969d96df0b465ddd4 47316f37518ace4b 5d6d34171599bc5a cb784a3da486d242 067b5e0bbf10b9ef",
		"drbg d357188a574c72ec26aae785af2ad8a233ed3b03b1242519 05d475bbc2d09dc7 7a252c02391234b2 f91d78e0cc00e597 e5464d3d1d60857e",
		"drbg 25cec0297fa59a60e71681d0dd202d341946e963a8438d40 67377d1755074031 80b81bbef7d64acb efe6945579de92ab ca1de9239e4e492f"
	};

	@Test
	public void testHashDrbg() {
		for(String line: DRBG) {
			final String[] f = line.split(" ");
			final HashDrbg d = new HashDrbg(h(f[1]));
			for(int i = 0; i < 4; i++) {
				assertEquals(f[2 + i], hex(d.nextBlock()));
			}
		}
	}

	/* seed, Perm(20), Intn(1449), Float64() of math/rand over the DRBG */
	private static final String[] RAND = {
		"rand 688adbed1a46aae6e2214bd2a45fbdb417f21b975e387e30 [15 9 8 2 4 1 18 12 11 6 0 13 5 3 7 14 16 19 10 17] 1322 0.3803050342679148",
		"rand ca329fde2d47ef1db89ec2a494b509617ff61acfe2939fad [12 17 4 1 13 19 16 9 2 3 7 0 18 8 15 6 5 10 11 14] 1146 0.26992543552698206"
	};

	@Test
	public void testGoRand() {
		for(String line: RAND) {
			final String seed = line.split(" ")[1];
			final WeightedDist.GoRand r = new WeightedDist.GoRand(new HashDrbg(h(seed)));
			final int[] p = r.perm(20);
			final StringBuilder sb = new StringBuilder("rand "+ seed +" [");
			for(int i = 0; i < p.length; i++) {
				sb.append(i > 0 ? " " : "").append(p[i]);
			}
			sb.append("] ").append(r.intn(1449)).append(' ').append(r.float64());
			assertEquals(line, sb.toString());
		}
	}

	/* seed, max, then the values, probabilities and aliases of probdist.New(seed, 0, max, false) */
	private static final String[] DIST = {
		"dist f61b8a580ff27c21ec3146e7c4b2ef311ace11a305bb3e6d 1448 [1393 825 1220 491 1287 1207 1167 1059 605 522 219 999 1173 144 596 487 56 919 279 137 1052 744 955 1172 1003 468 44 89 178 695 1021 47 602 406 506 1040 1175 1325 887 205 534 1317 931 1153 1228 134 1229 686 1227 61 153 464] [0.12495131297898021 0.6127312647849199 0.6891607723227038 0.4110845436003573 0.7036922668612418 0.5956884149966597 0.8491762457694434 0.87717949644153 0.5331588506752838 0.2227303901633183 0.7542960518927773 0.296212306387027 0.7474425178707174 0.4396829774994684 0.6544581830001328 0.7959191025396597 0.8606302872203129 0.18815237452818875 0.42205665181917773 0.495127384546838 0.8564770229710459 0.28463222251100095 0.12886437901892725 0.18429618390410948 0.4293464888608468 0.7781509564176345 0.6537138435701886 0.2708524324759797 0.886282751630648 0.4044611475768958 0.5474360157342518 0.6156954551663493 0.5099599625164745 0.5069533225121582 0.5385956858366323 0.9888947617464692 0.9483814369150614 0.5950288525983205 0.11058418693955556 0.46047483300765807 0.9802701209571687 0.3586862019985415 0.7994887892722446 1 0.8819750522707572 0.9144275885473521 0.9909160835800899 0.7549649290315729 0.5333327761858828 0.3237489460763746 0.9896000564956426 0.8686547463950367] [1 50 51 2 6 7 44 46 10 11 50 6 44 7 12 12 35 13 10 12 14 14 16 18 19 16 28 21 43 25 26 28 34 35 44 43 50 36 41 43 44 34 45 0 43 35 43 46 36 48 43 43]",
		"dist f61b8a580ff27c21ec3146e7c4b2ef311ace11a305bb3e6d 100 [38 49 66 15 37 52 41 43 42 76 54 30 55 74 73 17 56 13 20 27 57 81 32 10 11 34 44 89 94 46 63 47 48 75 93 35 7 59 24 97 22 29 18 65 2 67 78 96] [0.23852134904248512 0.4486261766771378 0.07790011556380953 0.8604262399374351 0.5746017576095119 0.7853848659418481 0.029118038316104013 0.7768269388884456 0.784233808562314 0.8572162411648852 0.5608222372379379 0.9702336301660586 0.4526998150133479 0.4867105465171111 0.46741620903620307 0.5998375860316778 0.7313567772532757 0.8016592241852412 0.924675098665074 0.9013092120280638 0.9247336944629851 0.9289645085137326 0.9913345066265922 0.8582523188670823 0.7602530019279059 0.654854052881417 0.331814793083161 0.9203944514400351 0.4137856728982303 1 0.19425119061188287 0.8590480807853662 0.9282394513618875 0.14722529624359587 0.9285770203169743 0.8178249626171236 0.8489669172681837 0.3889645165554425 0.7750721735243673 0.7227703679220061 0.6856357544808783 0.3127751511503399 0.9170129363363184 0.6599179720928523 0.7098949700200209 0.7591728516550951 0.4508223067384669 0.3105539351415681] [1 14 0 1 5 9 8 9 14 18 17 18 10 11 18 14 17 20 20 18 29 29 20 20 21 21 27 32 23 0 24 29 20 26 27 29 29 31 32 32 36 38 36 36 42 43 43 46]"
	};

	@Test
	public void testWeightedDistTables() {
		for(String line: DIST) {
			final Matcher m = Pattern.compile("dist (\\S+) (\\d+) \\[([^\\]]*)\\] \\[([^\\]]*)\\] \\[([^\\]]*)\\]").matcher(line);
			assertTrue(m.matches());
			final int max = Integer.parseInt(m.group(2));
			final WeightedDist w = new WeightedDist(h(m.group(1)), 0, max, new SecureRandom());
			final String[] values = m.group(3).split(" ");
			final String[] probabilities = m.group(4).split(" ");
			assertEquals(values.length, w.values().length);
			for(int i = 0; i < values.length; i++) {
				assertEquals(Integer.parseInt(values[i]), w.values()[i]);
				assertEquals(Double.parseDouble(probabilities[i]), w.probabilities()[i], 0.0);
			}
			for(int i = 0; i < 1000; i++) {
				final int s = w.sample();
				assertTrue(s >= 0 && s <= max);
			}
		}
	}

	/* private key, tweak, public key, representative ("-" for none) of x25519ell2.ScalarBaseMult */
	private static final String[] ELLIGATOR = {
		"ell 41eb69eab5139eb1f6a64b6234b1e71463c7cbc9631cb6bc90448c290f2cfa02 e1 - -",
		"ell 998bbb3450d3fb93d8294642877ac0370c79814d69aa6d1d472796238311b5e0 4a - -",
		"ell ae0599a17339998c30de974baa939f9dfa692c674ea405bb2d9cb5a10c971d79 64 f3cfcb32230f0255dec31644463fec3d4078a67c661859bee5b23ae6bc85e90b 769659751b6f696372237d66ac323f849422690e6885c3b8a76b5ebf5c53b978 same=true dh=f47a2ffe338fa0db0f2a09ae35f407413eb2f42543b77e338839014ab6118e12/true",
		"ell cfd35afdc1b87f76e0a6c2e961a6fecc7fd5d470f63d0d7984527430f1b6224c 16 - -",
		"ell dcb50bdf4bd31b80ae5f45dfdb57238f949a78a699be181635bbe5b13056ddbd e0 - -",
		"ell 6f98a97e802d5e4f02b97dadc06f16ab8edf5e9b9416c9f0581dbe22e63e9f58 52 - -",
		"ell 9452bb464ce4475526273078e78bf2ed2d304f1adc23415acfc9aa3c42c7d192 87 13e6667f857e1cab13e931bff61570d41345979cb49a8da0668df15e64bfe93a ee3c63c46576405985c4b439a51ce74228947ce46e84ed5a9028b1e52298819b same=true dh=0c61dda2107ab6db3c1f19cffa59a1940ee0566617f3cb63e6927308d4c7056a/true",
		"ell 76589b42f1cd3c7a778a5fd2a76bbe1a8cc58449294860f37112d99c39d1f6cb de 67228e48f76f7f8630da5993d738e04aa6c4c26a013579528ba078b5b857456e 67042375130cdea0e76e83fe3c007d08d037d9f219c752d82991d13aeef3ddf1 same=true dh=a911e00a6c521bf584e38c4622a6463ea6dcfb50f9b5048e788ec334f5ab3b77/true",
		"ell fc45c1ae2a9705fc3eb270b7d9e02416f36c437936968886cc141c3c70d0b0a2 fc - -",
		"ell d38ccf052ae43868e01d91fc1035ceb6d0fb811219a366e6e08c2b922ae377ec 70 a66f3c236b0c769cf35d73418075968ca260b645db8232005f30dc68454b5773 7b74d9359a46b43edb8abcf2aa1395a8b8e81c78d95ca006b12f635fc441ad7c same=true dh=28c2046d84e1acfec326702d630306692a3624817543ebc28fe500e6fc2f4069/true",
		"ell 573061f74b73181fe7df2444974c086e5993c5d8a7266049dce4fb51afadf8b7 83 9cf5e371144dc5ffd5f3c2257385223713d95cdc25ae321bce4444cd4956101e 3806cb8732af497b7ae73b00488590d59fa1cc454dae98ba0581edd257c7888b same=true dh=b435eaf9367ec9b064624fdfcdeab9d54d73d7691642115aac09025ffe0bc84e/true",
		"ell 29d844cd40b7070406386b2cba584c2e48ed6c32ea59380197480916ee87eebc 85 - -"
	};

	@Test
	public void testElligator() {
		int with = 0;
		for(String line: ELLIGATOR) {
			final String[] f = line.split(" ");
			final byte[][] pr = Elligator2.scalarBaseMult(h(f[1]), Integer.parseInt(f[2], 16));
			if(f[3].equals("-")) {
				assertNull(pr);
				continue;
			}
			with++;
			assertNotNull(pr);
			assertEquals(f[3], hex(pr[0]));
			assertEquals(f[4], hex(pr[1]));
			assertEquals(f[3], hex(Elligator2.representativeToPublicKey(pr[1])));
		}
		assertTrue(with > 0);
	}

	/* representative, public key of x25519ell2.RepresentativeToPublicKey */
	private static final String[] REPRESENTATIVES = {
		"r2p db1bca100592f47f1a7b15ea97442580bd8afa314fbe0affc6e581c79349124e 09332f5a8eb2a8faabcefdba9b30cb1a95c60c951653f91b3906547ac8622c5a",
		"r2p 1691a08fa62d22e56d972675075622177e3765144f2fd0fd62a24272c8bb4bc0 3823944ea1837576bd64c7f3ee90bbb54f51eff6bff09c48d01819089abf262d",
		"r2p 67927a999ce04182306c875a149a606184f22eba8e0437ce73706ff9ac3182d1 4148c60634c525d7104641b0c2cc1eb80ce4610951d00c19c221ddb91574ee09"
	};

	@Test
	public void testRepresentativeToPublicKey() {
		for(String line: REPRESENTATIVES) {
			final String[] f = line.split(" ");
			assertEquals(f[2], hex(Elligator2.representativeToPublicKey(h(f[1]))));
		}
	}

	/* node ID, identity, client and server private keys, ok, KEY_SEED, AUTH of ntor.ClientHandshake; the KDF of the seed */
	private static final String NTOR = "ntor d210b7955b127ac18bf7d9bd620ac6fe87921b07 a0423c108cf691c8200df846c400ca31834ef27b8e9f5bde2bc5b9747cc5168e bea3acf33551a676c0fb93d0543d998ee789b0b0f7f9b3a58fd49009bd125170 c23858ffc0c8febab6dc9eb2d1256f573a7c6df10c1fc8985a7b04e1675f4c6d true 0223f6877c3b4e8a3d4b89bbc961039f231f70edaa526eb6612b06bdd254050c bf6a531d12eac8b8a3b4a659a6758fdb2c6f9c0951a177befe56790658aaa350";
	private static final String KDF = "kdf 6617dcc0de66f157d7448cc382c1342b0d65782aa3bc428ace8f48548cf5ac8d60786daca41d397a5ecff69cfb1d00fee193c14ed724c83819a954cc11a347abe0df91f2677c435e7acc8c1d16b44be027af317b174e939084c28ae9dd9b1f3a335189f18b4752ba6cd7da72297347f06f6f4c6cbd638f1cb125a847c0e170c5cf8d02845081f05682f062aa8ca9c067";

	private static byte[] publicOf(byte[] privateKey) {
		final byte[] base = new byte[32];
		base[0] = 9;
		final byte[] out = new byte[32];
		Elligator2.sharedSecret(privateKey, base, out);
		return out;
	}

	@Test
	public void testNtor() {
		final String[] f = NTOR.split(" ");
		final byte[] clientPrivate = h(f[3]);
		final Obfs4Handshake.KeyPair client = new Obfs4Handshake.KeyPair(clientPrivate, publicOf(clientPrivate), null);
		final byte[][] seedAndAuth = Obfs4Handshake.ntorClient(client, publicOf(h(f[4])), publicOf(h(f[2])), h(f[1]));
		assertNotNull(seedAndAuth);
		assertEquals(f[6], hex(seedAndAuth[0]));
		assertEquals(f[7], hex(seedAndAuth[1]));
		assertEquals(KDF.split(" ")[1], hex(Obfs4Handshake.kdf(seedAndAuth[0], 144)));
	}

	@Test
	public void testFramingRoundTrip() throws Exception {
		final byte[] keys = new byte[Obfs4Framing.KEY_LENGTH];
		Arrays.fill(keys, (byte) 7);
		final Obfs4Framing.Encoder encoder = new Obfs4Framing.Encoder(keys);
		final Obfs4Framing.Decoder decoder = new Obfs4Framing.Decoder(keys, new SecureRandom());
		for(int n: new int[] { 3, 100, Obfs4Framing.MAXIMUM_FRAME_PAYLOAD_LENGTH }) {
			final byte[] packet = new byte[n];
			Arrays.fill(packet, (byte) n);
			final byte[] frame = encoder.encode(packet, 0, n);
			assertNull(decoder.decode(frame, 0, 1));
			final Obfs4Framing.Decoder.Result r = decoder.decode(frame, 0, frame.length);
			assertEquals(frame.length, r.consumed);
			assertArrayEquals(packet, r.packet);
		}
		final byte[] frame = encoder.encode(new byte[10], 0, 10);
		frame[frame.length - 1] ^= 1;
		try {
			decoder.decode(frame, 0, frame.length);
			fail("a changed frame decoded");
		} catch(Obfs4Exception expected) {
		}
	}

	@Test
	public void testBridgeLineArguments() {
		final Map<String, String> args = new HashMap<String, String>();
		args.put("cert", "kktCiRpwJ6IRJ9NLSQv/E5dmhmvqt/teXWZHZEw7cwW+qrZlnQ+9zgW+PifHT8mQH8fwTw");
		args.put("iat-mode", "0");
		new Obfs4Transport().checkArguments(args);
		for(String[] bad: new String[][] { { "iat-mode", "3" }, { "iat-mode", "x" }, { "cert", "AAAAAAAA" }, { "cert", "!!!!" } }) {
			final Map<String, String> a = new HashMap<String, String>(args);
			a.put(bad[0], bad[1]);
			try {
				new Obfs4Transport().checkArguments(a);
				fail("accepted "+ bad[0]);
			} catch(IllegalArgumentException expected) {
				assertTrue(expected.getMessage(), !expected.getMessage().contains(bad[1]) || bad[1].length() < 2);
			}
		}
		args.remove("iat-mode");
		try {
			new Obfs4Transport().checkArguments(args);
			fail("accepted a line without iat-mode=");
		} catch(IllegalArgumentException expected) {
		}
	}
}
