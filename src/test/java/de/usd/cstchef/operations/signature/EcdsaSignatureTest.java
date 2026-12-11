package de.usd.cstchef.operations.signature;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.util.encoders.Hex;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.CstcObjectFactory;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.objects.CstcByteArray;
import de.usd.cstchef.operations.Operation.OperationInfos;
import de.usd.cstchef.operations.OperationCategory;
import de.usd.cstchef.utils.UnitTestObjectFactory;

@OperationInfos(name = "EcdsaSignatureTest", category = OperationCategory.SIGNATURE, description = "Test class")
public class EcdsaSignatureTest extends EcdsaSignature {

    private static final byte[] MESSAGE = "header.line1\nline2".getBytes(StandardCharsets.UTF_8);

    private MontoyaObjectFactory previousFactory;

    @Before
    public void setup() {
        CstcObjectFactory factory = new UnitTestObjectFactory();
        this.factory = factory;
        super.factory = factory;

        // The key text area resolves $variables through Burp's ByteArray factory, which only Burp provides.
        previousFactory = ObjectFactoryLocator.FACTORY;
        ObjectFactoryLocator.FACTORY = (MontoyaObjectFactory) Proxy.newProxyInstance(
                MontoyaObjectFactory.class.getClassLoader(), new Class<?>[] { MontoyaObjectFactory.class },
                (proxy, method, args) -> {
                    if (method.getName().equals("byteArray") && args[0] instanceof String)
                        return CstcByteArray.byteArray((String) args[0]);
                    if (method.getName().equals("byteArray") && args[0] instanceof byte[])
                        return CstcByteArray.byteArray((byte[]) args[0]);
                    throw new UnsupportedOperationException(method.getName());
                });
    }

    @After
    public void cleanup() {
        ObjectFactoryLocator.FACTORY = previousFactory;
    }

    private static KeyPair keyPair(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der)
                + "\n-----END " + label + "-----\n";
    }

    private static String pkcs8(KeyPair kp) {
        return pem("PRIVATE KEY", kp.getPrivate().getEncoded());
    }

    /** SEC1 as OpenSSL writes it: the curve OID inside the key, where PKCS#8 keeps it outside. */
    private static String sec1(KeyPair kp, int orderBits) throws Exception {
        PrivateKeyInfo info = PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded());
        BigInteger d = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(info.parsePrivateKey()).getKey();
        byte[] der = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBits, d, info.getPrivateKeyAlgorithm().getParameters())
                .getEncoded();
        return pem("EC PRIVATE KEY", der);
    }

    private byte[] sign(String pem, String digest, String format, String in, String out, byte[] input) throws Exception {
        Map<String, Object> parameters = new HashMap<>();
        parameters.put("Input Type", "PEM");
        parameters.put("Digest", digest);
        parameters.put("Format", format);
        parameters.put("Input", in);
        parameters.put("Output", out);
        parameters.put("Private Key", pem);
        this.load(parameters);
        return perform(factory.createByteArray(input)).getBytes();
    }

    private static boolean verify(PublicKey key, String algorithm, byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(key);
        verifier.update(MESSAGE);
        return verifier.verify(signature);
    }

    @Test
    public void es256RawBase64Url() throws Exception {
        KeyPair kp = keyPair("secp256r1");
        String out = new String(sign(pkcs8(kp), "SHA256withECDSA", FORMAT_RAW, "Raw", "Base64URL", MESSAGE), StandardCharsets.US_ASCII);

        assertFalse("no padding", out.contains("="));
        assertFalse("url-safe alphabet", out.contains("+") || out.contains("/"));
        byte[] raw = Base64.getUrlDecoder().decode(out);
        assertEquals("P-256 R||S is 64 bytes", 64, raw.length);
        assertTrue(verify(kp.getPublic(), "SHA256withECDSAinP1363Format", raw));
    }

    @Test
    public void sec1KeyAndHexInput() throws Exception {
        KeyPair kp = keyPair("secp256r1");
        byte[] raw = sign(sec1(kp, 256), "SHA256withECDSA", FORMAT_RAW, "Hex", "Raw", Hex.encode(MESSAGE));

        assertEquals(64, raw.length);
        assertTrue(verify(kp.getPublic(), "SHA256withECDSAinP1363Format", raw));
    }

    @Test
    public void derFormat() throws Exception {
        KeyPair kp = keyPair("secp256r1");
        byte[] der = Base64.getDecoder().decode(sign(pkcs8(kp), "SHA256withECDSA", FORMAT_DER, "Raw", "Base64", MESSAGE));

        assertEquals("DER SEQUENCE", 0x30, der[0]);
        assertTrue(verify(kp.getPublic(), "SHA256withECDSA", der));
    }

    @Test
    public void es384Raw() throws Exception {
        KeyPair kp = keyPair("secp384r1");
        byte[] raw = Hex.decode(sign(pkcs8(kp), "SHA384withECDSA", FORMAT_RAW, "Raw", "Hex", MESSAGE));

        assertEquals("P-384 R||S is 96 bytes", 96, raw.length);
        assertTrue(verify(kp.getPublic(), "SHA384withECDSAinP1363Format", raw));
    }

    @Test(expected = IllegalArgumentException.class)
    public void missingKey() throws Exception {
        sign("", "SHA256withECDSA", FORMAT_RAW, "Raw", "Raw", MESSAGE);
    }

    @Test(expected = IllegalArgumentException.class)
    public void notAPem() throws Exception {
        sign("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----", "SHA256withECDSA", FORMAT_RAW, "Raw", "Raw", MESSAGE);
    }
}
