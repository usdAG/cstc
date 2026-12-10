package de.usd.cstchef.operations.signature;

import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;

import javax.swing.JComboBox;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.util.encoders.Hex;

import burp.api.montoya.core.ByteArray;
import de.usd.cstchef.operations.Operation.OperationInfos;
import de.usd.cstchef.operations.OperationCategory;
import de.usd.cstchef.view.ui.VariableTextArea;

@OperationInfos(name = "ECDSA Signature", category = OperationCategory.SIGNATURE, description = "Create an ECDSA signature: raw R||S as JWS ES256/ES384/ES512 uses, or DER")
public class EcdsaSignature extends KeystoreOperation {

    private static final String PKCS8_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PKCS8_FOOTER = "-----END PRIVATE KEY-----";
    private static final String SEC1_HEADER = "-----BEGIN EC PRIVATE KEY-----";
    private static final String SEC1_FOOTER = "-----END EC PRIVATE KEY-----";

    static final String FORMAT_RAW = "Raw R||S (JWS)";
    static final String FORMAT_DER = "DER";

    private static String[] digests = new String[] { "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA" };
    private static String[] formats = new String[] { FORMAT_RAW, FORMAT_DER };
    private static String[] inModes = new String[] { "Raw", "Hex", "Base64" };
    private static String[] outModes = new String[] { "Raw", "Hex", "Base64", "Base64URL" };

    private VariableTextArea privateKeyTextArea;

    private JComboBox<String> typeComboBox;
    private JComboBox<String> digestComboBox;
    private JComboBox<String> formatComboBox;

    protected JComboBox<String> algos;
    protected JComboBox<String> inputMode;
    protected JComboBox<String> outputMode;

    private String lastSelection = "PEM";

    public EcdsaSignature() {
        super();
        this.createUIForPEM();
    }

    protected ByteArray perform(ByteArray input) throws Exception {
        Signature signature;

        if (typeComboBox.getSelectedItem().equals("PEM")) {
            PrivateKey privateKey = parsePrivateKey(this.privateKeyTextArea.getBytes().toString());

            String algorithm = (String) digestComboBox.getSelectedItem();
            if (FORMAT_RAW.equals(formatComboBox.getSelectedItem()))
                algorithm += "inP1363Format";

            signature = Signature.getInstance(algorithm);
            signature.initSign(privateKey);
        }
        else if (typeComboBox.getSelectedItem().equals("KeyStore")) {
            if (!this.keyAvailable.isSelected())
                throw new IllegalArgumentException("No private key available.");

            signature = Signature.getInstance((String) algos.getSelectedItem());
            signature.initSign(this.selectedEntry.getPrivateKey());
        }
        else {
            return factory.createByteArray("");
        }

        signature.update(decodeInput(input.getBytes(), (String) inputMode.getSelectedItem()));
        return factory.createByteArray(encodeOutput(signature.sign(), (String) outputMode.getSelectedItem()));
    }

    /** Reads a PKCS#8 ("BEGIN PRIVATE KEY") or SEC1 ("BEGIN EC PRIVATE KEY") PEM, unencrypted. */
    static PrivateKey parsePrivateKey(String pem) throws Exception {
        if (pem == null || pem.trim().isEmpty())
            throw new IllegalArgumentException("No private key available.");

        boolean sec1 = pem.contains(SEC1_HEADER);
        if (!sec1 && !pem.contains(PKCS8_HEADER))
            throw new IllegalArgumentException("Expected an unencrypted PEM: BEGIN PRIVATE KEY or BEGIN EC PRIVATE KEY.");

        String body = pem.replace(PKCS8_HEADER, "").replace(PKCS8_FOOTER, "")
                .replace(SEC1_HEADER, "").replace(SEC1_FOOTER, "").replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(body);

        if (sec1) {
            org.bouncycastle.asn1.sec.ECPrivateKey ecKey = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(der);
            if (ecKey.getParametersObject() == null)
                throw new IllegalArgumentException("The EC PRIVATE KEY does not name its curve.");
            AlgorithmIdentifier algId = new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, ecKey.getParametersObject());
            der = new PrivateKeyInfo(algId, ecKey).getEncoded();
        }

        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    static byte[] decodeInput(byte[] input, String mode) {
        if ("Hex".equals(mode))
            return Hex.decode(input);
        if ("Base64".equals(mode))
            return Base64.getDecoder().decode(input);
        return input;
    }

    static byte[] encodeOutput(byte[] signature, String mode) {
        if ("Hex".equals(mode))
            return Hex.encode(signature);
        if ("Base64".equals(mode))
            return Base64.getEncoder().encode(signature);
        if ("Base64URL".equals(mode))
            return Base64.getUrlEncoder().withoutPadding().encode(signature);
        return signature;
    }

    @Override
    public void createUI() {
        this.typeComboBox = new JComboBox<String>();
        this.typeComboBox.addItem("PEM");
        this.typeComboBox.addItem("KeyStore");

        ActionListener comboBoxActionListener = new ActionListener() {

            @Override
            public void actionPerformed(ActionEvent e) {
                /* The method should only run if the ActionEvent was triggered by the user in the UI (e.getModifiers() == 16).
                 * Not, for example, when loading a recipe (e.getModifiers() == 0)
                 */
                if (e.getModifiers() == 16) {
                    switch ((String) typeComboBox.getSelectedItem()) {
                        case "PEM":
                            if (!lastSelection.equals("PEM")) {
                                clearUI();
                                createUIForPEM();
                            }
                            break;
                        case "KeyStore":
                            if (!lastSelection.equals("KeyStore")) {
                                clearUI();
                                createMyUI();
                            }
                            break;
                    }
                    lastSelection = (String) typeComboBox.getSelectedItem();
                    validate();
                    repaint();
                    updateStepPanel();
                }
            }

        };

        typeComboBox.addActionListener(comboBoxActionListener);
        this.addUIElement("Input Type", typeComboBox);
    }

    public void createMyUI() {
        super.createMyUI();
        SignatureUtils utils = SignatureUtils.getInstance();

        this.algos = new JComboBox<>(utils.getAlgos("ECDSA"));
        this.addUIElement("Algorithm", this.algos);

        this.inputMode = new JComboBox<>(inModes);
        this.addUIElement("Input", this.inputMode);

        this.outputMode = new JComboBox<>(outModes);
        this.addUIElement("Output", this.outputMode);
    }

    private void clearUI() {
        Iterator<String> iterator = this.getUIElements().keySet().iterator();

        while (iterator.hasNext()) {
            String key = iterator.next();
            if (!key.equals("Input Type")) {
                iterator.remove();
                this.clearContentBox(2);
            }
        }
        this.validate();
        this.repaint();
    }

    private void createUIForPEM() {
        this.digestComboBox = new JComboBox<>(digests);
        this.addUIElement("Digest", this.digestComboBox);

        this.formatComboBox = new JComboBox<>(formats);
        this.addUIElement("Format", this.formatComboBox);

        this.inputMode = new JComboBox<>(inModes);
        this.addUIElement("Input", this.inputMode);

        this.outputMode = new JComboBox<>(outModes);
        this.addUIElement("Output", this.outputMode);

        this.privateKeyTextArea = new VariableTextArea();
        this.addUIElement("Private Key", this.privateKeyTextArea);
    }

    public void updateStepPanel() {
        super.updateStepPanel();
    }

    @Override
    public void load(Map<String, Object> parameters) {
        if ("KeyStore".equals(parameters.get("Input Type"))) {
            this.clearUI();
            this.createMyUI();
            this.lastSelection = "KeyStore";
        }
        else {
            this.clearUI();
            this.createUIForPEM();
            this.lastSelection = "PEM";
        }
        super.load(parameters);
    }
}
