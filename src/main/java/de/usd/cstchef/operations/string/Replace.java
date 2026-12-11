package de.usd.cstchef.operations.string;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

import javax.swing.Box;
import javax.swing.JCheckBox;

import burp.api.montoya.core.ByteArray;
import de.usd.cstchef.operations.Operation;
import de.usd.cstchef.operations.OperationCategory;
import de.usd.cstchef.operations.Operation.OperationInfos;
import de.usd.cstchef.view.ui.VariableTextArea;
import de.usd.cstchef.view.ui.VariableTextField;

@OperationInfos(
    name = "Replace",
    category = OperationCategory.STRING,
    description = """
            <html>
              <body>
                <h2>Replace</h2>
                <p>Replaces a literal search string or a Java regular expression with the specified input.</p>
                <h3>Options</h3>
                <ul>
                  <li><b>Find:</b> The search string or regular expression. Matching is case-sensitive by default.</li>
                  <li><b>Regex:</b> When enabled, Expr is interpreted as a Java regular expression.
                    Otherwise, the search and replacement are treated literally.</li>
                  <li><b>Global match:</b> When enabled, all non-overlapping matches are replaced.
                    Otherwise, only the first match is replaced. Inserted values are not searched again.</li>
                  <li><b>Replace:</b> The replacement value. An empty value removes matches.
                    In Regex mode, capture groups can be referenced using <code>$1</code>, <code>$2</code>, etc.
                    Dollar signs and backslashes must be escaped with a backslash to use them literally.</li>
                </ul>
                <p>Regex and Global match are disabled by default. If no match is found, the input remains unchanged.</p>
                <p><b>Binary content:</b> Literal mode preserves unmatched bytes.
                  Regex mode converts the input to a string and may affect binary content due to encoding.</p>
                <h3>Examples</h3>
                <p>The expressions below are entered directly in the UI, without Java string escaping.</p>
                <ol>
                  <li><b>Replace the first literal match</b><br>
                    Input: <code>foo foo foo</code><br>
                    Find: <code>foo</code>; Replacement: <code>bar</code>; Regex: off; Global match: off<br>
                    Output: <code>bar foo foo</code></li>
                  <li><b>Replace all literal matches</b><br>
                    Input: <code>foo foo foo</code><br>
                    Find: <code>foo</code>; Replacement: <code>bar</code>; Regex: off; Global match: on<br>
                    Output: <code>bar bar bar</code></li>
                  <li><b>Search for a literal special character</b><br>
                    Input: <code>a.b.c</code><br>
                    Find: <code>.</code>; Replacement: <code>-</code>; Regex: off; Global match: on<br>
                    Output: <code>a-b-c</code></li>
                  <li><b>Replace the first regex match</b><br>
                    Input: <code>a12 b34</code><br>
                    Find: <code>\\d+</code>; Replacement: <code>#</code>; Regex: on; Global match: off<br>
                    Output: <code>a# b34</code></li>
                  <li><b>Replace all regex matches using a capture group</b><br>
                    Input: <code>a12 b34</code><br>
                    Find: <code>(\\d+)</code>; Replacement: <code>[$1]</code>; Regex: on; Global match: on<br>
                    Output: <code>a[12] b[34]</code></li>
                </ol>
              </body>
            </html>
            """
)
public class Replace extends Operation {

    private JCheckBox regex;
    private JCheckBox globalMatch;
    private VariableTextField findString;
    private VariableTextArea replacementString;

    @Override
    protected ByteArray perform(ByteArray input) throws Exception {

        if( regex.isSelected() ) {
            String inputStr = input.toString();
            String expression = findString.getText();
            String replacement = replacementString.getText();
            return factory.createByteArray(globalMatch.isSelected()
                    ? inputStr.replaceAll(expression, replacement)
                    : inputStr.replaceFirst(expression, replacement));
        }

        byte[] bytes = input.getBytes();
        byte[] search = findString.getBytes().getBytes();
        byte[] replacement = replacementString.getBytes().getBytes();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int offset = 0;
        boolean matched = false;

        for (int start = 0; start <= bytes.length - search.length; start++) {
            if (!Arrays.equals(bytes, start, start + search.length, search, 0, search.length)) {
                continue;
            }

            output.write(bytes, offset, start - offset);
            output.write(replacement);
            offset = start + search.length;
            matched = true;
            if (!globalMatch.isSelected()) {
                break;
            }

            // An empty search matches each byte boundary; still advance to avoid an endless loop.
            if (search.length > 0) {
                start += search.length - 1;
            }
        }

        if (!matched) {
            return input;
        }
        output.write(bytes, offset, bytes.length - offset);
        return factory.createByteArray(output.toByteArray());
    }

    @Override
    public void createUI() {
        Box options = Box.createHorizontalBox();

        this.regex = new JCheckBox("Regex");
        this.regex.setSelected(false);
        this.addUIElement(null, this.regex, true, "checkbox1", options);

        this.globalMatch = new JCheckBox("Global match");
        this.globalMatch.setSelected(false);
        this.addUIElement(null, this.globalMatch, true, "checkbox2", options);
        options.add(Box.createHorizontalGlue());

        this.findString = new VariableTextField();
        this.addUIElement("Find", this.findString);

        this.replacementString = new VariableTextArea();
        this.addUIElement("Replace", this.replacementString);
    }

}
