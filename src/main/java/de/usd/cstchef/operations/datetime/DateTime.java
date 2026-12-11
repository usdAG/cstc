package de.usd.cstchef.operations.datetime;

import java.text.SimpleDateFormat;
import java.util.Date;

import burp.api.montoya.core.ByteArray;
import de.usd.cstchef.operations.Operation;
import de.usd.cstchef.operations.OperationCategory;
import de.usd.cstchef.operations.Operation.OperationInfos;
import de.usd.cstchef.view.ui.VariableTextField;

@OperationInfos(name = "Date Time", category = OperationCategory.DATES, description = DateTime.description)
public class DateTime extends Operation {

    private VariableTextField patternTxt;
    public final static String description = """
            <html>
              <body>
                <p>
                  Returns the current date time formatted with the provided date time pattern.
                  Numeric fields are zero-padded to their maximum usual width.
                  Two-letter years, textual fields and quoted literals are preserved.
                </p>

                <h2>Date time pattern</h2>
                <table cellspacing="0" cellpadding="3">
                  <tr><td><code>G</code></td><td>Era designator</td></tr>
                  <tr><td><code>y</code></td><td>Year</td></tr>
                  <tr><td><code>Y</code></td><td>Week year</td></tr>
                  <tr><td><code>M</code></td><td>Month in year (context sensitive)</td></tr>
                  <tr><td><code>L</code></td><td>Month in year (standalone form)</td></tr>
                  <tr><td><code>w</code></td><td>Week in year</td></tr>
                  <tr><td><code>W</code></td><td>Week in month</td></tr>
                  <tr><td><code>D</code></td><td>Day in year</td></tr>
                  <tr><td><code>d</code></td><td>Day in month</td></tr>
                  <tr><td><code>F</code></td><td>Day of week in month</td></tr>
                  <tr><td><code>E</code></td><td>Day name in week</td></tr>
                  <tr><td><code>u</code></td><td>Day number of week (1 = Monday...)</td></tr>
                  <tr><td><code>a</code></td><td>Am/pm marker</td></tr>
                  <tr><td><code>H</code></td><td>Hour in day (0-23)</td></tr>
                  <tr><td><code>k</code></td><td>Hour in day (1-24)</td></tr>
                  <tr><td><code>K</code></td><td>Hour in am/pm (0-11)</td></tr>
                  <tr><td><code>h</code></td><td>Hour in am/pm (1-12)</td></tr>
                  <tr><td><code>m</code></td><td>Minute in hour</td></tr>
                  <tr><td><code>s</code></td><td>Second in minute</td></tr>
                  <tr><td><code>S</code></td><td>Millisecond</td></tr>
                  <tr><td><code>z</code></td><td>Time zone</td></tr>
                  <tr><td><code>Z</code></td><td>Time zone</td></tr>
                  <tr><td><code>X</code></td><td>Time zone</td></tr>
                </table>

                <h2>Example</h2>
                <p><code>Y-M-d, h:m a</code> &rarr; <code>1980-05-17, 03:35 PM</code></p>
              </body>
            </html>
            """;

    @Override
    protected ByteArray perform(ByteArray input) throws Exception {
        String pattern = this.patternTxt.getText().trim();
        SimpleDateFormat format = new SimpleDateFormat(padPattern(pattern));
        return factory.createByteArray(format.format(new Date()));
    }

    static String padPattern(String pattern) {
        StringBuilder padded = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < pattern.length();) {
            char symbol = pattern.charAt(i);
            if (symbol == '\'') {
                padded.append(symbol);
                i++;
                if (i < pattern.length() && pattern.charAt(i) == '\'') {
                    padded.append(pattern.charAt(i++));
                } else {
                    quoted = !quoted;
                }
            } else if (quoted) {
                padded.append(symbol);
                i++;
            } else {
                int end = i + 1;
                while (end < pattern.length() && pattern.charAt(end) == symbol) {
                    end++;
                }
                int count = end - i;
                int width = switch (symbol) {
                    case 'y', 'Y' -> count == 2 ? 2 : 4;
                    case 'M', 'L', 'w', 'd', 'H', 'k', 'K', 'h', 'm', 's' -> 2;
                    case 'D', 'S' -> 3;
                    default -> count;
                };
                padded.append(String.valueOf(symbol).repeat(Math.max(count, width)));
                i = end;
            }
        }
        return padded.toString();
    }

    public void createUI() {
        this.patternTxt = new VariableTextField();
        this.addUIElement("Pattern", this.patternTxt);
    }

}
