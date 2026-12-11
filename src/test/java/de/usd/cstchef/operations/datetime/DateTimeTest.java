package de.usd.cstchef.operations.datetime;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.Date;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

import org.junit.Test;

import de.usd.cstchef.utils.UnitTestObjectFactory;

public class DateTimeTest {

    private String format(String pattern) {
        SimpleDateFormat format = new SimpleDateFormat(DateTime.padPattern(pattern), Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(Date.from(Instant.parse("2001-01-02T03:04:05.006Z")));
    }

    @Test
    public void padsNumericFields() {
        assertEquals("2001-01-02 03:04:05.006", format("y-M-d H:m:s.S"));
        assertEquals("2001-01-02, 03:04 AM", format("Y-M-d, h:m a"));
        assertEquals("01 01 002 03 03 03 03 1 1 2", format("L w D H k K h W F u"));
    }

    @Test
    public void preservesExplicitWidthsAndTextFields() {
        assertEquals("01 01 Jan January Jan January Tue Tuesday AM UTC +0000 Z",
                format("yy YY MMM MMMM LLL LLLL E EEEE a z Z X"));
        assertEquals("02001 January 00002 000006", format("yyyyy MMMMM ddddd SSSSSS"));
        assertEquals("yyyyy MMMMM ddddd SSSSSS", DateTime.padPattern("yyyyy MMMMM ddddd SSSSSS"));
    }

    @Test
    public void preservesQuotedLiteralsAndEscapedQuotes() {
        assertEquals("y M d H m s S 03 o'clock '04'", format("'y M d H m s S' H 'o''clock' ''m''"));
        assertEquals("'y' 'M''d' HH", DateTime.padPattern("'y' 'M''d' H"));
        assertEquals("", format(""));
    }

    @Test
    public void retainsInvalidPatternErrors() {
        assertThrows(IllegalArgumentException.class, () -> format("'unterminated"));
        assertThrows(IllegalArgumentException.class, () -> format("q"));
        assertThrows(IllegalArgumentException.class, () -> format("XXXX"));
    }

    @Test
    public void operationUsesPaddedPattern() throws Exception {
        DateTime operation = new DateTime();
        operation.factory = new UnitTestObjectFactory();
        operation.load(Map.of("Pattern", " M-d H:m:s.S "));
        String result = operation.perform(operation.factory.createByteArray("")).toString();
        assertTrue(result, result.matches("\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}\\.\\d{3}"));
    }
}