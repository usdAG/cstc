package de.usd.cstchef.operations.string;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.awt.Component;
import java.util.Map;
import java.util.regex.PatternSyntaxException;

import javax.swing.JCheckBox;
import javax.swing.JEditorPane;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.CstcObjectFactory;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import de.usd.cstchef.Utils;
import de.usd.cstchef.operations.Operation.OperationInfos;
import de.usd.cstchef.utils.UnitTestObjectFactory;

public class ReplaceTest {

    private Replace operation;
    private MontoyaObjectFactory previousMontoyaFactory;
    private CstcObjectFactory previousUtilsFactory;

    @Before
    public void setup() {
        previousMontoyaFactory = ObjectFactoryLocator.FACTORY;
        previousUtilsFactory = Utils.factory;
        CstcObjectFactory factory = new UnitTestObjectFactory();
        Utils.factory = factory;
        ObjectFactoryLocator.FACTORY = (MontoyaObjectFactory) Proxy.newProxyInstance(
                MontoyaObjectFactory.class.getClassLoader(), new Class<?>[] { MontoyaObjectFactory.class },
                (proxy, method, args) -> {
                    if (method.getName().equals("byteArray") && args[0] instanceof String) {
                        return factory.createByteArray((String) args[0]);
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
        operation = new Replace();
        operation.factory = factory;
    }

    @After
    public void cleanup() {
        ObjectFactoryLocator.FACTORY = previousMontoyaFactory;
        Utils.factory = previousUtilsFactory;
    }

    @Test
    public void defaultsToLiteralFirstMatch() throws Exception {
        assertFalse(((JCheckBox) operation.getUIElements().get("checkbox1")).isSelected());
        JCheckBox global = (JCheckBox) operation.getUIElements().get("checkbox2");
        assertEquals("Global match", global.getText());
        assertFalse(global.isSelected());
        operation.load(Map.of("Find", ".", "Replace", "x"));
        assertResult("a.b.c", "axb.c");
    }

    @Test
    public void replacesFirstOrAllLiteralMatches() throws Exception {
        configure("foo", "bar", false, false);
        assertResult("foo foo foo", "bar foo foo");
        configure("foo", "bar", false, true);
        assertResult("foo foo foo", "bar bar bar");
    }

    @Test
    public void treatsLiteralSearchAndReplacementAsLiteral() throws Exception {
        configure(".*", "$1\\", false, true);
        assertResult("a.*b.*c", "a$1\\b$1\\c");
    }

    @Test
    public void replacesFirstOrAllRegexMatchesWithCaptureGroups() throws Exception {
        configure("(\\d+)", "[$1]", true, false);
        assertResult("a12 b34", "a[12] b34");
        configure("(\\d+)", "[$1]", true, true);
        assertResult("a12 b34", "a[12] b[34]");
    }

    @Test
    public void preservesBinaryContent() throws Exception {
        byte[] input = { (byte) 0xff, 'a', 0, 'a', (byte) 0x80 };
        configure("a", "bb", false, false);
        assertArrayEquals(new byte[] { (byte) 0xff, 'b', 'b', 0, 'a', (byte) 0x80 },
                operation.perform(operation.factory.createByteArray(input)).getBytes());
        configure("a", "bb", false, true);
        assertArrayEquals(new byte[] { (byte) 0xff, 'b', 'b', 0, 'b', 'b', (byte) 0x80 },
                operation.perform(operation.factory.createByteArray(input)).getBytes());
    }

    @Test
    public void leavesUnmatchedInputUnchanged() throws Exception {
        configure("missing", "x", false, true);
        ByteArray input = operation.factory.createByteArray("abc");
        assertSame(input, operation.perform(input));
        assertResult("", "");
        configure("missing", "x", true, true);
        assertResult("abc", "abc");
    }

    @Test
    public void doesNotReplaceOverlappingOrInsertedMatches() throws Exception {
        configure("aa", "b", false, true);
        assertResult("aaa", "ba");
        configure("a", "aa", false, true);
        assertResult("aa", "aaaa");
        configure("a", "", false, true);
        assertResult("aba", "b");
    }

    @Test
    public void handlesEmptySearchInBothModes() throws Exception {
        for (boolean regex : new boolean[] { false, true }) {
            configure("", "-", regex, false);
            assertResult("ab", "-ab");
            configure("", "-", regex, true);
            assertResult("ab", "-a-b-");
            assertResult("", "-");
        }
    }

    @Test
    public void handlesZeroLengthRegexMatches() throws Exception {
        configure("(?=a)", "-", true, false);
        assertResult("aa", "-aa");
        configure("(?=a)", "-", true, true);
        assertResult("aa", "-a-a");
    }

    @Test(expected = PatternSyntaxException.class)
    public void rejectsInvalidRegex() throws Exception {
        configure("[", "x", true, true);
        operation.perform(operation.factory.createByteArray("abc"));
    }

    @Test
    public void documentedExamplesProduceExpectedResults() throws Exception {
        configure("foo", "bar", false, false);
        assertResult("foo foo foo", "bar foo foo");
        configure("foo", "bar", false, true);
        assertResult("foo foo foo", "bar bar bar");
        configure(".", "-", false, true);
        assertResult("a.b.c", "a-b-c");
        configure("\\d+", "#", true, false);
        assertResult("a12 b34", "a# b34");
        configure("(\\d+)", "[$1]", true, true);
        assertResult("a12 b34", "a[12] b[34]");
    }

    private void configure(String search, String replacement, boolean regex, boolean global) {
        operation.load(Map.of("Find", search, "Replace", replacement, "checkbox1", regex, "checkbox2", global));
    }

    @Test
    public void checkboxesShareTopRowAboveTextFields() {
        Component[] rows = operation.getContentBoxComponents();
        Component regex = operation.getUIElements().get("checkbox1");
        Component global = operation.getUIElements().get("checkbox2");
        assertEquals(6, rows.length);
        assertSame(rows[0], regex.getParent());
        assertSame(rows[0], global.getParent());
        assertSame(rows[2], operation.getUIElements().get("Find").getParent());
        assertSame(rows[4], operation.getUIElements().get("Replace").getParent());
        assertTrue(regex.getParent().getComponentZOrder(regex) < global.getParent().getComponentZOrder(global));
    }

    @Test
    public void bothCheckboxesStillNotifyChanges() {
        int[] changes = { 0 };
        operation.setChangeListener(event -> changes[0]++);
        ((JCheckBox) operation.getUIElements().get("checkbox1")).doClick();
        ((JCheckBox) operation.getUIElements().get("checkbox2")).doClick();
        assertEquals(2, changes[0]);
    }

    private void assertResult(String input, String expected) throws Exception {
        assertArrayEquals(operation.factory.createByteArray(expected).getBytes(),
                operation.perform(operation.factory.createByteArray(input)).getBytes());
    }
}