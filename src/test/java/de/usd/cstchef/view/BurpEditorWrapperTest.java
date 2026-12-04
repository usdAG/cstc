package de.usd.cstchef.view;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import javax.swing.JPanel;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.BurpUtils;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import burp.api.montoya.ui.editor.RawEditor;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;

public class BurpEditorWrapperTest {

    private final Map<String, String> saved = new HashMap<>();
    private final Map<BurpOperation, ByteArray> editorContents = new HashMap<>();
    private MontoyaObjectFactory previousFactory;
    private MontoyaApi previousApi;
    private int writes;

    @Before
    public void setup() {
        previousFactory = ObjectFactoryLocator.FACTORY;
        previousApi = BurpUtils.inBurp() ? BurpUtils.getInstance().getApi() : null;
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory.class, (object, method, args) -> {
            switch (method.getName()) {
                case "byteArray":
                    if (args[0] instanceof String) {
                        return bytes(((String) args[0]).getBytes(StandardCharsets.ISO_8859_1));
                    }
                    if (args[0] instanceof byte[]) {
                        return bytes((byte[]) args[0]);
                    }
                    int[] values = (int[]) args[0];
                    byte[] data = new byte[values.length];
                    for (int i = 0; i < values.length; i++) {
                        data[i] = (byte) values[i];
                    }
                    return bytes(data);
                case "httpRequest":
                    return message(HttpRequest.class, (ByteArray) args[0]);
                case "httpResponse":
                    return message(HttpResponse.class, (ByteArray) args[0]);
                default:
                    throw new UnsupportedOperationException(method.getName());
            }
        });
        PersistedObject storage = proxy(PersistedObject.class, (object, method, args) -> {
            if (method.getName().equals("setString")) {
                saved.put((String) args[0], (String) args[1]);
                writes++;
                return null;
            }
            if (method.getName().equals("getString")) {
                return saved.get(args[0]);
            }
            throw new UnsupportedOperationException(method.getName());
        });
        Persistence persistence = proxy(Persistence.class, (object, method, args) -> storage);
        UserInterface ui = proxy(UserInterface.class, (object, method, args) -> {
            switch (method.getName()) {
                case "createRawEditor": return editor(RawEditor.class, BurpOperation.FORMAT);
                case "createHttpRequestEditor": return editor(HttpRequestEditor.class, BurpOperation.OUTGOING);
                case "createHttpResponseEditor": return editor(HttpResponseEditor.class, BurpOperation.INCOMING);
                default: throw new UnsupportedOperationException(method.getName());
            }
        });
        BurpUtils.getInstance().init(proxy(MontoyaApi.class, (object, method, args) -> {
            switch (method.getName()) {
                case "persistence": return persistence;
                case "userInterface": return ui;
                default: throw new UnsupportedOperationException(method.getName());
            }
        }));
    }

    @After
    public void cleanup() {
        ObjectFactoryLocator.FACTORY = previousFactory;
        BurpUtils.getInstance().init(previousApi);
    }

    @Test
    public void pollsUserEditsWithoutAnyTextArea() {
        for (BurpOperation operation : BurpOperation.values()) {
            BurpEditorWrapper wrapper = wrapper(operation, true, operation + "-id");
            assertEquals(0, ((JPanel) wrapper.uiComponent()).getComponentCount());
            wrapper.setInputRestoredTrue();
            editorContents.put(operation, ByteArray.byteArray("edited message"));
            assertTrue(wrapper.isModified());
            assertEquals("edited message", saved.get(operation + "-id-Input"));
            int previousWrites = writes;
            assertFalse(wrapper.isModified());
            assertEquals(previousWrites, writes);
        }
    }

    @Test
    public void savesProgrammaticChangesForAllEditorTypes() {
        for (BurpOperation operation : BurpOperation.values()) {
            BurpEditorWrapper wrapper = wrapper(operation, true, "panel");
            wrapper.setInputRestoredTrue();
            ByteArray content = ByteArray.byteArray("programmatic message");
            if (operation == BurpOperation.OUTGOING) {
                wrapper.setRequest(HttpRequest.httpRequest(content));
            } else if (operation == BurpOperation.INCOMING) {
                wrapper.setResponse(HttpResponse.httpResponse(content));
            } else {
                wrapper.setContents(content);
            }
            assertEquals("programmatic message", saved.get("panel-Input"));
            assertFalse(wrapper.isModified());
        }
    }

    @Test
    public void savesAndRestoresEmptyContentForAllEditorTypes() {
        for (BurpOperation operation : BurpOperation.values()) {
            BurpEditorWrapper wrapper = wrapper(operation, true, "panel");
            wrapper.setInputRestoredTrue();
            wrapper.setContents(ByteArray.byteArray("old content"));
            wrapper.setContents(ByteArray.byteArray(""));
            assertEquals("", saved.get("panel-Input"));
            assertEquals(0, wrapper.getContents().length());
            BurpEditorWrapper restored = wrapper(operation, true, "panel");
            restored.setContents(ByteArray.byteArray(saved.get("panel-Input")));
            assertEquals(0, restored.getContents().length());
        }
    }

    @Test
    public void initializationDoesNotOverwriteSavedInput() {
        saved.put("panel-Input", "saved content");
        BurpEditorWrapper wrapper = wrapper(BurpOperation.FORMAT, true, "panel");
        wrapper.setContents(ByteArray.byteArray("example content"));
        wrapper.persistCurrentInput();
        assertEquals("saved content", saved.get("panel-Input"));
        assertEquals(0, writes);
        wrapper.setContents(ByteArray.byteArray(saved.get("panel-Input")));
        wrapper.setInputRestoredTrue();
        assertFalse(wrapper.isModified());
        assertEquals("saved content", wrapper.getContents().toString());
    }

    @Test
    public void keepsSeparatePanelKeysAcrossWrapperRecreation() {
        BurpEditorWrapper first = wrapper(BurpOperation.FORMAT, true, "first-id");
        first.setInputRestoredTrue();
        first.setContents(ByteArray.byteArray("first input"));
        BurpEditorWrapper second = wrapper(BurpOperation.FORMAT, true, "second-id");
        second.setInputRestoredTrue();
        second.setContents(ByteArray.byteArray("second input"));
        BurpEditorWrapper restored = wrapper(BurpOperation.FORMAT, true, "first-id");
        restored.setContents(ByteArray.byteArray(saved.get("first-id-Input")));
        restored.setInputRestoredTrue();
        assertEquals("first input", restored.getContents().toString());
        assertEquals("second input", saved.get("second-id-Input"));
        assertFalse(saved.containsKey(BurpOperation.FORMAT + "-Input"));
    }

    @Test
    public void outputEditorsNeverPersist() {
        BurpEditorWrapper wrapper = wrapper(BurpOperation.FORMAT, false, "panel");
        wrapper.setInputRestoredTrue();
        wrapper.setContents(ByteArray.byteArray("output"));
        editorContents.put(BurpOperation.FORMAT, ByteArray.byteArray("changed output"));
        wrapper.isModified();
        wrapper.persistCurrentInput();
        assertTrue(saved.isEmpty());
    }

    @Test
    public void preservesRequestContextForSettersButClearsItForUserEdits() {
        BurpEditorWrapper wrapper = wrapper(BurpOperation.INCOMING, true, "panel");
        wrapper.setInputRestoredTrue();
        ByteArray context = ByteArray.byteArray("original request");
        wrapper.setRequestToResponse(context);
        wrapper.setResponse(HttpResponse.httpResponse(ByteArray.byteArray("response")));
        assertFalse(wrapper.isModified());
        assertSame(context, wrapper.getRequestToResponse());
        editorContents.put(BurpOperation.INCOMING, ByteArray.byteArray("edited response"));
        assertTrue(wrapper.isModified());
        assertNull(wrapper.getRequestToResponse());
    }

    @Test
    public void explicitFlushSavesAnEditBeforeTheNextPoll() {
        BurpEditorWrapper wrapper = wrapper(BurpOperation.FORMAT, true, "panel");
        wrapper.setInputRestoredTrue();
        editorContents.put(BurpOperation.FORMAT, ByteArray.byteArray("last edit"));
        wrapper.persistCurrentInput();
        assertEquals("last edit", saved.get("panel-Input"));
    }

    private BurpEditorWrapper wrapper(BurpOperation operation, boolean input, String id) {
        return new BurpEditorWrapper(null, operation, input, () -> id + "-Input");
    }

    private <T> T editor(Class<T> type, BurpOperation operation) {
        editorContents.put(operation, bytes(new byte[0]));
        return proxy(type, (object, method, args) -> {
            switch (method.getName()) {
                case "uiComponent": return new JPanel();
                case "getContents": return editorContents.get(operation);
                case "getRequest": return message(HttpRequest.class, editorContents.get(operation));
                case "getResponse": return message(HttpResponse.class, editorContents.get(operation));
                case "setContents": editorContents.put(operation, (ByteArray) args[0]); return null;
                case "setRequest": editorContents.put(operation, ((HttpRequest) args[0]).toByteArray()); return null;
                case "setResponse": editorContents.put(operation, ((HttpResponse) args[0]).toByteArray()); return null;
                default: throw new UnsupportedOperationException(method.getName());
            }
        });
    }

    private static <T> T message(Class<T> type, ByteArray content) {
        return proxy(type, (object, method, args) -> {
            if (method.getName().equals("toByteArray")) {
                return content;
            }
            throw new UnsupportedOperationException(method.getName());
        });
    }

    private static ByteArray bytes(byte[] data) {
        byte[] copy = Arrays.copyOf(data, data.length);
        return proxy(ByteArray.class, (object, method, args) -> {
            switch (method.getName()) {
                case "getBytes": return copy;
                case "length": return copy.length;
                case "copy": return bytes(copy);
                case "toString": return new String(copy, StandardCharsets.ISO_8859_1);
                default: throw new UnsupportedOperationException(method.getName());
            }
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}