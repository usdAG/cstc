package burp;

import static org.junit.Assert.*;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;

import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;

public class MyExtensionProvidedHttpRequestEditorTest {
    private MontoyaObjectFactory previousFactory;
    private MontoyaApi previousApi;
    private JPanel component;
    private Timer timer;

    @Before
    public void setup() throws Exception {
        previousFactory = ObjectFactoryLocator.FACTORY;
        previousApi = BurpUtils.inBurp() ? BurpUtils.getInstance().getApi() : null;
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory.class, (object, method, args) -> {
            if (method.getName().equals("byteArray")) {
                return proxy(ByteArray.class, (bytes, byteMethod, byteArgs) -> {
                    throw new UnsupportedOperationException(byteMethod.getName());
                });
            }
            throw new UnsupportedOperationException(method.getName());
        });
        component = new JPanel();
        HttpRequestEditor requestEditor = proxy(HttpRequestEditor.class, (object, method, args) -> {
            if (method.getName().equals("uiComponent")) {
                return component;
            }
            throw new UnsupportedOperationException(method.getName());
        });
        UserInterface ui = proxy(UserInterface.class, (object, method, args) -> {
            if (method.getName().equals("createHttpRequestEditor")) {
                return requestEditor;
            }
            throw new UnsupportedOperationException(method.getName());
        });
        BurpUtils.getInstance().init(proxy(MontoyaApi.class, (object, method, args) -> {
            if (method.getName().equals("userInterface")) {
                return ui;
            }
            throw new UnsupportedOperationException(method.getName());
        }));
        ToolSource toolSource = proxy(ToolSource.class, (object, method, args) -> ToolType.REPEATER);
        EditorCreationContext context = proxy(EditorCreationContext.class, (object, method, args) -> toolSource);
        SwingUtilities.invokeAndWait(() -> {
            MyExtensionProvidedHttpRequestEditor editor = new MyExtensionProvidedHttpRequestEditor(context, null);
            assertSame(component, editor.uiComponent());
            try {
                Field field = MyExtensionProvidedHttpRequestEditor.class.getDeclaredField("reapplyTimer");
                field.setAccessible(true);
                timer = (Timer) field.get(editor);
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        });
    }

    @After
    public void cleanup() throws Exception {
        SwingUtilities.invokeAndWait(component::removeNotify);
        BurpUtils.getInstance().init(previousApi);
        ObjectFactoryLocator.FACTORY = previousFactory;
    }

    @Test
    public void timerRunsOnlyWhileEditorIsDisplayable() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            assertFalse(timer.isRunning());
            component.addNotify();
            assertTrue(timer.isRunning());
            component.removeNotify();
            assertFalse(timer.isRunning());
            component.addNotify();
            assertTrue(timer.isRunning());
            component.removeNotify();
            assertFalse(timer.isRunning());
        });
    }

    @Test
    public void unloadStopsEditorTimerAndReattachmentCannotRestartIt() throws Exception {
        SwingUtilities.invokeAndWait(component::addNotify);
        assertTrue(timer.isRunning());
        BurpUtils.getInstance().getBackgroundResources().close();
        assertFalse(timer.isRunning());
        SwingUtilities.invokeAndWait(() -> {
            component.removeNotify();
            component.addNotify();
            assertFalse(timer.isRunning());
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}