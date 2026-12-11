package de.usd.cstchef.view.filter;

import static org.junit.Assert.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.swing.JPanel;
import javax.swing.SwingUtilities;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import burp.BurpUtils;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import de.usd.cstchef.view.RecipePanel;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;

public class RecipePanelOrderingTest {
    private MontoyaObjectFactory previousFactory;
    private MontoyaApi previousApi;
    private FilterState previousFilterState;
    private final List<RecipePanel> panels = new ArrayList<>();
    private FilterState filterState;

    @Before
    public void setup() {
        previousFactory = ObjectFactoryLocator.FACTORY;
        previousApi = BurpUtils.inBurp() ? BurpUtils.getInstance().getApi() : null;
        previousFilterState = BurpUtils.getInstance().getFilterState();
        ByteArray empty = proxy(ByteArray.class, (object, method, args) -> {
            switch (method.getName()) {
                case "copy": return object;
                case "getBytes": return new byte[0];
                case "toString": return "";
                default: throw new UnsupportedOperationException(method.getName());
            }
        });
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory.class, (object, method, args) -> {
            if (method.getName().equals("byteArray")) {
                return empty;
            }
            throw new UnsupportedOperationException(method.getName());
        });
        InvocationHandler editorHandler = (object, method, args) -> {
            switch (method.getName()) {
                case "uiComponent": return new JPanel();
                case "getRequest":
                case "getResponse": return null;
                default: throw new UnsupportedOperationException(method.getName());
            }
        };
        UserInterface ui = proxy(UserInterface.class, (object, method, args) -> {
            switch (method.getName()) {
                case "createHttpRequestEditor": return proxy(HttpRequestEditor.class, editorHandler);
                case "createHttpResponseEditor": return proxy(HttpResponseEditor.class, editorHandler);
                default: throw new UnsupportedOperationException(method.getName());
            }
        });
        BurpUtils.getInstance().init(proxy(MontoyaApi.class, (object, method, args) -> {
            if (method.getName().equals("userInterface")) {
                return ui;
            }
            throw new UnsupportedOperationException(method.getName());
        }));
        filterState = new FilterState();
    }

    @After
    public void cleanup() throws Exception {
        SwingUtilities.invokeAndWait(() -> panels.forEach(RecipePanel::dispose));
        BurpUtils.getInstance().init(previousApi);
        BurpUtils.getInstance().setFilterState(previousFilterState);
        ObjectFactoryLocator.FACTORY = previousFactory;
    }

    @Test
    public void filtersByOperationAndToolAndOrdersBySelectionPriority() throws Exception {
        RecipePanel first = panel(BurpOperation.OUTGOING, "first");
        RecipePanel disabled = panel(BurpOperation.OUTGOING, "disabled");
        RecipePanel second = panel(BurpOperation.OUTGOING, "second");
        RecipePanel incoming = panel(BurpOperation.INCOMING, "incoming");
        for (RecipePanel panel : panels) {
            filterState.registerRecipePanel(panel.getRecipeName(), panel.getOperation());
        }
        filterState.updateFilterSelection(BurpOperation.OUTGOING, "second", ToolType.REPEATER, true);
        filterState.updateFilterSelection(BurpOperation.OUTGOING, "first", ToolType.REPEATER, true);
        filterState.updateFilterSelection(BurpOperation.OUTGOING, "disabled", ToolType.PROXY, true);
        filterState.updateFilterSelection(BurpOperation.INCOMING, "incoming", ToolType.REPEATER, true);

        List<RecipePanel> original = new ArrayList<>(panels);
        assertEquals(Arrays.asList(second, first), ordered(BurpOperation.OUTGOING, ToolType.REPEATER));
        assertEquals(Collections.singletonList(disabled), ordered(BurpOperation.OUTGOING, ToolType.PROXY));
        assertEquals(Collections.singletonList(incoming), ordered(BurpOperation.INCOMING, ToolType.REPEATER));
        assertEquals(original, panels);

        filterState.updateFilterSelection(BurpOperation.OUTGOING, "second", ToolType.REPEATER, false);
        assertEquals(Collections.singletonList(first), ordered(BurpOperation.OUTGOING, ToolType.REPEATER));
    }

    @Test
    public void equalPrioritiesPreserveOriginalPanelOrderAndNonPositivePrioritiesAreExcluded() throws Exception {
        RecipePanel first = panel(BurpOperation.OUTGOING, "first");
        panel(BurpOperation.INCOMING, "incoming");
        RecipePanel second = panel(BurpOperation.OUTGOING, "second");
        panel(BurpOperation.OUTGOING, "zero");
        panel(BurpOperation.OUTGOING, "negative");
        FilterState tiedPriorities = new FilterState() {
            @Override
            public int getFilterSelectionOrder(BurpOperation operation, String name, ToolType toolType) {
                assertEquals(BurpOperation.OUTGOING, operation);
                assertEquals(ToolType.REPEATER, toolType);
                assertNotEquals("incoming", name);
                return name.equals("zero") ? 0 : name.equals("negative") ? -1 : 1;
            }
        };
        assertEquals(Arrays.asList(first, second), RecipePanelOrdering.getOrderedRecipePanels(
                panels, tiedPriorities, BurpOperation.OUTGOING, ToolType.REPEATER));
    }

    @Test
    public void returnsEmptyListWhenNoPanelsAreEnabledOrProvided() throws Exception {
        assertTrue(ordered(BurpOperation.OUTGOING, ToolType.REPEATER).isEmpty());
        panel(BurpOperation.OUTGOING, "disabled");
        assertTrue(ordered(BurpOperation.OUTGOING, ToolType.REPEATER).isEmpty());
    }

    private List<RecipePanel> ordered(BurpOperation operation, ToolType toolType) {
        return RecipePanelOrdering.getOrderedRecipePanels(panels, filterState, operation, toolType);
    }

    private RecipePanel panel(BurpOperation operation, String name) throws Exception {
        SwingUtilities.invokeAndWait(() -> panels.add(new RecipePanel(operation, name)));
        return panels.get(panels.size() - 1);
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler));
    }
}