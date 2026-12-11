package burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import de.usd.cstchef.view.RecipePanel;
import de.usd.cstchef.view.View;
import de.usd.cstchef.view.filter.FilterState;
import de.usd.cstchef.view.filter.RecipePanelOrdering;

import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.awt.*;
import java.awt.event.HierarchyEvent;
import java.util.Arrays;

public class MyExtensionProvidedHttpRequestEditor implements ExtensionProvidedHttpRequestEditor
{
    private static final int REAPPLY_INTERVAL_MS = 500;

    private final HttpRequestEditor requestEditor;
    private HttpRequestResponse requestResponse;
    private final MontoyaApi api;
    private final View view;
    private final ToolType toolType;
    private final Timer reapplyTimer;
    private ByteArray lastAppliedRequest = ByteArray.byteArray();

    MyExtensionProvidedHttpRequestEditor(EditorCreationContext creationContext, View view)
    {
        this.api = BurpUtils.getInstance().getApi();
        this.view = view;
        this.toolType = creationContext.toolSource().toolType();
        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);

        this.reapplyTimer = BurpUtils.getInstance().getBackgroundResources().createSwingTimer(REAPPLY_INTERVAL_MS, event -> {
            if (shouldRefreshVisibleEditor()) {
                reapplyRecipe();
            }
        });
        Component editorComponent = requestEditor.uiComponent();
        editorComponent.addHierarchyListener(event -> {
            if ((event.getChangeFlags() & HierarchyEvent.DISPLAYABILITY_CHANGED) != 0) {
                updateReapplyTimer(editorComponent);
            }
        });
        updateReapplyTimer(editorComponent);
    }

    private void updateReapplyTimer(Component editorComponent)
    {
        // Detached editors must not be retained by a running Swing timer.
        if (editorComponent.isDisplayable()) {
            reapplyTimer.start();
        } else {
            reapplyTimer.stop();
        }
    }

    @Override
    public HttpRequest getRequest()
    {
        return requestResponse.request();
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse)
    {
        this.requestResponse = requestResponse;
        applyBakedRequest(true);
    }

    private void applyBakedRequest(boolean force)
    {
        ByteArray result = bakeRequest();

        if (!force && Arrays.equals(this.lastAppliedRequest.getBytes(), result.getBytes())) {
            return;
        }

        this.lastAppliedRequest = result;
        this.requestEditor.setRequest(HttpRequest.httpRequest(result));
    }

    private ByteArray bakeRequest()
    {
        if (requestResponse == null || requestResponse.request() == null) {
            return ByteArray.byteArray();
        }

        ByteArray originalRequest = requestResponse.request().toByteArray();
        ByteArray result = originalRequest;

        for (RecipePanel recipePanel : RecipePanelOrdering.getOrderedRecipePanels(
                view.getFilterableRecipePanels(), BurpUtils.getInstance().getFilterState(),
                FilterState.BurpOperation.OUTGOING, toolType)) {
            result = recipePanel.bake(result, originalRequest);
        }

        return result;
    }

    public void reapplyRecipe()
    {
        if (this.requestResponse == null) {
            return;
        }

        this.applyBakedRequest(false);
    }

    private boolean shouldRefreshVisibleEditor()
    {
        Component editorComponent = requestEditor.uiComponent();
        if (!editorComponent.isDisplayable()) {
            return false;
        }

        if (editorComponent.isShowing()) {
            return true;
        }

        Component focusOwner = KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner();
        return focusOwner != null && SwingUtilities.isDescendingFrom(focusOwner, editorComponent);
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse)
    {
        return requestResponse.request() != null;
    }

    @Override
    public String caption()
    {
        return "CSTC";
    }

    @Override
    public Component uiComponent()
    {
        return requestEditor.uiComponent();
    }

    @Override
    public Selection selectedData()
    {
        return requestEditor.selection().isPresent() ? requestEditor.selection().get() : null;
    }

    @Override
    public boolean isModified()
    {
        return requestEditor.isModified();
    }

}