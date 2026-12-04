package de.usd.cstchef.view;

import java.awt.Component;
import java.util.Arrays;
import java.util.Optional;
import java.util.function.Supplier;

import javax.swing.JScrollPane;
import javax.swing.JTextArea;

import burp.BurpUtils;
import burp.CstcMessageEditorController;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.Editor;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import burp.api.montoya.ui.editor.RawEditor;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;

public class BurpEditorWrapper implements HttpRequestEditor, HttpResponseEditor, RawEditor{

    private BurpOperation operation;
    private MontoyaApi api;
    private boolean fallbackMode;
    private JTextArea fallbackArea;
    private Editor burpEditor;
    private ByteArray lastContent;
    private ByteArray requestToResponse;
    private boolean isInputRestored = false;
    private boolean isInputEditor;
    private Supplier<String> persistenceKey;

    private boolean hasRawEditor() {
        return burpEditor instanceof RawEditor;
    }

    private boolean hasRequestEditor() {
        return burpEditor instanceof HttpRequestEditor;
    }

    private boolean hasResponseEditor() {
        return burpEditor instanceof HttpResponseEditor;
    }

    public void persistCurrentInput() {
        if (isInputEditor && isInputRestored) {
            api.persistence().extensionData().setString(persistenceKey.get(), getContents().toString());
        }
    }

    public BurpEditorWrapper(CstcMessageEditorController controller, BurpOperation operation, Boolean isInputEditor){
        this(controller, operation, isInputEditor, () -> operation + "-Input");
    }

    public BurpEditorWrapper(CstcMessageEditorController controller, BurpOperation operation, Boolean isInputEditor,
            Supplier<String> persistenceKey){
        this.api = BurpUtils.getInstance().getApi();
        this.operation = operation;
        this.isInputEditor = isInputEditor;
        this.persistenceKey = persistenceKey;
        this.lastContent = ByteArray.byteArray("");
        if (BurpUtils.inBurp()) {
            switch(operation){
                case OUTGOING: burpEditor = api.userInterface().createHttpRequestEditor(); break;
                case INCOMING: burpEditor = api.userInterface().createHttpResponseEditor(); break;
                case FORMAT: burpEditor = api.userInterface().createRawEditor(); break;
                default: break;
            }
            fallbackMode = false;
        } else {
            this.fallbackArea = new JTextArea();
            fallbackMode = true;
        }
    }

    public void setInputRestoredTrue() {
        this.isInputRestored = true;
        this.lastContent = getContents().copy();
    }

    public ByteArray getRequestToResponse() {
        return this.requestToResponse;
    }

    public void setRequestToResponse(ByteArray requestToResponse) {
        this.requestToResponse = requestToResponse;
    }

    @Override
    public ByteArray getContents() {
        if (fallbackMode) {
            return ByteArray.byteArray(fallbackArea.getText());
        }

        if(hasRawEditor())
            return ((RawEditor)burpEditor).getContents();
        else if(hasRequestEditor()) {
            HttpRequest request = ((HttpRequestEditor)burpEditor).getRequest();
            return request == null ? ByteArray.byteArray() : request.toByteArray();
        }
        else if(hasResponseEditor()) {
            HttpResponse response = ((HttpResponseEditor)burpEditor).getResponse();
            return response == null ? ByteArray.byteArray() : response.toByteArray();
        }
        else
            return ByteArray.byteArray();
    }

    @Override
    public void setContents(ByteArray contents) {
        if (fallbackMode) {
            fallbackArea.setText(contents.toString());
        }
        else if(hasRawEditor()) {
            ((RawEditor)burpEditor).setContents(contents);
        }
        else if(hasRequestEditor())
            ((HttpRequestEditor)burpEditor).setRequest(HttpRequest.httpRequest(contents));
        else if(hasResponseEditor())
            ((HttpResponseEditor)burpEditor).setResponse(HttpResponse.httpResponse(contents));
        this.lastContent = getContents().copy();
        persistCurrentInput();
    }

    @Override
    public HttpResponse getResponse() {
        if(operation != BurpOperation.INCOMING){
            return null;
        }
        HttpResponse result;
        result = fallbackMode ? HttpResponse.httpResponse(ByteArray.byteArray(fallbackArea.getText().getBytes())) : ((HttpResponseEditor)burpEditor).getResponse();
        return result == null ? HttpResponse.httpResponse() : result;
    }

    @Override
    public void setResponse(HttpResponse response) {
        if (fallbackMode) {
            fallbackArea.setText(response.toString());
        } else {
            ((HttpResponseEditor)burpEditor).setResponse(response);
        }
        this.lastContent = getContents().copy();
        persistCurrentInput();
    }

    @Override
    public HttpRequest getRequest() {
        if(operation != BurpOperation.OUTGOING){
            return null;
        }
        HttpRequest result;
        result = fallbackMode ? HttpRequest.httpRequest(ByteArray.byteArray(fallbackArea.getText().getBytes())) : ((HttpRequestEditor)burpEditor).getRequest();
        return result == null ? HttpRequest.httpRequest() : result;
    }

    @Override
    public void setRequest(HttpRequest request) {
        if (fallbackMode) {
            fallbackArea.setText(request.toString());
        } else {
            ((HttpRequestEditor)burpEditor).setRequest(request);
        }
        this.lastContent = getContents().copy();
        persistCurrentInput();
    }

    @Override
    public void setEditable(boolean editable) {
        // TODO Auto-generated method stub
        throw new UnsupportedOperationException("Unimplemented method 'setEditable'");
    }

    @Override
    public void setSearchExpression(String expression) {
        // TODO Auto-generated method stub
        throw new UnsupportedOperationException("Unimplemented method 'setSearchExpression'");
    }

    @Override
    public boolean isModified() {
        ByteArray contents = getContents();
        boolean modified = !Arrays.equals(contents.getBytes(), lastContent.getBytes());
        if (modified && isInputEditor && isInputRestored) {
            requestToResponse = null;
            persistCurrentInput();
        }
        lastContent = contents.copy();
        return modified;
    }

    @Override
    public int caretPosition() {
        // TODO Auto-generated method stub
        throw new UnsupportedOperationException("Unimplemented method 'caretPosition'");
    }

    @Override
    public Optional<Selection> selection() {
        // TODO Auto-generated method stub
        throw new UnsupportedOperationException("Unimplemented method 'selection'");
    }

    @Override
    public Component uiComponent() {
        if (fallbackMode) {
            JScrollPane inputScrollPane = new JScrollPane(fallbackArea);
            return inputScrollPane;
        }
        return burpEditor.uiComponent();
    }

    @Override
    public void setCaretPosition(int arg0) {
        // TODO Auto-generated method stub
        throw new UnsupportedOperationException("Unimplemented method 'setCaretPosition'");
    }
}
