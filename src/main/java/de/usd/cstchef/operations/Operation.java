package de.usd.cstchef.operations;

import burp.BurpUtils;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.EOFException;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Stroke;
import java.awt.BasicStroke;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JEditorPane;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.Popup;
import javax.swing.PopupFactory;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.border.Border;
import javax.swing.border.CompoundBorder;
import javax.swing.border.MatteBorder;
import javax.swing.event.ChangeEvent;
import javax.swing.event.ChangeListener;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import org.apache.commons.lang3.NotImplementedException;

import burp.BurpObjectFactory;
import burp.CstcObjectFactory;
import burp.Logger;
import burp.api.montoya.core.ByteArray;
import de.usd.cstchef.Utils.MessageType;
import de.usd.cstchef.operations.utils.RequestToResponse;
import de.usd.cstchef.view.RecipeStepPanel;
import de.usd.cstchef.view.ui.FormatTextField;
import de.usd.cstchef.view.ui.VariableTextArea;
import de.usd.cstchef.view.ui.VariableTextField;

public abstract class Operation extends JPanel {

    private static Color defaultBgColor = new Color(223, 240, 216);
    private static Color defaultFontColor = new Color(70, 136, 71);
    private static Color disabledBgColor = new Color(223, 223, 223);
    private static Color disabledFontColor = new Color(153, 153, 153);
    private static Color breakBgColor = new Color(242, 222, 222);
    private static Color breakFontColor = new Color(185, 74, 72);
    private static Color errorBgColor = new Color(255, 121, 128);
    private static Color errorFontColor = new Color(185, 74, 72);

    private static ImageIcon breakIcon = new ImageIcon(Operation.class.getResource("/stop.png"));
    private static ImageIcon breakIconActive = new ImageIcon(Operation.class.getResource("/stop_active.png"));
    private static ImageIcon disableIcon = new ImageIcon(Operation.class.getResource("/disable.png"));
    private static ImageIcon removeIcon = new ImageIcon(Operation.class.getResource("/remove.png"));
    private static ImageIcon helpIcon = new ImageIcon(Operation.class.getResource("/help.png"));
    private static ImageIcon commentIcon = new ImageIcon(Operation.class.getResource("/comment.png"));
    private static ImageIcon noCommentIcon = new ImageIcon(Operation.class.getResource("/no_comment.png"));

    private NotifyChangeListener notifyChangeListener;

    private boolean breakpoint = false;
    private boolean disabled = false;
    private boolean error = false;

    private ChangeListener changeListener;
    private JTextArea errorArea;
    private Box contentBox;
    private Map<String, Component> uiElements;
    private Popup helpPopup;
    private JComponent helpPopupContent;
    private Timer helpHideTimer;
    private LoadingIndicator loadingIndicator;
    private final AtomicInteger runningOperations = new AtomicInteger();

    private String comment;
    private JButton commentBtn;

    private JButton removeBtn;

    private int operationSkip = 0;
    private int laneSkip = 0;

    private RecipeStepPanel lane;

    private final String httpRequestRegex = "(GET|POST|HEAD|CONNECT|PUT|TRACE|OPTIONS|DELETE|ACL|ARBITRARY|BASELINE-CONTROL|BCOPY|BDELETE|BIND|BMOVE|BPROPFIND|BPROPPATCH|CHECKIN|CHECKOUT|COPY|DEBUG|INDEX|LABEL|LINK|LOCK|MERGE|MKACTIVITY|MKCALENDAR|MKCOL|MKREDIRECTREF|MKWORKSPACE|MOVE|NOTIFY|ORDERPATCH|PATCH|POLL|PROPFIND|PROPPATCH|REBIND|REPORT|RPC_IN_DATA|RPC_OUT_DATA|SEARCH|SUBSCRIBE|TRACK|UNBIND|UNCHECKOUT|UNLINK|UNLOCK|UNSUBSCRIBE|UPDATE|UPDATEREDIRECTREF|VERSION-CONTROL|X-MS-ENUMATTS)\\s/\\S*\\sHTTP/\\d(\\.\\d)?";
    private final String httpResponseRegex = "HTTP/\\d(\\.\\d)?\\s\\d{3}\\s(\\w*\\s?)*";

    public CstcObjectFactory factory;

    public Operation() {
        super();
        this.uiElements = new HashMap<>();
        this.factory = new BurpObjectFactory();

        this.setLayout(new BorderLayout());
        this.setCursor(Cursor.getPredefinedCursor(Cursor.MOVE_CURSOR));
        // set border
        Border margin = BorderFactory.createEmptyBorder(10, 10, 10, 10);
        MatteBorder lineBorder = new MatteBorder(0, 0, 1, 0, Color.BLACK);
        CompoundBorder border = new CompoundBorder(lineBorder, margin);
        this.setBorder(border);

        // add header
        JPanel header = new JPanel();
        header.setOpaque(false);
        header.setBackground(new Color(0, 0, 0, 0)); // transparent

        BoxLayout layout = new BoxLayout(header, BoxLayout.X_AXIS);
        header.setLayout(layout);
        header.setBorder(BorderFactory.createEmptyBorder(0, 0, 10, 0));
        OperationInfos opInfos = this.getClass().getAnnotation(OperationInfos.class);

        JLabel titleLbl = new JLabel(opInfos.name());
        Font f = titleLbl.getFont();
        titleLbl.setFont(f.deriveFont(f.getStyle() | Font.BOLD));

        JButton disableBtn = createIconButton(Operation.disableIcon);
        disableBtn.setToolTipText("Disable");
        JButton breakpointBtn = createIconButton(Operation.breakIcon);
        breakpointBtn.setToolTipText("Breakpoint");
        removeBtn = createIconButton(Operation.removeIcon);
        removeBtn.setToolTipText("Remove");
        JButton helpBtn = createIconButton(Operation.helpIcon);
        installHelpPopup(helpBtn, opInfos.description());
        commentBtn = createIconButton(noCommentIcon);
        loadingIndicator = new LoadingIndicator(defaultFontColor);
        loadingIndicator.setToolTipText("Operation is running");

        commentBtn.addActionListener(new ActionListener() {
            public void actionPerformed(ActionEvent e) {
                commentBtn.setToolTipText(getComment());
                String comment = JOptionPane.showInputDialog("Edit comment:", commentBtn.getToolTipText());
                if(comment != null) {
                    commentBtn.setToolTipText(comment);
                    setComment(comment);
                    ImageIcon newIcon = comment.isEmpty() ? Operation.noCommentIcon : Operation.commentIcon;
                    commentBtn.setIcon(newIcon);
                }
            }
        });
        

        disableBtn.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                disabled = !isDisabled();
                refreshColors();
                validate();
                repaint();
                notifyChange();
            }
        });

        breakpointBtn.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                breakpoint = !isBreakpoint();
                ImageIcon newIcon = isBreakpoint() ? Operation.breakIconActive : Operation.breakIcon;
                breakpointBtn.setIcon(newIcon);
                refreshColors();
                validate();
                repaint();
                notifyChange();
            }
        });
        removeBtn.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                triggerRemove();
            }
        });

        header.add(titleLbl);
        header.add(Box.createHorizontalStrut(6));
        header.add(helpBtn);
        header.add(Box.createHorizontalStrut(3));
        header.add(commentBtn);
        header.add(Box.createHorizontalGlue());
        header.add(loadingIndicator);
        header.add(Box.createHorizontalStrut(5));
        header.add(disableBtn);
        header.add(Box.createHorizontalStrut(3));
        header.add(breakpointBtn);
        header.add(Box.createHorizontalStrut(3));
        header.add(removeBtn);

        this.add(header, BorderLayout.NORTH);

        errorArea = new JTextArea();
        errorArea.setEditable(false);
        errorArea.setLineWrap(true);
        errorArea.setWrapStyleWord(true);
        errorArea.setOpaque(false);
        errorArea.setBackground(new Color(0, 0, 0, 0));
        errorArea.setFont(f.deriveFont(f.getStyle() | Font.BOLD));
        errorArea.setFocusable(false);
        errorArea.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 0));

        this.add(errorArea, BorderLayout.SOUTH);

        contentBox = Box.createVerticalBox();
        this.add(contentBox, BorderLayout.CENTER);

        this.createUI();
        this.refreshColors();
    }

    public void triggerRemove() {
        Container parent = getParent();
        disposeHelpPopup();
        onRemove();
        if (parent != null) {
            parent.remove(this);
            parent.revalidate();
            parent.repaint();
        }
        notifyChange();
    }

    public void setRecipeStepPanel(RecipeStepPanel recipeStepPanel) {
        this.lane = recipeStepPanel;
    }

    public RecipeStepPanel getRecipeStepPanel() {
        return this.lane;
    }

    public void updateStepPanel() {
        if(this.lane != null) {
            this.lane.refreshOperationsView();
            notifyChange();
        }
    }

    public String getComment() {
        return this.comment;
    }

    public void setComment(String comment) {
        if(comment != null) {
            this.comment = comment;
            commentBtn.setIcon(Operation.commentIcon);
            commentBtn.setToolTipText(comment);
        }
    }

    public Map<String, Object> getState() {
        Map<String, Object> properties = new HashMap<>();
        for (String key : this.uiElements.keySet()) {
            if (key.startsWith("noupdate"))
                properties.put(key, null);
            else
                properties.put(key, getUiValues(this.uiElements.get(key)));
        }

        return properties;
    }

    public <T> T checkNull(T input) throws Exception{
        if(input == null)
            throw new IllegalArgumentException("Parameter name not found.");
        return input;
    }

    private Object getUiValues(Component comp) {
        Object result = null;
        if (comp instanceof JPasswordField) {
            result = "";
        } else if (comp instanceof VariableTextArea) {
            result = ((VariableTextArea) comp).getRawText();
        } else if (comp instanceof VariableTextField) {
            result = ((VariableTextField) comp).getRawText();
        } else if (comp instanceof JTextField) {
            result = ((JTextField) comp).getText();
        } else if (comp instanceof JSpinner) {
            result = ((JSpinner) comp).getValue();
        } else if (comp instanceof JComboBox) {
            result = ((JComboBox<?>) comp).getSelectedItem();
            if (result != null)
                result = result.toString();
        } else if (comp instanceof JCheckBox) {
            result = ((JCheckBox) comp).isSelected();
        } else if (comp instanceof FormatTextField) {
            result = ((FormatTextField) comp).getValues();
        } else if (comp instanceof JFileChooser) {
            result = ((JFileChooser) comp).getName();
        }

        return result;
    }

    public void load(Map<String, Object> parameters) {
        for (String key : this.uiElements.keySet()) {
            Object value = parameters.get(key);
            this.setUiValue(this.uiElements.get(key), value);
        }
    }

    private void setUiValue(Component comp, Object value) {
        if (comp == null || value == null) {
            return;
        }

        if (comp instanceof JTextField) {
            ((JTextField) comp).setText((String) value);
        } else if (comp instanceof JSpinner) {
            ((JSpinner) comp).setValue(value);
        } else if (comp instanceof JComboBox) {
            ((JComboBox<?>) comp).setSelectedItem(value);
        } else if (comp instanceof VariableTextArea) {
            ((VariableTextArea) comp).setText((String) value);
        } else if (comp instanceof JCheckBox) {
            ((JCheckBox) comp).setSelected((boolean) value);
        } else if (comp instanceof FormatTextField) {
            ((FormatTextField) comp).setValues((Map<String, String>) value);
        } else if (comp instanceof JFileChooser) {
            ((JFileChooser) comp).setName((String) value);
        }
    }

    private JButton createIconButton(ImageIcon icon) {
        JButton btn = new JButton();
        btn.setOpaque(false);
        btn.setBackground(new Color(0, 0, 0, 0));
        btn.setBorder(BorderFactory.createEmptyBorder());
        btn.setBorderPainted(false);
        btn.setIcon(icon);
        btn.setContentAreaFilled(false);
        btn.setFocusPainted(false);
        btn.setRolloverEnabled(false);
        btn.setRequestFocusEnabled(false);
        btn.setFocusable(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setAlignmentX(Component.RIGHT_ALIGNMENT);

        return btn;
    }

    private void installHelpPopup(JButton helpBtn, String helpText) {
        helpBtn.setToolTipText(null);
        this.helpHideTimer = BurpUtils.getInstance().getBackgroundResources().createSwingTimer(200, e -> hideHelpPopup());
        this.helpHideTimer.setRepeats(false);

        helpBtn.addActionListener(e -> SwingUtilities.invokeLater(() -> showHelpPopup(helpBtn, helpText)));

        MouseAdapter hoverListener = new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                if (helpHideTimer != null && helpHideTimer.isRunning()) {
                    helpHideTimer.stop();
                }
            }

            @Override
            public void mouseExited(MouseEvent e) {
                scheduleHelpPopupHide();
            }
        };

        helpBtn.addMouseListener(hoverListener);
    }

    private void showHelpPopup(JButton helpBtn, String helpText) {
        if (this.helpHideTimer != null && this.helpHideTimer.isRunning()) {
            this.helpHideTimer.stop();
        }

        disposeHelpPopup();

        this.helpPopupContent = createHelpPopupContent(helpText);
        Dimension popupSize = this.helpPopupContent.getPreferredSize();

        Point location = helpBtn.getLocationOnScreen();
        Rectangle screenBounds = helpBtn.getGraphicsConfiguration().getBounds();
        int x = location.x;
        int y = location.y + helpBtn.getHeight() + 8;

        if (x + popupSize.width > screenBounds.x + screenBounds.width) {
            x = screenBounds.x + screenBounds.width - popupSize.width - 10;
        }
        if (y + popupSize.height > screenBounds.y + screenBounds.height) {
            y = Math.max(screenBounds.y + 10, location.y - popupSize.height - 8);
        }

        x = Math.max(screenBounds.x + 10, x);
        y = Math.max(screenBounds.y + 10, y);

        this.helpPopup = PopupFactory.getSharedInstance().getPopup(helpBtn, this.helpPopupContent, x, y);
        this.helpPopup.show();
        helpBtn.getModel().setArmed(false);
        helpBtn.getModel().setPressed(false);
    }

    private JComponent createHelpPopupContent(String helpText) {
        JEditorPane helpViewer = new JEditorPane("text/html", helpText);
        helpViewer.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
        helpViewer.setEditable(false);
        helpViewer.setOpaque(true);
        helpViewer.setBackground(Color.WHITE);
        helpViewer.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        helpViewer.setCaretPosition(0);

        JScrollPane scrollPane = new JScrollPane(helpViewer);
        scrollPane.setBorder(BorderFactory.createLineBorder(Color.GRAY));
        scrollPane.setPreferredSize(new Dimension(620, 420));
        scrollPane.setOpaque(true);

        MouseAdapter popupHoverListener = new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                if (helpHideTimer != null && helpHideTimer.isRunning()) {
                    helpHideTimer.stop();
                }
            }

            @Override
            public void mouseExited(MouseEvent e) {
                scheduleHelpPopupHide();
            }
        };

        attachHoverListener(scrollPane, popupHoverListener);

        return scrollPane;
    }

    private void attachHoverListener(Component component, MouseAdapter listener) {
        component.addMouseListener(listener);
        if (component instanceof Container) {
            for (Component child : ((Container) component).getComponents()) {
                attachHoverListener(child, listener);
            }
        }
    }

    private void scheduleHelpPopupHide() {
        if (this.helpHideTimer != null) {
            this.helpHideTimer.restart();
        }
    }

    private void hideHelpPopup() {
        if (this.helpPopup != null) {
            this.helpPopup.hide();
            this.helpPopup = null;
            this.helpPopupContent = null;
        }
    }

    private void disposeHelpPopup() {
        if (this.helpHideTimer != null && this.helpHideTimer.isRunning()) {
            this.helpHideTimer.stop();
        }
        if (this.helpPopup != null) {
            this.helpPopup.hide();
            this.helpPopup = null;
            this.helpPopupContent = null;
        }
    }

    private void refreshColors() {
        Color bgColor;
        Color fontColor;
        if (this.isDisabled()) {
            bgColor = Operation.disabledBgColor;
            fontColor = Operation.disabledFontColor;
        } else if (this.isError()) {
            bgColor = Operation.errorBgColor;
            fontColor = Operation.errorFontColor;
        } else if (this.isBreakpoint()) {
            bgColor = Operation.breakBgColor;
            fontColor = Operation.breakFontColor;
        } else {
            bgColor = Operation.defaultBgColor;
            fontColor = Operation.defaultFontColor;
        }

        this.setBackground(bgColor);
        this.changeFontColor(this, fontColor);
    }

    private void changeFontColor(Container container, Color color) {
        for (Component comp : container.getComponents()) {
            if (comp instanceof JLabel || comp.equals(errorArea)) {
                comp.setForeground(color);
            } else if (comp instanceof Container) {
                changeFontColor((Container) comp, color);
            }
        }
    }

    protected void addUIElement(String caption, Component comp) {
        this.addUIElement(caption, comp, true, null);
    }

    protected void addUIElement(String caption, Component comp, boolean notifyChange) {
        this.addUIElement(caption, comp, notifyChange, null);
    }

    protected void addUIElement(String caption, Component comp, String identifier) {
        this.addUIElement(caption, comp, true, identifier);
    }

    protected void addUIElement(String caption, Component comp, boolean notifyChange, String identifier) {
        this.addUIElement(caption, comp, notifyChange, identifier, Box.createHorizontalBox());
    }

    protected void addUIElement(String caption, Component comp, boolean notifyChange, String identifier, Box box) {
        comp.setCursor(Cursor.getDefaultCursor());

        box.setAlignmentX(Component.LEFT_ALIGNMENT);
        if (comp instanceof JCheckBox) {
            comp.setBackground(new Color(0, 0, 0, 0));
        }
        JLabel lbl = new JLabel(caption);
        box.add(lbl);
        box.add(Box.createHorizontalStrut(10));
        box.add(comp);
        if (box.getParent() == null) {
            this.contentBox.add(box);
            this.contentBox.add(Box.createVerticalStrut(10));
        }
        if (identifier == null)
            identifier = caption;
        this.uiElements.put(identifier, comp);

        if (notifyChange) {
            if (notifyChangeListener == null) {
                notifyChangeListener = new NotifyChangeListener();
            }

            if (comp instanceof JTextField) {
                ((JTextField) comp).getDocument().addDocumentListener(notifyChangeListener);
            } else if (comp instanceof JSpinner) {
                ((JSpinner) comp).addChangeListener(notifyChangeListener);
            } else if (comp instanceof JComboBox) {
                ((JComboBox<?>) comp).addActionListener(notifyChangeListener);
            } else if (comp instanceof VariableTextArea) {
                ((VariableTextArea) comp).addDocumentListener(notifyChangeListener);
            } else if (comp instanceof JCheckBox) {
                ((JCheckBox) comp).addActionListener(notifyChangeListener);
            } else if (comp instanceof FormatTextField) {
                ((FormatTextField) comp).addDocumentListener(notifyChangeListener);
            } else {
                Logger.getInstance().err("could not add a default change listener for " + comp.getClass());
            }
        }
        refreshColors();
    }

     public Map<String, Component> getUIElements() {
        return this.uiElements;
     }

     public Component[] getContentBoxComponents() {
        return this.contentBox.getComponents();
     }

     // remove every element starting with index (need to remove from uiElements too)
    protected void clearContentBox(int index) {
        for(int i = index; i < this.contentBox.getComponentCount(); i++) {
            this.contentBox.remove(i);
        }

        refreshColors();
    }

    @Override
    public Dimension getPreferredSize() {
        Dimension dim = super.getPreferredSize();
        int width = this.getParent().getWidth();
        dim.setSize(width, dim.height);
        return dim;
    }

    public ByteArray performOperation(ByteArray input, ByteArray requestToResponse) {
        ByteArray result = null;
        setOperationRunning(true);
        try {
            if(this instanceof RequestToResponse) {
                result = this.perform(input, requestToResponse);
            }
            else {
                result = this.perform(input);
            }

            this.setErrorMessage(null);
            return result;
        } catch (EOFException e) {
            this.setErrorMessage(new EOFException("End of file"));
            return factory.createByteArray("");
        } catch (Throwable e) {
            this.setErrorMessage(e);
            return factory.createByteArray("");
        } finally {
            setOperationRunning(false);
        }
    }

    private void setOperationRunning(boolean running) {
        int runningCount = running ? runningOperations.incrementAndGet() : runningOperations.decrementAndGet();
        if (runningCount < 0) {
            runningOperations.set(0);
            runningCount = 0;
        }

        boolean visible = runningCount > 0;
        Runnable updateLoadingIndicator = () -> loadingIndicator.setRunning(visible);

        if (SwingUtilities.isEventDispatchThread()) {
            updateLoadingIndicator.run();
        } else {
            SwingUtilities.invokeLater(updateLoadingIndicator);
        }
    }

    public void setErrorMessage(Throwable e) {
        Runnable updateErrorMessage = () -> {
            boolean error = e != null;

            String msg = error ? e.getMessage() : "";
            String text;
            if (msg == null) {
                text = e.getClass().getName();
            } else {
                text = error ? (msg.isEmpty() ? e.toString() : msg) : "";
            }

            this.errorArea.setText(text);

            this.setError(error);
            this.refreshColors();
            this.validate();
            this.repaint();
        };

        if (SwingUtilities.isEventDispatchThread()) {
            updateErrorMessage.run();
        } else {
            SwingUtilities.invokeLater(updateErrorMessage);
        }
    }

    public void removeChangeListener() {
        this.changeListener = null;
    }

    public void setChangeListener(ChangeListener listener) {
        this.changeListener = listener;
    }

    protected void notifyChange() {
        if (this.changeListener != null) {
            this.changeListener.stateChanged(new ChangeEvent(this));
        }
    }

    public boolean isBreakpoint() {
        return breakpoint;
    }

    public void setBreakpoint(boolean breakpoint) {
        this.breakpoint = breakpoint;
    }

    public boolean isDisabled() {
        return disabled;
    }

    public void setDisabled(boolean disabled) {
        this.disabled = disabled;
        refreshColors();
        validate();
        repaint();
        notifyChange();
    }

    public boolean isError() {
        return error;
    }

    public void setError(boolean error) {
        this.error = error;
    }

    public void setOperationSkip(int count) {
        if (count < 0)
            count = 0;
        this.operationSkip = count;
    }

    public int getOperationSkip() {
        return this.operationSkip;
    }

    public void setLaneSkip(int count) {
        if (count < 0)
            count = 0;
        this.laneSkip = count;
    }

    public int getLaneSkip() {
        return this.laneSkip;
    }

    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.TYPE)
    public @interface OperationInfos {

        public String name()

        default "Unnamed plugin!";

        public String description()

        default "Change this description!";

        public OperationCategory category() default OperationCategory.MISC;
    }

    protected abstract ByteArray perform(ByteArray input) throws Exception;

    public ByteArray perform(ByteArray input, ByteArray requestToResponse) throws Exception {
        throw new NotImplementedException("This method is not implemented for the operation " + this.getClass().getAnnotation(OperationInfos.class).name());
    }

    public void createUI() {

    }

    public void onRemove() {

    }
    
    public MessageType parseMessageType(ByteArray input) throws Exception{
        final Pattern requestPattern = Pattern.compile(httpRequestRegex);
        final Matcher requestMatcher = requestPattern.matcher(input.toString().split("\n")[0].trim());
        if (requestMatcher.matches()) {
            return MessageType.REQUEST;
        }

        final Pattern responsePattern = Pattern.compile(httpResponseRegex);
        final Matcher responseMatcher = responsePattern.matcher(input.toString().split("\n")[0].trim());
        if (responseMatcher.matches()) {
            return MessageType.RESPONSE;
        }

        throw new IllegalArgumentException("Input is not a valid HTTP message.");
    }

    public ByteArray parseRawMessage(ByteArray input) throws Exception{
        return perform(input);
    }

    private class NotifyChangeListener implements DocumentListener, ActionListener, ChangeListener {

        @Override
        public void changedUpdate(DocumentEvent e) {
            notifyChange();
        }

        @Override
        public void insertUpdate(DocumentEvent e) {
            notifyChange();
        }

        @Override
        public void removeUpdate(DocumentEvent e) {
            notifyChange();
        }

        @Override
        public void actionPerformed(ActionEvent e) {
            notifyChange();
        }

        @Override
        public void stateChanged(ChangeEvent e) {
            notifyChange();
        }
    }

    private static class LoadingIndicator extends JComponent {
        private static final int SIZE = 14;

        private final Timer timer;
        private final Color color;
        private int angle;

        private LoadingIndicator(Color color) {
            this.color = color;
            this.setPreferredSize(new Dimension(SIZE, SIZE));
            this.setMinimumSize(new Dimension(SIZE, SIZE));
            this.setMaximumSize(new Dimension(SIZE, SIZE));
            this.setVisible(false);
            this.timer = BurpUtils.getInstance().getBackgroundResources().createSwingTimer(80, e -> {
                angle = (angle + 30) % 360;
                repaint();
            });
        }

        private void setRunning(boolean running) {
            setVisible(running);
            if (running) {
                if (!timer.isRunning()) {
                    timer.start();
                }
            } else {
                timer.stop();
            }
            revalidate();
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(color);
                Stroke oldStroke = g2.getStroke();
                g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.drawArc(2, 2, SIZE - 5, SIZE - 5, angle, 270);
                g2.setStroke(oldStroke);
            } finally {
                g2.dispose();
            }
        }
    }
}
