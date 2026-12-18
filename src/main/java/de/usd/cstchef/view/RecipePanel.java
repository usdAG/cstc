package de.usd.cstchef.view;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicLong;

import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.ToolTipManager;
import javax.swing.event.ChangeEvent;
import javax.swing.event.ChangeListener;
import javax.swing.filechooser.FileNameExtensionFilter;

import org.apache.commons.io.FilenameUtils;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import burp.BurpUtils;
import burp.BackgroundResources;
import burp.CstcMessageEditorController;
import burp.Logger;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedObject;
import de.usd.cstchef.Utils;
import de.usd.cstchef.Utils.MessageType;
import de.usd.cstchef.VariableStore;
import de.usd.cstchef.operations.Operation;
import de.usd.cstchef.operations.dataformat.JsonBeautifier;
import de.usd.cstchef.operations.setter.HttpJsonSetter;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;
import de.usd.cstchef.view.ui.PlaceholderTextField;
import de.usd.cstchef.view.ui.TextChangedListener;
import de.usd.cstchef.view.ui.ThemeColors;

public class RecipePanel extends JPanel implements ChangeListener {

    private final BackgroundResources resources = BurpUtils.getInstance().getBackgroundResources();
    private volatile boolean disposed;

    private static final Path FIRST_LAUNCH_MARKER = Paths.get(System.getProperty("user.home"), ".config", ".cstc");
    private static final boolean SHOULD_INITIALIZE_DEFAULT_EXAMPLES = initializeDefaultExamplesFlag();

    private int operationSteps = 10;
    private boolean autoBake = true;
    private int bakeThreshold = 400;
    private String recipeName;
    private String persistenceId;
    private BurpOperation operation;
    private MessageType messageType;

    private BurpEditorWrapper inputText;
    private BurpEditorWrapper outputText;

    private JPanel operationLines;

    private CstcMessageEditorController controllerOrig;
    private CstcMessageEditorController controllerMod;

    private Timer bakeTimer;
    private Future<?> currentUiBake;
    private final AtomicLong uiBakeGeneration = new AtomicLong();

    private JLabel inactiveWarning;

    private static ImageIcon expandIcon = ThemeColors.icon(Operation.class.getResource("/expand_all.png"));
    private static ImageIcon collapseIcon = ThemeColors.icon(Operation.class.getResource("/collapse_all.png"));

    private static ImageIcon plusIcon = ThemeColors.icon(Operation.class.getResource("/plus.png"));
    private static ImageIcon minusIcon = ThemeColors.icon(Operation.class.getResource("/minus.png"));

    private JButton filters = new JButton("Filter");

    private JButton addLaneButton = new JButton();
    private JButton removeLaneButton = new JButton();

    private JCheckBox bakeCheckBox = new JCheckBox("Auto bake");
    private JButton bakeButton = new JButton("Bake");

    private JSpinner autoBakeInterval = new JSpinner(new SpinnerNumberModel(1000, 500, 900000, 200));
    private Timer autoBakeTimer;

    private JCheckBox contentLengthCheckbox = new JCheckBox("Update Content-Length");

    private GridBagConstraints recipeStepPanelConstraints;

    private boolean initializingDefaultExample;
    private boolean suppressStateChanges;

    public RecipePanel(BurpOperation operation, String recipeName) {
        this(operation, recipeName, UUID.randomUUID().toString());
    }

    public RecipePanel(BurpOperation operation, String recipeName, String persistenceId) {

        this.operation = operation;
        this.recipeName = recipeName;
        this.persistenceId = persistenceId;

        switch(this.operation) {
            case OUTGOING:
                this.messageType = MessageType.REQUEST;
                break;
            case INCOMING:
                this.messageType = MessageType.RESPONSE;
                break;
            case FORMAT:
                this.messageType = MessageType.RAW;
                break;
        }

        ToolTipManager tooltipManager = ToolTipManager.sharedInstance();
        tooltipManager.setInitialDelay(0);
        this.setLayout(new GridLayout(0, 1));

        JSplitPane inOut = new JSplitPane(JSplitPane.VERTICAL_SPLIT);

        controllerOrig = new CstcMessageEditorController();
        controllerMod = new CstcMessageEditorController();

        // create input panel
        JPanel inputPanel = new JPanel(new BorderLayout());
        inputText = new BurpEditorWrapper(controllerOrig, operation, true, this::getPersistedInputKey);
        inputPanel.add(inputText.uiComponent(), BorderLayout.CENTER);

        /* 
         * This is necessary to have the distribution of space in all of the three RecipePanels uniform.
         * Request and Response Editor have different default sizes than the Raw Editor.
        */
        inputPanel.setPreferredSize(new Dimension(248, 0));
        inputPanel.setMinimumSize(new Dimension(248, 0));

        // create output panel
        JPanel outputPanel = new JPanel(new BorderLayout());
        outputText = new BurpEditorWrapper(controllerMod, operation, false);
        outputPanel.add(outputText.uiComponent(), BorderLayout.CENTER);

        outputPanel.setPreferredSize(new Dimension(248, 0));
        outputPanel.setMinimumSize(new Dimension(248, 0));

        JPanel searchTreePanel = new JPanel();
        searchTreePanel.setLayout(new BorderLayout());
        PlaceholderTextField searchText = new PlaceholderTextField("Search");
        searchTreePanel.add(searchText, BorderLayout.PAGE_START);

        OperationsTree operationsTree = new OperationsTree();
        operationsTree.setRootVisible(false);
        searchTreePanel.add(new JScrollPane(operationsTree));
        searchText.addTextChangedListener(new TextChangedListener() {

            @Override
            public void textChanged() {
                operationsTree.search(searchText.getText());
            }
            
        });
        JPanel btnContainer = new JPanel();
        JButton expandAll = new JButton();
        expandAll.setIcon(expandIcon);
        expandAll.setToolTipText("Expand all operations");
        expandAll.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                operationsTree.expandAll();
            }            
        });
        JButton collapseAll = new JButton();
        collapseAll.setIcon(collapseIcon);
        collapseAll.setToolTipText("Collapse all operations");
        collapseAll.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                operationsTree.collapseAll();
            }            
        });
        btnContainer.add(expandAll);
        btnContainer.add(collapseAll);
        searchTreePanel.add(btnContainer, BorderLayout.PAGE_END);

        // create operations panel
        JPanel operationsPanel = new JPanel(new BorderLayout());
        operationsPanel.add(searchTreePanel, BorderLayout.CENTER);

        inOut.setTopComponent(inputPanel);
        inOut.setBottomComponent(outputPanel);
        inOut.setResizeWeight(0.5);

        // create active operations (middle) panel
        JPanel activeOperationsPanel = new JPanel(new BorderLayout());
        JPanel controlsPanel = new JPanel(new WrapLayout(FlowLayout.LEFT, 5, 5));

        inactiveWarning = new JLabel(this.operation.toString() + " Operations currently inactive!") {
            @Override
            public void updateUI() {
                super.updateUI();
                setForeground(ThemeColors.warning());
            }
        };
        inactiveWarning.setFont(inactiveWarning.getFont().deriveFont(inactiveWarning.getFont().getStyle() | Font.BOLD));
        if(!this.operation.equals(BurpOperation.FORMAT))
            controlsPanel.add(inactiveWarning);

        // add action items
        if(this.operation != BurpOperation.FORMAT)
            controlsPanel.add(filters);
        
        
        filters.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {

                Object[] options = { "Close" };
                JOptionPane.showOptionDialog(null, RequestFilterDialog.getInstance(), "Request Filter",
                        JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, options, options[0]);
                
                if (!BurpUtils.getInstance().getApi().burpSuite().version().edition()
                        .equals(BurpSuiteEdition.COMMUNITY_EDITION)) {
                    BurpUtils.getInstance().getView().saveFilterState();
                }
            }
        });

        filters.setToolTipText("Hotkey from within a message editor: Ctrl + Shift + F");

        bakeButton.setEnabled(!autoBake);
        controlsPanel.add(bakeButton);
        bakeButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                bake(false);
            }
        });

        JButton saveButton = new JButton("Save to File");
        controlsPanel.add(saveButton);
        saveButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                try {
                    JFileChooser fc = new JFileChooser();
                    FileNameExtensionFilter filter = new FileNameExtensionFilter("CSTC & JSON", "cstc", "json");
                    fc.setFileFilter(filter);
                    int returnVal = fc.showSaveDialog(RecipePanel.this);
                    if (returnVal == JFileChooser.APPROVE_OPTION) {
                        File file = fc.getSelectedFile();
                        if(FilenameUtils.getExtension(file.getName()).equals("")) {
                            file = new File(file.toString() + ".cstc");
                        }
                        save(file);
                    }
                } catch (IOException e) {
                    JOptionPane.showMessageDialog(null, "The file could not be saved.");
                }
            }
        });

        JButton loadButton = new JButton("Load");
        controlsPanel.add(loadButton);
        loadButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                try {
                    JFileChooser fc = new JFileChooser();
                    int returnVal = fc.showOpenDialog(RecipePanel.this);
                    if (returnVal == JFileChooser.APPROVE_OPTION) {
                        File file = fc.getSelectedFile();
                        String jsonState = new String(Files.readAllBytes(Paths.get(file.getPath())));
                        restoreState(jsonState);
                    }
                } catch (ClassNotFoundException | InstantiationException | IllegalAccessException | IOException | InvocationTargetException | NoSuchMethodException e) {
                    JOptionPane.showMessageDialog(null, "The provided file could not be loaded.");
                }
            }
        });

        // remove comma of number representation
        autoBakeInterval.setEditor(new JSpinner.NumberEditor(autoBakeInterval, "0"));

        autoBakeInterval.setPreferredSize(new Dimension(100, 22));
        autoBakeInterval.setMaximumSize(new Dimension(100, 22));
        autoBakeInterval.setToolTipText("Auto bake interval in milliseconds.\nMin: 500ms Max: 900,000ms (= 15min)");
        controlsPanel.add(autoBakeInterval);
        autoBakeInterval.addChangeListener(new ChangeListener() {

            @Override
            public void stateChanged(ChangeEvent e) {
                startAutoBakeTimer((int)autoBakeInterval.getValue());
            }
            
        });

        bakeCheckBox.setSelected(this.autoBake);
        controlsPanel.add(bakeCheckBox);
        bakeCheckBox.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent ae) {
                autoBake = bakeCheckBox.isSelected();
                bakeButton.setEnabled(!autoBake);
                //bake(false);
            }
        });

        contentLengthCheckbox.setSelected(true);
        controlsPanel.add(contentLengthCheckbox);

        JButton variablesButton = new JButton("Variables");
        controlsPanel.add(variablesButton);
        variablesButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                VariablesWindow vw = VariablesWindow.getInstance();
                vw.refresh(VariableStore.getInstance().getVariables());
                vw.setVisible(true);
            }
        });

        JButton clearButton = new JButton("Clear");
        controlsPanel.add(clearButton);
        clearButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent arg0) {
                clear();
            }
        });

        operationLines = new JPanel();
        operationLines.setLayout(new GridBagLayout());

        // add dummy panel
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridheight = GridBagConstraints.REMAINDER;
        gbc.weightx = 1;
        gbc.weighty = 1;
        JPanel dummyPanel = new JPanel();

        recipeStepPanelConstraints = new GridBagConstraints();
        recipeStepPanelConstraints.gridheight = GridBagConstraints.REMAINDER;
        recipeStepPanelConstraints.weighty = 1;
        recipeStepPanelConstraints.fill = GridBagConstraints.VERTICAL;

        operationLines.add(dummyPanel, gbc); // this is the magic!11!!

        JScrollPane activeOperationsScrollPane = new JScrollPane(operationLines, JScrollPane.VERTICAL_SCROLLBAR_NEVER,
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);


        controlsPanel.setMinimumSize(new Dimension(100, 0));

        activeOperationsPanel.add(controlsPanel, BorderLayout.NORTH);
        activeOperationsPanel.add(activeOperationsScrollPane, BorderLayout.CENTER);

        // button to add lanes
        addLaneButton.setIcon(plusIcon);

        GridBagConstraints btnConstrainsts = new GridBagConstraints();
        btnConstrainsts.gridheight = 1;
        btnConstrainsts.gridwidth = 1;
        btnConstrainsts.anchor = GridBagConstraints.NORTHEAST;
        
        operationLines.add(addLaneButton, btnConstrainsts, 0);
        addLaneButton.addActionListener(new ActionListener() {

            @Override
            public void actionPerformed(ActionEvent e) {
                if(operationSteps < 100) {
                    insertLaneAt(operationSteps);
                }

                // scroll max to the right if a lane is added. invokeLater because the maximum needs to be updated in the event queue first
                SwingUtilities.invokeLater(() -> activeOperationsScrollPane.getHorizontalScrollBar().setValue(activeOperationsScrollPane.getHorizontalScrollBar().getMaximum()));
            }
            
        });

        // button to remove lanes
        removeLaneButton.setIcon(minusIcon);
        operationLines.add(removeLaneButton, btnConstrainsts, 0);
        removeLaneButton.addActionListener(new ActionListener() {

            @Override
            public void actionPerformed(ActionEvent e) {
                if(operationSteps > 1) {
                    deleteLaneAt(operationSteps - 1);
                }
            }
            
        });

        for (int i = operationSteps; i > 0; i--) {
            RecipeStepPanel opPanel = new RecipeStepPanel("Lane " + String.valueOf(i), this, this);
            operationLines.add(opPanel, recipeStepPanelConstraints, 0);

            JPanel panel = opPanel.getOperationsPanel();
            MoveOperationMouseAdapter moma = new MoveOperationMouseAdapter(opPanel, operationLines);
            panel.addMouseListener(moma);
            panel.addMouseMotionListener(moma);
        }


        JSplitPane opsInOut = new JSplitPane();
        opsInOut.setResizeWeight(0.7);

        opsInOut.setLeftComponent(activeOperationsPanel);
        opsInOut.setRightComponent(inOut);

        JSplitPane opSplit = new JSplitPane();
        opSplit.setRightComponent(opsInOut);
        opSplit.setLeftComponent(operationsPanel);
        opSplit.setResizeWeight(0.1);

        this.add(opSplit);

        AddOperationMouseAdapter dma = new AddOperationMouseAdapter(operationsTree, operationLines);
        operationsTree.addMouseListener(dma);
        operationsTree.addMouseMotionListener(dma);

        startAutoBakeTimer(1000);
        initializeDefaultExample();
        inputText.setInputRestoredTrue();
    }

    private void initializeDefaultExample() {
        if (!isDefaultRecipePanel() || !SHOULD_INITIALIZE_DEFAULT_EXAMPLES) {
            return;
        }

        try {
            this.initializingDefaultExample = true;
            clear();

            switch (this.operation) {
                case OUTGOING:
                    populateOutgoingExample();
                    break;
                case INCOMING:
                    populateIncomingExample();
                    break;
                case FORMAT:
                    populateFormattingExample();
                    break;
                default:
                    break;
            }
        } catch (Exception e) {
            Logger.getInstance().err("Could not initialize example content for '" + this.recipeName + "': " + e.getMessage());
        } finally {
            this.initializingDefaultExample = false;
        }

        bake(false);
    }

    private static boolean initializeDefaultExamplesFlag() {
        try {
            if (Files.exists(FIRST_LAUNCH_MARKER)) {
                return false;
            }

            Path parentDirectory = FIRST_LAUNCH_MARKER.getParent();
            if (parentDirectory != null) {
                Files.createDirectories(parentDirectory);
            }

            Files.createFile(FIRST_LAUNCH_MARKER);
            return true;
        } catch (IOException e) {
            Logger.getInstance().err("Could not create first-launch marker at '" + FIRST_LAUNCH_MARKER + "': " + e.getMessage());
            return false;
        }
    }

    private boolean isDefaultRecipePanel() {
        return (this.operation == BurpOperation.OUTGOING && "Outgoing Requests".equals(this.recipeName))
                || (this.operation == BurpOperation.INCOMING && "Incoming Responses".equals(this.recipeName))
                || (this.operation == BurpOperation.FORMAT && "Formatting".equals(this.recipeName));
    }

    private void populateOutgoingExample() {
        inputText.setRequest(HttpRequest.httpRequest(ByteArray.byteArray(getOutgoingExampleRequest())));

        RecipeStepPanel lane = (RecipeStepPanel) this.operationLines.getComponent(0);
        configureJsonSetterLane(lane,
                "Promote request role",
                "Example: change a JSON field in an outgoing request before it is sent.",
                "role",
                "admin",
                "Sets the JSON parameter 'role' from 'user' to 'admin'.");
    }

    private void populateIncomingExample() {
        inputText.setResponse(HttpResponse.httpResponse(ByteArray.byteArray(getIncomingExampleResponse())));

        RecipeStepPanel lane = (RecipeStepPanel) this.operationLines.getComponent(0);
        configureJsonSetterLane(lane,
                "Patch response JSON",
                "Example: modify a JSON value in an incoming response before forwarding it.",
                "role",
                "admin",
                "Changes the JSON parameter 'role' from 'user' to 'admin'.");
    }

    private void populateFormattingExample() {
        inputText.setContents(ByteArray.byteArray(getFormattingExampleInput()));

        RecipeStepPanel lane = (RecipeStepPanel) this.operationLines.getComponent(0);
        lane.setTitle("Beautify JSON");
        lane.setComment("Example: turn compact JSON into a readable, indented structure.");

        JsonBeautifier operation = new JsonBeautifier();
        operation.setComment("Formats the sample JSON payload for easier review.");
        lane.addComponent(operation, 0);
    }

    private void configureJsonSetterLane(RecipeStepPanel lane, String laneTitle, String laneComment, String key,
            String value, String operationComment) {
        lane.setTitle(laneTitle);
        lane.setComment(laneComment);

        HttpJsonSetter operation = new HttpJsonSetter();
        Map<String, Object> parameters = new HashMap<>();
        parameters.put("Key", key);
        parameters.put("Value", value);
        parameters.put("checkbox1", true);
        parameters.put("textbox1", "");
        operation.load(parameters);
        operation.setComment(operationComment);
        lane.addComponent(operation, 0);
    }

    private String getOutgoingExampleRequest() {
        return String.join("\r\n",
                "POST /api/session HTTP/1.1",
                "Host: demo.cstc.local",
                "Content-Type: application/json",
                "",
                "{\"username\":\"alice\",\"role\":\"user\"}");
    }

    private String getIncomingExampleResponse() {
        return String.join("\r\n",
                "HTTP/1.1 200 OK",
                "Content-Type: application/json",
                "",
                "{\"status\":\"ok\",\"role\":\"user\",\"featureFlags\":{\"beta\":false}}");
    }

    private String getFormattingExampleInput() {
        return "{\"event\":\"login\",\"details\":{\"user\":\"alice\",\"roles\":[\"user\"],\"success\":true}}";
    }

    public BurpOperation getOperation() {
        return this.operation;
    }

    public String getPersistenceId() {
        return this.persistenceId;
    }

    public String getPersistedInputKey() {
        return this.persistenceId + "-Input";
    }

    public String getPersistedRecipeKey() {
        return this.persistenceId + "-Recipe";
    }

    public String getRecipeName() {
        return this.recipeName;
    }

    public void setRecipeName(String name) {
        BurpUtils.getInstance().getFilterState().renameRecipePanel(this.recipeName, name, this.operation);
        this.recipeName = name;
        RequestFilterDialog.getInstance().updateFilterSettings();
        BurpUtils.getInstance().getView().updateInactiveWarnings();
    }

    public void disableAutobakeIfFilterActive() {
        if(BurpUtils.getInstance().getFilterState().hasActiveFilters(BurpOperation.OUTGOING) || BurpUtils.getInstance().getFilterState().hasActiveFilters(BurpOperation.INCOMING)) {
            disableAutobake();
            
            return;
        }

        enableAutobake();
    }

    public void disableAutobake() {
        this.autoBake = false;
        this.bakeCheckBox.setSelected(false);
        this.bakeButton.setEnabled(true);
        this.bakeCheckBox.setEnabled(false);
        this.bakeCheckBox.setToolTipText("Auto bake is disabled if Filter is active.");
        this.autoBakeInterval.setEnabled(false);
    }

    public void enableAutobake() {
        this.bakeCheckBox.setEnabled(true);
        this.bakeCheckBox.setToolTipText("");
        this.autoBakeInterval.setEnabled(true);
    }

    public void insertLaneAt(int index) {
        this.operationSteps++;

        if(index == -1) {
            index = 0;
        }

        RecipeStepPanel opPanel = new RecipeStepPanel("Lane " + String.valueOf(operationSteps), this, this);
        operationLines.add(opPanel, recipeStepPanelConstraints, index);
        if (!this.suppressStateChanges) {
            refreshOperationLines();
        }

        JPanel panel = opPanel.getOperationsPanel();
        MoveOperationMouseAdapter moma = new MoveOperationMouseAdapter(opPanel, operationLines);
        panel.addMouseListener(moma);
        panel.addMouseMotionListener(moma);


    }

    public void deleteLaneAt(int index) {
        if(operationSteps > 1) {
            this.operationSteps--;
            operationLines.remove(index);
            if (!this.suppressStateChanges) {
                refreshOperationLines();
            }
        }
    }

    public void hideInactiveWarning(){
        this.inactiveWarning.setVisible(false);
    }

    public void showInactiveWarning(){
        this.inactiveWarning.setVisible(true);
    }

    public void setInput(HttpRequestResponse requestResponse) {
        if(operation == BurpOperation.OUTGOING){
            HttpRequest request = requestResponse.request();
            if(request == null)
                request = HttpRequest.httpRequest(ByteArray.byteArray("The message you have sent via the context menu is not a valid HTML request. Try using the formatting tab."));
            this.inputText.setRequest(request);
        }
        else if(operation == BurpOperation.INCOMING) {
            HttpResponse response = requestResponse.response();
            if(response == null) {
                response = HttpResponse.httpResponse(ByteArray.byteArray("The message you have sent via the context menu does not have a valid HTML response. Try including a response to a request or use the formatting tab."));
            }
            else {
                this.inputText.setRequestToResponse(requestResponse.request().toByteArray());
            }
            this.inputText.setResponse(response);
        }

        this.controllerOrig.setHttpRequestResponse(requestResponse);
        this.controllerMod.setHttpRequestResponse(requestResponse);

    }

    public void setFormatMessage(HttpRequestResponse requestResponse, MessageType messageType){
        ByteArray message = null;
        if(messageType == MessageType.REQUEST){
            HttpRequest request = requestResponse.request();
            if(request != null) {
                message = request.toByteArray();
            }
        }
        else{
            HttpResponse response = requestResponse.response();
            if(response != null) {
                message = response.toByteArray();
            }
        }
        if(message == null){
            message = ByteArray.byteArray("Message could not be parsed as a request or response.");
        }
        this.inputText.setContents(message);
        this.bake(false);
    }

    public void restoreInput(String input) {
        if(input != null) {
            inputText.setContents(ByteArray.byteArray(input));
        }
        inputText.setInputRestoredTrue();
    }

    public void saveInput() {
        inputText.persistCurrentInput();
    }

    public void restoreState(String jsonState) throws IOException, ClassNotFoundException, InstantiationException, IllegalAccessException, IllegalArgumentException, InvocationTargetException, NoSuchMethodException, SecurityException {
        boolean previousSuppressStateChanges = this.suppressStateChanges;
        this.suppressStateChanges = true;
        try {
            this.clear();
            ObjectMapper mapper = new ObjectMapper();
            JsonNode rootNode = mapper.readTree(jsonState);
            JsonNode stepNodes;
            String sourceRecipeName = null;

            // check if "version" ObjectNode is there (since 1.3.2)
            if(rootNode.get(0) != null && rootNode.get(0).get("version") == null) {
                // recipes saved by CSTC <= 1.3.1
                stepNodes = rootNode;
            }
            else {
                // currently 1.3.2
                JsonNode versionNode = rootNode.get(0);
                if (versionNode.hasNonNull("recipe_name")) {
                    sourceRecipeName = versionNode.get("recipe_name").asText();
                }
                stepNodes = rootNode.get(1);
            }

            if (!stepNodes.isArray()) {
                throw new IOException("wrong data format");
            }

            if(stepNodes.size() > operationSteps) {
                for(int i = 0; i <= (stepNodes.size() - operationSteps); i++) {
                    insertLaneAt(operationSteps);
                }
            }

            for (int step = 0; step < stepNodes.size(); step++) {
                JsonNode operationNodes = stepNodes.get(step);
                if (!operationNodes.isArray()) {
                    throw new IOException("wrong data format");
                }

                RecipeStepPanel panel = (RecipeStepPanel) this.operationLines.getComponent(step);

                /*  two types of ObjectNodes for every RecipeStepPanel:
                    Lane information (always at index 0, if set) and the Operations

                    If there's a lane ObjectNode we need to tell the inner loop to begin at index 1.
                    The inner loop iterates over the Operations
                */
                int index = 0;
                if(operationNodes.get(0) != null) {
                    if(operationNodes.get(0).get("lane_title") != null) {
                        index = 1;
                        panel.setTitle(operationNodes.get(0).get("lane_title").asText());
                    }
                    if(operationNodes.get(0).get("lane_comment") != null) {
                        index = 1;
                        panel.setComment(operationNodes.get(0).get("lane_comment").asText());
                    }
                }

                for (int i = index; i < operationNodes.size(); i++) {
                    JsonNode operationNode = operationNodes.get(i);
                    String operation = operationNode.get("operation").asText();
                    Map<String, Object> parameters =  mapper.convertValue(operationNode.get("parameters"), Map.class);
                    parameters = RecipeVariableReferences.rebind(parameters, operation,
                            sourceRecipeName, this.recipeName, stepNodes.size());
                    Class<Operation> cls = (Class<Operation>) Class.forName(operation);

                    // check if it is an operation
                    Operation op = cls.getDeclaredConstructor().newInstance();
                    op.load(parameters);

                    if(operationNode.get("is_enabled") != null) {
                        op.setDisabled(!operationNode.get("is_enabled").asBoolean());
                    }

                    // check if "comment" attribute is set (since 1.3.2)
                    if(operationNode.get("comment") != null) {
                        if(operationNode.get("comment").asText() != "null") {
                            op.setComment(operationNode.get("comment").asText());
                        }
                    }
                    // depending on if lane name is set we may start the loop at index 1, but want to add the first component at index 0
                    panel.addComponent(op, index == 1 ? i-1 : i);
                }
            }
        } finally {
            this.suppressStateChanges = previousSuppressStateChanges;
        }

        refreshOperationLines();
        stateChanged(new ChangeEvent(this));
    }

    private String getStateAsJSON() throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        ArrayNode rootNode = mapper.createArrayNode();
        ObjectNode versionNode = mapper.createObjectNode();
        ArrayNode stepsNode = mapper.createArrayNode();

        for (int step = 0; step < this.operationSteps; step++) {
            ArrayNode operationsNode = mapper.createArrayNode();

            RecipeStepPanel stepPanel = (RecipeStepPanel) this.operationLines.getComponent(step);

            // save lane name in case it differs from the default
            int laneNumber = step + 1;
            boolean laneNodeCreated = false;
            if(!stepPanel.getTitle().equals("Lane " + laneNumber)) {
                laneNodeCreated = true;
                ObjectNode laneNode = mapper.createObjectNode();
                laneNode.put("lane_title", stepPanel.getTitle());
                // save comment in same node in case it is set
                if(stepPanel.getComment() != null && !stepPanel.getComment().equals("")) {
                    laneNode.put("lane_comment", stepPanel.getComment());
                }
                operationsNode.add(laneNode);
            }

            // save comment in case it's not already
            if(!laneNodeCreated && stepPanel.getComment() != null && !stepPanel.getComment().equals("")) {
                ObjectNode laneNode = mapper.createObjectNode();
                laneNode.put("lane_comment", stepPanel.getComment());
                operationsNode.add(laneNode);
            }

            List<Operation> operations = stepPanel.getOperations();
            for (Operation op : operations) {
                ObjectNode operationNode = mapper.createObjectNode();
                operationNode.put("operation", op.getClass().getName());
                operationsNode.add(operationNode);
                operationNode.putPOJO("parameters", op.getState());
                operationNode.putPOJO("is_enabled", !op.isDisabled());
                // "comment":null if empty
                operationNode.put("comment", op.getComment());
            }
            stepsNode.add(operationsNode);
        }

        /*  maven performs a substitution at compile time in "/res/version.properties"
            with the version from pom.xml and here it reads from this file
        */
        Properties properties = new Properties();
        properties.load(RecipePanel.class.getResourceAsStream("/version.properties"));
        String version = properties.getProperty("version");

        versionNode.put("version", version);
        versionNode.put("recipe_name", this.recipeName);

        rootNode.add(versionNode);
        rootNode.add(stepsNode);

        return mapper.writeValueAsString(rootNode);
    }

    private void save(File file) throws IOException {
        FileWriter fw = new FileWriter(file);
        fw.write(getStateAsJSON());
        fw.close();
    }

    private ByteArray doBake(ByteArray input, ByteArray requestToResponse, boolean updateContentLength) {

        // Save content length in case it is set. headerValue returns null if the header is not found.
        String contentLength = null;
        
        if(Utils.isHttpRequest(input)) {
            contentLength = HttpRequest.httpRequest(input).headerValue("Content-Length");
        }
        else if(Utils.isHttpResponse(input)) {
            contentLength = HttpResponse.httpResponse(input).headerValue("Content-Length");
        }
        
        ByteArray result = input.copy();
        ByteArray intermediateResult = input;
        boolean outputChanged;
        VariableStore store = VariableStore.getInstance();
        out: for (int j = 0; j < this.operationLines.getComponentCount(); j++) {

            Component operationLine = this.operationLines.getComponent(j);
            if (!(operationLine instanceof RecipeStepPanel)) {
                continue;
            }

            String stepVariableName = String.format("%s_step%d", this.recipeName, (j + 1));
            store.removeVariable(stepVariableName);

            intermediateResult = input;
            outputChanged = false;

            List<Operation> operationList = ((RecipeStepPanel)operationLine).getOperations();
            for(int i = 0; i < operationList.size(); i++) {

                if (disposed || resources.isClosed() || Thread.currentThread().isInterrupted()) {
                    return result;
                }

                Operation op = operationList.get(i);
                if (op.isDisabled()) {
                    continue;
                }

                intermediateResult = op.performOperation(intermediateResult, requestToResponse);
                outputChanged = true;

                if (op.isBreakpoint()) {
                    result = intermediateResult;
                    store.setVariable(stepVariableName, intermediateResult);
                    break out;
                }

                i += op.getOperationSkip();
                j += op.getLaneSkip();
            }

            if (outputChanged) {
                result = intermediateResult;
                store.setVariable(stepVariableName, intermediateResult);
            }

            // if isSelected update the content length
            if(updateContentLength) {
                if(Utils.isHttpRequest(result)) {
                    result = HttpRequest.httpRequest(result).withBody(HttpRequest.httpRequest(result).body()).toByteArray();
                }
                else if(Utils.isHttpResponse(result)) {
                    result = HttpResponse.httpResponse(result).withBody(HttpResponse.httpResponse(result).body()).toByteArray();
                }
            }
            // if not set the previous value again in case it was changed during baking
            else {
                if(contentLength != null) {
                    if(Utils.isHttpRequest(result)) {
                        result = HttpRequest.httpRequest(result).withHeader("Content-Length", contentLength).toByteArray();
                    }
                    else if(Utils.isHttpResponse(result)) {
                        result = HttpResponse.httpResponse(result).withUpdatedHeader("Content-Length", contentLength).toByteArray();
                    }
                }
            }
        }

        return result;
    }

    private synchronized void bake(boolean spamProtection) {
        if (disposed || resources.isClosed()) {
            return;
        }
        int threshold = spamProtection ? this.bakeThreshold : 0;
        if (this.bakeTimer != null) {
            this.bakeTimer.stop();
        }

        this.bakeTimer = resources.createSwingTimer(threshold, event -> {
            scheduleUiBake();
        });
        this.bakeTimer.setRepeats(false);
        this.bakeTimer.start();
    }

    private synchronized void scheduleUiBake() {
        if (disposed || resources.isClosed()) {
            return;
        }
        long bakeGeneration = this.uiBakeGeneration.incrementAndGet();
        HttpRequest inputRequest = inputText.getRequest();
        ByteArray input = inputRequest == null ? inputText.getContents() : inputRequest.toByteArray();
        ByteArray requestToResponse = inputText.getRequestToResponse();
        boolean updateContentLength = contentLengthCheckbox.isSelected();
        BurpOperation currentOperation = operation;

        if (this.currentUiBake != null && !this.currentUiBake.isDone()) {
            this.currentUiBake.cancel(true);
        }

        try {
            this.currentUiBake = resources.submit(resources.getUiBakeExecutor(), () -> {
                ByteArray result;
                TreeMap<String, ByteArray> variables;
                VariableStore store = VariableStore.getInstance();

                try {
                    store.lock();
                    result = doBake(input, requestToResponse, updateContentLength);
                    variables = store.getVariables();
                } catch (Throwable e) {
                    Logger.getInstance().err("Could not bake recipe '" + recipeName + "': " + e.getMessage());
                    return null;
                } finally {
                    store.unlock();
                }

                SwingUtilities.invokeLater(() -> {
                    if (disposed || resources.isClosed() || bakeGeneration != uiBakeGeneration.get()) {
                        return;
                    }

                    applyBakeResult(result, variables, currentOperation);
                });
                return null;
            });
        } catch (RejectedExecutionException e) {
            if (!resources.isClosed()) {
                throw e;
            }
        }
    }

    private void applyBakeResult(ByteArray result, TreeMap<String, ByteArray> variables, BurpOperation currentOperation) {
        if(currentOperation.equals(BurpOperation.OUTGOING)) {
            HttpRequest bakedRequest = HttpRequest.httpRequest(result);
            outputText.setRequest(bakedRequest);
            controllerMod.setRequest(bakedRequest);
            controllerMod.setResponse(null);
        } else if (currentOperation.equals(BurpOperation.INCOMING)){
            HttpResponse bakedResponse = HttpResponse.httpResponse(result);
            outputText.setResponse(bakedResponse);
            controllerMod.setRequest(null);
            controllerMod.setResponse(bakedResponse);
        }
        else{
            outputText.setContents(result);
            controllerMod.setRequest(null);
            controllerMod.setResponse(null);
            // TODO: MessageEditorController?

        }
        VariablesWindow vw = VariablesWindow.getInstance();
        if (vw.isVisible()) {
            vw.refresh(variables);
        }
        PopupVariableMenu.refresh(variables);
    }

    public ByteArray bake(ByteArray input, ByteArray /* make request available if a response is to bake (to use in RequesToResponse) */ requestToResponse) {
        VariableStore store = VariableStore.getInstance();
        try {
            store.lock();
            return this.doBake(input, requestToResponse, contentLengthCheckbox.isSelected());
        } finally {
            store.unlock();
        }
    }

    private synchronized void startAutoBakeTimer(int milliseconds) {
        if (disposed || resources.isClosed()) {
            return;
        }
        if(autoBakeTimer != null) {
            autoBakeTimer.stop();
        }

        autoBakeTimer = resources.createSwingTimer(milliseconds, event -> {
            if (inputText.isModified()) {
                autoBake();
            }
        });
        autoBakeTimer.setInitialDelay(milliseconds);
        autoBakeTimer.start();
    }

    public void autoBake() {
        if (!this.autoBake) {
            return;
        }
        this.bake(true);
    }

    public synchronized void dispose() {
        disposed = true;
        uiBakeGeneration.incrementAndGet();
        if (bakeTimer != null) {
            bakeTimer.stop();
        }
        if (autoBakeTimer != null) {
            autoBakeTimer.stop();
        }
        if (currentUiBake != null) {
            currentUiBake.cancel(true);
        }
    }

    private void saveRecipe() {
        PersistedObject savedState = BurpUtils.getInstance().getApi().persistence().extensionData();
        try {
            savedState.setString(getPersistedRecipeKey(), getStateAsJSON());
        } catch (IOException e) {
            Logger.getInstance().err(
                    "Could not save recipes to the Burp project. If you are running Burp Suite Community Edition, this behavior is expected since saving project files is exclusive to BurpSuite Pro users.");
        }
    }

    private void clear() {
        boolean previousSuppressStateChanges = this.suppressStateChanges;
        this.suppressStateChanges = true;

        try {

            int currentOperationSteps = this.operationSteps;

            if(currentOperationSteps < 10) {
                for(int i = 0; i <= (10 - currentOperationSteps) - 1; i++) {
                    insertLaneAt(currentOperationSteps);
                }
            }
            else if(currentOperationSteps > 10) {
                for(int i = currentOperationSteps - 10 - 1; i >= 0; i--) {
                    deleteLaneAt(i);
                }
            }
            
            for (int step = 0; step < this.operationSteps; step++) {
                RecipeStepPanel stepPanel = (RecipeStepPanel) this.operationLines.getComponent(step);
                int laneIndex = step + 1;
                stepPanel.setTitle("Lane " + laneIndex);
                stepPanel.clearComment();
                stepPanel.clearOperations();
            }
        } finally {
            this.suppressStateChanges = previousSuppressStateChanges;
        }

        refreshOperationLines();
        if (!this.suppressStateChanges) {
            stateChanged(new ChangeEvent(this));
        }
    }

    @Override
    public void stateChanged(ChangeEvent e) {
        if (this.initializingDefaultExample || this.suppressStateChanges) {
            return;
        }

        this.autoBake();

        if (!BurpUtils.getInstance().getApi().burpSuite().version().edition().equals(BurpSuiteEdition.COMMUNITY_EDITION)) {
            saveRecipe();
        }
    }

    public int getIndexOf(RecipeStepPanel recipeStepPanel) {
        Component[] recipeStepPanels = operationLines.getComponents();

        for(int i = 0; i < recipeStepPanels.length; i++) {
            if(recipeStepPanels[i] == recipeStepPanel) {
                return i;
            }
        }

        return -2;
    }

    private void refreshOperationLines() {
        this.operationLines.revalidate();
        this.operationLines.repaint();
    }

}


/**
 * WrapLayout — a FlowLayout that supports wrapping and correctly reports preferred/minimum sizes
 * (based on Rob Camick's WrapLayout)
 */
class WrapLayout extends FlowLayout {
    public WrapLayout() {
        super();
    }
    public WrapLayout(int align) {
        super(align);
    }
    public WrapLayout(int align, int hgap, int vgap) {
        super(align, hgap, vgap);
    }

    @Override
    public Dimension preferredLayoutSize(Container target) {
        return layoutSize(target, false);
    }

    @Override
    public Dimension minimumLayoutSize(Container target) {
        return layoutSize(target, true);
    }

    private Dimension layoutSize(Container target, boolean minimum) {
        synchronized (target.getTreeLock()) {
            int targetWidth = target.getSize().width;
            if (targetWidth <= 0) {
                // use a very large width so components are put in a single row
                targetWidth = Integer.MAX_VALUE;
            }
            Insets insets = target.getInsets();
            int hgap = getHgap();
            int vgap = getVgap();
            int maxWidth = targetWidth - (insets.left + insets.right + hgap * 2);

            Dimension dim = new Dimension(0, 0);
            int rowWidth = 0;
            int rowHeight = 0;

            int nmembers = target.getComponentCount();
            for (int i = 0; i < nmembers; i++) {
                Component m = target.getComponent(i);
                if (!m.isVisible()) {
                    continue;
                }
                Dimension d = minimum ? m.getMinimumSize() : m.getPreferredSize();
                if (rowWidth + d.width > maxWidth) {
                    // new row
                    addRow(dim, rowWidth, rowHeight, vgap);
                    rowWidth = 0;
                    rowHeight = 0;
                }
                if (rowWidth != 0) {
                    rowWidth += hgap;
                }
                rowWidth += d.width;
                rowHeight = Math.max(rowHeight, d.height);
            }
            // last row
            addRow(dim, rowWidth, rowHeight, vgap);

            dim.width += insets.left + insets.right + hgap * 2;
            dim.height += insets.top + insets.bottom + vgap * 2;

            return dim;
        }
    }

    private void addRow(Dimension dim, int rowWidth, int rowHeight, int vgap) {
        if (rowWidth > 0) {
            dim.width = Math.max(dim.width, rowWidth);
            if (dim.height > 0) {
                dim.height += vgap;
            }
            dim.height += rowHeight;
        }
    }
}
