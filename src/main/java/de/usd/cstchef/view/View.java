package de.usd.cstchef.view;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.security.Security;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

import javax.swing.JFrame;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.WindowConstants;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import com.fasterxml.jackson.databind.ObjectMapper;

import burp.BurpUtils;
import burp.Logger;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.ui.hotkey.HotKey;
import de.usd.cstchef.view.filter.FilterState;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;
import de.usd.cstchef.view.ui.ButtonTabComponent;
import de.usd.cstchef.view.ui.AddRecipePanelButton;
import de.usd.cstchef.view.ui.ButtonType;
import de.usd.cstchef.view.ui.NotificationMenu;
import de.usd.cstchef.view.ui.TabDragListener;
import de.usd.cstchef.view.ui.RecipeTabbedPane;
import de.usd.cstchef.view.ui.RecipeTabsPanel;
import de.usd.cstchef.view.ui.ThemeColors;

public class View extends JPanel {

    private final List<RecipePanel> recipePanels = new CopyOnWriteArrayList<RecipePanel>();
    private final Set<String> defaultRecipePanelIds = new HashSet<>();

    private JTabbedPane tabbedPane = new RecipeTabbedPane();

    private String[] recipePanelNames = { "Outgoing Requests", "Incoming Responses", "Formatting" };

    private NotificationMenu cstcMenu = new NotificationMenu("CSTC", false);

    public View(){
        this(new FilterState());
    }

    public View(FilterState state) {
        Security.addProvider(new BouncyCastleProvider());

        this.setLayout(new BorderLayout());

        recipePanels.add(new RecipePanel(BurpOperation.OUTGOING, recipePanelNames[0]));
        recipePanels.add(new RecipePanel(BurpOperation.INCOMING, recipePanelNames[1]));
        recipePanels.add(new RecipePanel(BurpOperation.FORMAT, recipePanelNames[2]));
        for (RecipePanel panel : recipePanels) {
            defaultRecipePanelIds.add(panel.getPersistenceId());
        }

        
        TabDragListener tabDragListener = new TabDragListener(this);
        tabbedPane.addMouseListener(tabDragListener);
        tabbedPane.addMouseMotionListener(tabDragListener);

        for(int i = 0; i < 3; i++) {
            tabbedPane.add(recipePanels.get(i).getRecipeName(), recipePanels.get(i));
        }

        setupTabButtonsAfterRestore();
        
        tabbedPane.setBackgroundAt(0, getColor(BurpOperation.OUTGOING));
        tabbedPane.setBackgroundAt(1, getColor(BurpOperation.INCOMING));

        AddRecipePanelButton addButton = new AddRecipePanelButton(this::createRecipePanel);
        this.add(new RecipeTabsPanel(tabbedPane, addButton), BorderLayout.CENTER);

        Object[] options = { "Close" };
        JMenuItem openFilterDialogItem = new JMenuItem("Filter Dialog");
        openFilterDialogItem.addActionListener(e -> {
            JOptionPane.showOptionDialog(BurpUtils.getInstance().getApi().userInterface().swingUtils().suiteFrame(),
                    RequestFilterDialog.getInstance(), "Request Filter",
                    JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, options, options[0]);

            if (!BurpUtils.getInstance().getApi().burpSuite().version().edition()
                    .equals(BurpSuiteEdition.COMMUNITY_EDITION)) {
                saveFilterState();
            }
        });

        cstcMenu.add(openFilterDialogItem);

        BurpUtils.getInstance().getApi().userInterface().menuBar().registerMenu(cstcMenu);
        BurpUtils.getInstance().getApi().userInterface().registerHotKeyHandler(
                HotKey.hotKey("Open Filter Dialog", "Ctrl+Shift+F"), event -> openFilterDialogItem.doClick());
    }

    public JTabbedPane getTabbedPane() {
        return this.tabbedPane;
    }

    public void setupTabButtonsAfterRestore() {
        for(int i = 0; i < recipePanels.size(); i++) {
            boolean closeable = isRecipePanelCloseable(i);
            ButtonType type = closeable ? ButtonType.CLOSE : ButtonType.NONE;
            initTabButton(i, type, recipePanels.get(i).getRecipeName());
        }
    }

    public boolean isRecipePanelCloseable(int index) {
        return !defaultRecipePanelIds.contains(recipePanels.get(index).getPersistenceId());
    }

    public void restoreDefaultRecipePanelIds(List<String> ids) {
        defaultRecipePanelIds.clear();
        if (ids != null) {
            defaultRecipePanelIds.addAll(ids);
        } else {
            // Older projects always stored the three standard panels first.
            for (int i = 0; i < Math.min(3, recipePanels.size()); i++) {
                defaultRecipePanelIds.add(recipePanels.get(i).getPersistenceId());
            }
        }
        setupTabButtonsAfterRestore();
    }

    public RecipePanel getFormattingRecipePanel() {
        return recipePanels.stream().filter(panel -> panel.getOperation() == BurpOperation.FORMAT)
                .findFirst().orElseThrow(() -> new IllegalStateException("No formatting panel available"));
    }

    public void moveRecipePanel(int fromIndex, int toIndex) {
        if (fromIndex < 0 || toIndex < 0 || fromIndex >= recipePanels.size()
                || toIndex >= recipePanels.size() || fromIndex == toIndex) {
            return;
        }
        Component selected = tabbedPane.getSelectedComponent();
        RecipePanel panel = recipePanels.get(fromIndex);
        String tooltip = tabbedPane.getToolTipTextAt(fromIndex);
        Color foreground = tabbedPane.getForegroundAt(fromIndex);
        Color background = tabbedPane.getBackgroundAt(fromIndex);
        javax.swing.Icon icon = tabbedPane.getIconAt(fromIndex);
        boolean enabled = tabbedPane.isEnabledAt(fromIndex);
        recipePanels.remove(fromIndex);
        recipePanels.add(toIndex, panel);
        tabbedPane.removeTabAt(fromIndex);
        tabbedPane.insertTab(panel.getRecipeName(), icon, panel, tooltip, toIndex);
        tabbedPane.setForegroundAt(toIndex, foreground);
        tabbedPane.setBackgroundAt(toIndex, background);
        tabbedPane.setEnabledAt(toIndex, enabled);
        setupTabButtonsAfterRestore();
        tabbedPane.setSelectedComponent(selected);
        RequestFilterDialog.getInstance().updateFilterSettings();
        saveRecipePanelChanges();
    }

    public void clearRecipePanels() {
        for (RecipePanel recipePanel : recipePanels) {
            recipePanel.dispose();
            BurpUtils.getInstance().getFilterState().removeRecipePanel(recipePanel.getRecipeName(), recipePanel.getOperation());
        }
        recipePanels.clear();
        defaultRecipePanelIds.clear();
        tabbedPane.removeAll();
        RequestFilterDialog.getInstance().updateFilterSettings();
    }

    public void removeRecipePanel(int i) {
        if (!isRecipePanelCloseable(i)) {
            return;
        }
        RecipePanel recipePanel = recipePanels.remove(i);
        tabbedPane.removeTabAt(i);
        setupTabButtonsAfterRestore();
        recipePanel.dispose();
        BurpUtils.getInstance().getFilterState().removeRecipePanel(recipePanel.getRecipeName(), recipePanel.getOperation());
        RequestFilterDialog.getInstance().updateFilterSettings();
        updateInactiveWarnings();
    }

    public RecipePanel createRecipePanel(BurpOperation operation) {
        int number = getNumOfRecipePanels() + 1;
        String name = "Recipe " + number;
        Set<String> names = recipePanels.stream().map(RecipePanel::getRecipeName).collect(Collectors.toSet());
        while (names.contains(name)) {
            name = "Recipe " + ++number;
        }
        RecipePanel panel = new RecipePanel(operation, name);
        panel.disableAutobakeIfFilterActive();
        addRecipePanel(panel);
        saveRecipePanelChanges();
        return panel;
    }

    public void addRecipePanel(RecipePanel recipePanel) {
        recipePanels.add(recipePanel);
        BurpUtils.getInstance().getFilterState().registerRecipePanel(recipePanel.getRecipeName(), recipePanel.getOperation());
        tabbedPane.add(recipePanel.getRecipeName(), recipePanel);

        tabbedPane.setBackgroundAt(recipePanels.size() - 1, getColor(recipePanel.getOperation()));
        setupTabButtonsAfterRestore();
        RequestFilterDialog.getInstance().updateFilterSettings();
        updateInactiveWarnings();
    }

    public int getNumOfRecipePanels() {
        return recipePanels.size();
    }

    public RecipePanel getRecipePanelAtIndex(int n) {
        return recipePanels.get(n);
    }

    public List<RecipePanel> getFilterableRecipePanels() {
        return recipePanels.stream()
                .filter(recipePanel -> !recipePanel.getOperation().equals(BurpOperation.FORMAT))
                .collect(Collectors.toList());
    }

    public void initTabButton(int i, ButtonType buttonType, String title) {
        tabbedPane.setTabComponentAt(i,
                 new ButtonTabComponent(this, buttonType, title));
    }

    public Color getColor(BurpOperation operation) {
        return ThemeColors.tabBackground(operation == BurpOperation.OUTGOING, operation == BurpOperation.INCOMING);
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (recipePanels != null && tabbedPane != null) {
            for (int i = 0; i < recipePanels.size(); i++) {
                tabbedPane.setBackgroundAt(i, getColor(recipePanels.get(i).getOperation()));
            }
        }
    }

    public static void main(String[] args) {
        JFrame frame = new JFrame("CSTC");
        frame.setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        View view = new View();

        frame.setContentPane(view);
        frame.setSize(800, 600);
        frame.setVisible(true);
//        frame.setExtendedState(java.awt.Frame.MAXIMIZED_BOTH);
    }

    public void updateInactiveWarnings() {
        boolean filterActive = false;

        for(int i = 0; i < recipePanels.size(); i++) {
            if(!recipePanels.get(i).getOperation().equals(BurpOperation.FORMAT)) {
                recipePanels.get(i).showInactiveWarning();
                if(BurpUtils.getInstance().getFilterState().hasActiveFilters(recipePanels.get(i).getOperation(), recipePanels.get(i).getRecipeName())) {
                    recipePanels.get(i).hideInactiveWarning();
                    filterActive = true;
                }
            }
        }

        cstcMenu.setText("CSTC");
        cstcMenu.setNotificationVisible(filterActive);
        cstcMenu.setForeground(filterActive ? new Color(0xff6633) : null);
    }

    public void preventRaceConditionOnVariables() {
        for(int i = 0; i < recipePanels.size(); i++) {
            recipePanels.get(i).disableAutobakeIfFilterActive();
        }
    }

    public void saveRecipePanelChanges() {
        if (!BurpUtils.getInstance().getApi().burpSuite().version().edition().equals(BurpSuiteEdition.COMMUNITY_EDITION)) {
            PersistedObject savedState = BurpUtils.getInstance().getApi().persistence().extensionData();
            PersistedList<String> listOfRecipePanels = PersistedList.persistedStringList();
            for(int i = 0; i < recipePanels.size(); i++) {
                listOfRecipePanels.add(getRecipePanelAtIndex(i).getRecipeName());
                listOfRecipePanels.add(getRecipePanelAtIndex(i).getOperation().toString());
                listOfRecipePanels.add(getRecipePanelAtIndex(i).getPersistenceId());
            }
            savedState.setStringList("listOfRecipePanels", listOfRecipePanels);
            PersistedList<String> defaultIds = PersistedList.persistedStringList();
            defaultIds.addAll(defaultRecipePanelIds);
            savedState.setStringList("defaultRecipePanelIds", defaultIds);
        }
    }

    public void saveFilterState() {
        PersistedObject savedState = BurpUtils.getInstance().getApi().persistence().extensionData();
        try {
            savedState.setString("FilterState",
                    new ObjectMapper().writeValueAsString(BurpUtils.getInstance().getFilterState()));
        } catch (Exception e) {
            Logger.getInstance().err(
                    "Could not save the filter state to the Burp project. If you are running Burp Suite Community Edition, this behavior is expected since saving project files is exclusive to BurpSuite Pro users.\n"
                            + e.getMessage());
        }
    }
}
