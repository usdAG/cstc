package de.usd.cstchef.view.ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Insets;
import java.awt.Rectangle;

import javax.swing.JButton;
import javax.swing.BorderFactory;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;

/** Keeps the standalone add action immediately after the last recipe tab. */
public class RecipeTabsPanel extends JPanel {
    private static final int BUTTON_GAP = 6;
    private final JTabbedPane tabs;
    private final JButton addButton;

    public RecipeTabsPanel(JTabbedPane tabs, JButton addButton) {
        super(new BorderLayout());
        this.tabs = tabs;
        this.addButton = addButton;
        setBorder(BorderFactory.createEmptyBorder(0, 0, 0, BUTTON_GAP));
        add(tabs, BorderLayout.CENTER);
        add(addButton, BorderLayout.EAST);
        setComponentZOrder(addButton, 0);
    }

    @Override
    public void doLayout() {
        super.doLayout();
        // Reserve enough room even when the tabs wrap onto multiple rows.
        tabs.doLayout();
        Dimension size = addButton.getPreferredSize();
        Insets insets = getInsets();
        int x = tabs.getX() + tabs.getInsets().left;
        int y = insets.top + 2;
        int height = size.height;
        if (tabs.getTabCount() > 0) {
            Rectangle lastTab = tabs.getBoundsAt(tabs.getTabCount() - 1);
            x = tabs.getX() + lastTab.x + lastTab.width + BUTTON_GAP;
            height = Math.min(size.height, lastTab.height);
            y = tabs.getY() + lastTab.y + (lastTab.height - height) / 2;
        }
        addButton.setBounds(x, y, size.width, height);
    }
}