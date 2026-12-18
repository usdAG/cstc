package de.usd.cstchef.view.ui;

import java.awt.Insets;
import java.util.function.Consumer;

import javax.swing.JButton;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;

import de.usd.cstchef.view.filter.FilterState.BurpOperation;

/** Standalone action for creating recipe panels, independent of the tab headers. */
public class AddRecipePanelButton extends JButton {
    public AddRecipePanelButton(Consumer<BurpOperation> addRecipePanel) {
        setIcon(ThemeColors.icon(AddRecipePanelButton.class.getResource("/addRecipePanel.png")));
        setToolTipText("Add new recipe panel");
        getAccessibleContext().setAccessibleName("Add new recipe panel");
        setMargin(new Insets(6, 8, 6, 8));

        JPopupMenu popup = new JPopupMenu();
        JMenuItem outgoingItem = new JMenuItem("Outgoing Requests");
        outgoingItem.addActionListener(e -> addRecipePanel.accept(BurpOperation.OUTGOING));
        JMenuItem incomingItem = new JMenuItem("Incoming Responses");
        incomingItem.addActionListener(e -> addRecipePanel.accept(BurpOperation.INCOMING));
        popup.add(outgoingItem);
        popup.add(incomingItem);
        setComponentPopupMenu(popup);
        addActionListener(e -> popup.show(this,
                Math.min(0, getWidth() - popup.getPreferredSize().width), getHeight()));
    }
}