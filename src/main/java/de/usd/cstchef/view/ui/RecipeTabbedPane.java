package de.usd.cstchef.view.ui;

import java.awt.Color;
import java.awt.Graphics;
import java.awt.Rectangle;

import javax.swing.JTabbedPane;
import javax.swing.UIManager;

/** Paints the insertion marker above the tab headers without changing their layout. */
public class RecipeTabbedPane extends JTabbedPane {
    public static final String INSERTION_MARKER = "recipeTabInsertionMarker";

    @Override
    protected void paintChildren(Graphics graphics) {
        super.paintChildren(graphics);
        Rectangle marker = (Rectangle) getClientProperty(INSERTION_MARKER);
        if (marker != null) {
            Graphics overlay = graphics.create();
            try {
                Color color = UIManager.getColor("Component.focusColor");
                overlay.setColor(color != null ? color : getForeground());
                overlay.fillRect(marker.x, marker.y, marker.width, marker.height);
            } finally {
                overlay.dispose();
            }
        }
    }
}