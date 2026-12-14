package de.usd.cstchef.view.ui;

import java.awt.Component;
import java.awt.Cursor;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.dnd.DragSource;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;

import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;

import de.usd.cstchef.view.View;

/** Reorders tabs on drop; tab headers forward their mouse events to the pane. */
public class TabDragListener extends MouseAdapter {
    private final View view;
    private final JTabbedPane pane;
    private Component draggedPanel;
    private Point pressPoint;
    private boolean dragging;
    private Cursor originalCursor;

    public TabDragListener(View view) {
        this.view = view;
        this.pane = view.getTabbedPane();
    }

    @Override
    public void mousePressed(MouseEvent event) {
        reset();
        if (!SwingUtilities.isLeftMouseButton(event)) return;
        int index = pane.indexAtLocation(event.getX(), event.getY());
        if (index >= 0 && pane.isEnabledAt(index)) {
            draggedPanel = pane.getComponentAt(index);
            pressPoint = event.getPoint();
            originalCursor = pane.getCursor();
        }
    }

    @Override
    public void mouseDragged(MouseEvent event) {
        if (draggedPanel == null || (event.getModifiersEx() & MouseEvent.BUTTON1_DOWN_MASK) == 0) return;
        if (!dragging && pressPoint.distance(event.getPoint()) < DragSource.getDragThreshold()) return;
        dragging = true;
        int target = insertionIndex(event.getPoint());
        pane.setCursor(Cursor.getPredefinedCursor(target >= 0 ? Cursor.MOVE_CURSOR : Cursor.DEFAULT_CURSOR));
    }

    @Override
    public void mouseReleased(MouseEvent event) {
        int from = pane.indexOfComponent(draggedPanel);
        int target = insertionIndex(event.getPoint());
        boolean move = dragging && SwingUtilities.isLeftMouseButton(event) && from >= 0 && target >= 0;
        reset();
        // Insertion slots include the dragged tab; its removal shifts later slots left.
        if (move) view.moveRecipePanel(from, target > from ? target - 1 : target);
    }

    private int insertionIndex(Point point) {
        int index = pane.indexAtLocation(point.x, point.y);
        if (index < 0) {
            setMarker(null);
            return -1;
        }
        Rectangle bounds = pane.getBoundsAt(index);
        boolean horizontal = pane.getTabPlacement() == JTabbedPane.TOP
                || pane.getTabPlacement() == JTabbedPane.BOTTOM;
        boolean before = horizontal ? point.x < bounds.getCenterX() : point.y < bounds.getCenterY();
        if (horizontal && !pane.getComponentOrientation().isLeftToRight()) before = !before;
        if (dragging) {
            Rectangle marker;
            if (horizontal) {
                boolean left = before == pane.getComponentOrientation().isLeftToRight();
                int x = left ? bounds.x : bounds.x + bounds.width;
                marker = new Rectangle(Math.max(0, Math.min(pane.getWidth() - 3, x - 1)),
                        bounds.y, 3, bounds.height);
            } else {
                int y = before ? bounds.y : bounds.y + bounds.height;
                marker = new Rectangle(bounds.x,
                        Math.max(0, Math.min(pane.getHeight() - 3, y - 1)), bounds.width, 3);
            }
            setMarker(marker);
        }
        return before ? index : index + 1;
    }

    private void setMarker(Rectangle marker) {
        pane.putClientProperty(RecipeTabbedPane.INSERTION_MARKER, marker);
        pane.repaint();
    }

    private void reset() {
        setMarker(null);
        if (draggedPanel != null) pane.setCursor(originalCursor);
        draggedPanel = null;
        pressPoint = null;
        dragging = false;
    }
}