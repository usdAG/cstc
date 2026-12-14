package de.usd.cstchef.view.ui;

import javax.swing.*;
import javax.swing.plaf.basic.BasicButtonUI;

import burp.BurpUtils;
import de.usd.cstchef.view.RecipePanel;
import de.usd.cstchef.view.View;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;

import java.awt.*;
import java.awt.event.*;

/**
 * Component to be used as tabComponent;
 * Contains a JLabel to show the text 
 * JButtons to close the tab it belongs to or add one 
 */ 
public class ButtonTabComponent extends JPanel {
    private View view;
    private JTabbedPane pane;
    private final JPopupMenu popup = new JPopupMenu();


    public ButtonTabComponent(View view, ButtonType buttonType, String title) {
        //unset default FlowLayout' gaps
        super(new FlowLayout(FlowLayout.LEFT, 0, 0));
        this.view = view;
        this.pane = this.view.getTabbedPane();
        setOpaque(false);

        JLabel label = new JLabel(title);
        label.setToolTipText("Double-click to rename; drag to reorder this tab");
        TabMouseAdapter labelMouseAdapter = new TabMouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                super.mouseClicked(e);
                int index = pane.indexOfTabComponent(ButtonTabComponent.this);
                if(SwingUtilities.isLeftMouseButton(e) && e.getClickCount() == 2 && index >= 0) {
                    String newName = JOptionPane.showInputDialog(
                            BurpUtils.getInstance().getApi().userInterface().swingUtils().suiteFrame(), "New name: ");
                    if(newName != null && !newName.isBlank()) {
                        view.getRecipePanelAtIndex(index).setRecipeName(newName);
                        pane.setTitleAt(index, newName);
                        label.setText(newName);
                        view.saveRecipePanelChanges();
                    }
                }
            }
        };
        label.addMouseListener(labelMouseAdapter);
        label.addMouseMotionListener(labelMouseAdapter);
        TabMouseAdapter headerMouseAdapter = new TabMouseAdapter();
        addMouseListener(headerMouseAdapter);
        addMouseMotionListener(headerMouseAdapter);
        JMenuItem outgoingItem = new JMenuItem("Outgoing Requests");
        outgoingItem.addActionListener(e -> addRecipePanel(BurpOperation.OUTGOING));
        JMenuItem incomingItem = new JMenuItem("Incoming Responses");
        incomingItem.addActionListener(e -> addRecipePanel(BurpOperation.INCOMING));
        popup.add(outgoingItem);
        popup.add(incomingItem);

        //add more space between the label and the button
        label.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 15));

        add(label);

        switch(buttonType) {
            case NONE:
                break;
            case ADD:
                add(new AddButton());
                break;
            case CLOSE:
                add(new CloseButton());
                break;
            case CLOSEANDADD:
                add(new CloseButton());
                add(new AddButton());
                break;
        }

        //add more space to the top of the component
        setBorder(BorderFactory.createEmptyBorder(2, 0, 0, 0));
    }

    private void addRecipePanel(BurpOperation operation) {
        RecipePanel panel = new RecipePanel(operation, "Recipe " + (view.getNumOfRecipePanels() + 1));
        panel.disableAutobakeIfFilterActive();
        view.addRecipePanel(panel);
        view.saveRecipePanelChanges();
    }

    private class CloseButton extends JButton implements ActionListener {
        public CloseButton() {
            int size = 17;
            setPreferredSize(new Dimension(size, size));
            setToolTipText("Close this tab");
            setIcon(ThemeColors.icon(ButtonTabComponent.class.getResource("/closeRecipePanel.png")));
            setUI(new BasicButtonUI());
            setContentAreaFilled(false);
            setFocusable(false);
            setBorder(BorderFactory.createEtchedBorder());
            setBorderPainted(false);
            addMouseListener(closeButtonMouseListener);
            setRolloverEnabled(true);
            addActionListener(this);
        }

        public void actionPerformed(ActionEvent e) {
            int i = pane.indexOfTabComponent(ButtonTabComponent.this);
            
            if(i >= 0 && view.isRecipePanelCloseable(i)) {
                view.removeRecipePanel(i);
                view.saveRecipePanelChanges();
            }
        }

        //we don't want to update UI for this button
        public void updateUI() {
        }

    }

    private class AddButton extends JButton implements ActionListener {
        public AddButton() {
            int size = 17;
            setPreferredSize(new Dimension(size, size));
            setToolTipText("Add new tab");
            setIcon(ThemeColors.icon(ButtonTabComponent.class.getResource("/addRecipePanel.png")));
            setUI(new BasicButtonUI());
            setContentAreaFilled(false);
            setFocusable(false);
            setBorder(BorderFactory.createEtchedBorder());
            setBorderPainted(false);
            addMouseListener(addButtonMouseListener);
            setRolloverEnabled(true);
            addActionListener(this);
        }

            public void actionPerformed(ActionEvent e) {
        }

        //we don't want to update UI for this button
        public void updateUI() {
        }

    }

    private final static MouseListener closeButtonMouseListener = new MouseAdapter() {
        public void mouseEntered(MouseEvent e) {
            Component component = e.getComponent();
            if (component instanceof AbstractButton) {
                AbstractButton button = (AbstractButton) component;
                button.setBorderPainted(true);
            }
        }

        public void mouseExited(MouseEvent e) {
            Component component = e.getComponent();
            if (component instanceof AbstractButton) {
                AbstractButton button = (AbstractButton) component;
                button.setBorderPainted(false);
            }
        }
    };

    private final MouseListener addButtonMouseListener = new MouseAdapter() {
        public void mouseEntered(MouseEvent e) {
            Component component = e.getComponent();
            if (component instanceof AbstractButton) {
                AbstractButton button = (AbstractButton) component;
                button.setBorderPainted(true);
            }
        }

        public void mouseExited(MouseEvent e) {
            Component component = e.getComponent();
            if (component instanceof AbstractButton) {
                AbstractButton button = (AbstractButton) component;
                button.setBorderPainted(false);
            }
        }

        public void mousePressed(MouseEvent e) {
            popup.show(e.getComponent(), e.getX(), e.getY());
        }
    };

    static class TabMouseAdapter extends MouseAdapter {
        @Override
        public void mouseDragged(MouseEvent e) {
            redispatch(e);
        }

        @Override
        public void mouseMoved(MouseEvent e) {
            redispatch(e);
        }
    
        @Override
        public void mouseClicked(MouseEvent e) {
            redispatch(e);
        }

        @Override
        public void mousePressed(MouseEvent e) {
            redispatch(e);
        }

        @Override
        public void mouseReleased(MouseEvent e) {
            redispatch(e);
        }

        @Override
        public void mouseEntered(MouseEvent e) {
            redispatch(e);
        }

        @Override
        public void mouseExited(MouseEvent e) {
            redispatch(e);
        }

        private void redispatch(MouseEvent e) {
        
            Component source = e.getComponent();
            Component target = source.getParent();
            while (true) {
            
                if (target == null) {
                
                    break;
                }
                if (target instanceof JTabbedPane) {
                
                    break;
                }
                target = target.getParent();
            }
            if (target != null) {
            
                MouseEvent targetEvent =
                    SwingUtilities.convertMouseEvent(source, e, target);
                target.dispatchEvent(targetEvent);
            }
        }
    }
}