package de.usd.cstchef.view.ui;

import javax.swing.*;
import javax.swing.plaf.basic.BasicButtonUI;

import burp.BurpUtils;
import de.usd.cstchef.view.View;

import java.awt.*;
import java.awt.event.*;

/**
 * Component to be used as tabComponent;
 * Contains a JLabel to show the text 
 * JButton to close the tab it belongs to
 */ 
public class ButtonTabComponent extends JPanel {
    private View view;
    private JTabbedPane pane;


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

        //add more space between the label and the button
        label.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 15));

        add(label);

        switch(buttonType) {
            case NONE:
                break;
            case CLOSE:
                add(new CloseButton());
                break;
        }

        //add more space to the top of the component
        setBorder(BorderFactory.createEmptyBorder(2, 0, 0, 0));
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