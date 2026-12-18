package de.usd.cstchef.view;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.ActionEvent;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;
import java.util.Vector;
import java.util.regex.Pattern;

import javax.swing.AbstractAction;
import javax.swing.AbstractCellEditor;
import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableCellEditor;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableRowSorter;

import burp.api.montoya.core.ByteArray;
import de.usd.cstchef.VariableStore;
import de.usd.cstchef.view.ui.ThemeColors;

public class VariablesWindow extends JFrame {

    private static final int DELETE_COLUMN = 2;
    private static final int MIN_ROW_HEIGHT = 36;
    private static final ImageIcon DELETE_ICON = ThemeColors.icon(
        VariablesWindow.class.getResource("/delete-variable.png"));
    private static VariablesWindow instance;

    private final DefaultTableModel model;
    private final JTable table;
    private final TableRowSorter<DefaultTableModel> sorter;
    private final JTextField searchField = new JTextField();
    private final JLabel countLabel = new JLabel();
    private final JLabel emptyLabel = new JLabel("No variables defined", JLabel.CENTER);
    private final JLabel emptyHint = new JLabel("Variables created by your recipe will appear here.", JLabel.CENTER);
    private final CardLayout cards = new CardLayout();
    private final JPanel tablePanel = new JPanel(cards);
    private final JLabel detailsLabel = new JLabel("Select a variable to inspect its full value");
    private final JTextArea detailsArea = new JTextArea();

    public static VariablesWindow getInstance() {
        if (instance == null) {
            instance = new VariablesWindow();
        }
        return instance;
    }

    private VariablesWindow() {
        super("Variables");
        setDefaultCloseOperation(JFrame.HIDE_ON_CLOSE);
        setSize(760, 560);
        setMinimumSize(new Dimension(520, 400));
        setLocationByPlatform(true);

        model = new DefaultTableModel(new String[] { "Variable name", "Value", "Delete" }, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return column == DELETE_COLUMN;
            }
        };
        table = new JTable(model);
        sorter = new TableRowSorter<>(model);
        sorter.setSortable(DELETE_COLUMN, false);
        table.setRowSorter(sorter);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 1));
        table.setRowHeight(MIN_ROW_HEIGHT);
        table.getTableHeader().setReorderingAllowed(false);
        table.getTableHeader().setPreferredSize(new Dimension(0, 32));

        DefaultTableCellRenderer nameRenderer = new DefaultTableCellRenderer();
        nameRenderer.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
        nameRenderer.setVerticalAlignment(JLabel.TOP);
        table.getColumnModel().getColumn(0).setCellRenderer(nameRenderer);
        table.getColumnModel().getColumn(0).setPreferredWidth(190);
        table.getColumnModel().getColumn(0).setMinWidth(100);
        table.getColumnModel().getColumn(1).setPreferredWidth(420);
        table.getColumnModel().getColumn(1).setCellRenderer(new WordWrapCellRenderer());

        TableColumn deleteColumn = table.getColumnModel().getColumn(DELETE_COLUMN);
        deleteColumn.setMinWidth(90);
        deleteColumn.setMaxWidth(90);
        deleteColumn.setPreferredWidth(90);
        deleteColumn.setCellRenderer(new ButtonRenderer());
        deleteColumn.setCellEditor(new ButtonEditor());
        table.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting()) {
                updateDetails();
            }
        });

        JPanel content = new JPanel(new BorderLayout(0, 12));
        content.setBorder(BorderFactory.createEmptyBorder(16, 16, 12, 16));
        content.add(createHeader(), BorderLayout.NORTH);

        JPanel emptyPanel = new JPanel(new GridBagLayout());
        JPanel emptyMessage = new JPanel(new BorderLayout(0, 8));
        emptyLabel.setFont(emptyLabel.getFont().deriveFont(Font.BOLD, 16f));
        emptyMessage.add(emptyLabel, BorderLayout.NORTH);
        emptyMessage.add(emptyHint, BorderLayout.CENTER);
        emptyPanel.add(emptyMessage);
        tablePanel.add(new JScrollPane(table), "table");
        tablePanel.add(emptyPanel, "empty");

        detailsArea.setEditable(false);
        detailsArea.setLineWrap(true);
        detailsArea.setWrapStyleWord(true);
        detailsArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, table.getFont().getSize()));
        detailsArea.setMargin(new Insets(8, 10, 8, 10));
        detailsArea.getAccessibleContext().setAccessibleName("Full variable value");
        JPanel detailsPanel = new JPanel(new BorderLayout(0, 6));
        detailsPanel.add(detailsLabel, BorderLayout.NORTH);
        detailsPanel.add(new JScrollPane(detailsArea), BorderLayout.CENTER);
        detailsPanel.setMinimumSize(new Dimension(0, 90));

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tablePanel, detailsPanel);
        splitPane.setBorder(BorderFactory.createEmptyBorder());
        splitPane.setResizeWeight(0.75);
        splitPane.setDividerLocation(300);
        content.add(splitPane, BorderLayout.CENTER);
        content.add(new JLabel("Select a row to inspect its value. Select text below to copy it."), BorderLayout.SOUTH);
        setContentPane(content);
        getRootPane().getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
            .put(KeyStroke.getKeyStroke("ESCAPE"), "close");
        getRootPane().getActionMap().put("close", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent event) {
                setVisible(false);
            }
        });
        updateState();
    }

    private JPanel createHeader() {
        JPanel header = new JPanel(new BorderLayout(0, 12));
        JPanel heading = new JPanel(new BorderLayout());
        JLabel title = new JLabel("Variables");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 20f));
        heading.add(title, BorderLayout.WEST);
        heading.add(countLabel, BorderLayout.EAST);
        header.add(heading, BorderLayout.NORTH);

        JPanel searchPanel = new JPanel(new BorderLayout(8, 0));
        JLabel searchLabel = new JLabel("Search:");
        searchLabel.setLabelFor(searchField);
        searchField.setToolTipText("Filter by variable name or value (case-insensitive)");
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent event) {
                filterVariables();
            }

            @Override
            public void removeUpdate(DocumentEvent event) {
                filterVariables();
            }

            @Override
            public void changedUpdate(DocumentEvent event) {
                filterVariables();
            }
        });
        JButton clearButton = new JButton("Clear");
        clearButton.setToolTipText("Clear the search filter");
        clearButton.addActionListener(event -> {
            searchField.setText("");
            searchField.requestFocusInWindow();
        });
        searchPanel.add(searchLabel, BorderLayout.WEST);
        searchPanel.add(searchField, BorderLayout.CENTER);
        searchPanel.add(clearButton, BorderLayout.EAST);
        header.add(searchPanel, BorderLayout.CENTER);
        return header;
    }

    private void filterVariables() {
        cancelEditing();
        String query = searchField.getText();
        sorter.setRowFilter(query.isEmpty() ? null
            : RowFilter.regexFilter("(?iu)" + Pattern.quote(query), 0, 1));
        updateState();
    }

    public void refresh(TreeMap<String, ByteArray> variables) {
        TreeMap<String, ByteArray> snapshot = new TreeMap<>();
        snapshot.putAll(variables);
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(() -> refresh(snapshot));
            return;
        }
        String selectedName = table.getSelectedRow() < 0 ? null
            : (String) table.getValueAt(table.getSelectedRow(), 0);
        cancelEditing();
        table.clearSelection();
        Object[][] rows = new Object[snapshot.size()][3];
        int row = 0;
        for (Map.Entry<String, ByteArray> variable : snapshot.entrySet()) {
            rows[row++] = new Object[] { variable.getKey(), variable.getValue().toString(), DELETE_ICON };
        }
        // A data-change event preserves filters, sort keys, and column configuration.
        model.getDataVector().clear();
        for (Object[] values : rows) {
            Vector<Object> valuesVector = new Vector<>();
            Collections.addAll(valuesVector, values);
            model.getDataVector().add(valuesVector);
        }
        model.fireTableDataChanged();
        updateState();
        if (selectedName != null) {
            for (int index = 0; index < table.getRowCount(); index++) {
                if (selectedName.equals(table.getValueAt(index, 0))) {
                    table.setRowSelectionInterval(index, index);
                    break;
                }
            }
        }
    }

    private void cancelEditing() {
        if (table.isEditing()) {
            table.getCellEditor().cancelCellEditing();
        }
    }

    private void updateState() {
        int total = model.getRowCount();
        int visible = table.getRowCount();
        countLabel.setText(visible == total ? total + (total == 1 ? " variable" : " variables")
            : visible + " of " + total + " variables");
        emptyLabel.setText(total == 0 ? "No variables defined" : "No matching variables");
        emptyHint.setText(total == 0 ? "Variables created by your recipe will appear here."
            : "Try a different search or clear the filter.");
        cards.show(tablePanel, visible == 0 ? "empty" : "table");
        updateDetails();
    }

    private void updateDetails() {
        int row = table.getSelectedRow();
        if (row >= table.getRowCount()) {
            row = -1;
        }
        detailsLabel.setText(row < 0 ? "Select a variable to inspect its full value"
            : "Value of " + table.getValueAt(row, 0));
        detailsArea.setText(row < 0 ? "" : table.getValueAt(row, 1).toString());
        detailsArea.setCaretPosition(0);
    }

    private JButton createDeleteButton() {
        JButton button = new JButton("Delete", DELETE_ICON);
        button.setMargin(new Insets(2, 4, 2, 4));
        button.setToolTipText("Remove this variable from the variable store");
        return button;
    }

    private class ButtonRenderer implements TableCellRenderer {
        private final JButton button = createDeleteButton();

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
            boolean hasFocus, int row, int column) {
            button.setBackground(isSelected ? table.getSelectionBackground() : table.getBackground());
            button.setForeground(isSelected ? table.getSelectionForeground() : table.getForeground());
            return button;
        }
    }

    private class ButtonEditor extends AbstractCellEditor implements TableCellEditor {
        private final JButton button = createDeleteButton();
        private String variableName;

        private ButtonEditor() {
            button.addActionListener(event -> {
                String name = variableName;
                fireEditingCanceled();
                for (int row = 0; row < model.getRowCount(); row++) {
                    if (model.getValueAt(row, 0).equals(name)) {
                        VariableStore.getInstance().removeVariable(name);
                        model.removeRow(row);
                        break;
                    }
                }
                updateState();
            });
        }

        @Override
        public Component getTableCellEditorComponent(JTable table, Object value, boolean isSelected,
            int row, int column) {
            variableName = (String) table.getValueAt(row, 0);
            return button;
        }

        @Override
        public Object getCellEditorValue() {
            return DELETE_ICON;
        }
    }

    private class WordWrapCellRenderer extends JTextArea implements TableCellRenderer {
        private WordWrapCellRenderer() {
            setLineWrap(true);
            setWrapStyleWord(true);
            setMargin(new Insets(6, 10, 6, 10));
            setFont(new Font(Font.MONOSPACED, Font.PLAIN, table.getFont().getSize()));
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
            boolean hasFocus, int row, int column) {
            setText(value == null ? "" : value.toString());
            setBackground(isSelected ? table.getSelectionBackground() : table.getBackground());
            setForeground(isSelected ? table.getSelectionForeground() : table.getForeground());
            setSize(Math.max(1, table.getColumnModel().getColumn(column).getWidth()), Short.MAX_VALUE);
            int height = Math.max(MIN_ROW_HEIGHT, Math.min(120, getPreferredSize().height));
            if (table.getRowHeight(row) != height) {
                table.setRowHeight(row, height);
            }
            return this;
        }
    }
}