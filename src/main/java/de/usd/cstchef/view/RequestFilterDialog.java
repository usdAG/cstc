package de.usd.cstchef.view;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GraphicsEnvironment;
import java.awt.GridLayout;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import javax.swing.BorderFactory;
import javax.swing.DropMode;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.TransferHandler;
import javax.swing.table.AbstractTableModel;

import burp.BurpUtils;
import burp.api.montoya.core.ToolType;
import de.usd.cstchef.view.filter.Filter;
import de.usd.cstchef.view.filter.FilterState;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;

public class RequestFilterDialog extends JPanel {
    private static RequestFilterDialog instance = null;
    private static final List<String> FILTER_LABELS = Arrays.asList(
            "Proxy", "Repeater", "Scanner", "Intruder", "Extender", "Sequencer");
    private static final List<ToolType> TOOL_TYPES = Arrays.asList(
            ToolType.PROXY, ToolType.REPEATER, ToolType.SCANNER,
            ToolType.INTRUDER, ToolType.EXTENSIONS, ToolType.SEQUENCER);
    private static final DataFlavor RECIPE_FLAVOR = new DataFlavor(RecipeTransfer.class, "CSTC recipe order");

    private final Supplier<FilterState> filterState;
    private final Function<BurpOperation, List<String>> recipeNames;
    private final Runnable settingsChanged;
    private final List<OperationPanel> operationPanels = new ArrayList<>();

    public static RequestFilterDialog getInstance() {
        if (instance == null) instance = new RequestFilterDialog();
        return instance;
    }

    private RequestFilterDialog() {
        this(() -> BurpUtils.getInstance().getFilterState(),
                operation -> BurpUtils.getInstance().getView().getFilterableRecipePanels().stream()
                        .filter(panel -> panel.getOperation() == operation)
                        .map(RecipePanel::getRecipeName).collect(Collectors.toList()),
                () -> {
                    BurpUtils.getInstance().getView().preventRaceConditionOnVariables();
                    BurpUtils.getInstance().getView().updateInactiveWarnings();
                });
    }

    RequestFilterDialog(Supplier<FilterState> filterState,
            Function<BurpOperation, List<String>> recipeNames, Runnable settingsChanged) {
        this.filterState = filterState;
        this.recipeNames = recipeNames;
        this.settingsChanged = settingsChanged;
        setLayout(new BorderLayout(0, 12));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        add(new JLabel("Drag recipes into bake order within each direction. Enable them per tool using the checkboxes."),
                BorderLayout.NORTH);
        JPanel operations = new JPanel(new GridLayout(2, 1, 0, 12));
        for (BurpOperation operation : Arrays.asList(BurpOperation.OUTGOING, BurpOperation.INCOMING)) {
            OperationPanel panel = new OperationPanel(operation);
            operationPanels.add(panel);
            operations.add(panel);
        }
        add(operations, BorderLayout.CENTER);
    }

    public void updateFilterSettings() {
        operationPanels.forEach(OperationPanel::rebuild);
    }

    public LinkedHashMap<Filter, Boolean> getFilterMask(BurpOperation operation, String recipePanelName) {
        return filterState.get().getFilterMask(operation, recipePanelName);
    }

    private static class RecipeRow {
        private final BurpOperation operation;
        private final String name;

        private RecipeRow(BurpOperation operation, String name) {
            this.operation = operation;
            this.name = name;
        }
    }

    private static class RecipeTransfer implements Transferable {
        private final JTable source;
        private final RecipeRow row;

        private RecipeTransfer(JTable source, RecipeRow row) {
            this.source = source;
            this.row = row;
        }

        @Override
        public DataFlavor[] getTransferDataFlavors() { return new DataFlavor[] { RECIPE_FLAVOR }; }

        @Override
        public boolean isDataFlavorSupported(DataFlavor flavor) { return RECIPE_FLAVOR.equals(flavor); }

        @Override
        public Object getTransferData(DataFlavor flavor) throws UnsupportedFlavorException {
            if (!isDataFlavorSupported(flavor)) throw new UnsupportedFlavorException(flavor);
            return this;
        }
    }

    private class OperationPanel extends JPanel {
        private final BurpOperation operation;
        private final List<RecipeRow> rows = new ArrayList<>();
        private final RecipeTableModel model = new RecipeTableModel();
        private final JTable table = new JTable(model);
        private final JButton up = new JButton("Move up");
        private final JButton down = new JButton("Move down");

        private OperationPanel(BurpOperation operation) {
            this.operation = operation;
            setLayout(new BorderLayout(0, 8));
            setBorder(BorderFactory.createTitledBorder(operation == BurpOperation.OUTGOING
                    ? "Outgoing requests" : "Incoming responses"));
            table.setRowHeight(30);
            table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            table.setFillsViewportHeight(true);
            table.getTableHeader().setReorderingAllowed(false);
            table.getAccessibleContext().setAccessibleName(operation + " recipe bake order and tool activation");
            table.getColumnModel().getColumn(0).setPreferredWidth(50);
            table.getColumnModel().getColumn(1).setPreferredWidth(220);
            table.setDropMode(DropMode.INSERT_ROWS);
            table.setTransferHandler(new RecipeOrderTransferHandler());
            if (!GraphicsEnvironment.isHeadless()) table.setDragEnabled(true);
            table.setPreferredScrollableViewportSize(new Dimension(850, 180));
            add(new JScrollPane(table), BorderLayout.CENTER);
            JPanel buttons = new JPanel(new GridLayout(1, 2, 8, 0));
            buttons.add(up);
            buttons.add(down);
            add(buttons, BorderLayout.SOUTH);
            table.getSelectionModel().addListSelectionListener(event -> updateButtons());
            up.addActionListener(event -> move(table.getSelectedRow() - 1));
            down.addActionListener(event -> move(table.getSelectedRow() + 1));
            rebuild();
        }

        private void rebuild() {
            RecipeRow selected = table.getSelectedRow() >= 0 && table.getSelectedRow() < rows.size()
                    ? rows.get(table.getSelectedRow()) : null;
            rows.clear();
            for (String name : recipeNames.apply(operation)) {
                filterState.get().registerRecipePanel(name, operation);
                rows.add(new RecipeRow(operation, name));
            }
            rows.sort(Comparator.comparingInt(row -> filterState.get().getRecipeOrder(row.operation, row.name)));
            model.fireTableDataChanged();
            if (selected != null) {
                for (int index = 0; index < rows.size(); index++) {
                    RecipeRow row = rows.get(index);
                    if (row.operation == selected.operation && row.name.equals(selected.name)) {
                        table.setRowSelectionInterval(index, index);
                        break;
                    }
                }
            }
            updateButtons();
        }

        private void updateButtons() {
            int index = table.getSelectedRow();
            up.setEnabled(index > 0);
            down.setEnabled(index >= 0 && index < rows.size() - 1);
        }

        private boolean move(int target) {
            int from = table.getSelectedRow();
            if (from < 0 || target < 0 || target >= rows.size() || from == target) return false;
            RecipeRow row = rows.get(from);
            RecipeRow destination = rows.get(target);
            int position = filterState.get().getRecipeOrder(destination.operation, destination.name);
            if (!filterState.get().moveRecipe(row.operation, row.name, position)) return false;
            settingsChanged.run();
            rebuild();
            table.scrollRectToVisible(table.getCellRect(table.getSelectedRow(), 0, true));
            table.requestFocusInWindow();
            return true;
        }

        private class RecipeTableModel extends AbstractTableModel {
            @Override
            public int getRowCount() { return rows.size(); }

            @Override
            public int getColumnCount() { return 2 + TOOL_TYPES.size(); }

            @Override
            public String getColumnName(int column) {
                return column == 0 ? "Order" : column == 1 ? "Recipe" : FILTER_LABELS.get(column - 2);
            }

            @Override
            public Class<?> getColumnClass(int column) {
                return column == 0 ? Integer.class : column < 2 ? String.class : Boolean.class;
            }

            @Override
            public boolean isCellEditable(int row, int column) { return column >= 2; }

            @Override
            public Object getValueAt(int index, int column) {
                RecipeRow row = rows.get(index);
                if (column == 0) return index + 1;
                if (column == 1) return row.name;
                return filterState.get().shouldProcess(row.operation, TOOL_TYPES.get(column - 2), row.name);
            }

            @Override
            public void setValueAt(Object value, int index, int column) {
                if (column < 2 || !(value instanceof Boolean)) return;
                RecipeRow row = rows.get(index);
                filterState.get().updateFilterSelection(row.operation, row.name, TOOL_TYPES.get(column - 2), (Boolean) value);
                settingsChanged.run();
                fireTableCellUpdated(index, column);
            }
        }

        private class RecipeOrderTransferHandler extends TransferHandler {
            @Override
            public int getSourceActions(JComponent component) { return MOVE; }

            @Override
            protected Transferable createTransferable(JComponent component) {
                int index = table.getSelectedRow();
                // Checkbox gestures edit activation, never start a reorder.
                return index < 0 || table.getSelectedColumn() >= 2 ? null : new RecipeTransfer(table, rows.get(index));
            }

            @Override
            public boolean canImport(TransferSupport support) {
                if (!support.isDrop() || support.getComponent() != table || !support.isDataFlavorSupported(RECIPE_FLAVOR)) return false;
                try {
                    RecipeTransfer transfer = (RecipeTransfer) support.getTransferable().getTransferData(RECIPE_FLAVOR);
                    return transfer.source == table && rows.contains(transfer.row);
                } catch (UnsupportedFlavorException | IOException e) {
                    return false;
                }
            }

            @Override
            public boolean importData(TransferSupport support) {
                if (!canImport(support)) return false;
                try {
                    RecipeTransfer transfer = (RecipeTransfer) support.getTransferable().getTransferData(RECIPE_FLAVOR);
                    int from = rows.indexOf(transfer.row);
                    int target = ((JTable.DropLocation) support.getDropLocation()).getRow();
                    table.setRowSelectionInterval(from, from);
                    return move(target > from ? target - 1 : target);
                } catch (UnsupportedFlavorException | IOException e) {
                    return false;
                }
            }
        }
    }
}