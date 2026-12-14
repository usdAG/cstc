package de.usd.cstchef.view.filter;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import burp.api.montoya.core.ToolType;
import de.usd.cstchef.view.RecipePanel;
import de.usd.cstchef.view.filter.FilterState.BurpOperation;

public final class RecipePanelOrdering {
    private RecipePanelOrdering() {
    }

    /** Returns enabled panels in global recipe order, breaking ties by their original position. */
    public static List<RecipePanel> getOrderedRecipePanels(List<RecipePanel> recipePanels,
            FilterState filterState, BurpOperation operation, ToolType toolType) {
        List<OrderedRecipePanel> orderedRecipePanels = new ArrayList<>();
        int recipeIndex = 0;

        for (RecipePanel recipePanel : recipePanels) {
            if (!recipePanel.getOperation().equals(operation)) {
                recipeIndex++;
                continue;
            }

            int selectionOrder = filterState.getFilterSelectionOrder(operation, recipePanel.getRecipeName(), toolType);
            if (selectionOrder <= 0) {
                recipeIndex++;
                continue;
            }

            orderedRecipePanels.add(new OrderedRecipePanel(recipePanel, selectionOrder, recipeIndex));
            recipeIndex++;
        }

        orderedRecipePanels.sort(Comparator
                .comparingInt(OrderedRecipePanel::getSelectionOrder)
                .thenComparingInt(OrderedRecipePanel::getRecipeIndex));

        List<RecipePanel> sortedRecipePanels = new ArrayList<>();
        for (OrderedRecipePanel orderedRecipePanel : orderedRecipePanels) {
            sortedRecipePanels.add(orderedRecipePanel.recipePanel);
        }

        return sortedRecipePanels;
    }

    private static class OrderedRecipePanel {
        private final RecipePanel recipePanel;
        private final int selectionOrder;
        private final int recipeIndex;

        private OrderedRecipePanel(RecipePanel recipePanel, int selectionOrder, int recipeIndex) {
            this.recipePanel = recipePanel;
            this.selectionOrder = selectionOrder;
            this.recipeIndex = recipeIndex;
        }

        private int getSelectionOrder() {
            return selectionOrder;
        }

        private int getRecipeIndex() {
            return recipeIndex;
        }
    }
}