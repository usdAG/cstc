package de.usd.cstchef.view;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import de.usd.cstchef.operations.utils.GetVariable;

/** Rebinds references to the imported recipe without changing external variables. */
final class RecipeVariableReferences {

    private RecipeVariableReferences() {
    }

    static Map<String, Object> rebind(Map<String, Object> parameters, String operation,
            String sourceName, String targetName, int laneCount) {
        if (sourceName == null || sourceName.equals(targetName)) {
            return parameters;
        }
        Pattern reference = Pattern.compile(Pattern.quote("$" + sourceName + "_step")
                + "([1-9][0-9]*)(?![\\p{L}\\p{N}_])");
        Map<String, Object> result = new HashMap<>();
        parameters.forEach((key, value) -> result.put(key,
                rebindValue(value, reference, targetName, laneCount)));

        // Get Variable accepts a bare name rather than a $-prefixed reference.
        Object name = parameters.get("Variable name");
        if (GetVariable.class.getName().equals(operation) && name instanceof String) {
            String trimmed = ((String) name).trim();
            Matcher matcher = reference.matcher("$" + trimmed);
            if (matcher.matches() && isLocalLane(matcher.group(1), laneCount)) {
                result.put("Variable name", targetName + "_step" + matcher.group(1));
            }
        }
        return result;
    }

    private static Object rebindValue(Object value, Pattern reference, String targetName, int laneCount) {
        if (value instanceof String) {
            Matcher matcher = reference.matcher((String) value);
            StringBuffer result = new StringBuffer();
            while (matcher.find()) {
                String replacement = isLocalLane(matcher.group(1), laneCount)
                        ? "$" + targetName + "_step" + matcher.group(1) : matcher.group();
                matcher.appendReplacement(result, Matcher.quoteReplacement(replacement));
            }
            matcher.appendTail(result);
            return result.toString();
        }
        if (value instanceof Map) {
            Map<Object, Object> result = new HashMap<>();
            ((Map<?, ?>) value).forEach((key, item) -> result.put(key,
                    rebindValue(item, reference, targetName, laneCount)));
            return result;
        }
        if (value instanceof List) {
            List<Object> result = new ArrayList<>();
            for (Object item : (List<?>) value) {
                result.add(rebindValue(item, reference, targetName, laneCount));
            }
            return result;
        }
        return value;
    }

    private static boolean isLocalLane(String number, int laneCount) {
        try {
            return Integer.parseInt(number) <= laneCount;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}