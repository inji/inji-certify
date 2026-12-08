package io.mosip.certify.utils;

import com.fasterxml.jackson.databind.JsonNode;
import io.mosip.certify.core.constants.Constants;

import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * The structure of nameSpaces in an mso_mdoc template, checked in one place so that Add and Update (on the
 * template) and issuance (on the rendered template) reject the same templates with the same messages.
 */
public final class MdocTemplateStructure {

    private MdocTemplateStructure() {
    }

    /**
     * nameSpaces must map each namespace to an array of elements, each an object with a text
     * elementIdentifier, used once in its namespace, and an elementValue, which may be null. An element whose
     * value is null still counts towards duplicates. A part for which isUnrendered is true, such as a Velocity
     * reference that Add and Update can't see through, is not checked.
     *
     * @throws IllegalArgumentException naming the first namespace or element that breaks this, an element by
     *         its namespace and position (and identifier, when it has one), which is template text rather than
     *         a holder's data
     */
    public static void requireValid(JsonNode nameSpaces, Predicate<JsonNode> isUnrendered) {
        if (isUnrendered.test(nameSpaces)) {
            return;
        }
        if (!nameSpaces.isObject()) {
            throw new IllegalArgumentException(Constants.NAMESPACES + " must be an object mapping each namespace to its elements");
        }
        for (Iterator<Map.Entry<String, JsonNode>> fields = nameSpaces.fields(); fields.hasNext(); ) {
            Map.Entry<String, JsonNode> namespace = fields.next();
            requireValidElements(Constants.NAMESPACES + "." + namespace.getKey(), namespace.getValue(), isUnrendered);
        }
    }

    private static void requireValidElements(String namespacePath, JsonNode items, Predicate<JsonNode> isUnrendered) {
        if (isUnrendered.test(items)) {
            return;
        }
        if (!items.isArray()) {
            throw new IllegalArgumentException(namespacePath + " must be an array of elements");
        }
        Set<String> identifiers = new HashSet<>();
        for (int index = 0; index < items.size(); index++) {
            JsonNode item = items.get(index);
            String elementPath = namespacePath + "[" + index + "]";
            if (isUnrendered.test(item)) {
                continue;
            }
            if (!item.isObject()) {
                throw new IllegalArgumentException(elementPath + " must be an object with "
                        + Constants.ELEMENT_IDENTIFIER + " and " + Constants.ELEMENT_VALUE);
            }
            JsonNode identifier = item.get(Constants.ELEMENT_IDENTIFIER);
            if (identifier == null || !identifier.isTextual() || identifier.asText().isBlank()) {
                throw new IllegalArgumentException(elementPath + ": " + Constants.ELEMENT_IDENTIFIER + " is missing");
            }
            // An unquoted reference reaches Add and Update marked with \0, which the message leaves out.
            String name = identifier.asText().replace("\0", "");
            if (!item.has(Constants.ELEMENT_VALUE)) {
                throw new IllegalArgumentException(elementPath + " (" + name + "): " + Constants.ELEMENT_VALUE + " is missing");
            }
            // A verifier asking for this element could not tell which of the two values is the document's.
            if (!identifiers.add(identifier.asText())) {
                throw new IllegalArgumentException(elementPath + ": " + Constants.ELEMENT_IDENTIFIER + " " + name
                        + " is declared more than once in " + namespacePath);
            }
        }
    }
}
