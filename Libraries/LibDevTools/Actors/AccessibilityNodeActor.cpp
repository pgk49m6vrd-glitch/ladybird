/*
 * Copyright (c) 2025, Sam Atkins <sam@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Enumerate.h>
#include <LibDevTools/Actors/AccessibilityNodeActor.h>
#include <LibDevTools/Actors/AccessibilityWalkerActor.h>

namespace DevTools {

NonnullRefPtr<AccessibilityNodeActor> AccessibilityNodeActor::create(DevToolsServer& devtools, String name, NodeIdentifier node_identifier, WeakPtr<AccessibilityWalkerActor> walker)
{
    return adopt_ref(*new AccessibilityNodeActor(devtools, move(name), move(node_identifier), move(walker)));
}

AccessibilityNodeActor::AccessibilityNodeActor(DevToolsServer& devtools, String name, NodeIdentifier node_identifier, WeakPtr<AccessibilityWalkerActor> walker)
    : Actor(devtools, move(name))
    , m_node_identifier(node_identifier)
    , m_walker(move(walker))
{
}

AccessibilityNodeActor::~AccessibilityNodeActor() = default;

static bool role_is_interactive(StringView role)
{
    return role.is_one_of(
        "button"sv, "pushbutton"sv, "link"sv, "checkbox"sv, "radio"sv, "radiobutton"sv,
        "menuitem"sv, "menuitemcheckbox"sv, "menuitemradio"sv, "tab"sv, "slider"sv,
        "spinbutton"sv, "textbox"sv, "entry"sv, "combobox"sv, "listbox"sv, "switch"sv,
        "searchbox"sv, "option"sv, "treeitem"sv);
}

static Optional<StringView> text_label_audit_issue_for_role(StringView role)
{
    if (role.is_one_of("img"sv, "graphic"sv, "image"sv))
        return "IMAGE_NO_NAME"sv;
    if (role == "heading"sv)
        return "HEADING_NO_CONTENT"sv;
    if (role == "document"sv)
        return "DOCUMENT_NO_TITLE"sv;
    if (role.is_one_of("iframe"sv, "frame"sv))
        return "IFRAME_NO_NAME_FROM_TITLE"sv;
    if (role.is_one_of("dialog"sv, "alertdialog"sv))
        return "DIALOG_NO_NAME"sv;
    if (role.is_one_of("textbox"sv, "entry"sv, "combobox"sv, "listbox"sv, "searchbox"sv, "slider"sv, "spinbutton"sv, "checkbox"sv, "radio"sv, "radiobutton"sv))
        return "FORM_NO_NAME"sv;
    if (role_is_interactive(role))
        return "INTERACTIVE_NO_NAME"sv;
    return {};
}

static bool array_contains_string(JsonArray const& array, StringView target)
{
    for (auto const& value : array.values()) {
        if (value.is_string() && value.as_string() == target)
            return true;
    }
    return false;
}

static JsonArray default_actions_for_role(StringView role)
{
    JsonArray actions;
    if (role.is_one_of("button"sv, "pushbutton"sv))
        actions.must_append("press"sv);
    else if (role == "link"sv)
        actions.must_append("jump"sv);
    else if (role.is_one_of("checkbox"sv, "switch"sv))
        actions.must_append("check"sv);
    else if (role.is_one_of("radio"sv, "radiobutton"sv, "option"sv, "tab"sv))
        actions.must_append("select"sv);
    else if (role.is_one_of("textbox"sv, "entry"sv, "searchbox"sv, "combobox"sv))
        actions.must_append("activate"sv);
    else if (role.is_one_of("menuitem"sv, "menuitemcheckbox"sv, "menuitemradio"sv))
        actions.must_append("click"sv);
    return actions;
}

void AccessibilityNodeActor::handle_message(Message const& message)
{
    if (message.type == "audit"sv) {
        JsonObject audit;

        auto should_run_audit = [&](StringView audit_type) {
            if (auto options = message.data.get_object("options"sv); options.has_value()) {
                if (auto types = options->get_array("types"sv); types.has_value() && !types->is_empty())
                    return array_contains_string(*types, audit_type);
            }
            return true;
        };

        if (auto accessibility_node = AccessibilityWalkerActor::accessibility_node_for(m_walker, name()); accessibility_node.has_value()) {
            auto const& node_json = accessibility_node->node;
            auto role = node_json.get_string("role"sv).value_or({});
            auto accessible_name = node_json.get_string("name"sv).value_or({});

            if (should_run_audit("TEXT_LABEL"sv)) {
                auto issue = text_label_audit_issue_for_role(role);
                if (issue.has_value() && accessible_name.bytes_as_string_view().trim_whitespace().is_empty()) {
                    JsonObject text_label_result;
                    text_label_result.set("score"sv, "FAIL"sv);
                    text_label_result.set("issue"sv, *issue);
                    audit.set("TEXT_LABEL"sv, move(text_label_result));
                } else {
                    audit.set("TEXT_LABEL"sv, JsonValue {});
                }
            }

            if (should_run_audit("KEYBOARD"sv)) {
                auto states = node_json.get_array("states"sv);
                auto is_disabled = states.has_value() && array_contains_string(*states, "disabled"sv);
                auto is_focusable = !states.has_value() || array_contains_string(*states, "focusable"sv);
                if (role_is_interactive(role) && !is_disabled && !is_focusable) {
                    JsonObject keyboard_result;
                    keyboard_result.set("score"sv, "FAIL"sv);
                    keyboard_result.set("issue"sv, "INTERACTIVE_NOT_FOCUSABLE"sv);
                    audit.set("KEYBOARD"sv, move(keyboard_result));
                } else {
                    audit.set("KEYBOARD"sv, JsonValue {});
                }
            }
        }

        JsonObject response;
        response.set("type"sv, "audited"sv);
        response.set("audit"sv, audit);
        send_response(message, move(response));

        // For whatever reason, we need to send this a second time with no `type`.
        JsonObject second_response;
        second_response.set("audit"sv, audit);
        send_message(move(second_response));
        return;
    }

    if (message.type == "children"sv) {
        if (auto walker = m_walker.strong_ref()) {
            auto ancestor_node = walker->accessibility_node(name());
            if (!ancestor_node.has_value()) {
                send_unknown_actor_error(message, name());
                return;
            }

            JsonArray children;
            if (auto child_nodes = ancestor_node->node.get_array("children"sv); child_nodes.has_value()) {
                child_nodes->for_each([&](JsonValue const& child) {
                    children.must_append(walker->serialize_node(child.as_object()));
                });
            }

            JsonObject response;
            response.set("children"sv, move(children));
            send_response(message, move(response));
            return;
        }
        send_unknown_actor_error(message, name());
        return;
    }

    if (message.type == "getRelations"sv) {
        if (auto walker = m_walker.strong_ref()) {
            auto accessibility_node = walker->accessibility_node(name());
            if (!accessibility_node.has_value()) {
                send_unknown_actor_error(message, name());
                return;
            }

            auto root_node = walker->root_accessibility_node();

            JsonArray relations;

            auto report_relation_targets = [&](StringView type, JsonArray targets) {
                if (targets.is_empty())
                    return;

                JsonObject relation;
                relation.set("targets"sv, move(targets));
                relation.set("type"sv, type);

                MUST(relations.append(move(relation)));
            };

            auto report_relation = [&](StringView type, Node const& node) {
                JsonArray targets;
                MUST(targets.append(walker->serialize_node(node.node)));
                report_relation_targets(type, move(targets));
            };

            if (root_node.has_value()) {
                // For the root node, list itself as an "embeds" relation.
                if (root_node->identifier == accessibility_node->identifier)
                    report_relation("embeds"sv, root_node.value());

                // For all nodes, list the root as the "containing document" relation.
                report_relation("containing document"sv, root_node.value());
            }

            if (auto node_relations = accessibility_node->node.get_object("relations"sv); node_relations.has_value()) {
                node_relations->for_each_member([&](String const& relation_type, JsonValue const& target_ids_value) {
                    if (!target_ids_value.is_array())
                        return;
                    JsonArray targets;
                    target_ids_value.as_array().for_each([&](JsonValue const& target_id_value) {
                        if (auto target_id = target_id_value.get_i64(); target_id.has_value()) {
                            if (auto target_node = walker->accessibility_node_by_id(*target_id); target_node.has_value())
                                targets.must_append(walker->serialize_node(target_node->node));
                        }
                    });
                    report_relation_targets(relation_type, move(targets));
                });
            }

            JsonObject response;
            response.set("relations"sv, move(relations));
            send_response(message, move(response));
            return;
        }
        send_unknown_actor_error(message, name());
        return;
    }

    if (message.type == "hydrate"sv) {
        auto accessibility_node = AccessibilityWalkerActor::accessibility_node_for(m_walker, name());
        if (!accessibility_node.has_value()) {
            send_unknown_actor_error(message, name());
            return;
        }

        auto parent_node = AccessibilityWalkerActor::parent_of_accessibility_node_for(m_walker, *accessibility_node);

        auto const& node_json = accessibility_node->node;
        auto dom_node_type = parse_dom_node_type(node_json.get_string("type"sv).value());
        auto role = node_json.get_string("role"sv).value_or({});

        auto index_in_parent = 0;
        if (parent_node.has_value()) {
            if (auto parent_children = parent_node->node.get_array("children"sv); parent_children.has_value()) {
                for (auto const& [index, child] : enumerate(parent_children->values())) {
                    if (child.as_object().get_i64("id"sv) == accessibility_node->identifier.id) {
                        index_in_parent = index;
                        break;
                    }
                }
            }
        }

        JsonArray actions;
        if (auto node_actions = node_json.get_array("actions"sv); node_actions.has_value())
            actions = *node_actions;
        else
            actions = default_actions_for_role(role);

        JsonObject attributes;
        if (auto node_attributes = node_json.get_object("attributes"sv); node_attributes.has_value())
            attributes = *node_attributes;
        if (!role.is_empty() && !attributes.has("xml-roles"sv))
            attributes.set("xml-roles"sv, role);

        JsonArray states;
        if (auto node_states = node_json.get_array("states"sv); node_states.has_value())
            states = *node_states;

        JsonObject properties;
        properties.set("actions"sv, move(actions));
        properties.set("attributes"sv, move(attributes));
        properties.set("description"sv, node_json.get_string("description"sv).value_or({}));
        properties.set("domNodeType"sv, to_underlying(dom_node_type));
        properties.set("indexInParent"sv, index_in_parent);
        properties.set("keyboardShortcut"sv, node_json.get_string("keyboardShortcut"sv).value_or({}));
        properties.set("states"sv, move(states));
        properties.set("value"sv, node_json.get_string("value"sv).value_or({}));

        JsonObject response;
        response.set("properties"sv, move(properties));
        send_response(message, move(response));
        return;
    }

    send_unrecognized_packet_type_error(message);
}

}
