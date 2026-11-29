/*
 * Copyright (c) 2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/JsonObject.h>
#include <LibDevTools/Actors/PreferenceActor.h>

namespace DevTools {

NonnullRefPtr<PreferenceActor> PreferenceActor::create(DevToolsServer& devtools, String name)
{
    return adopt_ref(*new PreferenceActor(devtools, move(name)));
}

PreferenceActor::PreferenceActor(DevToolsServer& devtools, String name)
    : Actor(devtools, move(name))
{
    m_bool_prefs.set("browser.privatebrowsing.autostart"_string, false);
    m_bool_prefs.set("devtools.debugger.prompt-connection"_string, false);
    m_bool_prefs.set("dom.serviceWorkers.enabled"_string, false);
}

PreferenceActor::~PreferenceActor() = default;

void PreferenceActor::handle_message(Message const& message)
{
    if (message.type == "getBoolPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "value"sv);
        if (!pref_name.has_value())
            return;

        JsonObject response;
        response.set("value"sv, m_bool_prefs.get(*pref_name).value_or(false));
        send_response(message, move(response));
        return;
    }

    if (message.type == "setBoolPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "name"sv);
        if (!pref_name.has_value())
            return;
        auto value = get_required_parameter<bool>(message, "value"sv);
        if (!value.has_value())
            return;

        m_bool_prefs.set(pref_name.release_value(), *value);
        send_response(message, JsonObject {});
        return;
    }

    if (message.type == "getIntPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "value"sv);
        if (!pref_name.has_value())
            return;

        JsonObject response;
        response.set("value"sv, m_int_prefs.get(*pref_name).value_or(0));
        send_response(message, move(response));
        return;
    }

    if (message.type == "setIntPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "name"sv);
        if (!pref_name.has_value())
            return;
        auto value = get_required_parameter<i64>(message, "value"sv);
        if (!value.has_value())
            return;

        m_int_prefs.set(pref_name.release_value(), *value);
        send_response(message, JsonObject {});
        return;
    }

    if (message.type == "getCharPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "value"sv);
        if (!pref_name.has_value())
            return;

        JsonObject response;
        response.set("value"sv, m_char_prefs.get(*pref_name).value_or(String {}));
        send_response(message, move(response));
        return;
    }

    if (message.type == "setCharPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "name"sv);
        if (!pref_name.has_value())
            return;
        auto value = get_required_parameter<String>(message, "value"sv);
        if (!value.has_value())
            return;

        m_char_prefs.set(pref_name.release_value(), value.release_value());
        send_response(message, JsonObject {});
        return;
    }

    if (message.type == "clearUserPref"sv) {
        auto pref_name = get_required_parameter<String>(message, "name"sv);
        if (!pref_name.has_value())
            return;

        m_bool_prefs.remove(*pref_name);
        m_int_prefs.remove(*pref_name);
        m_char_prefs.remove(*pref_name);
        send_response(message, JsonObject {});
        return;
    }

    if (message.type == "getAllPrefs"sv) {
        JsonObject prefs;
        for (auto const& [key, val] : m_bool_prefs) {
            JsonObject entry;
            entry.set("value"sv, val);
            entry.set("hasUserValue"sv, true);
            prefs.set(key, move(entry));
        }
        for (auto const& [key, val] : m_int_prefs) {
            JsonObject entry;
            entry.set("value"sv, val);
            entry.set("hasUserValue"sv, true);
            prefs.set(key, move(entry));
        }
        for (auto const& [key, val] : m_char_prefs) {
            JsonObject entry;
            entry.set("value"sv, val);
            entry.set("hasUserValue"sv, true);
            prefs.set(key, move(entry));
        }
        JsonObject response;
        response.set("value"sv, move(prefs));
        send_response(message, move(response));
        return;
    }

    send_unrecognized_packet_type_error(message);
}

}
