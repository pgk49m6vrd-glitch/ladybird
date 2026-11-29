/*
 * Copyright (c) 2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/JsonArray.h>
#include <AK/JsonObject.h>
#include <LibDevTools/Actors/NetworkParentActor.h>
#include <LibDevTools/DevToolsServer.h>

namespace DevTools {

NonnullRefPtr<NetworkParentActor> NetworkParentActor::create(DevToolsServer& devtools, String name)
{
    return adopt_ref(*new NetworkParentActor(devtools, move(name)));
}

NetworkParentActor::NetworkParentActor(DevToolsServer& devtools, String name)
    : Actor(devtools, move(name))
{
}

NetworkParentActor::~NetworkParentActor() = default;

bool NetworkParentActor::is_url_blocked(StringView url) const
{
    for (auto const& pattern : m_blocked_urls) {
        if (url.contains(pattern))
            return true;
    }
    return false;
}

Optional<String> NetworkParentActor::override_for_url(StringView url) const
{
    if (auto it = m_overrides.find(url); it != m_overrides.end())
        return it->value;
    return {};
}

void NetworkParentActor::handle_message(Message const& message)
{
    JsonObject response;

    if (message.type == "setPersist"sv) {
        if (auto enabled = message.data.get_bool("enabled"sv); enabled.has_value())
            m_persist = *enabled;
        send_response(message, move(response));
        return;
    }

    if (message.type == "setNetworkThrottling"sv) {
        if (auto throttle_data = message.data.get_object("throttleData"sv); throttle_data.has_value())
            m_throttling_state = *throttle_data;
        else
            m_throttling_state.clear();
        send_response(message, move(response));
        return;
    }

    if (message.type == "getNetworkThrottling"sv) {
        if (m_throttling_state.has_value())
            response.set("state"sv, *m_throttling_state);
        else
            response.set("state"sv, JsonValue {});
        send_response(message, move(response));
        return;
    }

    if (message.type == "clearNetworkThrottling"sv) {
        m_throttling_state.clear();
        send_response(message, move(response));
        return;
    }

    if (message.type == "setSaveRequestAndResponseBodies"sv) {
        if (auto save = message.data.get_bool("save"sv); save.has_value())
            m_save_request_and_response_bodies = *save;
        send_response(message, move(response));
        return;
    }

    if (message.type == "setBlockedUrls"sv) {
        m_blocked_urls.clear();
        if (auto urls = message.data.get_array("urls"sv); urls.has_value()) {
            urls->for_each([&](JsonValue const& value) {
                if (value.is_string())
                    m_blocked_urls.append(value.as_string());
            });
        }
        send_response(message, move(response));
        return;
    }

    if (message.type == "getBlockedUrls"sv) {
        JsonArray urls;
        for (auto const& url : m_blocked_urls)
            urls.must_append(url);
        response.set("urls"sv, move(urls));
        send_response(message, move(response));
        return;
    }

    if (message.type == "blockRequest"sv) {
        if (auto filter = message.data.get_object("filter"sv); filter.has_value()) {
            if (auto url = filter->get_string("url"sv); url.has_value() && !m_blocked_urls.contains_slow(*url))
                m_blocked_urls.append(*url);
        }
        send_response(message, move(response));
        return;
    }

    if (message.type == "unblockRequest"sv) {
        if (auto filter = message.data.get_object("filter"sv); filter.has_value()) {
            if (auto url = filter->get_string("url"sv); url.has_value())
                m_blocked_urls.remove_all_matching([&](String const& existing) { return existing == *url; });
        }
        send_response(message, move(response));
        return;
    }

    if (message.type == "override"sv) {
        auto url = message.data.get_string("url"sv);
        auto path = message.data.get_string("path"sv);
        if (url.has_value() && path.has_value())
            m_overrides.set(url.release_value(), path.release_value());
        send_response(message, move(response));
        return;
    }

    if (message.type == "removeOverride"sv) {
        if (auto url = message.data.get_string("url"sv); url.has_value())
            m_overrides.remove(*url);
        send_response(message, move(response));
        return;
    }

    send_unrecognized_packet_type_error(message);
}

}
