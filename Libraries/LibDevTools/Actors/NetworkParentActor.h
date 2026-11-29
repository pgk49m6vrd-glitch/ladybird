/*
 * Copyright (c) 2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/HashMap.h>
#include <AK/JsonObject.h>
#include <AK/Optional.h>
#include <AK/String.h>
#include <AK/Vector.h>
#include <LibDevTools/Actor.h>

namespace DevTools {

class DEVTOOLS_API NetworkParentActor final : public Actor {
public:
    static constexpr auto base_name = "networkParent"sv;

    static NonnullRefPtr<NetworkParentActor> create(DevToolsServer&, String name);

    bool persist() const { return m_persist; }
    bool save_request_and_response_bodies() const { return m_save_request_and_response_bodies; }
    Optional<JsonObject> const& throttling_state() const { return m_throttling_state; }
    Vector<String> const& blocked_urls() const { return m_blocked_urls; }
    bool is_url_blocked(StringView url) const;
    Optional<String> override_for_url(StringView url) const;

private:
    NetworkParentActor(DevToolsServer&, String name);
    virtual ~NetworkParentActor() override;

    virtual void handle_message(Message const&) override;

    bool m_persist { false };
    bool m_save_request_and_response_bodies { true };
    Optional<JsonObject> m_throttling_state;
    Vector<String> m_blocked_urls;
    HashMap<String, String> m_overrides;
};

}
