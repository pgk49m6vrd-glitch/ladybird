/*
 * Copyright (c) 2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/HashMap.h>
#include <AK/NonnullRefPtr.h>
#include <AK/String.h>
#include <LibDevTools/Actor.h>
#include <LibDevTools/Forward.h>

namespace DevTools {

class DEVTOOLS_API PreferenceActor final : public Actor {
public:
    static constexpr auto base_name = "preference"sv;

    static NonnullRefPtr<PreferenceActor> create(DevToolsServer&, String name);
    virtual ~PreferenceActor() override;

private:
    PreferenceActor(DevToolsServer&, String name);

    virtual void handle_message(Message const&) override;

    HashMap<String, bool> m_bool_prefs;
    HashMap<String, i64> m_int_prefs;
    HashMap<String, String> m_char_prefs;
};

}
