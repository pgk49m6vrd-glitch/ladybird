/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/JsonObject.h>
#include <AK/NonnullRefPtr.h>
#include <AK/Utf16String.h>
#include <LibDevTools/Actor.h>
#include <LibDevTools/Forward.h>

namespace DevTools {

class DEVTOOLS_API LongStringActor final : public Actor {
public:
    static constexpr auto base_name = "longString"sv;
    static constexpr size_t LONG_STRING_LENGTH = 10000;
    static constexpr size_t LONG_STRING_INITIAL_LENGTH = 1000;

    static NonnullRefPtr<LongStringActor> create(DevToolsServer&, String name, Utf16String value);
    virtual ~LongStringActor() override;

    JsonObject serialize() const;

private:
    LongStringActor(DevToolsServer&, String name, Utf16String value);

    virtual void handle_message(Message const&) override;

    Utf16String m_value;
};

}
