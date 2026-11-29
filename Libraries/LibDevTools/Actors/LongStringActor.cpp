/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibDevTools/Actors/LongStringActor.h>
#include <LibDevTools/DevToolsServer.h>

namespace DevTools {

NonnullRefPtr<LongStringActor> LongStringActor::create(DevToolsServer& devtools, String name, Utf16String value)
{
    return adopt_ref(*new LongStringActor(devtools, move(name), move(value)));
}

LongStringActor::LongStringActor(DevToolsServer& devtools, String name, Utf16String value)
    : Actor(devtools, move(name))
    , m_value(move(value))
{
}

LongStringActor::~LongStringActor() = default;

JsonObject LongStringActor::serialize() const
{
    auto view = m_value.utf16_view();
    auto initial_length = min(view.length_in_code_units(), LONG_STRING_INITIAL_LENGTH);

    JsonObject serialized;
    serialized.set("type"sv, "longString"sv);
    serialized.set("actor"sv, name());
    serialized.set("length"sv, static_cast<u64>(view.length_in_code_units()));
    serialized.set("initial"sv, MUST(view.substring_view(0, initial_length).to_utf8()));
    return serialized;
}

void LongStringActor::handle_message(Message const& message)
{
    if (message.type == "substring"sv) {
        auto start = get_required_parameter<u64>(message, "start"sv);
        if (!start.has_value())
            return;

        auto end = get_required_parameter<u64>(message, "end"sv);
        if (!end.has_value())
            return;

        auto view = m_value.utf16_view();
        auto total_length = view.length_in_code_units();
        auto clamped_start = static_cast<size_t>(min<u64>(*start, total_length));
        auto clamped_end = static_cast<size_t>(min<u64>(*end, total_length));
        auto slice_length = clamped_end > clamped_start ? clamped_end - clamped_start : 0;

        JsonObject response;
        response.set("substring"sv, MUST(view.substring_view(clamped_start, slice_length).to_utf8()));
        send_response(message, move(response));
        return;
    }

    if (message.type == "release"sv) {
        auto actor_name = name();
        send_response(message, JsonObject {});
        devtools().unregister_actor(actor_name);
        return;
    }

    send_unrecognized_packet_type_error(message);
}

}
