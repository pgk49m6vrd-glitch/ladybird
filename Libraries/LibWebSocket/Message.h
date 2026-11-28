/*
 * Copyright (c) 2021, Dex♪ <dexes.ttp@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/ByteBuffer.h>
#include <AK/ByteString.h>
#include <AK/Optional.h>

namespace WebSocket {

class Message {
public:
    static ErrorOr<Message> create(StringView data)
    {
        return Message { TRY(ByteBuffer::copy(data.bytes())), true };
    }

    Message(ByteBuffer data, bool is_text)
        : m_is_text(is_text)
        , m_data(move(data))
    {
    }

    bool is_text() const { return m_is_text; }
    ByteBuffer const& data() const { return m_data; }
    ByteBuffer release_data() { return move(m_data); }

private:
    bool m_is_text { false };
    ByteBuffer m_data;
};

}
