/*
 * Copyright (c) 2022, Tim Flynn <trflynn89@serenityos.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibIPC/Decoder.h>
#include <LibIPC/Encoder.h>
#include <LibWebCommon/WebDriver/Response.h>

namespace {

enum class ResponseType : u8 {
    Success,
    Error,
};

}

template<>
ErrorOr<void> IPC::encode(Encoder& encoder, Web::WebDriver::Response const& response)
{
    if (response.is_error()) {
        auto const& error = response.error();
        TRY(encoder.encode(ResponseType::Error));
        TRY(encoder.encode(error.http_status));
        TRY(encoder.encode(error.error));
        TRY(encoder.encode(error.message));
        TRY(encoder.encode(error.data));
        return {};
    }

    TRY(encoder.encode(ResponseType::Success));
    TRY(encoder.encode(response.value()));
    return {};
}

template<>
ErrorOr<Web::WebDriver::Response> IPC::decode(Decoder& decoder)
{
    auto type = TRY(decoder.decode<ResponseType>());

    switch (type) {
    case ResponseType::Success:
        return Web::WebDriver::Response { TRY(decoder.decode<JsonValue>()) };

    case ResponseType::Error: {
        auto http_status = TRY(decoder.decode<unsigned>());
        auto error = TRY(decoder.decode<String>());
        auto message = TRY(decoder.decode<String>());
        auto data = TRY(decoder.decode<Optional<JsonValue>>());

        return Web::WebDriver::Response { Web::WebDriver::Error { http_status, move(error), move(message), move(data) } };
    }
    }

    return Error::from_string_literal("IPC decode: Invalid WebDriver response type");
}
