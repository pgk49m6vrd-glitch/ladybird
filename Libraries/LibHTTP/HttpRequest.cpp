/*
 * Copyright (c) 2018-2020, Andreas Kling <andreas@ladybird.org>
 * Copyright (c) 2022, the SerenityOS developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/StringBuilder.h>
#include <LibHTTP/HttpRequest.h>

namespace HTTP {

HttpRequest::HttpRequest(NonnullRefPtr<HeaderList> headers)
    : m_headers(move(headers))
{
}

StringView to_string_view(HttpRequest::Method method)
{
    switch (method) {
    case HttpRequest::Method::GET:
        return "GET"sv;
    case HttpRequest::Method::HEAD:
        return "HEAD"sv;
    case HttpRequest::Method::POST:
        return "POST"sv;
    case HttpRequest::Method::DELETE:
        return "DELETE"sv;
    case HttpRequest::Method::PATCH:
        return "PATCH"sv;
    case HttpRequest::Method::OPTIONS:
        return "OPTIONS"sv;
    case HttpRequest::Method::TRACE:
        return "TRACE"sv;
    case HttpRequest::Method::CONNECT:
        return "CONNECT"sv;
    case HttpRequest::Method::PUT:
        return "PUT"sv;
    default:
        VERIFY_NOT_REACHED();
    }
}

StringView HttpRequest::method_name() const
{
    return to_string_view(m_method);
}

ErrorOr<HttpRequest, HttpRequest::ParseError> HttpRequest::from_raw_request(ReadonlyBytes raw_request)
{
    enum class State {
        InMethod,
        InResource,
        InProtocol,
        InHeaderName,
        InHeaderValue,
        InBody,
    };

    State state { State::InMethod };
    size_t index = 0;

    auto peek = [&](int offset = 0) -> u8 {
        if (index + offset >= raw_request.size())
            return 0;
        return raw_request[index + offset];
    };

    auto consume = [&]() -> u8 {
        VERIFY(index < raw_request.size());
        return raw_request[index++];
    };

    Vector<u8, 256> buffer;

    Optional<unsigned> content_length;
    ByteString method;
    ByteString resource;
    ByteString protocol;
    auto headers = HeaderList::create();
    Header current_header;
    ByteBuffer body;

    auto commit_and_advance_to = [&](auto& output, State new_state) {
        output = ByteString::copy(buffer);
        buffer.clear();
        state = new_state;
    };

    static constexpr size_t MAX_METHOD_LENGTH = 32;
    static constexpr size_t MAX_REQUEST_TARGET_LENGTH = 64 * KiB;
    static constexpr size_t MAX_PROTOCOL_LENGTH = 32;
    static constexpr size_t MAX_HEADER_COUNT = 256;
    static constexpr size_t MAX_TOTAL_HEADER_BYTES = 64 * KiB;
    static constexpr size_t MAX_BODY_SIZE = 64 * MiB;

    size_t total_header_bytes = 0;
    size_t header_count = 0;

    while (index < raw_request.size()) {
        switch (state) {
        case State::InMethod:
            if (buffer.size() > MAX_METHOD_LENGTH)
                return ParseError::RequestTooLarge;
            if (peek() == ' ') {
                consume();
                commit_and_advance_to(method, State::InResource);
                break;
            }
            buffer.append(consume());
            break;
        case State::InResource:
            if (buffer.size() > MAX_REQUEST_TARGET_LENGTH)
                return ParseError::RequestTooLarge;
            if (peek() == ' ') {
                consume();
                commit_and_advance_to(resource, State::InProtocol);
                break;
            }
            buffer.append(consume());
            break;
        case State::InProtocol:
            if (buffer.size() > MAX_PROTOCOL_LENGTH)
                return ParseError::RequestTooLarge;
            if (peek(0) == '\r' && peek(1) == '\n') {
                consume();
                consume();
                commit_and_advance_to(protocol, State::InHeaderName);
                break;
            }
            buffer.append(consume());
            break;
        case State::InHeaderName:
            if (total_header_bytes + buffer.size() > MAX_TOTAL_HEADER_BYTES)
                return ParseError::RequestTooLarge;
            if (peek(0) == ':' && peek(1) == ' ') {
                consume();
                consume();
                total_header_bytes += buffer.size();
                commit_and_advance_to(current_header.name, State::InHeaderValue);
                break;
            }
            buffer.append(consume());
            break;
        case State::InHeaderValue:
            if (total_header_bytes + buffer.size() > MAX_TOTAL_HEADER_BYTES)
                return ParseError::RequestTooLarge;
            if (peek(0) == '\r' && peek(1) == '\n') {
                consume();
                consume();

                // Detect end of headers
                auto next_state = State::InHeaderName;
                if (peek(0) == '\r' && peek(1) == '\n') {
                    consume();
                    consume();
                    next_state = State::InBody;
                }

                total_header_bytes += buffer.size();
                if (++header_count > MAX_HEADER_COUNT || total_header_bytes > MAX_TOTAL_HEADER_BYTES)
                    return ParseError::RequestTooLarge;

                commit_and_advance_to(current_header.value, next_state);

                if (current_header.name.equals_ignoring_ascii_case("Content-Length"sv)) {
                    content_length = current_header.value.to_number<unsigned>();
                    if (content_length.has_value() && *content_length > MAX_BODY_SIZE)
                        return ParseError::RequestTooLarge;
                }

                headers->append({ move(current_header.name), move(current_header.value) });
                break;
            }
            buffer.append(consume());
            break;
        case State::InBody:
            if (buffer.size() >= MAX_BODY_SIZE)
                return ParseError::RequestTooLarge;
            buffer.append(consume());
            if (index == raw_request.size()) {
                // End of data, so store the body
                auto maybe_body = ByteBuffer::copy(buffer);
                if (maybe_body.is_error()) {
                    VERIFY(maybe_body.error().code() == ENOMEM);
                    return ParseError::OutOfMemory;
                }
                body = maybe_body.release_value();
                buffer.clear();
            }
            break;
        }
    }

    if (state != State::InBody)
        return ParseError::RequestIncomplete;

    if (content_length.has_value() && content_length.value() != body.size())
        return ParseError::RequestIncomplete;

    HttpRequest request { move(headers) };
    if (method == "GET")
        request.m_method = Method::GET;
    else if (method == "HEAD")
        request.m_method = Method::HEAD;
    else if (method == "POST")
        request.m_method = Method::POST;
    else if (method == "DELETE")
        request.set_method(HTTP::HttpRequest::Method::DELETE);
    else if (method == "PATCH")
        request.set_method(HTTP::HttpRequest::Method::PATCH);
    else if (method == "OPTIONS")
        request.set_method(HTTP::HttpRequest::Method::OPTIONS);
    else if (method == "TRACE")
        request.set_method(HTTP::HttpRequest::Method::TRACE);
    else if (method == "CONNECT")
        request.set_method(HTTP::HttpRequest::Method::CONNECT);
    else if (method == "PUT")
        request.set_method(HTTP::HttpRequest::Method::PUT);
    else
        return ParseError::UnsupportedMethod;

    auto url_parts = resource.split_limit('?', 2, SplitBehavior::KeepEmpty);

    auto url_part_to_string = [](ByteString const& url_part) -> ErrorOr<String, ParseError> {
        auto query_string_or_error = String::from_byte_string(url_part);
        if (!query_string_or_error.is_error())
            return query_string_or_error.release_value();

        if (query_string_or_error.error().code() == ENOMEM)
            return ParseError::OutOfMemory;

        return ParseError::InvalidURL;
    };

    if (url_parts.size() == 2) {
        request.m_resource = url_parts[0];
        request.m_url.set_opaque_path(URL::percent_encode(url_parts[0], URL::PercentEncodeSet::Path));
        auto query = TRY(url_part_to_string(url_parts[1]));
        request.m_url.set_query(query);
    } else {
        request.m_resource = resource;
        request.m_url.set_opaque_path(URL::percent_encode(resource, URL::PercentEncodeSet::Path));
    }

    request.set_body(move(body));

    return request;
}

}
