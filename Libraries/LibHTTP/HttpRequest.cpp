/*
 * Copyright (c) 2018-2020, Andreas Kling <andreas@ladybird.org>
 * Copyright (c) 2022, the SerenityOS developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/CharacterTypes.h>
#include <AK/Checked.h>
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

static bool is_http_token_byte(u8 byte)
{
    // RFC 9110 §5.6.2: tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
    if (is_ascii_alphanumeric(byte))
        return true;
    switch (byte) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
        return true;
    default:
        return false;
    }
}

static bool is_ows(u8 byte)
{
    return byte == ' ' || byte == '\t';
}

static StringView trim_ows(StringView value)
{
    size_t start = 0;
    while (start < value.length() && is_ows(static_cast<u8>(value[start])))
        ++start;
    size_t end = value.length();
    while (end > start && is_ows(static_cast<u8>(value[end - 1])))
        --end;
    return value.substring_view(start, end - start);
}

static Optional<size_t> find_crlf(ReadonlyBytes bytes, size_t start, size_t max_bytes)
{
    auto limit = min(bytes.size(), start + max_bytes);
    for (size_t i = start; i + 1 < limit; ++i) {
        if (bytes[i] == '\r' && bytes[i + 1] == '\n')
            return i;
    }
    return {};
}

static Optional<size_t> parse_strict_decimal(StringView value)
{
    if (value.is_empty())
        return {};
    Checked<size_t> result = 0;
    for (auto ch : value) {
        if (!is_ascii_digit(ch))
            return {};
        result *= 10;
        result += static_cast<size_t>(ch - '0');
        if (result.has_overflow())
            return {};
    }
    return result.value();
}

static Optional<size_t> parse_strict_hex(StringView value)
{
    if (value.is_empty())
        return {};
    Checked<size_t> result = 0;
    for (auto ch : value) {
        if (!is_ascii_hex_digit(ch))
            return {};
        result *= 16;
        result += parse_ascii_hex_digit(ch);
        if (result.has_overflow())
            return {};
    }
    return result.value();
}

// RFC 9112 HTTP/1.1 Message Syntax and Routing
ErrorOr<HttpRequest::ParsedRequest, HttpRequest::ParseError> HttpRequest::parse_next_request(ReadonlyBytes raw_request)
{
    static constexpr size_t MAX_METHOD_LENGTH = 32;
    static constexpr size_t MAX_REQUEST_TARGET_LENGTH = 64 * KiB;
    static constexpr size_t MAX_PROTOCOL_LENGTH = 32;
    static constexpr size_t MAX_REQUEST_LINE_LENGTH = MAX_METHOD_LENGTH + MAX_REQUEST_TARGET_LENGTH + MAX_PROTOCOL_LENGTH + 4;
    static constexpr size_t MAX_HEADER_COUNT = 256;
    static constexpr size_t MAX_TOTAL_HEADER_BYTES = 64 * KiB;
    static constexpr size_t MAX_CHUNK_LINE_LENGTH = 4 * KiB;
    static constexpr size_t MAX_BODY_SIZE = 64 * MiB;

    if (raw_request.is_empty())
        return ParseError::RequestIncomplete;

    auto request_line_end = find_crlf(raw_request, 0, MAX_REQUEST_LINE_LENGTH + 2);
    if (!request_line_end.has_value()) {
        if (raw_request.size() > MAX_REQUEST_LINE_LENGTH)
            return ParseError::RequestTooLarge;
        return ParseError::RequestIncomplete;
    }

    StringView request_line { raw_request.slice(0, *request_line_end) };
    auto first_space = request_line.find(' ');
    if (!first_space.has_value())
        return ParseError::MalformedRequest;
    auto second_space = request_line.find(' ', *first_space + 1);
    if (!second_space.has_value())
        return ParseError::MalformedRequest;
    if (request_line.find(' ', *second_space + 1).has_value())
        return ParseError::MalformedRequest;

    auto method_view = request_line.substring_view(0, *first_space);
    auto resource_view = request_line.substring_view(*first_space + 1, *second_space - *first_space - 1);
    auto protocol_view = request_line.substring_view(*second_space + 1);

    if (method_view.length() > MAX_METHOD_LENGTH || resource_view.length() > MAX_REQUEST_TARGET_LENGTH || protocol_view.length() > MAX_PROTOCOL_LENGTH)
        return ParseError::RequestTooLarge;

    if (method_view.is_empty() || resource_view.is_empty())
        return ParseError::MalformedRequest;

    // RFC 9112 §2.3: HTTP-version = "HTTP/" DIGIT "." DIGIT (accept HTTP/1.x)
    if (protocol_view.length() != 8 || !protocol_view.starts_with("HTTP/1."sv) || !is_ascii_digit(protocol_view[7]))
        return ParseError::MalformedRequest;

    Method parsed_method = Method::Invalid;
    if (method_view == "GET"sv)
        parsed_method = Method::GET;
    else if (method_view == "HEAD"sv)
        parsed_method = Method::HEAD;
    else if (method_view == "POST"sv)
        parsed_method = Method::POST;
    else if (method_view == "DELETE"sv)
        parsed_method = Method::DELETE;
    else if (method_view == "PATCH"sv)
        parsed_method = Method::PATCH;
    else if (method_view == "OPTIONS"sv)
        parsed_method = Method::OPTIONS;
    else if (method_view == "TRACE"sv)
        parsed_method = Method::TRACE;
    else if (method_view == "CONNECT"sv)
        parsed_method = Method::CONNECT;
    else if (method_view == "PUT"sv)
        parsed_method = Method::PUT;
    else
        return ParseError::UnsupportedMethod;

    size_t offset = *request_line_end + 2;
    auto headers = HeaderList::create();
    Optional<size_t> content_length;
    bool has_transfer_encoding = false;
    bool is_chunked = false;
    size_t total_header_bytes = 0;
    size_t header_count = 0;

    for (;;) {
        if (offset + 1 >= raw_request.size())
            return ParseError::RequestIncomplete;

        if (raw_request[offset] == '\r' && raw_request[offset + 1] == '\n') {
            offset += 2;
            break;
        }

        auto remaining_header_budget = MAX_TOTAL_HEADER_BYTES - total_header_bytes;
        auto line_end = find_crlf(raw_request, offset, remaining_header_budget + 2);
        if (!line_end.has_value()) {
            if (raw_request.size() - offset > remaining_header_budget)
                return ParseError::RequestTooLarge;
            return ParseError::RequestIncomplete;
        }

        StringView header_line { raw_request.slice(offset, *line_end - offset) };
        offset = *line_end + 2;

        total_header_bytes += header_line.length();
        if (++header_count > MAX_HEADER_COUNT || total_header_bytes > MAX_TOTAL_HEADER_BYTES)
            return ParseError::RequestTooLarge;

        auto colon = header_line.find(':');
        if (!colon.has_value() || *colon == 0)
            return ParseError::MalformedRequest;

        auto name_view = header_line.substring_view(0, *colon);
        for (auto byte : name_view.bytes()) {
            if (!is_http_token_byte(byte))
                return ParseError::MalformedRequest;
        }

        auto value_view = trim_ows(header_line.substring_view(*colon + 1));
        for (auto byte : value_view.bytes()) {
            if (byte == '\r' || byte == '\n' || byte == '\0')
                return ParseError::MalformedRequest;
        }

        if (name_view.equals_ignoring_ascii_case("Content-Length"sv)) {
            bool saw_value = false;
            bool malformed_content_length = false;
            bool content_length_too_large = false;
            value_view.for_each_split_view(',', SplitBehavior::KeepEmpty, [&](StringView part) {
                auto parsed = parse_strict_decimal(trim_ows(part));
                if (!parsed.has_value()) {
                    malformed_content_length = true;
                    return;
                }
                if (*parsed > MAX_BODY_SIZE) {
                    content_length_too_large = true;
                    return;
                }
                if (content_length.has_value() && *content_length != *parsed) {
                    malformed_content_length = true;
                    return;
                }
                content_length = *parsed;
                saw_value = true;
            });
            if (content_length_too_large)
                return ParseError::RequestTooLarge;
            if (!saw_value || malformed_content_length)
                return ParseError::MalformedRequest;
        } else if (name_view.equals_ignoring_ascii_case("Transfer-Encoding"sv)) {
            has_transfer_encoding = true;
            bool saw_coding = false;
            bool malformed_te = false;
            value_view.for_each_split_view(',', SplitBehavior::KeepEmpty, [&](StringView part) {
                auto coding = trim_ows(part);
                if (coding.is_empty()) {
                    malformed_te = true;
                    return;
                }
                saw_coding = true;
                if (is_chunked) {
                    // RFC 9112 §6.3: chunked must be the final transfer coding.
                    malformed_te = true;
                    return;
                }
                if (coding.equals_ignoring_ascii_case("chunked"sv))
                    is_chunked = true;
                else
                    malformed_te = true;
            });
            if (!saw_coding || malformed_te)
                return ParseError::MalformedRequest;
        }

        headers->append({ ByteString { name_view }, ByteString { value_view } });
    }

    // RFC 9112 §6.3: Reject messages containing both Transfer-Encoding and Content-Length.
    if (has_transfer_encoding && content_length.has_value())
        return ParseError::MalformedRequest;

    ByteBuffer body;
    if (is_chunked) {
        for (;;) {
            auto chunk_line_end = find_crlf(raw_request, offset, MAX_CHUNK_LINE_LENGTH + 2);
            if (!chunk_line_end.has_value()) {
                if (raw_request.size() - offset > MAX_CHUNK_LINE_LENGTH)
                    return ParseError::RequestTooLarge;
                return ParseError::RequestIncomplete;
            }

            StringView chunk_line { raw_request.slice(offset, *chunk_line_end - offset) };
            offset = *chunk_line_end + 2;

            auto chunk_size_view = chunk_line;
            if (auto semicolon = chunk_size_view.find(';'); semicolon.has_value())
                chunk_size_view = chunk_size_view.substring_view(0, *semicolon);
            chunk_size_view = trim_ows(chunk_size_view);

            auto chunk_size = parse_strict_hex(chunk_size_view);
            if (!chunk_size.has_value())
                return ParseError::MalformedRequest;

            if (*chunk_size == 0) {
                // Consume optional trailer fields terminated by an empty CRLF line.
                size_t trailer_bytes = 0;
                for (;;) {
                    if (offset + 1 >= raw_request.size())
                        return ParseError::RequestIncomplete;
                    if (raw_request[offset] == '\r' && raw_request[offset + 1] == '\n') {
                        offset += 2;
                        break;
                    }
                    auto trailer_budget = MAX_TOTAL_HEADER_BYTES - trailer_bytes;
                    auto trailer_end = find_crlf(raw_request, offset, trailer_budget + 2);
                    if (!trailer_end.has_value()) {
                        if (raw_request.size() - offset > trailer_budget)
                            return ParseError::RequestTooLarge;
                        return ParseError::RequestIncomplete;
                    }
                    trailer_bytes += *trailer_end - offset;
                    offset = *trailer_end + 2;
                }
                break;
            }

            if (*chunk_size > MAX_BODY_SIZE || body.size() > MAX_BODY_SIZE - *chunk_size)
                return ParseError::RequestTooLarge;

            if (raw_request.size() - offset < *chunk_size + 2)
                return ParseError::RequestIncomplete;

            if (raw_request[offset + *chunk_size] != '\r' || raw_request[offset + *chunk_size + 1] != '\n')
                return ParseError::MalformedRequest;

            if (auto append_result = body.try_append(raw_request.slice(offset, *chunk_size)); append_result.is_error())
                return ParseError::OutOfMemory;

            offset += *chunk_size + 2;
        }
    } else if (content_length.has_value() && *content_length > 0) {
        if (raw_request.size() - offset < *content_length)
            return ParseError::RequestIncomplete;

        auto maybe_body = ByteBuffer::copy(raw_request.slice(offset, *content_length));
        if (maybe_body.is_error()) {
            VERIFY(maybe_body.error().code() == ENOMEM);
            return ParseError::OutOfMemory;
        }
        body = maybe_body.release_value();
        offset += *content_length;
    }

    HttpRequest request { move(headers) };
    request.m_method = parsed_method;

    ByteString resource { resource_view };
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
        request.m_resource = move(resource);
        request.m_url.set_opaque_path(URL::percent_encode(request.m_resource, URL::PercentEncodeSet::Path));
    }

    request.set_body(move(body));

    return ParsedRequest { move(request), offset };
}

ErrorOr<Optional<HttpRequest>, HttpRequest::ParseError> HttpRequest::try_parse_from_buffer(ByteBuffer& buffer)
{
    if (buffer.is_empty())
        return Optional<HttpRequest> {};

    auto parsed = parse_next_request(buffer.bytes());
    if (parsed.is_error()) {
        if (parsed.error() == ParseError::RequestIncomplete)
            return Optional<HttpRequest> {};
        buffer.clear();
        return parsed.release_error();
    }

    auto [request, bytes_consumed] = parsed.release_value();
    if (bytes_consumed >= buffer.size()) {
        buffer.clear();
    } else {
        auto remaining = buffer.size() - bytes_consumed;
        memmove(buffer.data(), buffer.data() + bytes_consumed, remaining);
        buffer.resize(remaining);
    }

    return Optional<HttpRequest> { move(request) };
}

ErrorOr<HttpRequest, HttpRequest::ParseError> HttpRequest::from_raw_request(ReadonlyBytes raw_request)
{
    auto parsed = TRY(parse_next_request(raw_request));
    return move(parsed.request);
}

}
