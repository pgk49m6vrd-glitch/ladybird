/*
 * Copyright (c) 2024-2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibTest/TestCase.h>

#include <AK/GenericLexer.h>
#include <AK/String.h>
#include <LibHTTP/Cache/Utilities.h>
#include <LibHTTP/HTTP.h>
#include <LibHTTP/Header.h>
#include <LibHTTP/HttpRequest.h>
#include <LibHTTP/Method.h>
#include <LibHTTP/Port.h>

TEST_CASE(collect_an_http_quoted_string)
{
    {
        auto test = "\"\""_string;
        GenericLexer lexer { test };

        auto result = HTTP::collect_an_http_quoted_string(lexer);
        EXPECT_EQ(result, "\"\""_string);
    }
    {
        auto test = "\"abc\""_string;
        GenericLexer lexer { test };

        auto result = HTTP::collect_an_http_quoted_string(lexer);
        EXPECT_EQ(result, "\"abc\""_string);
    }
    {
        auto test = "foo \"abc\""_string;

        GenericLexer lexer { test };
        lexer.ignore(4);

        auto result = HTTP::collect_an_http_quoted_string(lexer);
        EXPECT_EQ(result, "\"abc\""_string);
    }
    {
        auto test = "foo=\"abc\""_string;

        GenericLexer lexer { test };
        lexer.ignore(4);

        auto result = HTTP::collect_an_http_quoted_string(lexer);
        EXPECT_EQ(result, "\"abc\""_string);
    }
    {
        auto test = "foo=\"abc\" bar"_string;

        GenericLexer lexer { test };
        lexer.ignore(4);

        auto result = HTTP::collect_an_http_quoted_string(lexer);
        EXPECT_EQ(result, "\"abc\""_string);
    }
    {
        auto test = "\"abc\" bar"_string;
        GenericLexer lexer { test };

        auto result = HTTP::collect_an_http_quoted_string(lexer);
        EXPECT_EQ(result, "\"abc\""_string);
    }
}

TEST_CASE(extract_cache_control_directive)
{
    EXPECT(!HTTP::contains_cache_control_directive({}, "no-cache"sv));
    EXPECT(!HTTP::contains_cache_control_directive(","sv, "no-cache"sv));

    EXPECT(!HTTP::contains_cache_control_directive("no-cache"sv, "no"sv));
    EXPECT(!HTTP::contains_cache_control_directive("no-cache"sv, "cache"sv));
    EXPECT(!HTTP::contains_cache_control_directive("no-cache"sv, "no cache"sv));

    EXPECT(!HTTP::contains_cache_control_directive("abno-cache"sv, "no-cache"sv));
    EXPECT(!HTTP::contains_cache_control_directive("no-cachecd"sv, "no-cache"sv));
    EXPECT(!HTTP::contains_cache_control_directive("abno-cachecd"sv, "no-cache"sv));

    EXPECT_EQ(HTTP::extract_cache_control_directive("no-cache"sv, "no-cache"sv), ""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age = 4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age= 4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age =4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age = 4 , no-cache"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("no-cache , max-age = 4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("s-maxage=4, max-age=5"sv, "max-age"sv), "5"sv);

    EXPECT_EQ(HTTP::extract_cache_control_directive("Max-Age=4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("MAX-AGE=4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=4"sv, "MAX-AGE"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("No-Cache"sv, "no-cache"sv), ""sv);

    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=4,"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("no-cache,"sv, "no-cache"sv), ""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("no-cache, "sv, "no-cache"sv), ""sv);

    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=4, max-age=5"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("no-cache, max-age=4, max-age=5"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=4, no-cache"sv, "no-cache"sv), ""sv);

    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4\""sv, "max-age"sv), "\"4\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"004\""sv, "max-age"sv), "\"004\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4\", no-cache"sv, "max-age"sv), "\"4\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("foo=\"bar\", max-age=\"4\""sv, "max-age"sv), "\"4\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4,5\", no-cache"sv, "max-age"sv), "\"4,5\""sv);

    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4\\5\""sv, "max-age"sv), "\"4\\5\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4\\\"5\""sv, "max-age"sv), "\"4\\\"5\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4\\\\5\""sv, "max-age"sv), "\"4\\\\5\""sv);

    EXPECT(!HTTP::contains_cache_control_directive("max-age\"4\""sv, "max-age"sv));
    EXPECT(!HTTP::contains_cache_control_directive("max-age=\"4"sv, "max-age"sv));
    EXPECT(!HTTP::contains_cache_control_directive("foo=\"bar, max-age=4"sv, "max-age"sv));
    EXPECT(!HTTP::contains_cache_control_directive("\"unterminated"sv, "max-age"sv));
    EXPECT(!HTTP::contains_cache_control_directive("max-age=\"4, no-cache"sv, "max-age"sv));
    EXPECT(!HTTP::contains_cache_control_directive("max-age=\"4, no-cache"sv, "no-cache"sv));

    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4, no-cache\", foo=bar"sv, "max-age"sv), "\"4, no-cache\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=\"4, no-cache\", foo=bar"sv, "foo"sv), "bar"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("foo=\"bar,baz\", max-age=4"sv, "foo"sv), "\"bar,baz\""sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("foo=\"bar,baz\", max-age=4"sv, "max-age"sv), "4"sv);

    EXPECT_EQ(HTTP::extract_cache_control_directive(",,max-age=4"sv, "max-age"sv), "4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age==4"sv, "max-age"sv), "=4"sv);
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=4="sv, "max-age"sv), "4="sv);
    EXPECT(!HTTP::contains_cache_control_directive("=4"sv, "max-age"sv));
}

TEST_CASE(token_validation)
{
    EXPECT(HTTP::is_method("GET"sv));
    EXPECT(HTTP::is_method("PATCH"sv));
    EXPECT(HTTP::is_method("M-SEARCH"sv));
    EXPECT(!HTTP::is_method(""sv));
    EXPECT(!HTTP::is_method("GET "sv));
    EXPECT(!HTTP::is_method("GE:T"sv));

    EXPECT(HTTP::is_header_name("Content-Type"sv));
    EXPECT(HTTP::is_header_name("X-Custom_Header"sv));
    EXPECT(!HTTP::is_header_name(""sv));
    EXPECT(!HTTP::is_header_name("Content Type"sv));
    EXPECT(!HTTP::is_header_name("Content:Type"sv));
}

TEST_CASE(bad_port)
{
    EXPECT(HTTP::is_bad_port(0));
    EXPECT(HTTP::is_bad_port(1));
    EXPECT(HTTP::is_bad_port(25));
    EXPECT(HTTP::is_bad_port(6667));
    EXPECT(HTTP::is_bad_port(10080));
    EXPECT(!HTTP::is_bad_port(80));
    EXPECT(!HTTP::is_bad_port(443));
    EXPECT(!HTTP::is_bad_port(8080));
}

TEST_CASE(extract_header_values)
{
    struct TestHeader {
        StringView name;
        bool requires_at_least_one; // true = 1#token, false = #token
    };

    TestHeader const headers[] = {
        { "Access-Control-Expose-Headers"sv, false },
        { "access-control-expose-headers"sv, false },
        { "Access-Control-Allow-Headers"sv, false },
        { "Access-Control-Allow-Methods"sv, false },
        { "Access-Control-Request-Headers"sv, true },
        { "Accept-Ranges"sv, true },
    };

    for (auto const& [header, requires_at_least_one] : headers) {
        // Valid single token.
        auto result = HTTP::Header { header, "bb-8"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "bb-8" }));

        // Valid multiple tokens, whitespace trimmed.
        result = HTTP::Header { header, "bb-8, no"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "bb-8", "no" }));

        // Wildcard is a valid token.
        result = HTTP::Header { header, "*"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "*" }));

        // Single-quoted tokens are valid (apostrophe is a tchar).
        result = HTTP::Header { header, "'bb-8',bb-8"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "'bb-8'", "bb-8" }));

        // Leading/trailing commas: empty parts discarded.
        result = HTTP::Header { header, ",bb-8,"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "bb-8" }));

        // Empty value and only-commas.
        result = HTTP::Header { header, ""sv }.extract_header_values();
        if (requires_at_least_one) {
            EXPECT_EQ(result, OptionalNone {});
        } else {
            EXPECT_EQ(result, (Vector<ByteString> {}));
        }

        // Two commas and some spaces.
        result = HTTP::Header { header, ",   ,"sv }.extract_header_values();
        if (requires_at_least_one) {
            EXPECT_EQ(result, OptionalNone {});
        } else {
            EXPECT_EQ(result, (Vector<ByteString> {}));
        }

        // Only a comma.
        result = HTTP::Header { header, ","sv }.extract_header_values();
        if (requires_at_least_one) {
            EXPECT_EQ(result, OptionalNone {});
        } else {
            EXPECT_EQ(result, (Vector<ByteString> {}));
        }

        // Empty list element ignored.
        result = HTTP::Header { header, "foo , ,bar,charlie"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "foo", "bar", "charlie" }));

        // Leading empty list component.
        result = HTTP::Header { header, ",foo,bar"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "foo", "bar" }));

        // Space inside a token is invalid.
        result = HTTP::Header { header, "no no"sv }.extract_header_values();
        EXPECT_EQ(result, OptionalNone {});

        // Double-quote is invalid.
        result = HTTP::Header { header, "\"bb-8\",bb-8"sv }.extract_header_values();
        EXPECT_EQ(result, OptionalNone {});

        // @ is invalid.
        result = HTTP::Header { header, "@invalid,bb-8"sv }.extract_header_values();
        EXPECT_EQ(result, OptionalNone {});

        // Vertical tab (0x0B) is invalid.
        result = HTTP::Header { header, "bb-8\x0B"sv }.extract_header_values();
        EXPECT_EQ(result, OptionalNone {});

        // Form feed (0x0C) is invalid.
        result = HTTP::Header { header, "bb-8\x0C"sv }.extract_header_values();
        EXPECT_EQ(result, OptionalNone {});

        // Invalid token alongside a valid one still fails.
        result = HTTP::Header { header, "bb-8,no no"sv }.extract_header_values();
        EXPECT_EQ(result, OptionalNone {});

        // Whitespace-only item is ignored.
        result = HTTP::Header { header, "bb-8,  ,no"sv }.extract_header_values();
        EXPECT_EQ(result, (Vector<ByteString> { "bb-8", "no" }));
    }

    // Other headers: returned as a single-element list regardless of content.
    auto result = HTTP::Header { "Content-Type"sv, "text/html; charset=utf-8"sv }.extract_header_values();
    EXPECT_EQ(result, (Vector<ByteString> { "text/html; charset=utf-8" }));

    // Access-Control-Max-Age = delta-seconds (1*DIGIT).
    EXPECT_EQ((HTTP::Header { "Access-Control-Max-Age"sv, "600"sv }.extract_header_values()), (Vector<ByteString> { "600" }));
    EXPECT_EQ((HTTP::Header { "Access-Control-Max-Age"sv, "0"sv }.extract_header_values()), (Vector<ByteString> { "0" }));
    EXPECT_EQ((HTTP::Header { "Access-Control-Max-Age"sv, ""sv }.extract_header_values()), OptionalNone {});
    EXPECT_EQ((HTTP::Header { "Access-Control-Max-Age"sv, "-1"sv }.extract_header_values()), OptionalNone {});
    EXPECT_EQ((HTTP::Header { "Access-Control-Max-Age"sv, "10, 20"sv }.extract_header_values()), OptionalNone {});

    // Access-Control-Allow-Credentials = "true" (case-sensitive).
    EXPECT_EQ((HTTP::Header { "Access-Control-Allow-Credentials"sv, "true"sv }.extract_header_values()), (Vector<ByteString> { "true" }));
    EXPECT_EQ((HTTP::Header { "Access-Control-Allow-Credentials"sv, "TRUE"sv }.extract_header_values()), OptionalNone {});
    EXPECT_EQ((HTTP::Header { "Access-Control-Allow-Credentials"sv, "false"sv }.extract_header_values()), OptionalNone {});

    // Access-Control-Request-Method = token.
    EXPECT_EQ((HTTP::Header { "Access-Control-Request-Method"sv, "POST"sv }.extract_header_values()), (Vector<ByteString> { "POST" }));
    EXPECT_EQ((HTTP::Header { "Access-Control-Request-Method"sv, "GET, POST"sv }.extract_header_values()), OptionalNone {});
}

TEST_CASE(extract_header_list_values_single_header_abnf)
{
    auto single_location = HTTP::HeaderList::create({ { "Location", "https://example.com/a" } });
    auto single_result = single_location->extract_header_list_values("Location"sv);
    EXPECT(single_result.has<Vector<ByteString>>());
    EXPECT_EQ(single_result.get<Vector<ByteString>>(), (Vector<ByteString> { "https://example.com/a" }));

    auto duplicate_location = HTTP::HeaderList::create({
        { "Location", "https://example.com/a" },
        { "Location", "https://example.com/b" },
    });
    EXPECT(duplicate_location->extract_header_list_values("Location"sv).has<HTTP::HeaderList::ExtractHeaderParseFailure>());

    auto duplicate_max_age = HTTP::HeaderList::create({
        { "Access-Control-Max-Age", "60" },
        { "Access-Control-Max-Age", "120" },
    });
    EXPECT(duplicate_max_age->extract_header_list_values("Access-Control-Max-Age"sv).has<HTTP::HeaderList::ExtractHeaderParseFailure>());

    auto multi_allow_methods = HTTP::HeaderList::create({
        { "Access-Control-Allow-Methods", "GET" },
        { "Access-Control-Allow-Methods", "POST" },
    });
    auto multi_result = multi_allow_methods->extract_header_list_values("Access-Control-Allow-Methods"sv);
    EXPECT(multi_result.has<Vector<ByteString>>());
    EXPECT_EQ(multi_result.get<Vector<ByteString>>(), (Vector<ByteString> { "GET", "POST" }));
}

TEST_CASE(extract_length)
{
    auto valid = HTTP::HeaderList::create({ { "Content-Length", "42" } });
    EXPECT_EQ(valid->extract_length().get<u64>(), 42u);

    auto duplicate_matching = HTTP::HeaderList::create({
        { "Content-Length", "42" },
        { "Content-Length", "42" },
    });
    EXPECT_EQ(duplicate_matching->extract_length().get<u64>(), 42u);

    auto duplicate_mismatch = HTTP::HeaderList::create({
        { "Content-Length", "42" },
        { "Content-Length", "43" },
    });
    EXPECT(duplicate_mismatch->extract_length().has<HTTP::HeaderList::ExtractLengthFailure>());

    auto non_digit = HTTP::HeaderList::create({ { "Content-Length", "+42" } });
    EXPECT(non_digit->extract_length().has<Empty>());

    auto overflow = HTTP::HeaderList::create({ { "Content-Length", "999999999999999999999999999999" } });
    EXPECT(overflow->extract_length().has<HTTP::HeaderList::ExtractLengthFailure>());
}

TEST_CASE(http_request_incremental_and_pipelined_parsing)
{
    auto buffer = MUST(ByteBuffer::copy(
        "GET /status HTTP/1.1\r\n"
        "Host:localhost:8000 \r\n"
        "\r\n"
        "POST /session HTTP/1.1\r\n"
        "Host: 127.0.0.1:8000\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "{}"
        "GET /partial HTTP/1.1\r\n"sv
            .bytes()));

    auto first = HTTP::HttpRequest::try_parse_from_buffer(buffer);
    EXPECT(!first.is_error());
    EXPECT(first.value().has_value());
    EXPECT_EQ(first.value()->method(), HTTP::HttpRequest::Method::GET);
    EXPECT_EQ(first.value()->resource(), "/status"sv);
    EXPECT_EQ(first.value()->headers().headers().first().value, "localhost:8000"sv);
    EXPECT(first.value()->body().is_empty());

    auto second = HTTP::HttpRequest::try_parse_from_buffer(buffer);
    EXPECT(!second.is_error());
    EXPECT(second.value().has_value());
    EXPECT_EQ(second.value()->method(), HTTP::HttpRequest::Method::POST);
    EXPECT_EQ(second.value()->resource(), "/session"sv);
    EXPECT_EQ(StringView { second.value()->body() }, "{}"sv);

    auto third = HTTP::HttpRequest::try_parse_from_buffer(buffer);
    EXPECT(!third.is_error());
    EXPECT(!third.value().has_value());
    EXPECT_EQ(StringView { buffer }, "GET /partial HTTP/1.1\r\n"sv);
}

TEST_CASE(http_request_chunked_and_validation)
{
    auto chunked = HTTP::HttpRequest::from_raw_request(
        "POST /session HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "5;ext=1\r\n"
        "hello\r\n"
        "6\r\n"
        " world\r\n"
        "0\r\n"
        "X-Trailer: ok\r\n"
        "\r\n"sv
            .bytes());
    EXPECT(!chunked.is_error());
    EXPECT_EQ(StringView { chunked.value().body() }, "hello world"sv);

    // Headerless request is valid per RFC 9112 syntax.
    auto headerless = HTTP::HttpRequest::from_raw_request("GET /status HTTP/1.0\r\n\r\n"sv.bytes());
    EXPECT(!headerless.is_error());
    EXPECT_EQ(headerless.value().resource(), "/status"sv);

    // Reject both Transfer-Encoding and Content-Length (RFC 9112 §6.3).
    auto smuggling = HTTP::HttpRequest::from_raw_request(
        "POST /session HTTP/1.1\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 0\r\n"
        "\r\n"
        "0\r\n\r\n"sv
            .bytes());
    EXPECT(smuggling.is_error());
    EXPECT_EQ(smuggling.error(), HTTP::HttpRequest::ParseError::MalformedRequest);

    // Reject conflicting Content-Length headers.
    auto conflicting = HTTP::HttpRequest::from_raw_request(
        "POST /session HTTP/1.1\r\n"
        "Content-Length: 2\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "ab"sv
            .bytes());
    EXPECT(conflicting.is_error());
    EXPECT_EQ(conflicting.error(), HTTP::HttpRequest::ParseError::MalformedRequest);
}
