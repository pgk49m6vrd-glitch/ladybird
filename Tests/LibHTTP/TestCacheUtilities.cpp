/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibHTTP/Cache/Utilities.h>
#include <LibHTTP/HeaderList.h>
#include <LibTest/TestCase.h>

TEST_CASE(is_cacheable_must_understand_ignores_no_store_for_understood_status)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "must-understand, no-store, max-age=3600" } });
    EXPECT(HTTP::is_cacheable(200, *headers));
}

TEST_CASE(is_cacheable_must_understand_rejects_unknown_status)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "must-understand, no-store, max-age=3600" } });
    EXPECT(!HTTP::is_cacheable(202, *headers));
}

TEST_CASE(is_cacheable_no_store_without_must_understand)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "no-store, max-age=3600" } });
    EXPECT(!HTTP::is_cacheable(200, *headers));
}

TEST_CASE(is_cacheable_must_understand_without_no_store_understood_status)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "must-understand, max-age=3600" } });
    EXPECT(HTTP::is_cacheable(200, *headers));
}

TEST_CASE(is_cacheable_must_understand_without_no_store_unknown_status)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "must-understand, max-age=3600" } });
    EXPECT(!HTTP::is_cacheable(299, *headers));
}

TEST_CASE(is_cacheable_must_understand_accepts_304_status)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "must-understand, no-store, max-age=3600" } });
    EXPECT(HTTP::is_cacheable(304, *headers));
}

TEST_CASE(is_cacheable_rejects_valued_must_understand)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "must-understand=x, no-store, max-age=3600" } });
    EXPECT(!HTTP::is_cacheable(200, *headers));
}

TEST_CASE(permanent_redirects_have_a_long_heuristic_freshness_lifetime)
{
    auto headers = HTTP::HeaderList::create();
    auto one_year = AK::Duration::from_seconds(365 * 24 * 60 * 60);

    EXPECT_EQ(HTTP::calculate_freshness_lifetime(301, *headers), one_year);
    EXPECT_EQ(HTTP::calculate_freshness_lifetime(308, *headers), one_year);
    EXPECT_EQ(HTTP::calculate_freshness_lifetime(302, *headers), AK::Duration {});
}

TEST_CASE(explicit_freshness_overrides_permanent_redirect_heuristic)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=42" } });
    EXPECT_EQ(HTTP::calculate_freshness_lifetime(301, *headers), AK::Duration::from_seconds(42));
}

TEST_CASE(overflowing_age_saturates)
{
    auto headers = HTTP::HeaderList::create({ { "Age", "9223372036854775808" } });
    auto now = UnixDateTime::now();

    auto age = HTTP::calculate_age(*headers, now, now);
    EXPECT_EQ(age.to_seconds(), 2'147'483'648);
}

TEST_CASE(state_changing_response_fields_are_not_stored)
{
    auto response_headers = HTTP::HeaderList::create({
        { "Content-Type", "text/html" },
        { "Set-Cookie", "session=stale" },
        { "Strict-Transport-Security", "max-age=0" },
    });

    auto stored_headers = HTTP::HeaderList::create();
    HTTP::store_header_and_trailer_fields(*stored_headers, *response_headers);

    EXPECT(stored_headers->contains("Content-Type"sv));
    EXPECT(!stored_headers->contains("Set-Cookie"sv));
    EXPECT(!stored_headers->contains("Strict-Transport-Security"sv));
}

TEST_CASE(must_revalidate_takes_precedence_over_stale_while_revalidate)
{
    auto request_headers = HTTP::HeaderList::create();
    auto freshness_lifetime = AK::Duration::from_seconds(60);
    auto current_age = AK::Duration::from_seconds(70);

    auto response_headers = HTTP::HeaderList::create({
        { "Cache-Control", "max-age=60, stale-while-revalidate=30, must-revalidate" },
        { "ETag", "\"v1\"" },
    });
    EXPECT_EQ(HTTP::cache_lifetime_status(*request_headers, *response_headers, freshness_lifetime, current_age), HTTP::CacheLifetimeStatus::MustRevalidate);

    response_headers = HTTP::HeaderList::create({
        { "Cache-Control", "max-age=60, stale-while-revalidate=30" },
        { "ETag", "\"v1\"" },
    });
    EXPECT_EQ(HTTP::cache_lifetime_status(*request_headers, *response_headers, freshness_lifetime, current_age), HTTP::CacheLifetimeStatus::StaleWhileRevalidate);
}

TEST_CASE(vary_wildcard_never_produces_a_vary_key)
{
    auto request_headers = HTTP::HeaderList::create({ { "Accept", "text/html" } });

    EXPECT(!HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "*" } })).has_value());
    EXPECT(!HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "Accept, *" } })).has_value());
    EXPECT(!HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "," }, { "Vary", "*" } })).has_value());

    EXPECT(HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create()) == Optional<HTTP::CacheDigest> { HTTP::CacheDigest {} });
}

TEST_CASE(vary_key_does_not_depend_on_order_or_case_of_nominated_fields)
{
    auto request_headers = HTTP::HeaderList::create({ { "Accept", "text/html" }, { "X-Variant", "a" } });

    auto vary_key = HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "Accept, X-Variant" } }));
    EXPECT(HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "x-variant, ACCEPT" } })) == vary_key);
    EXPECT(HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "X-Variant" }, { "Vary", "Accept, X-Variant, accept" } })) == vary_key);
}

TEST_CASE(vary_nominating_too_many_fields_is_not_cacheable)
{
    auto request_headers = HTTP::HeaderList::create();

    auto create_vary = [](size_t field_count) {
        StringBuilder builder;
        for (size_t i = 0; i < field_count; ++i)
            builder.appendff("{}X-Field-{}", i == 0 ? "" : ", ", i);
        return HTTP::HeaderList::create({ { "Cache-Control", "max-age=60" }, { "Vary", builder.to_byte_string() } });
    };

    auto allowed_response_headers = create_vary(HTTP::MAXIMUM_VARY_FIELD_COUNT);
    EXPECT(HTTP::is_cacheable(200, *allowed_response_headers));
    EXPECT(HTTP::create_vary_key(*request_headers, *allowed_response_headers).has_value());

    auto excessive_response_headers = create_vary(HTTP::MAXIMUM_VARY_FIELD_COUNT + 1);
    EXPECT(!HTTP::is_cacheable(200, *excessive_response_headers));
    EXPECT(!HTTP::create_vary_key(*request_headers, *excessive_response_headers).has_value());

    StringBuilder repeated_vary;
    for (size_t i = 0; i < 1000; ++i)
        repeated_vary.append("X-Fill, "sv);

    auto repeated_response_headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=60" }, { "Vary", repeated_vary.to_byte_string() } });
    EXPECT(HTTP::is_cacheable(200, *repeated_response_headers));
    EXPECT(HTTP::create_vary_key(*request_headers, *repeated_response_headers) == HTTP::create_vary_key(*request_headers, HTTP::HeaderList::create({ { "Vary", "X-Fill" } })));
}

TEST_CASE(not_modified_response_must_not_change_vary)
{
    auto stored_headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=0" }, { "ETag", "\"v1\"" }, { "Vary", "Authorization, Accept" } });

    EXPECT(HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "\"v1\"" } })));
    EXPECT(HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "\"v1\"" }, { "Vary", "accept, authorization" } })));
    EXPECT(!HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "\"v1\"" }, { "Vary", "X-New" } })));
    EXPECT(!HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "\"v1\"" }, { "Vary", "*" } })));

    HTTP::update_header_fields(*stored_headers, HTTP::HeaderList::create({ { "Cache-Control", "max-age=60" }, { "Vary", "accept, authorization" } }));
    EXPECT_EQ(stored_headers->get("Vary"sv), Optional<ByteString> { "Authorization, Accept"sv });
    EXPECT_EQ(stored_headers->get("Cache-Control"sv), Optional<ByteString> { "max-age=60"sv });
}

TEST_CASE(not_modified_response_must_carry_the_stored_validators)
{
    auto stored_headers = HTTP::HeaderList::create({ { "ETag", "\"old\"" }, { "Last-Modified", "Tue, 15 Nov 1994 12:45:26 GMT" } });

    EXPECT(HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "\"old\"" } })));
    EXPECT(!HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "\"current\"" } })));
    EXPECT(HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "W/\"old\"" } })));
    EXPECT(!HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "ETag", "W/\"current\"" } })));
    EXPECT(HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "Last-Modified", "Tue, 15 Nov 1994 12:45:26 GMT" } })));
    EXPECT(!HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create({ { "Last-Modified", "Wed, 16 Nov 1994 12:45:26 GMT" } })));
    EXPECT(HTTP::can_freshen_stored_response(*stored_headers, HTTP::HeaderList::create()));

    auto weakly_stored_headers = HTTP::HeaderList::create({ { "ETag", "W/\"old\"" } });
    EXPECT(!HTTP::can_freshen_stored_response(*weakly_stored_headers, HTTP::HeaderList::create({ { "ETag", "\"old\"" } })));
    EXPECT(HTTP::can_freshen_stored_response(*weakly_stored_headers, HTTP::HeaderList::create({ { "ETag", "W/\"old\"" } })));
}

TEST_CASE(connection_specific_fields_are_removed)
{
    auto headers = HTTP::HeaderList::create({
        { "Connection", "cache-control, X-Hop" },
        { "Cache-Control", "max-age=3600" },
        { "X-Hop", "1" },
        { "Location", "https://example.com/" },
    });

    auto result = HTTP::remove_connection_specific_fields(*headers);
    EXPECT(!result->contains("Cache-Control"sv));
    EXPECT(!result->contains("X-Hop"sv));
    EXPECT(result->contains("Location"sv));

    auto stored_headers = HTTP::HeaderList::create({ { "Cache-Control", "no-cache" } });
    HTTP::update_header_fields(*stored_headers, headers);
    EXPECT_EQ(stored_headers->get("Cache-Control"sv), Optional<ByteString> { "no-cache"sv });
}

TEST_CASE(malformed_cache_control_is_not_cacheable)
{
    auto headers = HTTP::HeaderList::create({
        { "Cache-Control", "max-age=3600, x-ext=\"unterminated" },
        { "Cache-Control", "no-store" },
    });
    EXPECT(!HTTP::is_cacheable(200, *headers));

    auto escaped_quote_headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=3600, x-ext=\"a\\\"b\"" } });
    EXPECT(HTTP::is_cacheable(200, *escaped_quote_headers));
}

TEST_CASE(vary_cookie_is_not_cacheable)
{
    auto request_headers = HTTP::HeaderList::create({ { "Cookie", "account=A" } });
    auto response_headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=60" }, { "Vary", "Accept, cookie" } });

    EXPECT(!HTTP::is_cacheable(200, *response_headers));
    EXPECT(!HTTP::create_vary_key(*request_headers, *response_headers).has_value());
}

TEST_CASE(vary_key_frames_each_nominated_field)
{
    auto response_headers = HTTP::HeaderList::create({ { "Vary", "Accept, Accept-Language, Authorization" } });

    auto first_request_headers = HTTP::HeaderList::create({ { "Accept", "x" }, { "Accept-Language", "b" }, { "Authorization", "A" } });
    auto second_request_headers = HTTP::HeaderList::create({ { "Accept", "x" }, { "Accept-Language", "" }, { "Authorization", "bA" } });
    EXPECT(HTTP::create_vary_key(*first_request_headers, *response_headers) != HTTP::create_vary_key(*second_request_headers, *response_headers));

    auto absent_request_headers = HTTP::HeaderList::create({ { "Accept", "x" }, { "Authorization", "bA" } });
    EXPECT(HTTP::create_vary_key(*second_request_headers, *response_headers) != HTTP::create_vary_key(*absent_request_headers, *response_headers));
}

TEST_CASE(vary_key_normalizes_list_based_fields)
{
    auto response_headers = HTTP::HeaderList::create({ { "Vary", "Accept" } });

    auto vary_key = HTTP::create_vary_key(*HTTP::HeaderList::create({ { "Accept", "text/html, application/json;q=0.5" } }), *response_headers);
    EXPECT(HTTP::create_vary_key(*HTTP::HeaderList::create({ { "Accept", "Application/JSON;q=0.5,text/html" } }), *response_headers) == vary_key);
    EXPECT(HTTP::create_vary_key(*HTTP::HeaderList::create({ { "Accept", "application/json;q=0.5" }, { "Accept", "text/html" } }), *response_headers) == vary_key);
}

TEST_CASE(vary_key_keeps_quoted_strings_intact)
{
    auto response_headers = HTTP::HeaderList::create({ { "Vary", "Accept" } });

    // Comma splitting loses the association between parameters and media types.
    auto first_request_headers = HTTP::HeaderList::create({ { "Accept", "text/a;p=\"x,y\", text/b;p=\"z,w\"" } });
    auto second_request_headers = HTTP::HeaderList::create({ { "Accept", "text/a;p=\"x,w\", text/b;p=\"z,y\"" } });
    EXPECT(HTTP::create_vary_key(*first_request_headers, *response_headers) != HTTP::create_vary_key(*second_request_headers, *response_headers));

    auto lowercase_request_headers = HTTP::HeaderList::create({ { "Accept", "text/html;p=\"value\"" } });
    auto uppercase_request_headers = HTTP::HeaderList::create({ { "Accept", "TEXT/HTML;p=\"VALUE\"" } });
    EXPECT(HTTP::create_vary_key(*lowercase_request_headers, *response_headers) != HTTP::create_vary_key(*uppercase_request_headers, *response_headers));
}

TEST_CASE(invalid_max_age_does_not_cache_temporary_redirect)
{
    auto invalid_headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=+3600" } });
    EXPECT(!HTTP::is_cacheable(302, *invalid_headers));
    EXPECT_EQ(HTTP::calculate_freshness_lifetime(302, *invalid_headers), AK::Duration {});

    auto control_headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=00000" } });
    EXPECT(HTTP::is_cacheable(302, *control_headers));
    EXPECT_EQ(HTTP::calculate_freshness_lifetime(302, *control_headers), AK::Duration {});
}

TEST_CASE(overflowing_max_age_saturates)
{
    auto headers = HTTP::HeaderList::create({ { "Cache-Control", "max-age=9223372036854775808" } });
    EXPECT(HTTP::is_cacheable(302, *headers));
    EXPECT_EQ(HTTP::calculate_freshness_lifetime(302, *headers).to_seconds(), 2'147'483'648);
}

TEST_CASE(qualified_no_cache_directive_allows_reuse_when_excluded)
{
    auto request_headers = HTTP::HeaderList::create();
    auto raw_response_headers = HTTP::HeaderList::create({
        { "Cache-Control", "max-age=60, no-cache=\"X-Secret, X-Other\"" },
        { "ETag", "\"v1\"" },
        { "X-Secret", "sensitive" },
        { "X-Public", "visible" },
    });

    // If the restricted header is still present, revalidation is required.
    EXPECT_EQ(HTTP::cache_lifetime_status(*request_headers, *raw_response_headers, AK::Duration::from_seconds(60), AK::Duration::from_seconds(5)), HTTP::CacheLifetimeStatus::MustRevalidate);

    // Storing response headers excludes the nominated fields, allowing reuse while fresh.
    auto stored_headers = HTTP::HeaderList::create();
    HTTP::store_header_and_trailer_fields(*stored_headers, *raw_response_headers);
    EXPECT(!stored_headers->contains("X-Secret"sv));
    EXPECT(stored_headers->contains("X-Public"sv));
    EXPECT_EQ(HTTP::cache_lifetime_status(*request_headers, *stored_headers, AK::Duration::from_seconds(60), AK::Duration::from_seconds(5)), HTTP::CacheLifetimeStatus::Fresh);

    // Mixed qualified and unqualified no-cache still requires revalidation.
    auto mixed_headers = HTTP::HeaderList::create({
        { "Cache-Control", "max-age=60, no-cache=\"X-Secret\", no-cache" },
        { "ETag", "\"v1\"" },
    });
    EXPECT_EQ(HTTP::cache_lifetime_status(*request_headers, *mixed_headers, AK::Duration::from_seconds(60), AK::Duration::from_seconds(5)), HTTP::CacheLifetimeStatus::MustRevalidate);

    // Empty qualified argument falls back safely to unqualified revalidation.
    auto empty_qualified_headers = HTTP::HeaderList::create({
        { "Cache-Control", "max-age=60, no-cache=\"\"" },
        { "ETag", "\"v1\"" },
    });
    EXPECT_EQ(HTTP::cache_lifetime_status(*request_headers, *empty_qualified_headers, AK::Duration::from_seconds(60), AK::Duration::from_seconds(5)), HTTP::CacheLifetimeStatus::MustRevalidate);
}

TEST_CASE(vary_key_normalizes_accept_charset)
{
    auto response_headers = HTTP::HeaderList::create({ { "Vary", "Accept-Charset" } });
    auto first = HTTP::create_vary_key(*HTTP::HeaderList::create({ { "Accept-Charset", "utf-8, iso-8859-1;q=0.5" } }), *response_headers);
    auto second = HTTP::create_vary_key(*HTTP::HeaderList::create({ { "Accept-Charset", "ISO-8859-1;q=0.5, UTF-8" } }), *response_headers);
    EXPECT(first == second);
}

TEST_CASE(partial_response_range_parsing_and_cacheability)
{
    EXPECT(HTTP::parse_single_byte_range("bytes=0-99"sv) == HTTP::ByteRangeSpec { 0u, 99u });
    EXPECT(HTTP::parse_single_byte_range("BYTES=50-"sv) == HTTP::ByteRangeSpec { 50u, {} });
    EXPECT(HTTP::parse_single_byte_range("bytes=-25"sv) == HTTP::ByteRangeSpec { {}, 25u });
    EXPECT(!HTTP::parse_single_byte_range("bytes=0-10, 20-30"sv).has_value());
    EXPECT(!HTTP::parse_single_byte_range("items=0-5"sv).has_value());
    EXPECT(!HTTP::parse_single_byte_range("bytes=10-5"sv).has_value());
    EXPECT(!HTTP::parse_single_byte_range("bytes=-0"sv).has_value());

    EXPECT(HTTP::parse_content_range("bytes 0-99/500"sv) == HTTP::ContentRange { 0u, 99u, 500u });
    EXPECT(HTTP::parse_content_range("bytes 0-99/*"sv) == HTTP::ContentRange { 0u, 99u, {} });
    EXPECT(!HTTP::parse_content_range("bytes */500"sv).has_value());
    EXPECT(!HTTP::parse_content_range("bytes 100-50/500"sv).has_value());
    EXPECT(!HTTP::parse_content_range("bytes 0-500/500"sv).has_value());

    EXPECT(HTTP::is_cacheable("GET"sv, *HTTP::HeaderList::create({ { "Range"sv, "bytes=0-99"sv } })));
    EXPECT(!HTTP::is_cacheable("GET"sv, *HTTP::HeaderList::create({ { "Range"sv, "bytes=0-9, 10-19"sv } })));

    EXPECT(HTTP::is_cacheable(206, *HTTP::HeaderList::create({ { "Content-Range"sv, "bytes 0-9/100"sv } })));
    EXPECT(!HTTP::is_cacheable(206, *HTTP::HeaderList::create()));
    EXPECT(!HTTP::is_cacheable(206, *HTTP::HeaderList::create({ { "Content-Range"sv, "bytes */100"sv } })));
    EXPECT(!HTTP::is_cacheable(206, *HTTP::HeaderList::create({ { "Content-Range"sv, "bytes 0-9/100"sv }, { "Content-Type"sv, "multipart/byteranges; boundary=abc"sv } })));

    auto partial_response = HTTP::HeaderList::create({ { "Content-Range"sv, "bytes 0-9/100"sv } });
    auto matching_request = HTTP::HeaderList::create({ { "Range"sv, "bytes=0-9"sv } });
    auto mismatching_request = HTTP::HeaderList::create({ { "Range"sv, "bytes=10-19"sv } });
    auto full_request = HTTP::HeaderList::create();

    EXPECT(HTTP::create_vary_key(*matching_request, *partial_response).has_value());
    EXPECT(!HTTP::create_vary_key(*mismatching_request, *partial_response).has_value());
    EXPECT(!HTTP::create_vary_key(*full_request, *partial_response).has_value());
}

TEST_CASE(extract_cache_control_directive_rejects_unterminated_quoted_string)
{
    EXPECT(!HTTP::extract_cache_control_directive("no-store=\"unterminated"sv, "no-store"sv).has_value());
    EXPECT_EQ(HTTP::extract_cache_control_directive("max-age=60, x-ext=\"unterminated"sv, "max-age"sv), Optional<StringView> { "60"sv });
    EXPECT(!HTTP::extract_cache_control_directive("x-ext=\"unterminated, max-age=60"sv, "max-age"sv).has_value());
}
