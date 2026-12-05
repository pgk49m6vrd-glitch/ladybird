/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibCore/ImmutableBytes.h>
#include <LibHTTP/Cache/MemoryCache.h>
#include <LibHTTP/Cache/Utilities.h>
#include <LibHTTP/HeaderList.h>
#include <LibTest/TestCase.h>
#include <LibURL/Parser.h>

static URL::URL parse_url(StringView url)
{
    return URL::Parser::basic_parse(url).release_value();
}

static NonnullRefPtr<HTTP::HeaderList> create_cacheable_request_headers()
{
    return HTTP::HeaderList::create({
        { "Accept"sv, "*/*"sv },
    });
}

static NonnullRefPtr<HTTP::HeaderList> create_cacheable_response_headers()
{
    return HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
    });
}

static NonnullRefPtr<HTTP::HeaderList> create_vary_user_agent_response_headers()
{
    return HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "Vary"sv, "User-Agent"sv },
    });
}

static Core::ImmutableBytes immutable_bytes(StringView bytes)
{
    return MUST(Core::ImmutableBytes::copy(bytes.bytes()));
}

TEST_CASE(permanent_redirects_without_explicit_freshness_are_reused)
{
    for (auto status_code : Array<u32, 2> { 301, 308 }) {
        auto cache = HTTP::MemoryCache::create();
        auto url = parse_url(MUST(String::formatted("https://example.com/redirect/{}", status_code)));
        auto request_headers = create_cacheable_request_headers();
        auto response_headers = HTTP::HeaderList::create({ { "Location"sv, "https://example.com/target"sv } });

        auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), status_code, "Permanent Redirect"sv, *response_headers);
        VERIFY(key.has_value());
        cache->finalize_entry(*key, immutable_bytes({}));

        auto entry = cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default);
        VERIFY(entry.has_value());
        EXPECT_EQ(entry->status_code, status_code);
    }
}

TEST_CASE(newer_response_replaces_entry_with_same_vary_key)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/script.js"sv);
    auto request_headers = create_cacheable_request_headers();
    auto old_response_headers = HTTP::HeaderList::create({ { "Cache-Control"sv, "max-age=60"sv }, { "Vary"sv, "Accept, User-Agent"sv } });
    auto new_response_headers = HTTP::HeaderList::create({ { "Cache-Control"sv, "max-age=60"sv }, { "Vary"sv, "User-Agent, Accept"sv } });

    auto old_key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *old_response_headers);
    VERIFY(old_key.has_value());
    cache->finalize_entry(*old_key, immutable_bytes("old"sv));

    auto new_key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *new_response_headers);
    VERIFY(new_key.has_value());
    cache->finalize_entry(*new_key, immutable_bytes("new"sv));

    auto entry = cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default);
    VERIFY(entry.has_value());
    EXPECT_EQ(entry->response_body.bytes(), "new"sv.bytes());
}

TEST_CASE(not_modified_responses_are_not_stored)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/resource"sv);
    auto request_headers = HTTP::HeaderList::create({ { "If-None-Match"sv, "\"v1\""sv } });
    auto response_headers = HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "ETag"sv, "\"v1\""sv },
    });

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 304, "Not Modified"sv, *response_headers);
    EXPECT(!key.has_value());

    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(a_request_with_preconditions_is_not_answered_from_a_stored_response)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/resource"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "ETag"sv, "\"v1\""sv },
    });

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key.has_value());
    cache->finalize_entry(*key, immutable_bytes("v1"sv));
    VERIFY(cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());

    for (auto name : { "If-None-Match"sv, "If-Modified-Since"sv, "If-Match"sv, "If-Unmodified-Since"sv, "If-Range"sv }) {
        auto conditional_request_headers = HTTP::HeaderList::create({ { "Accept"sv, "*/*"sv }, { name, "\"v1\""sv } });
        EXPECT(!cache->open_entry(url, "GET"sv, *conditional_request_headers, HTTP::CacheMode::Default).has_value());
    }
}

TEST_CASE(invalidation_removes_stored_and_pending_responses)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/resource"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = create_cacheable_response_headers();

    auto get_key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(get_key.has_value());
    cache->finalize_entry(*get_key, immutable_bytes("old"sv));
    auto head_key = cache->create_entry(url, "HEAD"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(head_key.has_value());

    cache->invalidate(url);
    cache->finalize_entry(*head_key, immutable_bytes({}));

    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
    EXPECT(!cache->open_entry(url, "HEAD"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(abandoned_response_is_not_stored)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/resource"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = create_cacheable_response_headers();

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key.has_value());
    cache->abandon_entry(*key, *request_headers, HTTP::MemoryCache::StoredResponse::Keep);
    cache->finalize_entry(*key, immutable_bytes("partial"sv));

    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(abandoning_a_response_leaves_other_pending_responses)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/resource"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = create_cacheable_response_headers();

    auto first_key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    auto second_key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(first_key.has_value() && second_key.has_value());
    cache->abandon_entry(*first_key, *request_headers, HTTP::MemoryCache::StoredResponse::Keep);
    cache->finalize_entry(*second_key, immutable_bytes("complete"sv));

    auto entry = cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default);
    VERIFY(entry.has_value());
    EXPECT_EQ(entry->response_body.bytes(), "complete"sv.bytes());
}

TEST_CASE(abandoning_a_response_matches_its_vary_headers)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/resource"sv);
    auto abandoned_request_headers = HTTP::HeaderList::create({
        { "Accept"sv, "*/*"sv },
        { "User-Agent"sv, "Abandoned"sv },
    });
    auto completed_request_headers = HTTP::HeaderList::create({
        { "Accept"sv, "*/*"sv },
        { "User-Agent"sv, "Completed"sv },
    });
    auto response_headers = create_vary_user_agent_response_headers();

    auto abandoned_key = cache->create_entry(url, "GET"sv, *abandoned_request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    auto completed_key = cache->create_entry(url, "GET"sv, *completed_request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(abandoned_key.has_value() && completed_key.has_value());
    cache->abandon_entry(*abandoned_key, *abandoned_request_headers, HTTP::MemoryCache::StoredResponse::Keep);
    cache->finalize_entry(*abandoned_key, immutable_bytes("partial"sv));
    cache->finalize_entry(*completed_key, immutable_bytes("complete"sv));

    EXPECT(!cache->open_entry(url, "GET"sv, *abandoned_request_headers, HTTP::CacheMode::Default).has_value());
    EXPECT(cache->open_entry(url, "GET"sv, *completed_request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(non_storable_response_retires_stored_response)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/data"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = create_cacheable_response_headers();
    auto no_store_response_headers = HTTP::HeaderList::create({ { "Cache-Control"sv, "no-store"sv } });

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key.has_value());
    cache->finalize_entry(*key, immutable_bytes("old"sv));
    EXPECT(cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());

    auto non_storable_key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *no_store_response_headers);
    EXPECT(!non_storable_key.has_value());

    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(responses_varying_on_cookie_are_not_reused)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/account"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "Vary"sv, "Cookie"sv },
    });

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    EXPECT(!key.has_value());

    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(no_store_permanent_redirects_are_not_reused)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/redirect"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = HTTP::HeaderList::create({
        { "Cache-Control"sv, "no-store"sv },
        { "Location"sv, "https://example.com/target"sv },
    });

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 301, "Moved Permanently"sv, *response_headers);
    EXPECT(!key.has_value());

    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(force_cache_reuses_stale_must_revalidate_entries)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/must-revalidate"sv);
    auto request_headers = create_cacheable_request_headers();
    auto response_headers = HTTP::HeaderList::create({
        { "Age"sv, "120"sv },
        { "Cache-Control"sv, "max-age=60, must-revalidate"sv },
        { "ETag"sv, "\"v1\""sv },
    });

    auto key = cache->create_entry(url, "GET"sv, *request_headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key.has_value());
    cache->finalize_entry(*key, immutable_bytes("data"sv));

    EXPECT(cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::ForceCache).has_value());
    EXPECT(cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::OnlyIfCached).has_value());
    EXPECT(!cache->open_entry(url, "GET"sv, *request_headers, HTTP::CacheMode::Default).has_value());
}

// Legacy memory SHA-1 prefix: 5955c546f462acaa, for URL + GET.
TEST_CASE(legacy_memory_hash_collision_does_not_alias_responses)
{
    auto cache = HTTP::MemoryCache::create();
    auto a = parse_url("https://b.example/a3e7f95e82b770fa"sv);
    auto b = parse_url("https://a.example/59179468b3084f39"sv);
    auto headers = create_cacheable_request_headers();
    auto response_a = create_cacheable_response_headers();
    response_a->append({ "X-Identity"sv, "A"sv });
    auto response_b = create_cacheable_response_headers();
    response_b->append({ "X-Identity"sv, "B"sv });
    auto key_a = cache->create_entry(a, "GET"sv, *headers, UnixDateTime::now(), 200, "OK"sv, *response_a);
    VERIFY(key_a.has_value());
    cache->finalize_entry(*key_a, immutable_bytes("response A"sv));
    EXPECT(!cache->open_entry(b, "GET"sv, *headers, HTTP::CacheMode::Default).has_value());
    auto key_b = cache->create_entry(b, "GET"sv, *headers, UnixDateTime::now(), 200, "OK"sv, *response_b);
    VERIFY(key_b.has_value());
    cache->finalize_entry(*key_b, immutable_bytes("response B"sv));
    for (auto which : { 0, 1 }) {
        auto entry = cache->open_entry(which == 0 ? a : b, "GET"sv, *headers, HTTP::CacheMode::Default);
        VERIFY(entry.has_value());
        EXPECT_EQ(entry->response_body.bytes(), (which == 0 ? "response A"sv : "response B"sv).bytes());
        EXPECT_EQ(entry->response_headers->get("X-Identity"sv), Optional<ByteString> { which == 0 ? "A" : "B" });
    }
    cache->invalidate(a);
    EXPECT(!cache->open_entry(a, "GET"sv, *headers, HTTP::CacheMode::Default).has_value());
    EXPECT(cache->open_entry(b, "GET"sv, *headers, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(colliding_resources_keep_pending_responses_and_eviction_independent)
{
    auto usage = adopt_ref(*new HTTP::MemoryCacheUsage);
    auto cache = HTTP::MemoryCache::create(usage);
    auto a = parse_url("https://b.example/a3e7f95e82b770fa"sv);
    auto b = parse_url("https://a.example/59179468b3084f39"sv);
    auto headers = create_cacheable_request_headers();
    auto response_headers = create_cacheable_response_headers();
    auto key_a = cache->create_entry(a, "GET"sv, *headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    auto key_b = cache->create_entry(b, "GET"sv, *headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key_a.has_value() && key_b.has_value());
    cache->finalize_entry(*key_b, immutable_bytes("B"sv));
    cache->abandon_entry(*key_a, *headers, HTTP::MemoryCache::StoredResponse::Retire);
    cache->finalize_entry(*key_a, immutable_bytes("abandoned"sv));
    EXPECT(!cache->open_entry(a, "GET"sv, *headers, HTTP::CacheMode::Default).has_value());
    auto b_entry = cache->open_entry(b, "GET"sv, *headers, HTTP::CacheMode::Default);
    VERIFY(b_entry.has_value());
    EXPECT_EQ(b_entry->response_body.bytes(), "B"sv.bytes());
    auto key_a2 = cache->create_entry(a, "GET"sv, *headers, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key_a2.has_value());
    cache->finalize_entry(*key_a2, immutable_bytes("A"sv));
    for (auto const& use : cache->complete_entry_uses()) {
        if (use.cache_key.url == HTTP::serialize_url_for_cache_storage(b))
            cache->evict_complete_entry(use.cache_key, use.vary_key);
    }
    EXPECT(cache->open_entry(a, "GET"sv, *headers, HTTP::CacheMode::Default).has_value());
    EXPECT(!cache->open_entry(b, "GET"sv, *headers, HTTP::CacheMode::Default).has_value());
    cache->invalidate(a);
    EXPECT_EQ(usage->bytes_in_memory, 0u);
    EXPECT_EQ(usage->mapped_bodies, 0u);
}

TEST_CASE(partial_responses_are_cached_per_range_and_isolated_from_full_requests)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/video.bin"sv);
    auto full_request = create_cacheable_request_headers();
    auto range_first = HTTP::HeaderList::create({ { "Range"sv, "bytes=0-4"sv } });
    auto range_second = HTTP::HeaderList::create({ { "Range"sv, "bytes=5-9"sv } });
    auto suffix_second = HTTP::HeaderList::create({ { "Range"sv, "bytes=-5"sv } });

    auto response_first = HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "Content-Range"sv, "bytes 0-4/10"sv },
    });
    auto response_second = HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "Content-Range"sv, "bytes 5-9/10"sv },
    });

    auto key1 = cache->create_entry(url, "GET"sv, *range_first, UnixDateTime::now(), 206, "Partial Content"sv, *response_first);
    auto key2 = cache->create_entry(url, "GET"sv, *range_second, UnixDateTime::now(), 206, "Partial Content"sv, *response_second);
    VERIFY(key1.has_value() && key2.has_value());
    cache->finalize_entry(*key1, immutable_bytes("01234"sv));
    cache->finalize_entry(*key2, immutable_bytes("56789"sv));

    // Full requests must never receive a stored 206 entry.
    EXPECT(!cache->open_entry(url, "GET"sv, *full_request, HTTP::CacheMode::Default).has_value());

    // Exact and equivalent range requests match their respective 206 entries.
    auto hit1 = cache->open_entry(url, "GET"sv, *range_first, HTTP::CacheMode::Default);
    VERIFY(hit1.has_value());
    EXPECT_EQ(hit1->status_code, 206u);
    EXPECT_EQ(hit1->response_body.bytes(), "01234"sv.bytes());

    auto hit2 = cache->open_entry(url, "GET"sv, *suffix_second, HTTP::CacheMode::Default);
    VERIFY(hit2.has_value());
    EXPECT_EQ(hit2->status_code, 206u);
    EXPECT_EQ(hit2->response_body.bytes(), "56789"sv.bytes());

    // Truncated 206 body is discarded instead of stored.
    auto range_truncated = HTTP::HeaderList::create({ { "Range"sv, "bytes=2-6"sv } });
    auto response_truncated = HTTP::HeaderList::create({
        { "Cache-Control"sv, "max-age=60"sv },
        { "Content-Range"sv, "bytes 2-6/10"sv },
    });
    auto truncated_key = cache->create_entry(url, "GET"sv, *range_truncated, UnixDateTime::now(), 206, "Partial Content"sv, *response_truncated);
    VERIFY(truncated_key.has_value());
    cache->finalize_entry(*truncated_key, immutable_bytes("23"sv));
    EXPECT(!cache->open_entry(url, "GET"sv, *range_truncated, HTTP::CacheMode::Default).has_value());
}

TEST_CASE(range_request_can_be_satisfied_from_cached_complete_200_response)
{
    auto cache = HTTP::MemoryCache::create();
    auto url = parse_url("https://example.com/asset.bin"sv);
    auto full_request = create_cacheable_request_headers();
    auto response_headers = create_cacheable_response_headers();

    auto key = cache->create_entry(url, "GET"sv, *full_request, UnixDateTime::now(), 200, "OK"sv, *response_headers);
    VERIFY(key.has_value());
    cache->finalize_entry(*key, immutable_bytes("abcdefghij"sv));

    auto range_request = HTTP::HeaderList::create({ { "Accept"sv, "*/*"sv }, { "Range"sv, "bytes=2-5"sv } });
    auto sliced = cache->open_entry(url, "GET"sv, *range_request, HTTP::CacheMode::Default);
    VERIFY(sliced.has_value());
    EXPECT_EQ(sliced->status_code, 206u);
    EXPECT_EQ(sliced->response_body.bytes(), "cdef"sv.bytes());
    EXPECT_EQ(sliced->response_headers->get("Content-Range"sv), Optional<ByteString> { "bytes 2-5/10"sv });
    EXPECT_EQ(sliced->response_headers->get("Content-Length"sv), Optional<ByteString> { "4"sv });

    // Unsatisfiable range misses the cache so the origin can respond with 416.
    auto out_of_bounds = HTTP::HeaderList::create({ { "Accept"sv, "*/*"sv }, { "Range"sv, "bytes=20-30"sv } });
    EXPECT(!cache->open_entry(url, "GET"sv, *out_of_bounds, HTTP::CacheMode::Default).has_value());
}
