/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/MemoryStream.h>
#include <AK/Queue.h>
#include <AK/ScopeGuard.h>
#include <LibIPC/Attachment.h>
#include <LibIPC/Decoder.h>
#include <LibIPC/Encoder.h>
#include <LibIPC/Message.h>
#include <LibTest/TestCase.h>
#include <LibURL/Parser.h>
#include <LibWebCommon/HTML/CrossOrigin/OpenerPolicyEnforcement.h>
#include <LibWebCommon/HTML/NavigationParamsDescriptor.h>
#include <LibWebCommon/HTML/POSTResource.h>
#include <LibWebCommon/HTML/SessionHistoryEntryDescriptor.h>
#include <LibWebCommon/StorageAPI/StorageKey.h>

static URL::Origin origin_of(StringView url)
{
    return URL::Parser::basic_parse(url)->origin();
}

TEST_CASE(a_tuple_origin_is_its_own_storage_key)
{
    auto key = Web::StorageAPI::obtain_a_storage_key(origin_of("http://example.com:8080/path"sv));
    EXPECT(key.has_value());
    EXPECT_EQ(key->to_string(), "http://example.com:8080"_string);

    key = Web::StorageAPI::obtain_a_storage_key(origin_of("https://example.com:443/"sv));
    EXPECT(key.has_value());
    EXPECT_EQ(key->to_string(), "https://example.com"_string);
}

// Every "file:" document shares one bottle, whatever its path: the opaque file origin maps to the "file:" origin.
TEST_CASE(a_file_origin_gets_the_shared_file_storage_key)
{
    auto key = Web::StorageAPI::obtain_a_storage_key(origin_of("file:///Users/someone/page.html"sv));
    EXPECT(key.has_value());
    EXPECT_EQ(key->to_string(), "file://"_string);

    auto other = Web::StorageAPI::obtain_a_storage_key(origin_of("file:///tmp/other.html"sv));
    EXPECT(other.has_value());
    EXPECT_EQ(*key, *other);
}

TEST_CASE(an_opaque_origin_has_no_storage_key)
{
    EXPECT(!Web::StorageAPI::obtain_a_storage_key(origin_of("data:text/html,hi"sv)).has_value());
    EXPECT(!Web::StorageAPI::obtain_a_storage_key(URL::Origin::create_opaque()).has_value());
}

TEST_CASE(disabled_storage_returns_no_storage_key)
{
    ScopeGuard reset = [] { Web::StorageAPI::set_storage_disabled(false); };
    Web::StorageAPI::set_storage_disabled(true);

    auto origin = origin_of("https://example.com/"sv);
    EXPECT(!Web::StorageAPI::obtain_a_storage_key(origin).has_value());
    EXPECT_EQ(Web::StorageAPI::obtain_a_storage_key_for_non_storage_purposes(origin).to_string(), "https://example.com"_string);

    Web::StorageAPI::set_storage_disabled(false);
    EXPECT(Web::StorageAPI::obtain_a_storage_key(origin).has_value());
}

template<typename T>
static T ipc_roundtrip(T const& value)
{
    IPC::MessageBuffer buffer;
    IPC::Encoder encoder(buffer);
    MUST(encoder.encode(value));
    FixedMemoryStream stream { buffer.data().span() };
    Queue<IPC::Attachment> attachments;
    IPC::Decoder decoder { stream, attachments };
    return MUST(decoder.decode<T>());
}

TEST_CASE(post_resource_failure_and_body_ipc_roundtrip)
{
    Web::HTML::POSTResource failed_post {
        .request_body = Web::HTML::POSTResource::Failure {},
        .request_content_type = Web::HTML::POSTResource::RequestContentType::TextPlain,
    };
    auto decoded_failed = ipc_roundtrip(failed_post);
    EXPECT(decoded_failed.request_body.has<Web::HTML::POSTResource::Failure>());
    EXPECT_EQ(decoded_failed, failed_post);

    Web::HTML::POSTResource body_post {
        .request_body = MUST(ByteBuffer::copy("a=1&b=2"sv.bytes())),
        .request_content_type = Web::HTML::POSTResource::RequestContentType::ApplicationXWWWFormUrlencoded,
    };
    auto decoded_body = ipc_roundtrip(body_post);
    EXPECT(decoded_body.request_body.has<ByteBuffer>());
    EXPECT_EQ(StringView { decoded_body.request_body.get<ByteBuffer>() }, "a=1&b=2"sv);
}

TEST_CASE(session_history_scrollable_regions_ipc_roundtrip)
{
    Web::HTML::SessionHistoryEntryScrollPositionData scroll_data {
        .viewport_scroll_position = Web::CSSPixelPoint { 12, 34 },
        .scrollable_regions = {
            Web::HTML::RestorableScrollableRegion {
                .tree_path = { 0, 1, 2 },
                .element_id = "scroller"_utf16,
                .scroll_position = Web::CSSPixelPoint { 5, 120 },
            },
        },
    };
    EXPECT(scroll_data.has_any_scroll_position());
    auto decoded = ipc_roundtrip(scroll_data);
    EXPECT_EQ(decoded, scroll_data);
}

TEST_CASE(coop_enforcement_sets_initial_url_and_generates_violation_reports)
{
    auto from_url = URL::Parser::basic_parse("https://a.example/page#frag"sv).value();
    auto to_url = URL::Parser::basic_parse("https://b.example/target#sec"sv).value();
    auto referrer_url = URL::Parser::basic_parse("https://a.example/ref#hash"sv).value();

    Web::HTML::OpenerPolicy current_policy {
        .value = Web::HTML::OpenerPolicyValue::UnsafeNone,
        .reporting_endpoint = "from-ep"_utf16,
        .report_only_value = Web::HTML::OpenerPolicyValue::UnsafeNone,
        .report_only_reporting_endpoint = "from-ro"_utf16,
    };
    Web::HTML::OpenerPolicy response_policy {
        .value = Web::HTML::OpenerPolicyValue::SameOrigin,
        .reporting_endpoint = "to-ep"_utf16,
        .report_only_value = Web::HTML::OpenerPolicyValue::SameOrigin,
        .report_only_reporting_endpoint = "to-ro"_utf16,
    };
    Web::HTML::OpenerPolicyEnforcementResult current_result {
        .url = from_url,
        .origin = from_url.origin(),
        .opener_policy = current_policy,
        .current_context_is_navigation_source = true,
    };

    Optional<URL::URL> initial_url;
    auto single_ctx = Web::HTML::enforce_a_responses_opener_policy(
        true, initial_url, false, to_url, to_url.origin(), response_policy, current_result, referrer_url);
    EXPECT_EQ(initial_url, to_url);
    EXPECT(single_ctx.needs_a_browsing_context_group_switch);
    EXPECT(single_ctx.violation_reports.is_empty());

    auto multi_ctx = Web::HTML::enforce_a_responses_opener_policy(
        false, initial_url, true, to_url, to_url.origin(), response_policy, current_result, referrer_url);
    EXPECT(multi_ctx.needs_a_browsing_context_group_switch);
    EXPECT(multi_ctx.would_need_a_browsing_context_group_switch_due_to_report_only);
    EXPECT_EQ(multi_ctx.violation_reports.size(), 4uz);

    // Cross-origin navigation-to hides previous_response_url and strips fragment from referrer.
    EXPECT_EQ(multi_ctx.violation_reports[0].disposition, Web::HTML::COOPViolationReportDisposition::Enforce);
    EXPECT_EQ(multi_ctx.violation_reports[0].type, Web::HTML::COOPViolationReportType::NavigationToResponse);
    EXPECT_EQ(multi_ctx.violation_reports[0].effective_policy, "same-origin"_string);
    EXPECT(!multi_ctx.violation_reports[0].previous_response_url.has_value());
    EXPECT_EQ(multi_ctx.violation_reports[0].referrer, "https://a.example/ref"_string);

    // navigation-from includes next_response_url because current_context_is_navigation_source is true, without fragment.
    EXPECT_EQ(multi_ctx.violation_reports[1].type, Web::HTML::COOPViolationReportType::NavigationFromResponse);
    EXPECT_EQ(multi_ctx.violation_reports[1].next_response_url, "https://b.example/target"_string);

    auto decoded = ipc_roundtrip(multi_ctx);
    EXPECT_EQ(decoded.violation_reports, multi_ctx.violation_reports);
}
