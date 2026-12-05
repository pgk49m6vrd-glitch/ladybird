/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/JsonValue.h>
#include <LibTest/TestCase.h>
#include <LibWebCommon/WebDriver/Network.h>
#include <LibWebView/WebDriverBiDiNetwork.h>

TEST_CASE(scoped_network_state_only_contains_hosted_traversables)
{
    Web::WebDriver::BiDiSessionState state;
    state.is_active = true;
    state.network_default_headers.append({ "X-Default", "default" });
    state.network_user_context_headers.set("user"_string, { { "X-User", "user" } });
    state.network_navigable_headers.set("1-1"_string, { { "Authorization", "first-secret" } });
    state.network_navigable_headers.set("2-1"_string, { { "Authorization", "second-secret" } });
    state.network_navigable_headers.set("3-1"_string, { { "Authorization", "foreign-secret" } });
    state.network_navigable_cache_behavior.set("1-1"_string, "bypass"_string);
    state.network_navigable_cache_behavior.set("3-1"_string, "bypass"_string);

    HashTable<String> hosted;
    hosted.set("1-1"_string);
    hosted.set("2-1"_string);
    auto filtered = WebView::session_state_for_hosted_traversables(state, hosted);
    EXPECT(filtered.is_active);
    EXPECT_EQ(filtered.network_navigable_headers.size(), 2u);
    EXPECT(filtered.network_navigable_headers.contains("1-1"sv));
    EXPECT(filtered.network_navigable_headers.contains("2-1"sv));
    EXPECT(!filtered.network_navigable_headers.contains("3-1"sv));
    EXPECT_EQ(filtered.network_navigable_cache_behavior.size(), 1u);
    EXPECT(!filtered.network_navigable_cache_behavior.contains("3-1"sv));
    EXPECT_EQ(filtered.network_default_headers.size(), 1u);
    EXPECT_EQ(filtered.network_user_context_headers.size(), 1u);
    EXPECT_EQ(state.network_navigable_headers.size(), 3u);
    EXPECT_EQ(state.network_navigable_cache_behavior.size(), 2u);

    auto unhosted = WebView::session_state_for_hosted_traversables(state, {});
    EXPECT(unhosted.network_navigable_headers.is_empty());
    EXPECT(unhosted.network_navigable_cache_behavior.is_empty());
    EXPECT_EQ(unhosted.network_default_headers.size(), 1u);
}

TEST_CASE(a_network_event_ends_a_routed_block_only_for_the_interception_it_names)
{
    auto parameters = MUST(JsonValue::from_string(R"({"isBlocked":false,"__webdriver_network_interception":7})"sv)).as_object();
    EXPECT_EQ(WebView::take_network_interception(parameters), 7u);
    EXPECT(!parameters.has(Web::WebDriver::Network::network_interception_parameter));
    EXPECT(!WebView::take_network_interception(parameters).has_value());

    auto ended = Web::WebDriver::Network::network_interception_ended_event;
    EXPECT(WebView::network_event_ends_routed_block(ended, 7, 7));

    // The end of another fetch of the request, which shares its id, names no interception of the block.
    EXPECT(!WebView::network_event_ends_routed_block(ended, {}, 7));
    EXPECT(!WebView::network_event_ends_routed_block(ended, 8, 7));
    EXPECT(!WebView::network_event_ends_routed_block("network.fetchError"sv, 7, 7));
    EXPECT(!WebView::network_event_ends_routed_block("network.beforeRequestSent"sv, 7, 7));
}

TEST_CASE(scoped_session_state_filters_user_context_headers_and_preload_scripts)
{
    Web::WebDriver::BiDiSessionState state;
    state.is_active = true;
    state.network_user_context_headers.set("default"_string, { { "X-Context", "default" } });
    state.network_user_context_headers.set("ctx-1"_string, { { "X-Context", "ctx-1" } });
    state.preload_scripts.append({ .id = "global"_string, .function_declaration = "() => {}"_string, .arguments = {}, .contexts = {}, .sandbox = {}, .user_contexts = {} });
    state.preload_scripts.append({ .id = "default-only"_string, .function_declaration = "() => {}"_string, .arguments = {}, .contexts = {}, .sandbox = {}, .user_contexts = { "default"_string } });
    state.preload_scripts.append({ .id = "ctx-1-only"_string, .function_declaration = "() => {}"_string, .arguments = {}, .contexts = {}, .sandbox = {}, .user_contexts = { "ctx-1"_string } });

    auto ctx1_state = WebView::session_state_for_hosted_traversables(state, {}, "ctx-1"sv);
    EXPECT_EQ(ctx1_state.network_user_context_headers.size(), 1u);
    auto ctx1_headers = ctx1_state.network_user_context_headers.get("default"_string);
    EXPECT(ctx1_headers.has_value());
    EXPECT_EQ(ctx1_headers->size(), 1u);
    EXPECT_EQ(ctx1_headers->first().value, "ctx-1"sv);
    EXPECT_EQ(ctx1_state.preload_scripts.size(), 2u);
    EXPECT_EQ(ctx1_state.preload_scripts[0].id, "global"sv);
    EXPECT_EQ(ctx1_state.preload_scripts[1].id, "ctx-1-only"sv);
    EXPECT(ctx1_state.preload_scripts[1].user_contexts.is_empty());

    auto ctx2_state = WebView::session_state_for_hosted_traversables(state, {}, "ctx-2"sv);
    EXPECT(ctx2_state.network_user_context_headers.is_empty());
    EXPECT_EQ(ctx2_state.preload_scripts.size(), 1u);
    EXPECT_EQ(ctx2_state.preload_scripts[0].id, "global"sv);
}
