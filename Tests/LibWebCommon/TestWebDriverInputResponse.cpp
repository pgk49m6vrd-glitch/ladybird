/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/JsonObject.h>
#include <AK/MemoryStream.h>
#include <AK/Queue.h>
#include <LibCore/BrowserVersion.h>
#include <LibIPC/Attachment.h>
#include <LibIPC/Decoder.h>
#include <LibIPC/Encoder.h>
#include <LibIPC/Message.h>
#include <LibTest/TestCase.h>
#include <LibWebCommon/WebDriver/Capabilities.h>
#include <LibWebCommon/WebDriver/Input.h>
#include <LibWebCommon/WebDriver/Proxy.h>
#include <LibWebCommon/WebDriver/Response.h>

static JsonValue parse(StringView json)
{
    return MUST(JsonValue::from_string(json));
}

TEST_CASE(malformed_input_replies_preserve_the_previous_snapshot)
{
    auto state = parse(R"({"sources":[],"cancel":[],"previous":true})"sv);
    auto original_state = state.serialized();
    StringView const malformed_replies[] = {
        "null"sv,
        "[]"sv,
        "{}"sv,
        R"({"value":null})"sv,
        R"({"__webdriver_input_state":null,"value":null})"sv,
        R"({"__webdriver_input_state":{},"value":null})"sv,
        R"({"__webdriver_input_state":{"sources":null,"cancel":[]},"value":null})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":null},"value":null})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":null})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":[]})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"error":"invalid argument","message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400,"message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400,"error":"invalid argument"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":"400","error":"invalid argument","message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400.5,"error":"invalid argument","message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":200,"error":"invalid argument","message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":600,"error":"invalid argument","message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400,"error":false,"message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400,"error":"","message":"bad"}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400,"error":"invalid argument","message":null}})"sv,
        R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"value":null,"error":{"httpStatus":400,"error":"invalid argument","message":"bad"}})"sv,
    };
    for (auto const& json : malformed_replies) {
        auto response = Web::WebDriver::unwrap_input_command_response(parse(json), state);
        EXPECT(response.is_error());
        if (response.is_error()) {
            EXPECT_EQ(response.error().http_status, 500u);
            EXPECT_EQ(response.error().error, "unknown error"sv);
        }
        EXPECT_EQ(state.serialized(), original_state);
    }

    // A valid reply following malformed replies still completes and commits its own snapshot.
    auto response = Web::WebDriver::unwrap_input_command_response(parse(R"({"__webdriver_input_state":{"sources":[],"cancel":[],"next":true},"value":null})"sv), state);
    EXPECT(!response.is_error());
    EXPECT(response.value().is_null());
    EXPECT_EQ(state.as_object().get_bool("next"sv), true);
    EXPECT(!state.as_object().has("previous"sv));
}

TEST_CASE(valid_error_reply_commits_state_and_preserves_error_data)
{
    JsonValue state;
    auto response = Web::WebDriver::unwrap_input_command_response(parse(R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"error":{"httpStatus":400,"error":"invalid argument","message":"","data":{"partial":true}}})"sv), state);
    EXPECT(response.is_error());
    EXPECT_EQ(response.error().http_status, 400u);
    EXPECT_EQ(response.error().error, "invalid argument"sv);
    EXPECT_EQ(response.error().message, ""sv);
    EXPECT(response.error().data.has_value());
    EXPECT_EQ(response.error().data->as_object().get_bool("partial"sv), true);
    EXPECT(state.is_object());
    EXPECT(state.as_object().get_array("sources"sv).has_value());
}

TEST_CASE(success_reply_preserves_value_without_interpreting_its_fields)
{
    JsonValue state;
    auto response = Web::WebDriver::unwrap_input_command_response(parse(R"({"__webdriver_input_state":{"sources":[],"cancel":[]},"value":{"error":42}})"sv), state);
    EXPECT(!response.is_error());
    EXPECT_EQ(response.value().as_object().get_u32("error"sv), 42u);
    EXPECT(state.is_object());
}

TEST_CASE(webdriver_capabilities_relative_version_and_extensions)
{
    auto match_version = [](StringView constraint) {
        auto payload = parse(MUST(String::formatted(R"({{"capabilities":{{"alwaysMatch":{{"browserVersion":"{}"}}}}}})", constraint)));
        auto result = Web::WebDriver::process_capabilities(payload, Web::WebDriver::SessionFlags::Http);
        EXPECT(!result.is_error());
        return !result.value().is_null();
    };

    EXPECT(match_version(StringView { BROWSER_VERSION, __builtin_strlen(BROWSER_VERSION) }));
    EXPECT(match_version(">= 0.0.1"sv));
    EXPECT(match_version("> 0.0.0"sv));
    EXPECT(match_version("< 999.0.0"sv));
    EXPECT(match_version("<= 999.0"sv));
    EXPECT(!match_version("> 999.0.0"sv));
    EXPECT(!match_version("< 0.0.0"sv));
    EXPECT(!match_version(">="sv));

    // Unknown extension capabilities are preserved during validation (detecting merge conflicts) and elided on match.
    auto conflict = Web::WebDriver::process_capabilities(
        parse(R"({"capabilities":{"alwaysMatch":{"custom:ext":1},"firstMatch":[{"custom:ext":2}]}})"sv),
        Web::WebDriver::SessionFlags::Http);
    EXPECT(conflict.is_error());
    EXPECT_EQ(conflict.error().error, "invalid argument"sv);

    auto unknown_ext = Web::WebDriver::process_capabilities(
        parse(R"({"capabilities":{"alwaysMatch":{"custom:ext":{"foo":"bar"}}}})"sv),
        Web::WebDriver::SessionFlags::Http);
    EXPECT(!unknown_ext.is_error());
    EXPECT(unknown_ext.value().is_object());
    EXPECT(!unknown_ext.value().as_object().has("custom:ext"sv));
}

TEST_CASE(webdriver_proxy_types_and_validation)
{
    auto direct = Web::WebDriver::deserialize_as_a_proxy(parse(R"({"proxyType":"direct"})"sv));
    EXPECT(!direct.is_error());
    auto direct_cfg = Web::WebDriver::parse_proxy_launch_configuration(JsonValue { direct.value() });
    EXPECT(direct_cfg.has_value());
    EXPECT(direct_cfg->direct);

    auto system = Web::WebDriver::deserialize_as_a_proxy(parse(R"({"proxyType":"system"})"sv));
    EXPECT(!system.is_error());
    EXPECT(Web::WebDriver::is_supported_proxy_configuration(JsonValue { system.value() }));

    auto manual = Web::WebDriver::deserialize_as_a_proxy(
        parse(R"({"proxyType":"manual","httpProxy":"127.0.0.1:8080","sslProxy":"[::1]:8443","socksProxy":"127.0.0.1:1080","socksVersion":5,"noProxy":["localhost","127.0.0.1"]})"sv));
    EXPECT(!manual.is_error());
    auto manual_cfg = Web::WebDriver::parse_proxy_launch_configuration(JsonValue { manual.value() });
    EXPECT(manual_cfg.has_value());
    EXPECT(manual_cfg->proxy_configuration.has_value());
    EXPECT_EQ(manual_cfg->proxy_configuration->http_proxy()->host, "127.0.0.1"sv);
    EXPECT_EQ(manual_cfg->proxy_configuration->http_proxy()->port, 8080u);
    EXPECT_EQ(manual_cfg->proxy_configuration->https_proxy()->host, "::1"sv);
    EXPECT_EQ(manual_cfg->proxy_configuration->https_proxy()->port, 8443u);
    EXPECT_EQ(manual_cfg->proxy_configuration->no_proxy().size(), 2uz);

    auto socks_only = Web::WebDriver::deserialize_as_a_proxy(
        parse(R"({"proxyType":"manual","socksProxy":"127.0.0.1:9050","socksVersion":5})"sv));
    EXPECT(!socks_only.is_error());
    auto socks_cfg = Web::WebDriver::parse_proxy_launch_configuration(JsonValue { socks_only.value() });
    EXPECT(socks_cfg.has_value());
    EXPECT_EQ(socks_cfg->proxy_configuration->http_proxy()->type, HTTP::Proxy::Type::SOCKS5Hostname);
    EXPECT_EQ(socks_cfg->proxy_configuration->https_proxy()->port, 9050u);

    // Cross-property validation rejects missing socksVersion or mismatched proxyType.
    EXPECT(Web::WebDriver::deserialize_as_a_proxy(parse(R"({"proxyType":"manual","socksProxy":"127.0.0.1:1080"})"sv)).is_error());
    EXPECT(Web::WebDriver::deserialize_as_a_proxy(parse(R"({"proxyType":"direct","httpProxy":"127.0.0.1:8080"})"sv)).is_error());
    EXPECT(Web::WebDriver::deserialize_as_a_proxy(parse(R"({})"sv)).is_error());
}

TEST_CASE(webdriver_response_ipc_roundtrip)
{
    auto roundtrip = [](Web::WebDriver::Response const& input) -> Web::WebDriver::Response {
        IPC::MessageBuffer buffer;
        IPC::Encoder encoder(buffer);
        MUST(encoder.encode(input));
        FixedMemoryStream stream { buffer.data().span() };
        Queue<IPC::Attachment> attachments;
        IPC::Decoder decoder { stream, attachments };
        return MUST(decoder.decode<Web::WebDriver::Response>());
    };

    Web::WebDriver::Response ok_response { parse(R"({"sessionId":"abc"})"sv) };
    auto decoded_ok = roundtrip(ok_response);
    EXPECT(!decoded_ok.is_error());
    EXPECT_EQ(decoded_ok.value().as_object().get_string("sessionId"sv), "abc"_string);

    Web::WebDriver::Response err_response { Web::WebDriver::Error::from_code(Web::WebDriver::ErrorCode::InvalidArgument, "bad input"sv) };
    auto decoded_err = roundtrip(err_response);
    EXPECT(decoded_err.is_error());
    EXPECT_EQ(decoded_err.error().http_status, 400u);
    EXPECT_EQ(decoded_err.error().error, "invalid argument"sv);
    EXPECT_EQ(decoded_err.error().message, "bad input"sv);
}

TEST_CASE(webdriver_accept_insecure_certs_capability)
{
    Web::WebDriver::reset_accept_insecure_tls();
    EXPECT(!Web::WebDriver::accept_insecure_tls().has_value());

    // When unset, both acceptInsecureCerts=true and acceptInsecureCerts=false match.
    auto allow_true = Web::WebDriver::process_capabilities(
        parse(R"({"capabilities":{"alwaysMatch":{"acceptInsecureCerts":true}}})"sv),
        Web::WebDriver::SessionFlags::Http);
    EXPECT(!allow_true.is_error());
    EXPECT(allow_true.value().is_object());
    EXPECT_EQ(allow_true.value().as_object().get_bool("acceptInsecureCerts"sv), true);

    auto allow_false = Web::WebDriver::process_capabilities(
        parse(R"({"capabilities":{"alwaysMatch":{"acceptInsecureCerts":false}}})"sv),
        Web::WebDriver::SessionFlags::Http);
    EXPECT(!allow_false.is_error());
    EXPECT(allow_false.value().is_object());
    EXPECT_EQ(allow_false.value().as_object().get_bool("acceptInsecureCerts"sv), false);

    // When set on the endpoint node, mismatched requests fail to match while matching requests succeed.
    Web::WebDriver::set_accept_insecure_tls(true);
    EXPECT_EQ(Web::WebDriver::accept_insecure_tls(), true);

    auto mismatch = Web::WebDriver::process_capabilities(
        parse(R"({"capabilities":{"alwaysMatch":{"acceptInsecureCerts":false}}})"sv),
        Web::WebDriver::SessionFlags::Http);
    EXPECT(!mismatch.is_error());
    EXPECT(mismatch.value().is_null());

    auto match = Web::WebDriver::process_capabilities(
        parse(R"({"capabilities":{"alwaysMatch":{"acceptInsecureCerts":true}}})"sv),
        Web::WebDriver::SessionFlags::Http);
    EXPECT(!match.is_error());
    EXPECT(match.value().is_object());
    EXPECT_EQ(match.value().as_object().get_bool("acceptInsecureCerts"sv), true);

    Web::WebDriver::reset_accept_insecure_tls();
    EXPECT(!Web::WebDriver::accept_insecure_tls().has_value());
}
