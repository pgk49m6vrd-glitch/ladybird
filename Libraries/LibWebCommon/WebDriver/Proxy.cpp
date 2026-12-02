/*
 * Copyright (c) 2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/CharacterTypes.h>
#include <AK/JsonArray.h>
#include <AK/JsonValue.h>
#include <LibURL/Parser.h>
#include <LibURL/URL.h>
#include <LibWebCommon/WebDriver/Proxy.h>

namespace Web::WebDriver {

// https://w3c.github.io/webdriver/#dfn-has-proxy-configuration
// An endpoint node has an associated has proxy configuration flag that indicates whether the proxy is already configured.
// The default value of the flag is true if the endpoint doesn't support proxy configuration, or false otherwise.
static constexpr bool s_default_has_proxy_configuration = false;
static bool s_has_proxy_configuration = s_default_has_proxy_configuration;

bool has_proxy_configuration()
{
    return s_has_proxy_configuration;
}

void set_has_proxy_configuration(bool has_proxy_configuration)
{
    s_has_proxy_configuration = has_proxy_configuration;
}

void reset_has_proxy_configuration()
{
    s_has_proxy_configuration = s_default_has_proxy_configuration;
}

struct ParsedProxyHostPort {
    ByteString host;
    Optional<u16> port;
};

static Optional<ParsedProxyHostPort> parse_proxy_host_port(StringView value, StringView scheme)
{
    if (value.is_empty())
        return {};

    for (auto ch : value) {
        if (is_ascii_space(ch) || ch == '/' || ch == '?' || ch == '#' || ch == '@')
            return {};
    }

    auto url = URL::Parser::basic_parse(ByteString::formatted("{}://{}", scheme, value));
    if (!url.has_value() || !url->host().has_value())
        return {};
    if (!url->username().is_empty() || !url->password().is_empty() || url->query().has_value() || url->fragment().has_value())
        return {};

    auto serialized_host = url->serialized_host();
    StringView host_view = serialized_host;
    if (host_view.starts_with('[') && host_view.ends_with(']'))
        host_view = host_view.substring_view(1, host_view.length() - 2);
    if (host_view.is_empty())
        return {};

    return ParsedProxyHostPort {
        .host = host_view.to_byte_string().to_lowercase(),
        .port = url->port(),
    };
}

Optional<ProxyLaunchConfiguration> parse_proxy_launch_configuration(JsonValue const& proxy)
{
    if (!proxy.is_object())
        return {};

    auto const& object = proxy.as_object();
    auto proxy_type = object.get_string("proxyType"sv);
    if (!proxy_type.has_value())
        return {};

    if (*proxy_type == "direct"sv)
        return ProxyLaunchConfiguration { .direct = true, .proxy_configuration = {}, .autoconfig_url = {} };

    if (*proxy_type == "system"sv)
        return ProxyLaunchConfiguration { .direct = false, .proxy_configuration = {}, .autoconfig_url = {} };

    if (*proxy_type == "pac"sv) {
        auto url = object.get_string("proxyAutoconfigUrl"sv);
        if (!url.has_value())
            return {};
        return ProxyLaunchConfiguration { .direct = false, .proxy_configuration = {}, .autoconfig_url = url->to_byte_string() };
    }

    if (*proxy_type == "manual"sv) {
        // RequestServer currently proxies HTTP/HTTPS/WebSocket traffic, not FTP.
        if (object.has("ftpProxy"sv))
            return {};

        Optional<HTTP::Proxy> socks_proxy;
        if (auto socks = object.get_string("socksProxy"sv); socks.has_value()) {
            auto socks_version = object.get_integer<u8>("socksVersion"sv);
            if (!socks_version.has_value() || (*socks_version != 4 && *socks_version != 5))
                return {};
            auto parsed = parse_proxy_host_port(*socks, "http"sv);
            if (!parsed.has_value())
                return {};
            socks_proxy = HTTP::Proxy {
                .type = *socks_version == 4 ? HTTP::Proxy::Type::SOCKS4A : HTTP::Proxy::Type::SOCKS5Hostname,
                .host = move(parsed->host),
                .port = parsed->port.value_or(1080),
                .userinfo = {},
            };
        }

        Optional<HTTP::Proxy> http_proxy;
        if (auto http = object.get_string("httpProxy"sv); http.has_value()) {
            auto parsed = parse_proxy_host_port(*http, "http"sv);
            if (!parsed.has_value())
                return {};
            http_proxy = HTTP::Proxy {
                .type = HTTP::Proxy::Type::HTTP,
                .host = move(parsed->host),
                .port = parsed->port.value_or(80),
                .userinfo = {},
            };
        }

        Optional<HTTP::Proxy> https_proxy;
        if (auto ssl = object.get_string("sslProxy"sv); ssl.has_value()) {
            auto parsed = parse_proxy_host_port(*ssl, "https"sv);
            if (!parsed.has_value())
                return {};
            // WebDriver sslProxy designates an HTTP CONNECT proxy for TLS traffic.
            https_proxy = HTTP::Proxy {
                .type = HTTP::Proxy::Type::HTTP,
                .host = move(parsed->host),
                .port = parsed->port.value_or(443),
                .userinfo = {},
            };
        }

        Vector<ByteString> no_proxy;
        if (auto exclusions = object.get_array("noProxy"sv); exclusions.has_value()) {
            exclusions->for_each([&](JsonValue const& item) {
                if (item.is_string())
                    no_proxy.append(item.as_string().to_byte_string().to_lowercase());
            });
        }

        return ProxyLaunchConfiguration {
            .direct = false,
            .proxy_configuration = HTTP::ProxyConfiguration {
                http_proxy.has_value() ? move(http_proxy) : socks_proxy,
                https_proxy.has_value() ? move(https_proxy) : socks_proxy,
                move(no_proxy),
            },
            .autoconfig_url = {},
        };
    }

    // "autodetect" (WPAD) is not supported.
    return {};
}

bool is_supported_proxy_configuration(JsonValue const& proxy)
{
    return parse_proxy_launch_configuration(proxy).has_value();
}

Optional<String> proxy_autoconfig_url(JsonValue const& proxy)
{
    auto configuration = parse_proxy_launch_configuration(proxy);
    if (!configuration.has_value() || !configuration->autoconfig_url.has_value())
        return {};
    return proxy.as_object().get_string("proxyAutoconfigUrl"sv).copy();
}

// https://w3c.github.io/webdriver/#dfn-proxy-configuration
static ErrorOr<void, Error> validate_proxy_item(StringView key, JsonValue const& value)
{
    if (key == "proxyType"sv) {
        if (!value.is_string())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'proxyType' must be a string"sv);
        if (!value.as_string().is_one_of("pac"sv, "direct"sv, "autodetect"sv, "system"sv, "manual"sv))
            return Error::from_code(ErrorCode::InvalidArgument, "Invalid 'proxyType' value"sv);
        return {};
    }

    if (key == "proxyAutoconfigUrl"sv) {
        if (!value.is_string())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'proxyAutoconfigUrl' must be a string"sv);
        if (auto url = URL::Parser::basic_parse(value.as_string()); !url.has_value())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'proxyAutoconfigUrl' must be a valid URL"sv);
        return {};
    }

    if (key == "ftpProxy"sv) {
        if (!value.is_string())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'ftpProxy' must be a string"sv);
        if (!parse_proxy_host_port(value.as_string(), "ftp"sv).has_value())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'ftpProxy' must be a valid host[:port]"sv);
        return {};
    }

    if (key == "httpProxy"sv) {
        if (!value.is_string())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'httpProxy' must be a string"sv);
        if (!parse_proxy_host_port(value.as_string(), "http"sv).has_value())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'httpProxy' must be a valid host[:port]"sv);
        return {};
    }

    if (key == "noProxy"sv) {
        if (!value.is_array())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'noProxy' must be a list"sv);

        TRY(value.as_array().try_for_each([&](JsonValue const& item) -> ErrorOr<void, Error> {
            if (!item.is_string())
                return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'noProxy' must be a list of strings"sv);
            return {};
        }));

        return {};
    }

    if (key == "sslProxy"sv) {
        if (!value.is_string())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'sslProxy' must be a string"sv);
        if (!parse_proxy_host_port(value.as_string(), "https"sv).has_value())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'sslProxy' must be a valid host[:port]"sv);
        return {};
    }

    if (key == "socksProxy"sv) {
        if (!value.is_string())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'socksProxy' must be a string"sv);
        if (!parse_proxy_host_port(value.as_string(), "http"sv).has_value())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'socksProxy' must be a valid host[:port]"sv);
        return {};
    }

    if (key == "socksVersion"sv) {
        if (!value.is_integer<u8>())
            return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'socksVersion' must be an integer in the range [0, 255]"sv);
        return {};
    }

    return Error::from_code(ErrorCode::InvalidArgument, "Invalid proxy configuration item"sv);
}

// https://w3c.github.io/webdriver/#dfn-deserialize-as-a-proxy
ErrorOr<JsonObject, Error> deserialize_as_a_proxy(JsonValue const& parameter)
{
    // 1. If parameter is not a JSON Object return an error with error code invalid argument.
    if (!parameter.is_object())
        return Error::from_code(ErrorCode::InvalidArgument, "Capability proxy must be an object"sv);

    // 2. Let proxy be a new, empty proxy configuration object.
    JsonObject proxy;

    // 3. For each enumerable own property in parameter run the following substeps:
    TRY(parameter.as_object().try_for_each_member([&](String const& key, JsonValue const& value) -> ErrorOr<void, Error> {
        // 1. Let key be the name of the property.
        // 2. Let value be the result of getting a property named name from capability.

        // 3. If there is no matching key for key in the proxy configuration table return an error with error code invalid argument.
        // 4. If value is not one of the valid values for that key, return an error with error code invalid argument.
        TRY(validate_proxy_item(key, value));

        // 5. Set a property key to value on proxy.
        proxy.set(key, value);

        return {};
    }));

    // 4. Validate cross-property constraints from the proxy configuration table.
    auto proxy_type = proxy.get_string("proxyType"sv);
    if (!proxy_type.has_value())
        return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration must contain 'proxyType'"sv);

    if (proxy.has("proxyAutoconfigUrl"sv) && *proxy_type != "pac"sv)
        return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration item 'proxyAutoconfigUrl' is only valid when 'proxyType' is 'pac'"sv);

    if (*proxy_type != "manual"sv
        && (proxy.has("ftpProxy"sv) || proxy.has("httpProxy"sv) || proxy.has("noProxy"sv) || proxy.has("sslProxy"sv) || proxy.has("socksProxy"sv) || proxy.has("socksVersion"sv))) {
        return Error::from_code(ErrorCode::InvalidArgument, "Manual proxy configuration items are only valid when 'proxyType' is 'manual'"sv);
    }

    if (proxy.has("socksProxy"sv) != proxy.has("socksVersion"sv))
        return Error::from_code(ErrorCode::InvalidArgument, "Proxy configuration items 'socksProxy' and 'socksVersion' must be specified together"sv);

    return proxy;
}

}
