/*
 * Copyright (c) 2022-2025, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/CharacterTypes.h>
#include <AK/Debug.h>
#include <AK/JsonArray.h>
#include <AK/JsonObject.h>
#include <AK/JsonValue.h>
#include <AK/Optional.h>
#include <LibCore/BrowserVersion.h>
#include <LibWebCommon/Loader/UserAgent.h>
#include <LibWebCommon/WebDriver/Capabilities.h>
#include <LibWebCommon/WebDriver/Proxy.h>
#include <LibWebCommon/WebDriver/TimeoutsConfiguration.h>
#include <LibWebCommon/WebDriver/UserPrompt.h>

namespace Web::WebDriver {

// https://w3c.github.io/webdriver/#dfn-deserialize-as-a-page-load-strategy
static Response deserialize_as_a_page_load_strategy(JsonValue value)
{
    // 1. If value is not a string return an error with error code invalid argument.
    if (!value.is_string())
        return Error::from_code(ErrorCode::InvalidArgument, "Capability pageLoadStrategy must be a string"sv);

    // 2. If there is no entry in the table of page load strategies with keyword value return an error with error code invalid argument.
    if (!value.as_string().is_one_of("none"sv, "eager"sv, "normal"sv))
        return Error::from_code(ErrorCode::InvalidArgument, "Invalid pageLoadStrategy capability"sv);

    // 3. Return success with data value.
    return value;
}

static InterfaceMode default_interface_mode { InterfaceMode::Graphical };
static Optional<bool> s_accept_insecure_tls;

void set_default_interface_mode(InterfaceMode interface_mode)
{
    default_interface_mode = interface_mode;
}

Optional<bool> accept_insecure_tls()
{
    return s_accept_insecure_tls;
}

void set_accept_insecure_tls(bool accept_insecure_certs)
{
    s_accept_insecure_tls = accept_insecure_certs;
}

void reset_accept_insecure_tls()
{
    s_accept_insecure_tls.clear();
}

static bool is_known_ladybird_capability(StringView name)
{
    return name.is_one_of("ladybird:headless"sv, "ladybird:enableTestHooks"sv);
}

static Response deserialize_as_ladybird_capability(StringView name, JsonValue value)
{
    if (is_known_ladybird_capability(name)) {
        if (!value.is_bool())
            return Error::from_code(ErrorCode::InvalidArgument,
                MUST(String::formatted("Extension capability {} must be a boolean", name)));
    }

    return value;
}

static void set_default_ladybird_capabilities(JsonObject& options)
{
    options.set("ladybird:headless"sv, default_interface_mode == InterfaceMode::Headless);
    options.set("ladybird:enableTestHooks"sv, false);
}

// https://w3c.github.io/webdriver/#dfn-validate-capabilities
static ErrorOr<JsonObject, Error> validate_capabilities(JsonValue const& capability)
{
    // 1. If capability is not a JSON Object return an error with error code invalid argument.
    if (!capability.is_object())
        return Error::from_code(ErrorCode::InvalidArgument, "Capability is not an Object"sv);

    // 2. Let result be an empty JSON Object.
    JsonObject result;

    // 3. For each enumerable own property in capability, run the following substeps:
    TRY(capability.as_object().try_for_each_member([&](auto const& name, JsonValue const& value) -> ErrorOr<void, Error> {
        // a. Let name be the name of the property.
        // b. Let value be the result of getting a property named name from capability.

        // c. Run the substeps of the first matching condition:
        JsonValue deserialized;

        // -> value is null
        if (value.is_null()) {
            // Let deserialized be set to null.
        }

        // -> name equals "acceptInsecureCerts"
        else if (name == "acceptInsecureCerts"sv) {
            // If value is not a boolean return an error with error code invalid argument. Otherwise, let deserialized be set to value
            if (!value.is_bool())
                return Error::from_code(ErrorCode::InvalidArgument, "Capability acceptInsecureCerts must be a boolean"sv);
            deserialized = value;
        }

        // -> name equals "browserName"
        // -> name equals "browserVersion"
        // -> name equals "platformName"
        else if (name.is_one_of("browserName"sv, "browserVersion"sv, "platformName"sv)) {
            // If value is not a string return an error with error code invalid argument. Otherwise, let deserialized be set to value.
            if (!value.is_string())
                return Error::from_code(ErrorCode::InvalidArgument, MUST(String::formatted("Capability {} must be a string", name)));
            deserialized = value;
        }

        // -> name equals "pageLoadStrategy"
        else if (name == "pageLoadStrategy"sv) {
            // Let deserialized be the result of trying to deserialize as a page load strategy with argument value.
            deserialized = TRY(deserialize_as_a_page_load_strategy(value));
        }

        // -> name equals "proxy"
        else if (name == "proxy"sv) {
            // Let deserialized be the result of trying to deserialize as a proxy with argument value.
            deserialized = TRY(deserialize_as_a_proxy(value));
        }

        // -> name equals "strictFileInteractability"
        else if (name == "strictFileInteractability"sv) {
            // If value is not a boolean return an error with error code invalid argument. Otherwise, let deserialized be set to value
            if (!value.is_bool())
                return Error::from_code(ErrorCode::InvalidArgument, "Capability strictFileInteractability must be a boolean"sv);
            deserialized = value;
        }

        // -> name equals "timeouts"
        else if (name == "timeouts"sv) {
            // Let deserialized be the result of trying to JSON deserialize as a timeouts configuration the value.
            auto timeouts = TRY(json_deserialize_as_a_timeouts_configuration(value));
            deserialized = JsonValue { timeouts_object(timeouts) };
        }

        // -> name equals "unhandledPromptBehavior"
        else if (name == "unhandledPromptBehavior"sv) {
            // Let deserialized be the result of trying to deserialize as an unhandled prompt behavior with argument value.
            deserialized = TRY(deserialize_as_an_unhandled_prompt_behavior(value));
        }

        // -> name is the name of an additional WebDriver capability
        //    Let deserialized be the result of trying to run the additional capability deserialization algorithm for
        //    the capability corresponding to name, with argument value.
        // https://w3c.github.io/webdriver-bidi/#type-session-CapabilityRequest
        else if (name == "webSocketUrl"sv) {
            // 1. If value is not a boolean, return error with code invalid argument.
            if (!value.is_bool())
                return Error::from_code(ErrorCode::InvalidArgument, "Capability webSocketUrl must be a boolean"sv);

            // 2. Return success with data value.
            deserialized = value;
        }

        // -> name is the key of an extension capability
        else if (name.contains(':')) {
            // If name is known to the implementation, let deserialized be the result of trying to deserialize value in
            // an implementation-specific way. Otherwise, let deserialized be set to value.
            if (name.starts_with_bytes("ladybird:"sv))
                deserialized = TRY(deserialize_as_ladybird_capability(name, value));
            else
                deserialized = value;
        }

        // -> The remote end is an endpoint node
        else {
            // Return an error with error code invalid argument.
            return Error::from_code(ErrorCode::InvalidArgument, MUST(String::formatted("Unrecognized capability: {}", name)));
        }

        // d. If deserialized is not null, set a property on result with name name and value deserialized.
        if (!deserialized.is_null())
            result.set(name, move(deserialized));

        return {};
    }));

    // 4. Return success with data result.
    return result;
}

// https://w3c.github.io/webdriver/#dfn-merging-capabilities
static ErrorOr<JsonObject, Error> merge_capabilities(JsonObject const& primary, Optional<JsonObject const&> const& secondary)
{
    // 1. Let result be a new JSON Object.
    JsonObject result;

    // 2. For each enumerable own property in primary, run the following substeps:
    primary.for_each_member([&](auto const& name, auto const& value) {
        // a. Let name be the name of the property.
        // b. Let value be the result of getting a property named name from primary.

        // c. Set a property on result with name name and value value.
        result.set(name, value);
    });

    // 3. If secondary is undefined, return result.
    if (!secondary.has_value())
        return result;

    // 4. For each enumerable own property in secondary, run the following substeps:
    TRY(secondary->try_for_each_member([&](auto const& name, auto const& value) -> ErrorOr<void, Error> {
        // a. Let name be the name of the property.
        // b. Let value be the result of getting a property named name from secondary.

        // c. Let primary value be the result of getting the property name from primary.
        auto primary_value = primary.get(name);

        // d. If primary value is not undefined, return an error with error code invalid argument.
        if (primary_value.has_value())
            return Error::from_code(ErrorCode::InvalidArgument, MUST(String::formatted("Unable to merge capability {}", name)));

        // e. Set a property on result with name name and value value.
        result.set(name, value);
        return {};
    }));

    // 5. Return result.
    return result;
}

static Optional<Vector<u64>> parse_numeric_version(StringView version)
{
    if (version.is_empty())
        return {};

    Vector<u64> parts;
    bool valid = true;
    version.for_each_split_view('.', SplitBehavior::KeepEmpty, [&](StringView part) {
        if (!valid)
            return;
        if (part.is_empty()) {
            valid = false;
            return;
        }
        for (auto ch : part) {
            if (!is_ascii_digit(ch)) {
                valid = false;
                return;
            }
        }
        auto parsed = part.to_number<u64>(TrimWhitespace::No);
        if (!parsed.has_value()) {
            valid = false;
            return;
        }
        parts.append(*parsed);
    });

    if (!valid || parts.is_empty())
        return {};
    return parts;
}

static bool matches_browser_version(StringView requested_version, StringView actual_version)
{
    enum class Comparison {
        Equal,
        Less,
        LessOrEqual,
        Greater,
        GreaterOrEqual,
    };

    auto constraint = requested_version.trim_whitespace();
    if (constraint.is_empty())
        return false;

    Comparison comparison = Comparison::Equal;
    if (constraint.starts_with("<="sv)) {
        comparison = Comparison::LessOrEqual;
        constraint = constraint.substring_view(2);
    } else if (constraint.starts_with(">="sv)) {
        comparison = Comparison::GreaterOrEqual;
        constraint = constraint.substring_view(2);
    } else if (constraint.starts_with('<')) {
        comparison = Comparison::Less;
        constraint = constraint.substring_view(1);
    } else if (constraint.starts_with('>')) {
        comparison = Comparison::Greater;
        constraint = constraint.substring_view(1);
    } else if (constraint.starts_with('=')) {
        comparison = Comparison::Equal;
        constraint = constraint.substring_view(1);
    }

    constraint = constraint.trim_whitespace();
    if (constraint.is_empty())
        return false;

    if (comparison == Comparison::Equal && constraint == actual_version)
        return true;

    auto target_parts = parse_numeric_version(constraint);
    auto actual_parts = parse_numeric_version(actual_version);
    if (!target_parts.has_value() || !actual_parts.has_value())
        return false;

    auto max_parts = max(target_parts->size(), actual_parts->size());
    int ordering = 0;
    for (size_t i = 0; i < max_parts; ++i) {
        auto actual_component = i < actual_parts->size() ? (*actual_parts)[i] : 0;
        auto target_component = i < target_parts->size() ? (*target_parts)[i] : 0;
        if (actual_component < target_component) {
            ordering = -1;
            break;
        }
        if (actual_component > target_component) {
            ordering = 1;
            break;
        }
    }

    switch (comparison) {
    case Comparison::Equal:
        return ordering == 0;
    case Comparison::Less:
        return ordering < 0;
    case Comparison::LessOrEqual:
        return ordering <= 0;
    case Comparison::Greater:
        return ordering > 0;
    case Comparison::GreaterOrEqual:
        return ordering >= 0;
    }
    VERIFY_NOT_REACHED();
}

static bool matches_platform_name(StringView requested_platform_name, StringView required_platform_name)
{
    if (requested_platform_name == required_platform_name)
        return true;

    // The following platform names are in common usage with well-understood semantics and, when matching capabilities, greatest interoperability can be achieved by honoring them as valid synonyms for well-known Operating Systems:
    //     "linux"   Any server or desktop system based upon the Linux kernel.
    //     "mac"     Any version of Apple’s macOS.
    //     "windows" Any version of Microsoft Windows, including desktop and mobile versions.
    // This list is not exhaustive.

    // NOTE: Of the synonyms listed in the spec, the only one that differs for us is macOS.
    //       Further, we are allowed to handle synonyms for SerenityOS.
    if (requested_platform_name == "mac"sv && required_platform_name == "macos"sv)
        return true;
    if (requested_platform_name == "serenity"sv && required_platform_name == "serenityos"sv)
        return true;
    return false;
}

// https://w3c.github.io/webdriver/#dfn-matching-capabilities
static JsonValue match_capabilities(JsonObject const& capabilities, SessionFlags flags)
{
    static auto& browser_name = *new String(String::from_utf8_without_validation({ BROWSER_NAME, __builtin_strlen(BROWSER_NAME) }).to_ascii_lowercase());
    static auto& browser_version = *new String(String::from_utf8_without_validation({ BROWSER_VERSION, __builtin_strlen(BROWSER_VERSION) }));
    static auto& platform_name = *new String(String::from_utf8_without_validation({ OS_STRING, __builtin_strlen(OS_STRING) }).to_ascii_lowercase());

    // 1. Let matched capabilities be a JSON Object with the following entries:
    JsonObject matched_capabilities;
    // "browserName"
    //     ASCII Lowercase name of the user agent as a string.
    matched_capabilities.set("browserName"sv, browser_name);
    // "browserVersion"
    //     The user agent version, as a string.
    matched_capabilities.set("browserVersion"sv, browser_version);
    // "platformName"
    //     ASCII Lowercase name of the current platform as a string.
    matched_capabilities.set("platformName"sv, platform_name);
    // "acceptInsecureCerts"
    //     Boolean initially set to false, indicating the session will not implicitly trust untrusted or self-signed TLS certificates on navigation.
    matched_capabilities.set("acceptInsecureCerts"sv, false);
    // NB: Spec issue (https://github.com/w3c/webdriver/issues/1879): "strictFileInteractability" is only added in step 2
    //     when flags contains "http".
    // "setWindowRect"
    //     Boolean indicating whether the remote end supports all of the resizing and positioning commands.
    matched_capabilities.set("setWindowRect"sv, true);
    // "userAgent"
    //     String containing the default User-Agent value.
    matched_capabilities.set("userAgent"sv, Web::default_user_agent);

    // 2. If flags contains "http", add the following entries to matched capabilities:
    if (has_flag(flags, SessionFlags::Http)) {
        // "strictFileInteractability"
        //     Boolean initially set to false, indicating that interactabilty checks will be applied to <input type=file>.
        matched_capabilities.set("strictFileInteractability"sv, false);
    }

    // 3. Optionally add extension capabilities as entries to matched capabilities. The values of these may be elided,
    //    and there is no requirement that all extension capabilities be added.
    set_default_ladybird_capabilities(matched_capabilities);

    // 3. For each name and value corresponding to capabilities's own properties:
    auto result = capabilities.try_for_each_member([&](auto const& name, auto const& value) -> ErrorOr<void> {
        // a. Let match value equal value.
        auto match_value = value;

        // b. Run the substeps of the first matching name:
        // -> "browserName"
        if (name == "browserName"sv) {
            // If value is not a string equal to the "browserName" entry in matched capabilities, return success with data null.
            if (value.as_string() != matched_capabilities.get_string(name).value())
                return AK::Error::from_string_literal("browserName");
        }
        // -> "browserVersion"
        else if (name == "browserVersion"sv) {
            // Compare value to the "browserVersion" entry in matched capabilities using an implementation-defined comparison algorithm. The comparison is to accept a value that places constraints on the version using the "<", "<=", ">", and ">=" operators.
            // If the two values do not match, return success with data null.
            if (!matches_browser_version(value.as_string(), matched_capabilities.get_string(name).value()))
                return AK::Error::from_string_literal("browserVersion");
        }
        // -> "platformName"
        else if (name == "platformName"sv) {
            // If value is not a string equal to the "platformName" entry in matched capabilities, return success with data null.
            if (!matches_platform_name(value.as_string(), matched_capabilities.get_string(name).value()))
                return AK::Error::from_string_literal("platformName");
        }
        // -> "acceptInsecureCerts"
        else if (name == "acceptInsecureCerts"sv) {
            // If accept insecure TLS flag is set and not equal to value, return success with data null.
            if (auto flag = accept_insecure_tls(); flag.has_value() && *flag != value.as_bool())
                return AK::Error::from_string_literal("acceptInsecureCerts");
        }
        // -> "proxy"
        else if (name == "proxy"sv) {
            // If the has proxy configuration flag is set, or if the proxy configuration defined in value is not one that
            // passes the endpoint node's implementation-specific validity checks, return success with data null.
            if (has_proxy_configuration() || !is_supported_proxy_configuration(value))
                return AK::Error::from_string_literal("proxy");
        }
        // -> "unhandledPromptBehavior"
        else if (name == "unhandledPromptBehavior"sv) {
            // If check user prompt handler matches with value is false, return success with data null.
            if (!check_user_prompt_handler_matches(value.as_object()))
                return AK::Error::from_string_literal("unhandledPromptBehavior");
        }
        // -> Otherwise
        else {
            // If name is the name of an additional WebDriver capability which defines a matched capability
            // serialization algorithm, let match value be the result of running that algorithm with value and flags.
            // https://w3c.github.io/webdriver-bidi/#type-session-CapabilityRequest
            if (name == "webSocketUrl"sv) {
                // 1. If value is false, return success with data null.
                // 2. Return success with data value.
                if (!value.as_bool())
                    match_value = JsonValue {};
            }
            // Otherwise, if name is the key of an extension capability, run implementation-specific matching steps.
            else if (name.contains(':')) {
                if (!is_known_ladybird_capability(name))
                    match_value = JsonValue {};
            }
        }

        // c. If match value is not null, set a property on matched capabilities with name name and value match value.
        if (!match_value.is_null())
            matched_capabilities.set(name, move(match_value));

        return {};
    });

    if (result.is_error()) {
        dbgln_if(WEBDRIVER_DEBUG, "Failed to match capability: {}", result.error());
        return JsonValue {};
    }

    // 4. Return success with data matched capabilities.
    return matched_capabilities;
}

// https://w3c.github.io/webdriver/#dfn-capabilities-processing
Response process_capabilities(JsonValue const& parameters, SessionFlags flags)
{
    if (!parameters.is_object())
        return Error::from_code(ErrorCode::InvalidArgument, "Session parameters is not an object"sv);

    // 1. Let capabilities request be the result of getting the property "capabilities" from parameters.
    //     a. If capabilities request is not a JSON Object, return error with error code invalid argument.
    auto maybe_capabilities_request = parameters.as_object().get_object("capabilities"sv);
    if (!maybe_capabilities_request.has_value())
        return Error::from_code(ErrorCode::InvalidArgument, "Capabilities is not an object"sv);

    auto const& capabilities_request = maybe_capabilities_request.value();

    // 2. Let required capabilities be the result of getting the property "alwaysMatch" from capabilities request.
    //     a. If required capabilities is undefined, set the value to an empty JSON Object.
    JsonObject required_capabilities;

    if (auto capability = capabilities_request.get("alwaysMatch"sv); capability.has_value()) {
        // b. Let required capabilities be the result of trying to validate capabilities with arguments required capabilities.
        // NB: Spec issue (https://github.com/w3c/webdriver/issues/1879): flags applies to match_capabilities, not validate_capabilities.
        required_capabilities = TRY(validate_capabilities(*capability));
    }

    // 3. Let all first match capabilities be the result of getting the property "firstMatch" from capabilities request.
    JsonArray all_first_match_capabilities;

    if (auto capabilities = capabilities_request.get("firstMatch"sv); capabilities.has_value()) {
        // b. If all first match capabilities is not a List with one or more entries, return error with error code invalid argument.
        if (!capabilities->is_array() || capabilities->as_array().is_empty())
            return Error::from_code(ErrorCode::InvalidArgument, "Capability firstMatch must be an array with at least one entry"sv);

        all_first_match_capabilities = capabilities->as_array();
    } else {
        // a. If all first match capabilities is undefined, set the value to a List with a single entry of an empty JSON Object.
        all_first_match_capabilities.must_append(JsonObject {});
    }

    // 4. Let validated first match capabilities be an empty List.
    JsonArray validated_first_match_capabilities;
    validated_first_match_capabilities.ensure_capacity(all_first_match_capabilities.size());

    // 5. For each first match capabilities corresponding to an indexed property in all first match capabilities:
    TRY(all_first_match_capabilities.try_for_each([&](auto const& first_match_capabilities) -> ErrorOr<void, Error> {
        // a. Let validated capabilities be the result of trying to validate capabilities with arguments first match capabilities.
        // NB: Spec issue (https://github.com/w3c/webdriver/issues/1879): flags applies to match_capabilities, not validate_capabilities.
        auto validated_capabilities = TRY(validate_capabilities(first_match_capabilities));

        // b. Append validated capabilities to validated first match capabilities.
        validated_first_match_capabilities.must_append(move(validated_capabilities));
        return {};
    }));

    // 6. Let merged capabilities be an empty List.
    JsonArray merged_capabilities;
    merged_capabilities.ensure_capacity(validated_first_match_capabilities.size());

    // 7. For each first match capabilities corresponding to an indexed property in validated first match capabilities:
    TRY(validated_first_match_capabilities.try_for_each([&](auto const& first_match_capabilities) -> ErrorOr<void, Error> {
        // a. Let merged be the result of trying to merge capabilities with required capabilities and first match capabilities as arguments.
        auto merged = TRY(merge_capabilities(required_capabilities, first_match_capabilities.as_object()));

        // b. Append merged to merged capabilities.
        merged_capabilities.must_append(move(merged));
        return {};
    }));

    // 8. For each capabilities corresponding to an indexed property in merged capabilities:
    for (auto const& capabilities : merged_capabilities.values()) {
        // a. Let matched capabilities be the result of trying to match capabilities with capabilities and flags.
        // NB: Spec issue (https://github.com/w3c/webdriver/issues/1879): flags is provided to match_capabilities.
        auto matched_capabilities = match_capabilities(capabilities.as_object(), flags);

        // b. If matched capabilities is not null, return success with data matched capabilities.
        if (!matched_capabilities.is_null())
            return matched_capabilities;
    }

    // 9. Return success with data null.
    return JsonValue {};
}

LadybirdOptions::LadybirdOptions(JsonObject const& capabilities)
{
    if (auto headless = capabilities.get_bool("ladybird:headless"sv); headless.has_value())
        this->headless = *headless;
    if (auto enable_test_hooks = capabilities.get_bool("ladybird:enableTestHooks"sv); enable_test_hooks.has_value())
        this->enable_test_hooks = *enable_test_hooks;
}

}
