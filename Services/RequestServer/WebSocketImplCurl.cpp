/*
 * Copyright (c) 2025, Andrew Kaster <andrew@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/ScopeGuard.h>
#include <LibCore/Notifier.h>
#include <RequestServer/AIA.h>
#include <RequestServer/CURL.h>
#include <RequestServer/ConnectionFromClient.h>
#include <RequestServer/Request.h>
#include <RequestServer/Resolver.h>
#include <RequestServer/WebSocketImplCurl.h>

namespace RequestServer {

static constexpr long s_connect_timeout_seconds = 90L;

NonnullRefPtr<WebSocketImplCurl> WebSocketImplCurl::create(CURLM* multi_handle, IsPrivate is_private)
{
    return adopt_ref(*new WebSocketImplCurl(multi_handle, is_private));
}

WebSocketImplCurl::WebSocketImplCurl(CURLM* multi_handle, IsPrivate is_private)
    : m_multi_handle(multi_handle)
    , m_aia_collector(make_ref_counted<AIACollector>(is_private))
{
}

WebSocketImplCurl::~WebSocketImplCurl()
{
    if (m_read_notifier)
        m_read_notifier->close();
    if (m_write_notifier)
        m_write_notifier->close();
    if (m_error_notifier)
        m_error_notifier->close();

    if (m_easy_handle) {
        curl_multi_remove_handle(m_multi_handle, m_easy_handle);
        curl_easy_cleanup(m_easy_handle);
    }

    for (auto* list : m_curl_string_lists) {
        curl_slist_free_all(list);
    }
}

static StringView extract_extension_token(StringView extension_element)
{
    auto token = extension_element;
    if (auto semicolon = token.find(';'); semicolon.has_value())
        token = token.substring_view(0, *semicolon);
    return token.trim(" \t"sv);
}

static Vector<StringView> split_extension_list(StringView header_value)
{
    Vector<StringView> extensions;
    size_t start = 0;
    bool in_quotes = false;
    bool escaped = false;

    for (size_t i = 0; i < header_value.length(); ++i) {
        char ch = header_value[i];
        if (in_quotes) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_quotes = false;
            }
            continue;
        }
        if (ch == '"') {
            in_quotes = true;
        } else if (ch == ',') {
            extensions.append(header_value.substring_view(start, i - start).trim(" \t"sv));
            start = i + 1;
        }
    }

    extensions.append(header_value.substring_view(start).trim(" \t"sv));
    return extensions;
}

void WebSocketImplCurl::reset_handshake_response_state()
{
    m_handshake_headers_invalid = false;
    m_saw_upgrade_websocket = false;
    m_saw_connection_upgrade = false;
    m_sec_websocket_accept_count = 0;
    m_sec_websocket_protocol_count = 0;
}

size_t WebSocketImplCurl::on_header_received(char* buffer, size_t size, size_t nitems, void* user_data)
{
    auto total_size = size * nitems;
    auto& self = *static_cast<WebSocketImplCurl*>(user_data);

    StringView line { buffer, total_size };
    line = line.trim("\r\n"sv, TrimMode::Right);

    // Reset state for each HTTP status line (e.g. proxy CONNECT 200 followed by 101 Switching Protocols).
    if (line.starts_with("HTTP/"sv)) {
        self.reset_handshake_response_state();
        return total_size;
    }

    if (line.is_empty())
        return total_size;

    auto colon = line.find(':');
    if (!colon.has_value())
        return total_size;

    auto name = line.substring_view(0, *colon);
    auto value = line.substring_view(*colon + 1).trim(" \t"sv);

    // https://datatracker.ietf.org/doc/html/rfc6455#section-4.1
    if (name.equals_ignoring_ascii_case("Upgrade"sv)) {
        if (!value.equals_ignoring_ascii_case("websocket"sv))
            self.m_handshake_headers_invalid = true;
        else
            self.m_saw_upgrade_websocket = true;
    } else if (name.equals_ignoring_ascii_case("Connection"sv)) {
        for (auto token : value.split_view(',')) {
            if (token.trim(" \t"sv).equals_ignoring_ascii_case("upgrade"sv)) {
                self.m_saw_connection_upgrade = true;
                break;
            }
        }
    } else if (name.equals_ignoring_ascii_case("Sec-WebSocket-Accept"sv)) {
        ++self.m_sec_websocket_accept_count;
        if (self.m_sec_websocket_accept_count > 1)
            self.m_handshake_headers_invalid = true;
    } else if (name.equals_ignoring_ascii_case("Sec-WebSocket-Protocol"sv)) {
        ++self.m_sec_websocket_protocol_count;
        if (self.m_sec_websocket_protocol_count > 1 || value.is_empty() || value.contains(',') || !self.m_requested_protocols.contains_slow(value))
            self.m_handshake_headers_invalid = true;
    } else if (name.equals_ignoring_ascii_case("Sec-WebSocket-Extensions"sv)) {
        auto extensions = split_extension_list(value);
        for (auto extension : extensions) {
            auto token = extract_extension_token(extension);
            if (token.is_empty() || !self.m_requested_extensions.contains_slow(token)) {
                self.m_handshake_headers_invalid = true;
                break;
            }
        }
    }

    return total_size;
}

bool WebSocketImplCurl::validate_handshake_response_headers() const
{
    if (m_handshake_headers_invalid)
        return false;
    if (!m_saw_upgrade_websocket || !m_saw_connection_upgrade)
        return false;
    if (m_sec_websocket_accept_count != 1)
        return false;
    if (m_sec_websocket_protocol_count > 1)
        return false;
    return true;
}

void WebSocketImplCurl::connect(WebSocket::ConnectionInfo const& info)
{
    VERIFY(!m_easy_handle);
    VERIFY(on_connected);
    VERIFY(on_connection_error);
    VERIFY(on_ready_to_read);

    reset_handshake_response_state();
    m_requested_protocols = info.protocols();
    m_requested_extensions.clear();
    for (auto const& extension : info.extensions()) {
        for (auto part : split_extension_list(extension)) {
            auto token = extract_extension_token(part);
            if (!token.is_empty())
                m_requested_extensions.append(token);
        }
    }

    m_easy_handle = curl_easy_init();
    if (!m_easy_handle) {
        dbgln("WebSocketImplCurl::connect: curl_easy_init failed (out of memory)");
        on_connection_error();
        return;
    }

    auto set_option = [this](auto option, auto value) -> bool {
        auto result = curl_easy_setopt(m_easy_handle, option, value);
        if (result == CURLE_OK)
            return true;
        dbgln("WebSocketImplCurl::connect: Failed to set curl option {}={}: {}", to_underlying(option), value, curl_easy_strerror(result));
        return false;
    };

    set_option(CURLOPT_PRIVATE, this);
    set_option(CURLOPT_WS_OPTIONS, CURLWS_RAW_MODE);
    set_option(CURLOPT_CONNECT_ONLY, 2); // WebSocket mode
    set_option(CURLOPT_HEADERFUNCTION, &WebSocketImplCurl::on_header_received);
    set_option(CURLOPT_HEADERDATA, this);

    auto const& url = info.url();

    // Prevent curl from sending URL credentials in the handshake.
    auto url_without_credentials = url;
    url_without_credentials.set_username(""sv);
    url_without_credentials.set_password(""sv);
    set_option(CURLOPT_URL, url_without_credentials.to_byte_string().characters());
    set_option(CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    set_option(CURLOPT_PORT, url.port_or_default());
    set_option(CURLOPT_PROTOCOLS_STR, "ws,wss");
    set_option(CURLOPT_CONNECTTIMEOUT, s_connect_timeout_seconds);
    set_option(CURLOPT_PROXY, m_proxy.has_value() ? m_proxy->to_curl_url().characters() : "");

    if (auto result = apply_custom_root_certificates(m_easy_handle, info.root_certificates_paths()); result != CURLE_OK) {
        dbgln("WebSocketImplCurl::connect: Failed to apply custom root certificates: {}", curl_easy_strerror(result));
        on_connection_error();
        return;
    }
    m_aia_collector->host = url.serialized_host().to_byte_string();
    m_aia_collector->port = url.port_or_default();
    if (configure_certificate_verification(m_easy_handle, *m_aia_collector) != CURLE_OK) {
        on_connection_error();
        return;
    }

    auto const origin_header = ByteString::formatted("Origin: {}", info.origin());
    curl_slist* curl_headers = curl_slist_append(nullptr, origin_header.characters());

    for (auto const& [name, value] : info.headers().headers()) {
        // curl will discard headers with empty values unless we pass the header name followed by a semicolon.
        ByteString header_string;
        if (value.is_empty())
            header_string = ByteString::formatted("{};", name);
        else
            header_string = ByteString::formatted("{}: {}", name, value);
        curl_headers = curl_slist_append(curl_headers, header_string.characters());
    }

    if (auto const& protocols = info.protocols(); !protocols.is_empty()) {
        StringBuilder protocol_builder;
        protocol_builder.append("Sec-WebSocket-Protocol: "sv);
        protocol_builder.append(ByteString::join(","sv, protocols));
        curl_headers = curl_slist_append(curl_headers, protocol_builder.to_byte_string().characters());
    }

    if (auto const& extensions = info.extensions(); !extensions.is_empty()) {
        StringBuilder protocol_builder;
        protocol_builder.append("Sec-WebSocket-Extensions: "sv);
        protocol_builder.append(ByteString::join(","sv, extensions));
        curl_headers = curl_slist_append(curl_headers, protocol_builder.to_byte_string().characters());
    }

    set_option(CURLOPT_HTTPHEADER, curl_headers);
    m_curl_string_lists.append(curl_headers);

    curl_slist* resolve_list = nullptr;
    if (auto const& dns_info = info.dns_result(); dns_info.has_value())
        resolve_list = curl_slist_append(resolve_list, build_curl_resolve_list(*dns_info, url.serialized_host(), url.port_or_default()).characters());
    if (auto proxy_entry = curl_resolve_entry_for_proxy(m_proxy); proxy_entry.has_value())
        resolve_list = curl_slist_append(resolve_list, proxy_entry->characters());
    if (resolve_list) {
        set_option(CURLOPT_RESOLVE, resolve_list);
        m_curl_string_lists.append(resolve_list);
    }

    CURLMcode const err = curl_multi_add_handle(m_multi_handle, m_easy_handle);
    if (err != CURLM_OK) {
        dbgln("WebSocketImplCurl::connect: curl_multi_add_handle failed: {}", curl_multi_strerror(err));
        curl_easy_cleanup(m_easy_handle);
        m_easy_handle = nullptr;
        on_connection_error();
    }
}

ErrorOr<ByteBuffer> WebSocketImplCurl::read(int max_size)
{
    auto buffer = TRY(ByteBuffer::create_uninitialized(max_size));
    auto const read_bytes = TRY(m_read_buffer.read_some(buffer));
    return buffer.slice(0, read_bytes.size());
}

bool WebSocketImplCurl::send(ReadonlyBytes bytes)
{
    if (auto const error = m_pending_write_buffer.try_append(bytes); error.is_error()) {
        dbgln("Failed to queue WebSocket write: {}", error.error());
        on_connection_error();
        return false;
    }

    if (flush_pending_write_buffer())
        return true;

    on_connection_error();
    return false;
}

bool WebSocketImplCurl::eof()
{
    return m_read_buffer.is_eof();
}

void WebSocketImplCurl::discard_connection()
{
    if (m_read_notifier) {
        m_read_notifier->close();
        m_read_notifier = nullptr;
    }
    if (m_write_notifier) {
        m_write_notifier->close();
        m_write_notifier = nullptr;
    }
    if (m_error_notifier) {
        m_error_notifier->close();
        m_error_notifier = nullptr;
    }
    if (m_easy_handle) {
        curl_multi_remove_handle(m_multi_handle, m_easy_handle);
        curl_easy_cleanup(m_easy_handle);
        m_easy_handle = nullptr;
    }
    m_pending_write_buffer.clear();
    m_pending_write_buffer_offset = 0;
}

void WebSocketImplCurl::read_from_socket()
{
    bool received_data = false;

    // "Wait on the socket only if curl_easy_recv returns CURLE_AGAIN. The reason for this is libcurl or the SSL
    // library may internally cache some data, therefore you should call curl_easy_recv until all data is read which
    // would include any cached data."
    for (;;) {
        u8 buffer[65536];
        size_t nread = 0;
        CURLcode const result = curl_easy_recv(m_easy_handle, buffer, sizeof(buffer), &nread);
        if (result == CURLE_AGAIN)
            break;

        if (result != CURLE_OK) {
            dbgln("Failed to read from WebSocket: {}", curl_easy_strerror(result));
            // Process any successfully buffered data (e.g., the server's close frame) before reporting the error. This
            // handles cases where the server drops the connection immediately after sending the close frame, causing a
            // subsequent curl_easy_recv call to fail.
            if (received_data)
                on_ready_to_read();
            on_connection_error();
            return;
        }

        // "Reading exactly 0 bytes indicates a closed connection." which
        // may be part of the closing handshake

        received_data = true;
        if (0 == nread)
            break;

        add_network_usage(nread, 0);
        if (auto const err = m_read_buffer.write_until_depleted({ buffer, nread }); err.is_error()) {
            on_connection_error();
            return;
        }
    }

    if (received_data)
        on_ready_to_read();
}

bool WebSocketImplCurl::flush_pending_write_buffer()
{
    // Reported once per flush, as each report becomes a message to the client.
    size_t written = 0;
    ScopeGuard report_written_bytes = [&] {
        if (written == 0)
            return;
        add_network_usage(0, written);
        if (on_bytes_written)
            on_bytes_written(written);
    };

    while (m_pending_write_buffer_offset < m_pending_write_buffer.size()) {
        auto pending_bytes = m_pending_write_buffer.bytes().slice(m_pending_write_buffer_offset);

        size_t sent = 0;
        auto const result = curl_easy_send(m_easy_handle, pending_bytes.data(), pending_bytes.size(), &sent);
        if (result != CURLE_OK && result != CURLE_AGAIN) {
            dbgln("Failed to send to WebSocket: {}", curl_easy_strerror(result));
            return false;
        }

        m_pending_write_buffer_offset += sent;
        written += sent;
        if (sent > 0)
            continue;

        if (result == CURLE_AGAIN) {
            if (m_write_notifier)
                m_write_notifier->set_enabled(true);
            return true;
        }

        dbgln("Failed to make progress sending to WebSocket");
        return false;
    }

    m_pending_write_buffer.clear();
    m_pending_write_buffer_offset = 0;
    if (m_write_notifier)
        m_write_notifier->set_enabled(false);
    return true;
}

void WebSocketImplCurl::add_network_usage(u64 download_bytes, u64 upload_bytes) const
{
    auto usage = m_performance_origin;
    usage.download_bytes = download_bytes;
    usage.upload_bytes = upload_bytes;
    Request::add_network_usage(usage);
}

bool WebSocketImplCurl::did_connect()
{
    // NB: curl can finish the transfer successfully when the server closes the connection without sending a response
    //     to the opening handshake. Only a 101 response completes the handshake.
    long response_code = 0;
    if (curl_easy_getinfo(m_easy_handle, CURLINFO_RESPONSE_CODE, &response_code) != CURLE_OK || response_code != 101)
        return false;

    if (!validate_handshake_response_headers())
        return false;

    curl_socket_t socket_fd = CURL_SOCKET_BAD;
    auto res = curl_easy_getinfo(m_easy_handle, CURLINFO_ACTIVESOCKET, &socket_fd);
    if (res != CURLE_OK || socket_fd == CURL_SOCKET_BAD)
        return false;

    m_read_notifier = Core::Notifier::construct(socket_fd, Core::Notifier::Type::Read);
    m_read_notifier->on_activation = [this] {
        read_from_socket();
    };
    m_write_notifier = Core::Notifier::construct(socket_fd, Core::Notifier::Type::Write);
    m_write_notifier->on_activation = [this] {
        if (!flush_pending_write_buffer())
            on_connection_error();
    };
    m_write_notifier->set_enabled(false);
    m_error_notifier = Core::Notifier::construct(socket_fd, Core::Notifier::Type::Error | Core::Notifier::Type::HangUp);
    m_error_notifier->on_activation = [this] {
        on_connection_error();
    };

    on_connected();

    // There may be data waiting for us already (e.g. if the server sends us data immediately upon opening a WebSocket),
    // so try reading immediately.
    read_from_socket();

    return true;
}

}
