/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibIPC/Decoder.h>
#include <LibIPC/Encoder.h>
#include <LibWebCommon/HTML/POSTResource.h>

namespace IPC {

template<>
ErrorOr<void> encode(Encoder& encoder, Web::HTML::POSTResource::Directive const& directive)
{
    TRY(encoder.encode(directive.type));
    TRY(encoder.encode(directive.value));
    return {};
}

template<>
ErrorOr<Web::HTML::POSTResource::Directive> decode(Decoder& decoder)
{
    return Web::HTML::POSTResource::Directive {
        .type = TRY(decoder.decode<Utf16String>()),
        .value = TRY(decoder.decode<Utf16String>()),
    };
}

template<>
ErrorOr<void> encode(Encoder& encoder, Web::HTML::POSTResource const& post_resource)
{
    auto is_failure = post_resource.request_body.has<Web::HTML::POSTResource::Failure>();
    TRY(encoder.encode(is_failure));
    if (!is_failure)
        TRY(encoder.encode(post_resource.request_body.get<ByteBuffer>()));
    TRY(encoder.encode(post_resource.request_content_type));
    TRY(encoder.encode(post_resource.request_content_type_directives));
    return {};
}

template<>
ErrorOr<Web::HTML::POSTResource> decode(Decoder& decoder)
{
    auto is_failure = TRY(decoder.decode<bool>());
    Variant<ByteBuffer, Web::HTML::POSTResource::Failure> request_body { Web::HTML::POSTResource::Failure {} };
    if (!is_failure)
        request_body = TRY(decoder.decode<ByteBuffer>());

    return Web::HTML::POSTResource {
        .request_body = move(request_body),
        .request_content_type = TRY(decoder.decode<Web::HTML::POSTResource::RequestContentType>()),
        .request_content_type_directives = TRY(decoder.decode<Vector<Web::HTML::POSTResource::Directive>>()),
    };
}

}
