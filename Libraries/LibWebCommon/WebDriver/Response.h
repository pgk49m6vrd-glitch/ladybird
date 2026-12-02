/*
 * Copyright (c) 2022, Tim Flynn <trflynn89@serenityos.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Error.h>
#include <AK/JsonValue.h>
#include <LibGC/Forward.h>
#include <LibIPC/Forward.h>
#include <LibWebCommon/Export.h>
#include <LibWebCommon/WebDriver/Error.h>

namespace Web::WebDriver {

using Response = ErrorOr<JsonValue, Error>;

}

namespace IPC {

template<>
WEBCOMMON_API ErrorOr<void> encode(Encoder&, Web::WebDriver::Response const&);

template<>
WEBCOMMON_API ErrorOr<Web::WebDriver::Response> decode(Decoder&);

}

GC_UNTRACED_CAPTURE(Web::WebDriver::Response);
