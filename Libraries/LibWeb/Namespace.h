/*
 * Copyright (c) 2020, the SerenityOS developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Utf16FlyString.h>
#include <LibWeb/Export.h>
#include <LibWebCommon/Namespace.h>

namespace Web::Namespace {

#define __ENUMERATE_NAMESPACE(name, namespace_) extern WEB_API Utf16FlyString const& name;
ENUMERATE_NAMESPACES
#undef __ENUMERATE_NAMESPACE

}
