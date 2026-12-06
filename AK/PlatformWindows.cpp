/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Platform.h>

#if !defined(AK_OS_WINDOWS)
#    error "This file is only available on Windows"
#endif

#include <AK/Windows.h>

extern "C" long ak_windows_page_size()
{
    static long const page_size = [] {
        SYSTEM_INFO info {};
        GetSystemInfo(&info);
        return info.dwPageSize > 0 ? static_cast<long>(info.dwPageSize) : 4096l;
    }();
    return page_size;
}
