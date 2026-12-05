/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Platform.h>

#if !defined(AK_OS_WINDOWS)
#    error "This file is only available on Windows"
#endif

#include <AK/StdLibExtras.h>
#include <AK/Windows.h>
#include <LibCore/Platform/MemoryPressure.h>

namespace Core::Platform {

// Windows exposes physical memory totals and availability via GlobalMemoryStatusEx().
// Match the Linux thresholds for critical pressure, and flag warning pressure when
// available physical memory drops below 15% (clamped to 512 MiB..2 GiB) or memory load >= 90%.
static constexpr u64 critical_available_memory_percent = 5;
static constexpr u64 minimum_critical_available_memory_bytes = 200 * MiB;
static constexpr u64 maximum_critical_available_memory_bytes = 1 * GiB;
static constexpr u64 warning_available_memory_percent = 15;
static constexpr u64 minimum_warning_available_memory_bytes = 512 * MiB;
static constexpr u64 maximum_warning_available_memory_bytes = 2 * GiB;

MemoryPressure system_memory_pressure()
{
    MEMORYSTATUSEX status {};
    status.dwLength = sizeof(status);
    if (!GlobalMemoryStatusEx(&status) || status.ullTotalPhys == 0)
        return MemoryPressure::Normal;

    auto total_bytes = static_cast<u64>(status.ullTotalPhys);
    auto available_bytes = static_cast<u64>(status.ullAvailPhys);

    auto critical_threshold = clamp(total_bytes / 100 * critical_available_memory_percent, minimum_critical_available_memory_bytes, maximum_critical_available_memory_bytes);
    if (available_bytes <= critical_threshold)
        return MemoryPressure::Critical;

    auto warning_threshold = clamp(total_bytes / 100 * warning_available_memory_percent, minimum_warning_available_memory_bytes, maximum_warning_available_memory_bytes);
    if (available_bytes <= warning_threshold || status.dwMemoryLoad >= 90)
        return MemoryPressure::Warning;

    return MemoryPressure::Normal;
}

}
