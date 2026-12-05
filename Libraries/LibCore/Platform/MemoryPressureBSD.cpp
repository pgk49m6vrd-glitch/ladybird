/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Platform.h>

#if !defined(AK_OS_BSD_GENERIC)
#    error "This file is only available on BSD platforms"
#endif

#include <AK/Checked.h>
#include <AK/Optional.h>
#include <AK/StdLibExtras.h>
#include <LibCore/Platform/MemoryPressure.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(AK_OS_OPENBSD) || defined(AK_OS_NETBSD)
#    include <uvm/uvm_extern.h>
#endif

namespace Core::Platform {

static constexpr u64 critical_available_memory_percent = 5;
static constexpr u64 minimum_critical_available_memory_bytes = 200 * MiB;
static constexpr u64 maximum_critical_available_memory_bytes = 1 * GiB;
static constexpr u64 warning_available_memory_percent = 15;
static constexpr u64 minimum_warning_available_memory_bytes = 512 * MiB;
static constexpr u64 maximum_warning_available_memory_bytes = 2 * GiB;

struct MemoryTotals {
    u64 total_bytes { 0 };
    u64 available_bytes { 0 };
};

static Optional<MemoryTotals> query_bsd_memory_totals()
{
#if defined(AK_OS_FREEBSD) || defined(AK_OS_DRAGONFLY)
    u64 total_bytes = 0;
    size_t total_size = sizeof(total_bytes);
    if (sysctlbyname("hw.physmem", &total_bytes, &total_size, nullptr, 0) < 0 || total_bytes == 0)
        return {};

    u32 page_size = 0;
    size_t page_size_len = sizeof(page_size);
    if (sysctlbyname("vm.stats.vm.v_page_size", &page_size, &page_size_len, nullptr, 0) < 0 || page_size == 0) {
        auto sc_page_size = sysconf(_SC_PAGESIZE);
        if (sc_page_size <= 0)
            return {};
        page_size = static_cast<u32>(sc_page_size);
    }

    u32 free_pages = 0;
    size_t len = sizeof(free_pages);
    if (sysctlbyname("vm.stats.vm.v_free_count", &free_pages, &len, nullptr, 0) < 0)
        return {};

    u32 inactive_pages = 0;
    len = sizeof(inactive_pages);
    if (sysctlbyname("vm.stats.vm.v_inactive_count", &inactive_pages, &len, nullptr, 0) < 0)
        inactive_pages = 0;

    u32 cache_pages = 0;
    len = sizeof(cache_pages);
    if (sysctlbyname("vm.stats.vm.v_cache_count", &cache_pages, &len, nullptr, 0) < 0)
        cache_pages = 0;

    Checked<u64> available_pages = free_pages;
    available_pages += inactive_pages;
    available_pages += cache_pages;
    available_pages *= page_size;
    if (available_pages.has_overflow())
        return {};

    return MemoryTotals { total_bytes, min(available_pages.value(), total_bytes) };
#elif defined(AK_OS_OPENBSD)
    int mib[2] = { CTL_VM, VM_UVMEXP };
    struct uvmexp uvm {};
    size_t len = sizeof(uvm);
    if (sysctl(mib, 2, &uvm, &len, nullptr, 0) < 0 || uvm.pagesize <= 0 || uvm.npages <= 0)
        return {};

    Checked<u64> total_bytes = static_cast<u64>(uvm.npages);
    total_bytes *= static_cast<u64>(uvm.pagesize);
    Checked<u64> available_bytes = static_cast<u64>(max(uvm.free, 0)) + static_cast<u64>(max(uvm.inactive, 0));
    available_bytes *= static_cast<u64>(uvm.pagesize);
    if (total_bytes.has_overflow() || available_bytes.has_overflow() || total_bytes.value() == 0)
        return {};

    return MemoryTotals { total_bytes.value(), min(available_bytes.value(), total_bytes.value()) };
#elif defined(AK_OS_NETBSD)
    int mib[2] = { CTL_VM, VM_UVMEXP2 };
    struct uvmexp_sysctl uvm {};
    size_t len = sizeof(uvm);
    if (sysctl(mib, 2, &uvm, &len, nullptr, 0) < 0 || uvm.pagesize <= 0 || uvm.npages <= 0)
        return {};

    Checked<u64> total_bytes = static_cast<u64>(uvm.npages);
    total_bytes *= static_cast<u64>(uvm.pagesize);
    Checked<u64> available_bytes = static_cast<u64>(max<i64>(uvm.free, 0))
        + static_cast<u64>(max<i64>(uvm.inactive, 0))
        + static_cast<u64>(max<i64>(uvm.filepages, 0));
    available_bytes *= static_cast<u64>(uvm.pagesize);
    if (total_bytes.has_overflow() || available_bytes.has_overflow() || total_bytes.value() == 0)
        return {};

    return MemoryTotals { total_bytes.value(), min(available_bytes.value(), total_bytes.value()) };
#else
    return {};
#endif
}

MemoryPressure system_memory_pressure()
{
    auto totals = query_bsd_memory_totals();
    if (!totals.has_value() || totals->total_bytes == 0)
        return MemoryPressure::Normal;

    auto critical_threshold = clamp(totals->total_bytes / 100 * critical_available_memory_percent, minimum_critical_available_memory_bytes, maximum_critical_available_memory_bytes);
    if (totals->available_bytes <= critical_threshold)
        return MemoryPressure::Critical;

    auto warning_threshold = clamp(totals->total_bytes / 100 * warning_available_memory_percent, minimum_warning_available_memory_bytes, maximum_warning_available_memory_bytes);
    if (totals->available_bytes <= warning_threshold)
        return MemoryPressure::Warning;

    return MemoryPressure::Normal;
}

}
