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
#include <AK/WindowsHandle.h>
#include <LibCore/Platform/ProcessResourceUsage.h>
#include <LibCore/Platform/ProcessStatistics.h>
#include <psapi.h>

namespace Core::Platform {

static u64 filetime_to_100ns(FILETIME file_time)
{
    return (static_cast<u64>(file_time.dwHighDateTime) << 32) | file_time.dwLowDateTime;
}

static u32 online_cpu_count()
{
    DWORD count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (count > 0)
        return static_cast<u32>(count);
    SYSTEM_INFO info {};
    GetSystemInfo(&info);
    return max(static_cast<u32>(info.dwNumberOfProcessors), 1u);
}

static Optional<ProcessResourceUsage> query_process_usage(pid_t pid)
{
    if (pid <= 0)
        return {};

    WindowsHandle handle { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid)) };
    if (!handle.is_valid())
        return {};

    FILETIME creation_time {};
    FILETIME exit_time {};
    FILETIME kernel_time {};
    FILETIME user_time {};
    if (!GetProcessTimes(handle.get(), &creation_time, &exit_time, &kernel_time, &user_time))
        return {};

    PROCESS_MEMORY_COUNTERS_EX memory_counters {};
    memory_counters.cb = sizeof(memory_counters);
    if (!K32GetProcessMemoryInfo(handle.get(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory_counters), sizeof(memory_counters)))
        return {};

    u64 cpu_time_100ns = filetime_to_100ns(kernel_time) + filetime_to_100ns(user_time);
    u64 memory_bytes = memory_counters.PrivateUsage > 0 ? memory_counters.PrivateUsage : memory_counters.WorkingSetSize;
    return ProcessResourceUsage {
        .cpu_time_microseconds = cpu_time_100ns / 10,
        .attributed_memory_bytes = memory_bytes,
    };
}

ErrorOr<void> update_process_statistics(ProcessStatistics& statistics)
{
    FILETIME idle_time {};
    FILETIME kernel_time {};
    FILETIME user_time {};
    if (!GetSystemTimes(&idle_time, &kernel_time, &user_time))
        return Error::from_windows_error();

    // On Windows, kernel_time already includes idle_time.
    u64 const total_system_time_100ns = filetime_to_100ns(kernel_time) + filetime_to_100ns(user_time);
    u64 const total_time_diff_100ns = total_system_time_100ns >= statistics.total_time_scheduled
        ? total_system_time_100ns - statistics.total_time_scheduled
        : 0;
    statistics.total_time_scheduled = total_system_time_100ns;

    auto const ncpu = static_cast<float>(online_cpu_count());
    float const single_core_time_diff_100ns = static_cast<float>(total_time_diff_100ns) / ncpu;

    for (auto& process : statistics.processes) {
        auto usage = query_process_usage(process->pid);
        if (!usage.has_value()) {
            process->reset_cpu_time();
            process->memory_usage_bytes = 0;
            continue;
        }

        process->memory_usage_bytes = usage->attributed_memory_bytes;

        u64 const process_time_100ns = usage->cpu_time_microseconds * 10;
        u64 const process_time_diff_100ns = process_time_100ns >= process->time_spent_in_process
            ? process_time_100ns - process->time_spent_in_process
            : 0;
        bool const had_baseline = process->time_spent_in_process > 0;
        process->time_spent_in_process = process_time_100ns;

        process->cpu_percent = 0.0f;
        if (had_baseline && single_core_time_diff_100ns > 0.0f)
            process->cpu_percent = (static_cast<float>(process_time_diff_100ns) / single_core_time_diff_100ns) * 100.0f;
    }

    return {};
}

Optional<ProcessResourceUsage> process_resource_usage(ProcessInfo const& process)
{
    return query_process_usage(process.pid);
}

}
