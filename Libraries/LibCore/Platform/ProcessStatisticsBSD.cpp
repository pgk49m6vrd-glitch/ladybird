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
#include <LibCore/Platform/ProcessResourceUsage.h>
#include <LibCore/Platform/ProcessStatistics.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(AK_OS_FREEBSD) || defined(AK_OS_DRAGONFLY)
#    include <sys/resource.h>
#    include <sys/user.h>
#elif defined(AK_OS_OPENBSD)
#    include <sys/proc.h>
#    include <sys/sched.h>
#elif defined(AK_OS_NETBSD)
#    include <sys/proc.h>
#    include <sys/sched.h>
#endif

namespace Core::Platform {

static long online_cpu_count()
{
    auto ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    return ncpu > 0 ? ncpu : 1;
}

static u64 system_page_size()
{
    auto page_size = sysconf(_SC_PAGESIZE);
    return page_size > 0 ? static_cast<u64>(page_size) : 4096;
}

static ErrorOr<u64> query_total_cpu_ticks()
{
#if defined(AK_OS_FREEBSD) || defined(AK_OS_DRAGONFLY)
    long cp_time[CPUSTATES] {};
    size_t len = sizeof(cp_time);
    if (sysctlbyname("kern.cp_time", cp_time, &len, nullptr, 0) < 0)
        return Error::from_errno(errno);
    u64 total = 0;
    for (auto ticks : cp_time)
        total += static_cast<u64>(max(ticks, 0l));
    return total;
#elif defined(AK_OS_OPENBSD)
    int mib[2] = { CTL_KERN, KERN_CPTIME };
    long cp_time[CPUSTATES] {};
    size_t len = sizeof(cp_time);
    if (sysctl(mib, 2, cp_time, &len, nullptr, 0) < 0)
        return Error::from_errno(errno);
    u64 total = 0;
    for (auto ticks : cp_time)
        total += static_cast<u64>(max(ticks, 0l));
    return total;
#elif defined(AK_OS_NETBSD)
    int mib[2] = { CTL_KERN, KERN_CP_TIME };
    u64 cp_time[CPUSTATES] {};
    size_t len = sizeof(cp_time);
    if (sysctl(mib, 2, cp_time, &len, nullptr, 0) < 0)
        return Error::from_errno(errno);
    u64 total = 0;
    for (auto ticks : cp_time)
        total += ticks;
    return total;
#else
    return Error::from_errno(ENOTSUP);
#endif
}

static u64 cpu_tick_rate_hz()
{
    int mib[2] = { CTL_KERN, KERN_CLOCKRATE };
    struct clockinfo clock_info {};
    size_t len = sizeof(clock_info);
    if (sysctl(mib, 2, &clock_info, &len, nullptr, 0) == 0) {
        if (clock_info.stathz > 0)
            return static_cast<u64>(clock_info.stathz);
        if (clock_info.hz > 0)
            return static_cast<u64>(clock_info.hz);
    }
    auto clk_tck = sysconf(_SC_CLK_TCK);
    return clk_tck > 0 ? static_cast<u64>(clk_tck) : 100;
}

static Optional<ProcessResourceUsage> query_process_usage(pid_t pid)
{
    if (pid <= 0)
        return {};

#if defined(AK_OS_FREEBSD)
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    struct kinfo_proc proc_info {};
    size_t len = sizeof(proc_info);
    if (sysctl(mib, 4, &proc_info, &len, nullptr, 0) < 0 || len == 0)
        return {};

    Checked<u64> memory_bytes = static_cast<u64>(max<decltype(proc_info.ki_rssize)>(proc_info.ki_rssize, 0));
    memory_bytes *= system_page_size();
    if (memory_bytes.has_overflow())
        return {};

    return ProcessResourceUsage {
        .cpu_time_microseconds = static_cast<u64>(proc_info.ki_runtime),
        .attributed_memory_bytes = memory_bytes.value(),
    };
#elif defined(AK_OS_DRAGONFLY)
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    struct kinfo_proc proc_info {};
    size_t len = sizeof(proc_info);
    if (sysctl(mib, 4, &proc_info, &len, nullptr, 0) < 0 || len == 0)
        return {};

    Checked<u64> memory_bytes = static_cast<u64>(max<decltype(proc_info.kp_vm_rssize)>(proc_info.kp_vm_rssize, 0));
    memory_bytes *= system_page_size();
    if (memory_bytes.has_overflow())
        return {};

    u64 cpu_time_us = static_cast<u64>(proc_info.kp_lwp.kl_uticks) + static_cast<u64>(proc_info.kp_lwp.kl_sticks);
    return ProcessResourceUsage {
        .cpu_time_microseconds = cpu_time_us,
        .attributed_memory_bytes = memory_bytes.value(),
    };
#elif defined(AK_OS_OPENBSD)
    int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid, static_cast<int>(sizeof(struct kinfo_proc)), 1 };
    struct kinfo_proc proc_info {};
    size_t len = sizeof(proc_info);
    if (sysctl(mib, 6, &proc_info, &len, nullptr, 0) < 0 || len == 0)
        return {};

    Checked<u64> memory_bytes = static_cast<u64>(max<decltype(proc_info.p_vm_rssize)>(proc_info.p_vm_rssize, 0));
    memory_bytes *= system_page_size();
    if (memory_bytes.has_overflow())
        return {};

    u64 cpu_time_us = static_cast<u64>(proc_info.p_rtime_sec) * 1'000'000 + static_cast<u64>(proc_info.p_rtime_usec);
    return ProcessResourceUsage {
        .cpu_time_microseconds = cpu_time_us,
        .attributed_memory_bytes = memory_bytes.value(),
    };
#elif defined(AK_OS_NETBSD)
    int mib[6] = { CTL_KERN, KERN_PROC2, KERN_PROC_PID, pid, static_cast<int>(sizeof(struct kinfo_proc2)), 1 };
    struct kinfo_proc2 proc_info {};
    size_t len = sizeof(proc_info);
    if (sysctl(mib, 6, &proc_info, &len, nullptr, 0) < 0 || len == 0)
        return {};

    Checked<u64> memory_bytes = static_cast<u64>(max<decltype(proc_info.p_vm_rssize)>(proc_info.p_vm_rssize, 0));
    memory_bytes *= system_page_size();
    if (memory_bytes.has_overflow())
        return {};

    u64 cpu_time_us = static_cast<u64>(proc_info.p_rtime_sec) * 1'000'000 + static_cast<u64>(proc_info.p_rtime_usec);
    return ProcessResourceUsage {
        .cpu_time_microseconds = cpu_time_us,
        .attributed_memory_bytes = memory_bytes.value(),
    };
#else
    return {};
#endif
}

ErrorOr<void> update_process_statistics(ProcessStatistics& statistics)
{
    auto const total_cpu_ticks = TRY(query_total_cpu_ticks());
    u64 const total_ticks_diff = total_cpu_ticks >= statistics.total_time_scheduled
        ? total_cpu_ticks - statistics.total_time_scheduled
        : 0;
    statistics.total_time_scheduled = total_cpu_ticks;

    auto const tick_rate = static_cast<float>(cpu_tick_rate_hz());
    auto const ncpu = static_cast<float>(online_cpu_count());
    float const single_core_micro_diff = (static_cast<float>(total_ticks_diff) / (tick_rate * ncpu)) * 1'000'000.0f;

    for (auto& process : statistics.processes) {
        auto usage = query_process_usage(process->pid);
        if (!usage.has_value()) {
            process->reset_cpu_time();
            process->memory_usage_bytes = 0;
            continue;
        }

        process->memory_usage_bytes = usage->attributed_memory_bytes;

        u64 const time_diff_us = usage->cpu_time_microseconds >= process->time_spent_in_process
            ? usage->cpu_time_microseconds - process->time_spent_in_process
            : 0;
        bool const had_baseline = process->time_spent_in_process > 0;
        process->time_spent_in_process = usage->cpu_time_microseconds;

        process->cpu_percent = 0.0f;
        if (had_baseline && single_core_micro_diff > 0.0f)
            process->cpu_percent = (static_cast<float>(time_diff_us) / single_core_micro_diff) * 100.0f;
    }

    return {};
}

Optional<ProcessResourceUsage> process_resource_usage(ProcessInfo const& process)
{
    return query_process_usage(process.pid);
}

}
