/*
 * Copyright (c) 2024, Ali Mohammad Pur <mpfard@serenityos.org>
 * Copyright (c) 2025, Ryszard Goc <ryszardgoc@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Concepts.h>
#include <AK/MutexPolicy.h>
#include <AK/Noncopyable.h>
#include <AK/Platform.h>
#include <AK/Types.h>

#if !defined(AK_OS_WINDOWS)
#    include <pthread.h>
#endif
namespace AK {

enum class RWLockMode : u8 {
    Read,
    Write,
};

template<typename InterprocessPolicy>
class RWLockBase {
    AK_MAKE_NONCOPYABLE(RWLockBase);
    AK_MAKE_NONMOVABLE(RWLockBase);

public:
    using Mode = RWLockMode;
    using InterprocessPolicyType = InterprocessPolicy;

    RWLockBase();
    ~RWLockBase();

    bool try_lock_read();
    bool try_lock_write();

    // Recursively acquiring a RWLock is not supported
    void lock_read();
    void lock_write();

    // NOTE: While the pthread api has one unlock method, the Win32 api has separate ones per lock mode
    void unlock_read();
    void unlock_write();

private:
    static consteval size_t storage_size()
    {
#ifdef AK_OS_WINDOWS
        if constexpr (IsSame<InterprocessPolicy, PolicyInterprocess>) {
            // Mutex handle, writer semaphore handle, and shared reader count handle/mapping.
            return sizeof(void*) * 4;
        }
        return sizeof(void*);
#else
        return sizeof(pthread_rwlock_t);
#endif
    }

    static consteval size_t storage_alignment()
    {
#ifdef AK_OS_WINDOWS
        return alignof(void*);
#else
        return alignof(pthread_rwlock_t);
#endif
    }

    alignas(storage_alignment()) unsigned char m_storage[storage_size()];
};

using RWLock = RWLockBase<PolicyIntraprocess>;
using IPCRWLock = RWLockBase<PolicyInterprocess>;

template<RWLockMode mode, typename RWLockType = RWLock>
class RWLockLocker {
    AK_MAKE_NONCOPYABLE(RWLockLocker);
    AK_MAKE_NONMOVABLE(RWLockLocker);

public:
    ALWAYS_INLINE explicit RWLockLocker(RWLockType& l)
        : m_lock(l)
    {
        lock();
    }

    ALWAYS_INLINE ~RWLockLocker()
    {
        unlock();
    }

    ALWAYS_INLINE void unlock()
    {
        if constexpr (mode == RWLockMode::Read)
            m_lock.unlock_read();
        else
            m_lock.unlock_write();
    }

    ALWAYS_INLINE void lock()
    {
        if constexpr (mode == RWLockMode::Read)
            m_lock.lock_read();
        else
            m_lock.lock_write();
    }

private:
    RWLockType& m_lock;
};

}

#if USING_AK_GLOBALLY
using AK::IPCRWLock;
using AK::RWLock;
using AK::RWLockLocker;
using AK::RWLockMode;
#endif
