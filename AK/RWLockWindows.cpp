/*
 * Copyright (c) 2025, Ryszard Goc <ryszardgoc@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Assertions.h>
#include <AK/Concepts.h>
#include <AK/Error.h>
#include <AK/Format.h>
#include <AK/RWLock.h>
#include <AK/Windows.h>

namespace AK {

namespace {

ALWAYS_INLINE PSRWLOCK to_srw_impl(void* ptr)
{
    return reinterpret_cast<PSRWLOCK>(ptr);
}

struct Win32IPCRWLockState {
    HANDLE reader_mutex { nullptr };
    HANDLE write_semaphore { nullptr };
    HANDLE shared_count_mapping { nullptr };
    i32* reader_count { nullptr };
};

ALWAYS_INLINE Win32IPCRWLockState* to_ipc_impl(void* ptr)
{
    return reinterpret_cast<Win32IPCRWLockState*>(ptr);
}

}

template<>
RWLock::RWLockBase()
{
    static_assert(sizeof(SRWLOCK) == sizeof(m_storage));
    PSRWLOCK rwlock_ptr = new (m_storage) SRWLOCK;
    InitializeSRWLock(rwlock_ptr);
}

template<>
RWLock::~RWLockBase() = default;

template<>
bool RWLock::try_lock_read()
{
    return TryAcquireSRWLockShared(to_srw_impl(m_storage));
}

template<>
bool RWLock::try_lock_write()
{
    return TryAcquireSRWLockExclusive(to_srw_impl(m_storage));
}

template<>
void RWLock::lock_read()
{
    AcquireSRWLockShared(to_srw_impl(m_storage));
}

template<>
void RWLock::lock_write()
{
    AcquireSRWLockExclusive(to_srw_impl(m_storage));
}

template<>
void RWLock::unlock_read()
{
    ReleaseSRWLockShared(to_srw_impl(m_storage));
}

template<>
void RWLock::unlock_write()
{
    ReleaseSRWLockExclusive(to_srw_impl(m_storage));
}

template<>
IPCRWLock::RWLockBase()
{
    static_assert(sizeof(Win32IPCRWLockState) <= sizeof(m_storage));
    auto* state = new (m_storage) Win32IPCRWLockState {};
    state->reader_mutex = CreateMutexW(nullptr, FALSE, nullptr);
    state->write_semaphore = CreateSemaphoreW(nullptr, 1, 1, nullptr);
    state->shared_count_mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(i32), nullptr);
    if (!state->reader_mutex || !state->write_semaphore || !state->shared_count_mapping) {
        warnln("Failed to create Win32 IPCRWLock primitives: {}", Error::from_windows_error());
        VERIFY_NOT_REACHED();
    }
    state->reader_count = static_cast<i32*>(MapViewOfFile(state->shared_count_mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(i32)));
    if (!state->reader_count) {
        warnln("Failed to map Win32 IPCRWLock shared reader count: {}", Error::from_windows_error());
        VERIFY_NOT_REACHED();
    }
    *state->reader_count = 0;
}

template<>
IPCRWLock::~RWLockBase()
{
    auto* state = to_ipc_impl(m_storage);
    if (state->reader_count)
        UnmapViewOfFile(state->reader_count);
    if (state->shared_count_mapping)
        CloseHandle(state->shared_count_mapping);
    if (state->write_semaphore)
        CloseHandle(state->write_semaphore);
    if (state->reader_mutex)
        CloseHandle(state->reader_mutex);
}

template<>
bool IPCRWLock::try_lock_read()
{
    auto* state = to_ipc_impl(m_storage);
    if (WaitForSingleObject(state->reader_mutex, 0) != WAIT_OBJECT_0)
        return false;
    if (*state->reader_count == 0) {
        if (WaitForSingleObject(state->write_semaphore, 0) != WAIT_OBJECT_0) {
            ReleaseMutex(state->reader_mutex);
            return false;
        }
    }
    ++(*state->reader_count);
    ReleaseMutex(state->reader_mutex);
    return true;
}

template<>
bool IPCRWLock::try_lock_write()
{
    auto* state = to_ipc_impl(m_storage);
    return WaitForSingleObject(state->write_semaphore, 0) == WAIT_OBJECT_0;
}

template<>
void IPCRWLock::lock_read()
{
    auto* state = to_ipc_impl(m_storage);
    VERIFY(WaitForSingleObject(state->reader_mutex, INFINITE) == WAIT_OBJECT_0);
    if (*state->reader_count == 0)
        VERIFY(WaitForSingleObject(state->write_semaphore, INFINITE) == WAIT_OBJECT_0);
    ++(*state->reader_count);
    VERIFY(ReleaseMutex(state->reader_mutex));
}

template<>
void IPCRWLock::lock_write()
{
    auto* state = to_ipc_impl(m_storage);
    VERIFY(WaitForSingleObject(state->write_semaphore, INFINITE) == WAIT_OBJECT_0);
}

template<>
void IPCRWLock::unlock_read()
{
    auto* state = to_ipc_impl(m_storage);
    VERIFY(WaitForSingleObject(state->reader_mutex, INFINITE) == WAIT_OBJECT_0);
    VERIFY(*state->reader_count > 0);
    --(*state->reader_count);
    if (*state->reader_count == 0)
        VERIFY(ReleaseSemaphore(state->write_semaphore, 1, nullptr));
    VERIFY(ReleaseMutex(state->reader_mutex));
}

template<>
void IPCRWLock::unlock_write()
{
    auto* state = to_ipc_impl(m_storage);
    VERIFY(ReleaseSemaphore(state->write_semaphore, 1, nullptr));
}

template class RWLockBase<PolicyIntraprocess>;
template class RWLockBase<PolicyInterprocess>;

}
