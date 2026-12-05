/*
 * Copyright (c) 2021, Andreas Kling <andreas@ladybird.org>
 * Copyright (c) 2022, the SerenityOS developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/AtomicRefCounted.h>
#include <AK/Error.h>
#include <AK/RefPtr.h>
#include <AK/Types.h>
#include <LibCore/Export.h>

namespace Core {

class AnonymousBufferImpl;

class CORE_API AnonymousBuffer {
public:
    static ErrorOr<AnonymousBuffer> create_with_size(size_t);
    static ErrorOr<AnonymousBuffer> create_from_anon_fd(int fd, size_t);

    AnonymousBuffer();
    AnonymousBuffer(AnonymousBuffer const&);
    AnonymousBuffer(AnonymousBuffer&&);
    AnonymousBuffer& operator=(AnonymousBuffer const&);
    AnonymousBuffer& operator=(AnonymousBuffer&&);
    ~AnonymousBuffer();

    bool is_valid() const;
    bool has_other_holders() const;

    ErrorOr<AnonymousBuffer> snapshot() const;
    ErrorOr<AnonymousBuffer> snapshot(size_t offset, size_t size) const;

    // The size of a received buffer is whatever the peer claimed in the message. If the backing store is
    // smaller than that, reading the mapping past its end faults, so check before trusting the size. This also seals
    // the backing store against shrinking where the peer could still shrink it.
    ErrorOr<void> validate_backing_size() const;

    // Worth calling only on a buffer about to be read in full.
    void populate_for_reading() const;

    int fd() const;
    size_t size() const;

    ReadonlyBytes bytes() const
    {
        auto const* ptr = raw_data();
        if (!ptr)
            return {};
        return ReadonlyBytes { ptr, size() };
    }

    template<typename T>
    T* data()
    {
        static_assert(IsVoid<T> || IsTrivial<T>);
        return static_cast<T*>(raw_data());
    }

    template<typename T>
    T const* data() const
    {
        static_assert(IsVoid<T> || IsTrivial<T>);
        return static_cast<T const*>(raw_data());
    }

private:
    explicit AnonymousBuffer(NonnullRefPtr<AnonymousBufferImpl>);

    void* raw_data();
    void const* raw_data() const;

    RefPtr<AnonymousBufferImpl> m_impl;
};

}
