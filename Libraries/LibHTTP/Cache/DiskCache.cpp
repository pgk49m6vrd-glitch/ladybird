/*
 * Copyright (c) 2025-2026, Tim Flynn <trflynn89@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/AnyOf.h>
#include <AK/Debug.h>
#include <AK/Utf16String.h>
#include <LibCore/Directory.h>
#include <LibCore/EventLoop.h>
#include <LibFileSystem/FileSystem.h>
#include <LibHTTP/Cache/CacheRequest.h>
#include <LibHTTP/Cache/DiskCache.h>
#include <LibHTTP/Cache/Utilities.h>
#include <LibURL/URL.h>

namespace HTTP {

static constexpr auto INDEX_DATABASE = "INDEX"sv;

static constexpr StringView cache_directory_for_mode(DiskCache::Mode mode)
{
    switch (mode) {
    case DiskCache::Mode::Normal:
        return "Cache"sv;
    case DiskCache::Mode::Testing:
        return "TestCache"sv;
    }
    VERIFY_NOT_REACHED();
}

ErrorOr<Optional<DiskCache>> DiskCache::create(Mode mode, LexicalPath const& cache_root)
{
    auto cache_directory = cache_root.append(cache_directory_for_mode(mode));

    // Start with a clean slate in test mode. The index is in-memory, but the cache files themselves are leftover.
    if (mode == Mode::Testing)
        remove(mode, cache_root);

    TRY(Core::Directory::create(cache_directory, Core::Directory::CreateDirectories::Yes));

    auto database = mode == DiskCache::Mode::Normal
        ? TRY(Database::Database::create(cache_directory.string(), INDEX_DATABASE))
        : TRY(Database::Database::create_memory_backed());

    if (TRY(CacheIndex::migrate_schema(*database)) == Database::MigrationOutcome::DatabaseTooNew) {
        // Entry file names are derived from the cache key, so writing into the existing cache directory without its
        // index would corrupt entries the newer build's index refers to. (A fresh memory-backed database always
        // migrates, so this is necessarily Mode::Normal.)
        dbgln("Disk cache index was created by a newer Ladybird version; disabling disk cache for this session");
        return OptionalNone {};
    }

    auto index = TRY(CacheIndex::create(database, cache_directory));
    return DiskCache { mode, move(database), move(cache_directory), move(index) };
}

void DiskCache::remove(Mode mode, LexicalPath const& cache_root)
{
    (void)FileSystem::remove(cache_root.append(cache_directory_for_mode(mode)).string(), FileSystem::RecursionMode::Allowed);
}

DiskCache::DiskCache(Mode mode, NonnullRefPtr<Database::Database> database, LexicalPath cache_directory, CacheIndex index)
    : m_mode(mode)
    , m_database(move(database))
    , m_callback_state(adopt_ref(*new CallbackState(this)))
    , m_cache_directory(move(cache_directory))
    , m_index(move(index))
{
}

DiskCache::DiskCache(DiskCache&& other)
    : m_mode(other.m_mode)
    , m_database(move(other.m_database))
    , m_callback_state(move(other.m_callback_state))
    , m_open_cache_entries(move(other.m_open_cache_entries))
    , m_requests_waiting_completion(move(other.m_requests_waiting_completion))
    , m_cache_directory(move(other.m_cache_directory))
    , m_index(move(other.m_index))
{
    if (m_callback_state)
        m_callback_state->disk_cache = this;
}

DiskCache& DiskCache::operator=(DiskCache&& other)
{
    if (this == &other)
        return *this;

    if (m_callback_state)
        m_callback_state->disk_cache = nullptr;

    m_mode = other.m_mode;
    m_database = move(other.m_database);
    m_callback_state = move(other.m_callback_state);
    m_open_cache_entries = move(other.m_open_cache_entries);
    m_requests_waiting_completion = move(other.m_requests_waiting_completion);
    m_cache_directory = move(other.m_cache_directory);
    m_index = move(other.m_index);

    if (m_callback_state)
        m_callback_state->disk_cache = this;

    return *this;
}

DiskCache::~DiskCache()
{
    if (m_callback_state)
        m_callback_state->disk_cache = nullptr;
}

Variant<Optional<CacheEntryWriter&>, DiskCache::CacheHasOpenEntry> DiskCache::create_entry(CacheRequest& request, Utf16String const& partition, URL::URL const& url, StringView method, HeaderList const& request_headers, UnixDateTime request_start_time)
{
    if (!is_cacheable(method, request_headers))
        return Optional<CacheEntryWriter&> {};

    if (m_mode == Mode::Testing) {
        if (!request_headers.contains(TEST_CACHE_ENABLED_HEADER))
            return Optional<CacheEntryWriter&> {};
    }

    auto serialized_url = serialize_url_for_cache_storage(url);
    auto cache_key = create_cache_key(partition, serialized_url, method);

    if (check_if_cache_has_open_entry(request, cache_key, request_headers, url, CheckReaderEntries::Yes))
        return CacheHasOpenEntry {};

    auto current_time_offset_for_testing = compute_current_time_offset_for_testing(*this, request_headers);
    request_start_time += current_time_offset_for_testing;

    auto cache_entry = CacheEntryWriter::create(*this, m_index, cache_key, move(serialized_url), request_start_time, current_time_offset_for_testing);
    if (cache_entry.is_error()) {
        dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[31;1mUnable to create cache entry for\033[0m {}: {}", url, cache_entry.error());
        return Optional<CacheEntryWriter&> {};
    }

    dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mCreated cache entry for\033[0m {}", url);

    auto* cache_entry_pointer = cache_entry.value().ptr();
    m_open_cache_entries.ensure(cache_key).append({ cache_entry.release_value(), request });

    return Optional<CacheEntryWriter&> { *cache_entry_pointer };
}

Variant<Optional<CacheEntryReader&>, DiskCache::CacheHasOpenEntry> DiskCache::open_entry(CacheRequest& request, Utf16String const& partition, URL::URL const& url, StringView method, HeaderList const& request_headers, CacheMode cache_mode, OpenMode open_mode)
{
    if (cache_mode == CacheMode::Reload)
        return Optional<CacheEntryReader&> {};
    if (!is_cacheable(method, request_headers))
        return Optional<CacheEntryReader&> {};

    // AD-HOC: Client preconditions could make a 304 refer to a different representation. Let the origin evaluate them.
    if (has_preconditions(request_headers))
        return Optional<CacheEntryReader&> {};

    auto serialized_url = serialize_url_for_cache_storage(url);
    auto cache_key = create_cache_key(partition, serialized_url, method);

    if (check_if_cache_has_open_entry(request, cache_key, request_headers, url, open_mode == OpenMode::Read ? CheckReaderEntries::No : CheckReaderEntries::Yes))
        return CacheHasOpenEntry {};

    auto index_entry = m_index.find_entry(cache_key, request_headers);
    Optional<ByteRangeSpec> synthesize_range;

    if (!index_entry.has_value() && open_mode == OpenMode::Read && method == "GET"sv) {
        if (auto range_header = request_headers.get("Range"sv); range_header.has_value()) {
            if (auto parsed_range = parse_single_byte_range(*range_header); parsed_range.has_value()) {
                index_entry = m_index.find_complete_entry(cache_key, request_headers);
                if (index_entry.has_value())
                    synthesize_range = parsed_range;
            }
        }
    }

    if (!index_entry.has_value()) {
        dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[35;1mNo cache entry for\033[0m {}", url);
        return Optional<CacheEntryReader&> {};
    }

    auto cache_entry = CacheEntryReader::create(*this, m_index, cache_key, index_entry->vary_key, serialized_url, index_entry->response_headers, index_entry->data_size);
    if (cache_entry.is_error()) {
        dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[31;1mUnable to open cache entry for\033[0m {}: {}", url, cache_entry.error());

        auto vary_key = index_entry->vary_key;
        m_index.remove_entry(cache_key, vary_key);
        remove_entry_files(cache_key, vary_key);

        return Optional<CacheEntryReader&> {};
    }

    Optional<ResolvedByteRange> resolved_range;
    if (synthesize_range.has_value()) {
        if (cache_entry.value()->status_code() != 200)
            return Optional<CacheEntryReader&> {};
        resolved_range = resolve_byte_range(*synthesize_range, index_entry->data_size);
        if (!resolved_range.has_value())
            return Optional<CacheEntryReader&> {};
    }

    auto current_time_offset_for_testing = compute_current_time_offset_for_testing(*this, request_headers);

    auto const& response_headers = cache_entry.value()->response_headers();
    auto freshness_lifetime = calculate_freshness_lifetime(cache_entry.value()->status_code(), response_headers, current_time_offset_for_testing);
    auto current_age = calculate_age(response_headers, index_entry->request_time, index_entry->response_time, current_time_offset_for_testing);

    auto revalidate_cache_entry = [&]() -> ErrorOr<void, CacheHasOpenEntry> {
        // We will hold an exclusive lock on the cache entry for revalidation requests.
        if (check_if_cache_has_open_entry(request, cache_key, request_headers, url, CheckReaderEntries::Yes))
            return CacheHasOpenEntry {};

        dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[36;1mMust revalidate cache entry for\033[0m {} (lifetime={}s age={}s)", url, freshness_lifetime.to_seconds(), current_age.to_seconds());
        cache_entry.value()->set_revalidation_type(CacheEntryReader::RevalidationType::MustRevalidate);
        return {};
    };

    switch (cache_lifetime_status(request_headers, response_headers, freshness_lifetime, current_age)) {
    case CacheLifetimeStatus::Fresh:
        if (cache_mode == CacheMode::NoCache) {
            if (resolved_range.has_value())
                return Optional<CacheEntryReader&> {};
            if (!response_headers.contains("ETag"sv) && !response_headers.contains("Last-Modified"sv)) {
                dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[33;1mCache entry cannot be revalidated for\033[0m {}", url);
                return Optional<CacheEntryReader&> {};
            }

            TRY(revalidate_cache_entry());
        } else if (open_mode == OpenMode::Read) {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mOpened cache entry for\033[0m {} (lifetime={}s age={}s) ({} bytes)", url, freshness_lifetime.to_seconds(), current_age.to_seconds(), index_entry->data_size);
        } else {
            // This should be rare, but it's possible for client A to revalidate the request while client B is waiting.
            // In that case, there is no work for client B to do.
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[33;1mCache entry is already fresh for\033[0m {} (lifetime={}s age={}s)", url, freshness_lifetime.to_seconds(), current_age.to_seconds());
            return Optional<CacheEntryReader&> {};
        }

        break;

    case CacheLifetimeStatus::Expired:
        if (request_permits_stale_responses(cache_mode, request_headers)) {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mOpened expired cache entry for\033[0m {} (lifetime={}s age={}s) ({} bytes)", url, freshness_lifetime.to_seconds(), current_age.to_seconds(), index_entry->data_size);
        } else {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[33;1mCache entry expired for\033[0m {} (lifetime={}s age={}s)", url, freshness_lifetime.to_seconds(), current_age.to_seconds());
            cache_entry.value()->remove();

            return Optional<CacheEntryReader&> {};
        }

        break;

    case CacheLifetimeStatus::MustRevalidate:
        // NB: The "force-cache" and "only-if-cached" cache modes use a stored response "not paying attention to
        //     staleness", which includes responses that must be revalidated. Other engines behave the same way.
        if (request_permits_stale_responses(cache_mode, request_headers)) {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mOpened expired cache entry for\033[0m {} (lifetime={}s age={}s) ({} bytes)", url, freshness_lifetime.to_seconds(), current_age.to_seconds(), index_entry->data_size);
        } else if (resolved_range.has_value()) {
            return Optional<CacheEntryReader&> {};
        } else if (open_mode == OpenMode::Read) {
            TRY(revalidate_cache_entry());
        } else {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mOpened cache entry for revalidation\033[0m {} (lifetime={}s age={}s) ({} bytes)", url, freshness_lifetime.to_seconds(), current_age.to_seconds(), index_entry->data_size);
        }

        break;

    case CacheLifetimeStatus::StaleWhileRevalidate:
        if (request_permits_stale_responses(cache_mode, request_headers)) {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mOpened expired cache entry for\033[0m {} (lifetime={}s age={}s) ({} bytes)", url, freshness_lifetime.to_seconds(), current_age.to_seconds(), index_entry->data_size);
        } else if (resolved_range.has_value()) {
            return Optional<CacheEntryReader&> {};
        } else if (open_mode == OpenMode::Read) {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[36;1mMust revalidate, but may use, cache entry for\033[0m {} (lifetime={}s age={}s)", url, freshness_lifetime.to_seconds(), current_age.to_seconds());
            cache_entry.value()->set_revalidation_type(CacheEntryReader::RevalidationType::StaleWhileRevalidate);
        } else {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[32;1mOpened cache entry for revalidation\033[0m {} (lifetime={}s age={}s) ({} bytes)", url, freshness_lifetime.to_seconds(), current_age.to_seconds(), index_entry->data_size);
        }

        break;
    }

    if (resolved_range.has_value())
        cache_entry.value()->apply_byte_range(*resolved_range);

    auto* cache_entry_pointer = cache_entry.value().ptr();
    m_open_cache_entries.ensure(cache_key).append({ cache_entry.release_value(), request });

    return Optional<CacheEntryReader&> { *cache_entry_pointer };
}

bool DiskCache::open_entry_conflicts_with_request(OpenCacheEntry const& open_entry, HeaderList const& request_headers, CheckReaderEntries check_reader_entries) const
{
    auto const& entry = *open_entry.entry;
    bool is_writer = is<CacheEntryWriter>(entry);

    if (!is_writer) {
        // We allow concurrent readers unless another reader is open for revalidation or the caller requires exclusive
        // access (e.g. creating a writer or starting revalidation).
        bool is_revalidating_reader = open_entry.request && open_entry.request->is_revalidation_request();
        if (check_reader_entries == CheckReaderEntries::No && !is_revalidating_reader)
            return false;
    }

    // Writers do not know their Vary / Content-Range headers until response headers arrive; until then they lock the
    // entire cache key. Once the vary key is known, requests targeting a different variant may proceed concurrently.
    if (!entry.has_vary_key())
        return true;

    auto const* response_headers = entry.stored_response_headers();
    if (!response_headers)
        return true;

    if (entry.stored_status_code() == 206) {
        auto candidate_vary_key = create_vary_key(request_headers, *response_headers);
        return candidate_vary_key.has_value() && *candidate_vary_key == entry.vary_key();
    }

    auto candidate_vary_key = create_vary_key_for_complete_response(request_headers, *response_headers);
    return !candidate_vary_key.has_value() || *candidate_vary_key == entry.vary_key();
}

bool DiskCache::check_if_cache_has_open_entry(CacheRequest& request, CacheDigest const& cache_key, HeaderList const& request_headers, URL::URL const& url, CheckReaderEntries check_reader_entries)
{
    if (auto open_entries = m_open_cache_entries.get(cache_key); open_entries.has_value()) {
        for (auto const& open_entry : *open_entries) {
            if (!open_entry_conflicts_with_request(open_entry, request_headers, check_reader_entries))
                continue;

            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[36;1mDeferring cache entry for\033[0m {} (waiting for existing {})", url, is<CacheEntryWriter>(*open_entry.entry) ? "writer"sv : "reader"sv);
            enqueue_waiting_request(cache_key, request);
            return true;
        }
    }

    // Preserve FIFO ordering when a deferred resumption is pending: new requests join the back of the queue instead
    // of jumping ahead of waiters that were already queued for this cache key.
    if (auto queue = m_requests_waiting_completion.get(cache_key); queue.has_value()) {
        bool is_active_resumed = queue->is_resuming && queue->active_resumed_request.ptr() == &request;
        if (!is_active_resumed && queue->resumption_scheduled && any_of(queue->waiters, [](auto const& waiter) { return static_cast<bool>(waiter); })) {
            dbgln_if(HTTP_DISK_CACHE_DEBUG, "\033[36m[disk]\033[0m \033[36;1mDeferring cache entry for\033[0m {} (waiting behind queued requests)", url);
            enqueue_waiting_request(cache_key, request);
            return true;
        }
    }

    return false;
}

void DiskCache::enqueue_waiting_request(CacheDigest const& cache_key, CacheRequest& request)
{
    auto& queue = m_requests_waiting_completion.ensure(cache_key);
    if (queue.is_resuming) {
        if (queue.active_resumed_request.ptr() == &request)
            queue.reblocked_waiters.append(request);
        else
            queue.newly_queued_waiters.append(request);
        return;
    }

    queue.waiters.append(request);
}

void DiskCache::schedule_resumption_for_waiting_requests(CacheDigest const& cache_key)
{
    auto queue = m_requests_waiting_completion.get(cache_key);
    if (!queue.has_value())
        return;

    if (queue->is_resuming) {
        queue->needs_resumption_after_round = true;
        return;
    }

    if (queue->waiters.is_empty() || queue->resumption_scheduled)
        return;

    queue->resumption_scheduled = true;

    // We defer resuming requests to ensure we are outside of any internal curl callbacks. For example, when curl
    // invokes the CURLOPT_WRITEFUNCTION callback, we will flush pending HTTP headers to the disk cache. If that
    // does not succeed, we delete the cache entry, and end up here. We must queue the new request outside of that
    // callback, otherwise curl will return CURLM_RECURSIVE_API_CALL error codes.
    Core::deferred_invoke([state = m_callback_state, cache_key]() {
        if (state && state->disk_cache)
            state->disk_cache->resume_waiting_requests(cache_key);
    });
}

void DiskCache::resume_waiting_requests(CacheDigest const& cache_key)
{
    auto queue = m_requests_waiting_completion.get(cache_key);
    if (!queue.has_value())
        return;

    queue->resumption_scheduled = false;
    if (queue->waiters.is_empty()) {
        m_requests_waiting_completion.remove(cache_key);
        return;
    }

    auto has_unkeyed_writer = [&]() {
        auto open_entries = m_open_cache_entries.get(cache_key);
        if (!open_entries.has_value())
            return false;
        return any_of(*open_entries, [](auto const& open_entry) {
            return is<CacheEntryWriter>(*open_entry.entry) && !open_entry.entry->has_vary_key();
        });
    };

    auto round = move(queue->waiters);
    queue->is_resuming = true;
    queue->needs_resumption_after_round = false;

    size_t index = 0;
    while (index < round.size()) {
        // If an earlier waiter in FIFO order opened a new unkeyed writer, no subsequent waiter can make progress until
        // its headers arrive or it closes; leave remaining waiters undisturbed in their original FIFO order.
        if (has_unkeyed_writer())
            break;

        auto request = round[index++];
        if (!request)
            continue;

        queue = m_requests_waiting_completion.get(cache_key);
        if (!queue.has_value())
            return;

        queue->active_resumed_request = request;
        request->notify_request_unblocked({});

        queue = m_requests_waiting_completion.get(cache_key);
        if (!queue.has_value())
            return;

        queue->active_resumed_request = nullptr;
    }

    queue = m_requests_waiting_completion.get(cache_key);
    if (!queue.has_value())
        return;

    Vector<WeakPtr<CacheRequest>, 1> remaining_waiters;
    for (auto& waiter : queue->reblocked_waiters) {
        if (waiter)
            remaining_waiters.append(move(waiter));
    }
    for (; index < round.size(); ++index) {
        if (round[index])
            remaining_waiters.append(move(round[index]));
    }
    for (auto& waiter : queue->newly_queued_waiters) {
        if (waiter)
            remaining_waiters.append(move(waiter));
    }

    queue->reblocked_waiters.clear();
    queue->newly_queued_waiters.clear();
    queue->waiters = move(remaining_waiters);
    queue->is_resuming = false;

    bool should_reschedule = exchange(queue->needs_resumption_after_round, false);

    if (queue->waiters.is_empty()) {
        m_requests_waiting_completion.remove(cache_key);
    } else if (should_reschedule) {
        schedule_resumption_for_waiting_requests(cache_key);
    }
}

bool DiskCache::has_conflicting_open_entry(Badge<CacheEntryWriter>, CacheEntryWriter const& writer, CacheDigest const& vary_key) const
{
    auto open_entries = m_open_cache_entries.get(writer.cache_key());
    if (!open_entries.has_value())
        return false;

    return any_of(*open_entries, [&](auto const& open_entry) {
        return open_entry.entry.ptr() != &writer && open_entry.entry->has_vary_key() && open_entry.entry->vary_key() == vary_key;
    });
}

void DiskCache::writer_vary_key_became_available(Badge<CacheEntryWriter>, CacheEntryWriter const& writer)
{
    // Waiters targeting other Vary or Content-Range variants can now proceed concurrently.
    schedule_resumption_for_waiting_requests(writer.cache_key());
}

Optional<MonotonicTime> DiskCache::last_activity_time_of_open_entries(Utf16String const& partition, URL::URL const& url, StringView method) const
{
    auto cache_key = create_cache_key(partition, serialize_url_for_cache_storage(url), method);

    auto open_entries = m_open_cache_entries.get(cache_key);
    if (!open_entries.has_value())
        return {};

    Optional<MonotonicTime> last_activity_time;

    for (auto const& open_entry : *open_entries) {
        if (!open_entry.request)
            continue;

        auto activity_time = open_entry.request->last_activity_time();
        if (!activity_time.has_value())
            continue;

        if (!last_activity_time.has_value() || *activity_time > *last_activity_time)
            last_activity_time = activity_time;
    }

    return last_activity_time;
}

void DiskCache::remove_entries_exceeding_cache_limit()
{
    m_index.remove_entries_exceeding_cache_limit([&](auto const& cache_key, auto const& vary_key) {
        delete_entry(cache_key, vary_key);
    });
}

void DiskCache::remove_variants_exceeding_limit(Badge<CacheEntryWriter>, CacheDigest const& cache_key, CacheDigest const& vary_key_to_keep)
{
    m_index.remove_variants_exceeding_limit(cache_key, vary_key_to_keep, [&](auto const& cache_key, auto const& vary_key) {
        delete_entry(cache_key, vary_key);
    });
}

void DiskCache::set_maximum_disk_cache_size(u64 maximum_disk_cache_size)
{
    m_index.set_maximum_disk_cache_size(maximum_disk_cache_size);
}

Requests::CacheSizes DiskCache::estimate_cache_size_accessed_since(UnixDateTime since)
{
    return m_index.estimate_cache_size_accessed_since(since);
}

void DiskCache::remove_entries_accessed_since(UnixDateTime since)
{
    // Entries being written have no index row yet.
    for (auto const& [cache_key, open_entries] : m_open_cache_entries) {
        for (auto const& [open_entry, _] : open_entries) {
            if (is<CacheEntryWriter>(*open_entry))
                open_entry->mark_for_deletion({});
        }
    }

    m_index.remove_entries_accessed_since(since, [&](auto const& cache_key, auto const& vary_key) {
        delete_entry(cache_key, vary_key);
    });
}

void DiskCache::remove_entries_accessed_before(UnixDateTime before)
{
    m_index.remove_entries_accessed_before(before, [&](auto const& cache_key, auto const& vary_key) {
        delete_entry(cache_key, vary_key);
    });
}

// https://httpwg.org/specs/rfc9111.html#invalidation
void DiskCache::invalidate(Utf16String const& partition, URL::URL const& url)
{
    // "Invalidate" means that the cache will either remove all stored responses whose target URI matches the given URI
    // or mark them as "invalid" and in need of a mandatory validation before they can be sent in response to a
    // subsequent request.
    auto serialized_url = serialize_url_for_cache_storage(url);

    for (auto method : { "GET"sv, "HEAD"sv }) {
        auto cache_key = create_cache_key(partition, serialized_url, method);

        if (auto open_entries = m_open_cache_entries.get(cache_key); open_entries.has_value()) {
            for (auto const& [open_entry, _] : *open_entries)
                open_entry->mark_for_deletion({});
        }

        m_index.remove_entries_for_cache_key(cache_key, [&](auto const& cache_key, auto const& vary_key) {
            delete_entry(cache_key, vary_key);
        });
    }
}

void DiskCache::cache_entry_closed(Badge<CacheEntry>, CacheEntry const& cache_entry)
{
    close_entry(cache_entry);
}

void DiskCache::close_entries_read_by(CacheRequest const& request)
{
    Vector<CacheEntry const*> entries_to_close;

    for (auto const& [cache_key, open_entries] : m_open_cache_entries) {
        for (auto const& open_entry : open_entries) {
            if (open_entry.request.ptr() == &request && is<CacheEntryReader>(*open_entry.entry))
                entries_to_close.append(open_entry.entry.ptr());
        }
    }

    for (auto const* cache_entry : entries_to_close)
        close_entry(*cache_entry);
}

void DiskCache::close_entry(CacheEntry const& cache_entry)
{
    auto cache_key = cache_entry.cache_key();

    auto open_entries = m_open_cache_entries.get(cache_key);
    if (!open_entries.has_value())
        return;

    open_entries->remove_first_matching([&](auto const& open_entry) { return open_entry.entry.ptr() == &cache_entry; });
    if (open_entries->is_empty())
        m_open_cache_entries.remove(cache_key);

    // Even if another variant remains open for this cache key, closing this entry may unblock waiters for its variant.
    schedule_resumption_for_waiting_requests(cache_key);
}

void DiskCache::delete_entry(CacheDigest const& cache_key, CacheDigest const& vary_key)
{
    if (auto open_entries = m_open_cache_entries.get(cache_key); open_entries.has_value()) {
        for (auto const& [open_entry, _] : *open_entries) {
            if (!open_entry->has_vary_key() || open_entry->vary_key() == vary_key)
                open_entry->mark_for_deletion({});
        }
    }

    remove_entry_files(cache_key, vary_key);
}

void DiskCache::remove_entry_files(CacheDigest const& cache_key, CacheDigest const& vary_key)
{
    auto cache_path = path_for_cache_entry(m_cache_directory, cache_key, vary_key);
    (void)FileSystem::remove(cache_path.string(), FileSystem::RecursionMode::Disallowed);
}

}
