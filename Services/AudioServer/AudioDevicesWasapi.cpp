/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Atomic.h>
#include <AK/Format.h>
#include <AK/NeverDestroyed.h>
#include <AK/ScopeGuard.h>
#include <AK/Vector.h>
#include <AudioServer/PlatformAudio.h>
#include <LibAudio/AudioDevices.h>
#include <LibCore/EventLoop.h>

#include <AK/Windows.h>
#include <initguid.h>
#include <audioclient.h>
#include <functiondiscoverykeys_devpkey.h>
#include <mmdeviceapi.h>
#include <propidl.h>
#include <propsys.h>
#include <wrl/client.h>

namespace Audio {

using namespace Microsoft::WRL;

namespace {

class ComThreadInitializer {
public:
    ~ComThreadInitializer()
    {
        if (m_initialized)
            CoUninitialize();
    }

    ErrorOr<void> ensure_initialized()
    {
        if (m_initialized)
            return {};
        auto hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (SUCCEEDED(hr)) {
            m_initialized = true;
            return {};
        }
        // RPC_E_CHANGED_MODE means COM is already initialized on this thread with a different concurrency model.
        if (hr == RPC_E_CHANGED_MODE)
            return {};
        return Error::from_windows_error(hr);
    }

private:
    bool m_initialized { false };
};

thread_local ComThreadInitializer s_com_initializer {};

ByteString wide_string_to_utf8(wchar_t const* wide)
{
    if (wide == nullptr || *wide == L'\0')
        return {};
    auto required_size = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (required_size <= 1)
        return {};
    Vector<char> buffer;
    buffer.resize(static_cast<size_t>(required_size));
    auto written = WideCharToMultiByte(CP_UTF8, 0, wide, -1, buffer.data(), required_size, nullptr, nullptr);
    if (written <= 1)
        return {};
    return ByteString { buffer.data(), static_cast<size_t>(written - 1) };
}

ByteString endpoint_id(IMMDevice& device)
{
    LPWSTR raw_id = nullptr;
    if (FAILED(device.GetId(&raw_id)) || raw_id == nullptr)
        return {};
    ScopeGuard free_id { [&] { CoTaskMemFree(raw_id); } };
    return wide_string_to_utf8(raw_id);
}

ByteString default_endpoint_id(IMMDeviceEnumerator& enumerator, EDataFlow flow)
{
    ComPtr<IMMDevice> device;
    if (FAILED(enumerator.GetDefaultAudioEndpoint(flow, eConsole, &device)) || !device)
        return {};
    return endpoint_id(*device);
}

ByteString endpoint_friendly_name(IMMDevice& device)
{
    ComPtr<IPropertyStore> property_store;
    if (FAILED(device.OpenPropertyStore(STGM_READ, &property_store)) || !property_store)
        return {};
    PROPVARIANT value;
    PropVariantInit(&value);
    ScopeGuard clear_value { [&] { PropVariantClear(&value); } };
    if (FAILED(property_store->GetValue(PKEY_Device_FriendlyName, &value)))
        return {};
    if (value.vt != VT_LPWSTR || value.pwszVal == nullptr)
        return {};
    return wide_string_to_utf8(value.pwszVal);
}

void query_endpoint_mix_format(IMMDevice& device, u32& sample_rate_hz, u32& channel_count)
{
    ComPtr<IAudioClient> audio_client;
    if (FAILED(device.Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(audio_client.GetAddressOf()))) || !audio_client)
        return;
    WAVEFORMATEX* mix_format = nullptr;
    if (FAILED(audio_client->GetMixFormat(&mix_format)) || mix_format == nullptr)
        return;
    ScopeGuard free_format { [&] { CoTaskMemFree(mix_format); } };
    sample_rate_hz = mix_format->nSamplesPerSec;
    channel_count = mix_format->nChannels;
}

ErrorOr<void> enumerate_flow(IMMDeviceEnumerator& enumerator, EDataFlow flow, StringView id_prefix, Vector<AudioDeviceInfo>& output)
{
    auto default_id = default_endpoint_id(enumerator, flow);

    ComPtr<IMMDeviceCollection> collection;
    auto hr = enumerator.EnumAudioEndpoints(flow, DEVICE_STATE_ACTIVE, &collection);
    if (FAILED(hr))
        return Error::from_windows_error(hr);

    UINT count = 0;
    hr = collection->GetCount(&count);
    if (FAILED(hr))
        return Error::from_windows_error(hr);

    for (UINT i = 0; i < count; ++i) {
        ComPtr<IMMDevice> device;
        if (FAILED(collection->Item(i, &device)) || !device)
            continue;
        auto id = endpoint_id(*device);
        if (id.is_empty())
            continue;
        auto label = endpoint_friendly_name(*device);
        if (label.is_empty())
            label = id;
        u32 sample_rate_hz = 0;
        u32 channel_count = 0;
        query_endpoint_mix_format(*device, sample_rate_hz, channel_count);

        output.append({
            .dom_device_id = ByteString::formatted("wasapi:{}:{}", id_prefix, id),
            .label = move(label),
            .group_id = {},
            .sample_rate_hz = sample_rate_hz,
            .channel_count = channel_count,
            .is_default = id == default_id,
        });
    }
    return {};
}

ErrorOr<AudioDeviceEnumeration> enumerate_wasapi_devices()
{
    TRY(s_com_initializer.ensure_initialized());

    ComPtr<IMMDeviceEnumerator> enumerator;
    auto hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&enumerator));
    if (FAILED(hr))
        return Error::from_windows_error(hr);

    AudioDeviceEnumeration enumeration;
    TRY(enumerate_flow(*enumerator, eCapture, "input"sv, enumeration.inputs));
    TRY(enumerate_flow(*enumerator, eRender, "output"sv, enumeration.outputs));
    return enumeration;
}

class WasapiDeviceNotificationClient final : public IMMNotificationClient {
public:
    explicit WasapiDeviceNotificationClient(Function<void()> on_change)
        : m_on_change(move(on_change))
    {
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv_object) override
    {
        if (ppv_object == nullptr)
            return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IMMNotificationClient)) {
            *ppv_object = static_cast<IMMNotificationClient*>(this);
            AddRef();
            return S_OK;
        }
        *ppv_object = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override
    {
        return m_ref_count.fetch_add(1, MemoryOrder::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override
    {
        auto remaining = m_ref_count.fetch_sub(1, MemoryOrder::memory_order_acq_rel) - 1;
        if (remaining == 0)
            delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE OnDeviceStateChanged(LPCWSTR, DWORD) override
    {
        m_on_change();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnDeviceAdded(LPCWSTR) override
    {
        m_on_change();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnDeviceRemoved(LPCWSTR) override
    {
        m_on_change();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnDefaultDeviceChanged(EDataFlow, ERole role, LPCWSTR) override
    {
        if (role == eConsole)
            m_on_change();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE OnPropertyValueChanged(LPCWSTR, PROPERTYKEY const key) override
    {
        if (key == PKEY_Device_FriendlyName)
            m_on_change();
        return S_OK;
    }

private:
    Atomic<ULONG> m_ref_count { 1 };
    Function<void()> m_on_change;
};

struct AudioDeviceWatch {
    Core::EventLoop* event_loop { nullptr };
    AudioDeviceListCallback on_device_list;
    ComPtr<IMMDeviceEnumerator> enumerator;
    ComPtr<WasapiDeviceNotificationClient> notification_client;
};

// The watch lasts for the rest of the process, so the notification client is never unregistered.
NeverDestroyed<AudioDeviceWatch> s_audio_device_watch;

void report_devices()
{
    s_audio_device_watch->on_device_list(enumerate_wasapi_devices());
}

}

void watch_platform_audio_devices(AudioDeviceListCallback on_device_list)
{
    // Without an event loop there is nobody to tell of changes, so this is a one-off listing.
    if (!Core::EventLoop::is_running()) {
        on_device_list(enumerate_wasapi_devices());
        return;
    }

    VERIFY(s_audio_device_watch->event_loop == nullptr);
    s_audio_device_watch->event_loop = &Core::EventLoop::current();
    s_audio_device_watch->on_device_list = move(on_device_list);

    if (auto init_result = s_com_initializer.ensure_initialized(); init_result.is_error()) {
        warnln("Unable to initialize COM for WASAPI device watching: {}", init_result.error());
        report_devices();
        return;
    }

    auto hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&s_audio_device_watch->enumerator));
    if (SUCCEEDED(hr) && s_audio_device_watch->enumerator) {
        s_audio_device_watch->notification_client.Attach(new WasapiDeviceNotificationClient([] {
            // MMDevice notification callbacks arrive on a Windows worker thread, so hop back to the event loop.
            s_audio_device_watch->event_loop->deferred_invoke([] { report_devices(); });
        }));
        hr = s_audio_device_watch->enumerator->RegisterEndpointNotificationCallback(s_audio_device_watch->notification_client.Get());
        if (FAILED(hr))
            warnln("Unable to watch WASAPI audio devices for changes: {}", Error::from_windows_error(hr));
    } else {
        warnln("Unable to create WASAPI device enumerator for change notifications: {}", Error::from_windows_error(hr));
    }

    report_devices();
}

}
