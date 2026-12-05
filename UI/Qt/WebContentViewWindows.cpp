/*
 * Copyright (c) 2026, Aliaksandr Kalenik <kalenik.aliaksandr@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Debug.h>
#include <LibGfx/Bitmap.h>
#include <LibGfx/SharedImageBuffer.h>
#include <LibWebView/Application.h>
#include <UI/Qt/HubConnection.h>
#include <UI/Qt/WebContentView.h>

#include <QChildEvent>
#include <QColor>
#include <QImage>
#include <rhi/qrhi.h>
#include <rhi/qrhi_platform.h>

#include <AK/Windows.h>
#include <d3d11_1.h>

#include <wrl/client.h>

namespace Ladybird {

using Microsoft::WRL::ComPtr;

// Front, back, and backup backing stores can be alive at the same time; anything above that means
// the cached buffer pointers are stale (e.g. after a reallocation), so the cache is reset.
static constexpr size_t max_cached_imported_d3d_textures = 4;

void WebContentView::release_imported_d3d_textures()
{
    for (auto& texture : m_imported_d3d_textures) {
        // The QRhiTexture wraps the D3D texture without owning it, so it has to go first.
        delete texture.qrhi_texture;
        if (texture.d3d11_texture)
            texture.d3d11_texture->Release();
    }
    m_imported_d3d_textures.clear();
}

WebContentView::ImportedD3DTexture const* WebContentView::imported_d3d_texture_for(Gfx::SharedImageBuffer const& shared_image_buffer, Gfx::WindowsD3DHandle const& d3d_handle)
{
    for (auto const& texture : m_imported_d3d_textures) {
        if (texture.shared_image_buffer == &shared_image_buffer && texture.handle_value == d3d_handle.file.fd())
            return &texture;
    }

    if (!rhi() || rhi()->backend() != QRhi::D3D11)
        return nullptr;

    auto const* rhi_native_handles = static_cast<QRhiD3D11NativeHandles const*>(rhi()->nativeHandles());
    if (!rhi_native_handles || !rhi_native_handles->dev)
        return nullptr;

    ComPtr<ID3D11Device1> device;
    if (FAILED(static_cast<ID3D11Device*>(rhi_native_handles->dev)->QueryInterface(IID_PPV_ARGS(&device))))
        return nullptr;

    if (m_imported_d3d_textures.size() >= max_cached_imported_d3d_textures)
        release_imported_d3d_textures();

    ID3D11Texture2D* texture = nullptr;
    QRhiTexture* qrhi_texture = nullptr;
    auto hr = device->OpenSharedResource1(to_handle(d3d_handle.file.fd()), IID_PPV_ARGS(&texture));
    if (SUCCEEDED(hr)) {
        qrhi_texture = rhi()->newTexture(QRhiTexture::RGBA8, QSize(d3d_handle.size.width(), d3d_handle.size.height()), 1, QRhiTexture::UsedAsTransferSource);
        if (qrhi_texture && !qrhi_texture->createFrom({ reinterpret_cast<quint64>(texture), 0 })) {
            delete qrhi_texture;
            qrhi_texture = nullptr;
        }
        if (!qrhi_texture) {
            texture->Release();
            texture = nullptr;
        }
    } else {
        dbgln("Failed to open shared Direct3D texture in the UI process: {}", Error::from_windows_error(hr));
    }

    // Failed imports are cached as well (with a null texture) so they are not retried every frame
    // while the Compositor downgrades to CPU-shared backing stores.
    m_imported_d3d_textures.append({ &shared_image_buffer, d3d_handle.file.fd(), texture, qrhi_texture });
    return &m_imported_d3d_textures.last();
}

bool WebContentView::blit_scaled_d3d_texture(ID3D11Texture2D& source_texture, Gfx::IntSize source_size, Gfx::IntRect destination_rect)
{
    if (!rhi() || rhi()->backend() != QRhi::D3D11 || !colorTexture())
        return false;

    auto const* rhi_native_handles = static_cast<QRhiD3D11NativeHandles const*>(rhi()->nativeHandles());
    if (!rhi_native_handles || !rhi_native_handles->dev || !rhi_native_handles->context)
        return false;

    auto* destination_texture = reinterpret_cast<ID3D11Texture2D*>(static_cast<uintptr_t>(colorTexture()->nativeTexture().object));
    if (!destination_texture)
        return false;

    ComPtr<ID3D11VideoDevice> video_device;
    if (FAILED(static_cast<ID3D11Device*>(rhi_native_handles->dev)->QueryInterface(IID_PPV_ARGS(&video_device))))
        return false;

    ComPtr<ID3D11VideoContext> video_context;
    if (FAILED(static_cast<ID3D11DeviceContext*>(rhi_native_handles->context)->QueryInterface(IID_PPV_ARGS(&video_context))))
        return false;

    auto target_size = colorTexture()->pixelSize();
    D3D11_VIDEO_PROCESSOR_CONTENT_DESC content_desc {};
    content_desc.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    content_desc.InputWidth = static_cast<UINT>(source_size.width());
    content_desc.InputHeight = static_cast<UINT>(source_size.height());
    content_desc.OutputWidth = static_cast<UINT>(target_size.width());
    content_desc.OutputHeight = static_cast<UINT>(target_size.height());
    content_desc.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;

    ComPtr<ID3D11VideoProcessorEnumerator> enumerator;
    if (FAILED(video_device->CreateVideoProcessorEnumerator(&content_desc, &enumerator)))
        return false;

    ComPtr<ID3D11VideoProcessor> processor;
    if (FAILED(video_device->CreateVideoProcessor(enumerator.Get(), 0, &processor)))
        return false;

    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC input_view_desc {};
    input_view_desc.FourCC = 0;
    input_view_desc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    input_view_desc.Texture2D.MipSlice = 0;
    input_view_desc.Texture2D.ArraySlice = 0;

    ComPtr<ID3D11VideoProcessorInputView> input_view;
    if (FAILED(video_device->CreateVideoProcessorInputView(&source_texture, enumerator.Get(), &input_view_desc, &input_view)))
        return false;

    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC output_view_desc {};
    output_view_desc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    output_view_desc.Texture2D.MipSlice = 0;

    ComPtr<ID3D11VideoProcessorOutputView> output_view;
    if (FAILED(video_device->CreateVideoProcessorOutputView(destination_texture, enumerator.Get(), &output_view_desc, &output_view)))
        return false;

    RECT source_rect { 0, 0, source_size.width(), source_size.height() };
    RECT target_rect { destination_rect.x(), destination_rect.y(), destination_rect.right(), destination_rect.bottom() };
    RECT output_rect { 0, 0, target_size.width(), target_size.height() };
    video_context->VideoProcessorSetStreamSourceRect(processor.Get(), 0, TRUE, &source_rect);
    video_context->VideoProcessorSetStreamDestRect(processor.Get(), 0, TRUE, &target_rect);
    video_context->VideoProcessorSetOutputTargetRect(processor.Get(), TRUE, &output_rect);

    auto background_color = page_background_color();
    D3D11_VIDEO_COLOR video_background {};
    video_background.RGBA.R = static_cast<float>(background_color.red()) / 255.0f;
    video_background.RGBA.G = static_cast<float>(background_color.green()) / 255.0f;
    video_background.RGBA.B = static_cast<float>(background_color.blue()) / 255.0f;
    video_background.RGBA.A = 1.0f;
    video_context->VideoProcessorSetOutputBackgroundColor(processor.Get(), FALSE, &video_background);

    D3D11_VIDEO_PROCESSOR_STREAM stream {};
    stream.Enable = TRUE;
    stream.pInputSurface = input_view.Get();
    return SUCCEEDED(video_context->VideoProcessorBlt(processor.Get(), output_view.Get(), 0, 1, &stream));
}

bool WebContentView::has_visible_child_over_page() const
{
    for (auto* child : children()) {
        auto* widget = qobject_cast<QWidget*>(child);
        if (widget && !widget->isWindow() && widget->isVisible())
            return true;
    }
    return false;
}

void WebContentView::update_whether_view_hosts_remote_layer()
{
    auto should_host = internalWinId() != 0 && !is_page_covered_by_overlay() && !has_visible_child_over_page() && !has_floating_surface_over_page()
        && !m_vertical_tabs_overlay_page && !m_bookmarks_bar_overlays_page;
    if (m_hosts_remote_layer == should_host)
        return;
    m_hosts_remote_layer = should_host;
    set_hosts_remote_layer(should_host);
}

void WebContentView::native_window_changed()
{
    if (m_hosts_remote_layer) {
        m_hosts_remote_layer = false;
        set_hosts_remote_layer(false);
    }
    update_whether_view_hosts_remote_layer();
}

void WebContentView::remote_layer_changed(Compositing::RemoteLayerHostHandle host_handle)
{
    if (host_handle.kind == Compositing::RemoteLayerHostKind::Win32ChildWindow && internalWinId() != 0) {
        auto* window = reinterpret_cast<HWND>(static_cast<uintptr_t>(host_handle.id));
        SetParent(window, reinterpret_cast<HWND>(internalWinId()));
        SetWindowPos(window, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
    schedule_repaint();
}

void WebContentView::childEvent(QChildEvent* event)
{
    WebContentViewBase::childEvent(event);
    if (event->added() && event->child()->isWidgetType())
        event->child()->installEventFilter(this);
    if (event->removed())
        update_whether_view_hosts_remote_layer();
}

bool WebContentView::eventFilter(QObject* watched, QEvent* event)
{
    if (watched->parent() == this && (event->type() == QEvent::Show || event->type() == QEvent::Hide))
        update_whether_view_hosts_remote_layer();
    return WebContentViewBase::eventFilter(watched, event);
}

void WebContentView::initialize(QRhiCommandBuffer*)
{
    release_imported_d3d_textures();
}

void WebContentView::releaseResources()
{
    release_imported_d3d_textures();
}

void WebContentView::render(QRhiCommandBuffer* command_buffer)
{
    auto background_color = page_background_color();
    auto clear_color = QColor(background_color.red(), background_color.green(), background_color.blue());

    // The clear covers the part of the render target that the (possibly padded or stale-sized)
    // backing store does not.
    command_buffer->beginPass(renderTarget(), clear_color, { 1.0f, 0 });
    command_buffer->endPass();

    auto paintable = current_paintable();
    if (!paintable.has_value() || !paintable->shared_image_buffer || paintable->bitmap_size.is_empty() || !rhi() || !colorTexture())
        return;

    auto target_size = colorTexture()->pixelSize();
    auto content_width = min(paintable->bitmap_size.width(), target_size.width());
    auto content_height = min(paintable->bitmap_size.height(), target_size.height());
    if (content_width <= 0 || content_height <= 0)
        return;

    auto should_scale_to_fit = scales_frames_to_fit();
    auto fitted_rect = should_scale_to_fit
        ? rect_fitting_frame(paintable->bitmap_size, { target_size.width(), target_size.height() })
        : Gfx::IntRect { 0, 0, content_width, content_height };

    if (auto const* d3d_handle = paintable->shared_image_buffer->windows_d3d_handle()) {
        auto const* imported = imported_d3d_texture_for(*paintable->shared_image_buffer, *d3d_handle);
        if (!imported || !imported->qrhi_texture || !imported->d3d11_texture) {
            HubConnection::the().async_notify_compositor_gpu_presentation_unavailable();
            return;
        }

        auto source_size = Gfx::IntSize {
            min(paintable->bitmap_size.width(), d3d_handle->size.width()),
            min(paintable->bitmap_size.height(), d3d_handle->size.height()),
        };
        if (source_size.is_empty())
            return;

        bool presented = false;
        if (should_scale_to_fit && (fitted_rect.size() != source_size || fitted_rect.location() != Gfx::IntPoint { 0, 0 }))
            presented = blit_scaled_d3d_texture(*imported->d3d11_texture, source_size, fitted_rect);

        if (!presented) {
            QRhiTextureCopyDescription copy_description;
            copy_description.setPixelSize(QSize(
                min(content_width, source_size.width()),
                min(content_height, source_size.height())));

            auto* batch = rhi()->nextResourceUpdateBatch();
            batch->copyTexture(colorTexture(), imported->qrhi_texture, copy_description);
            command_buffer->resourceUpdate(batch);
        }
        m_force_full_repaint = false;
        m_has_pending_frame_damage = false;
        m_pending_frame_damage = {};
        return;
    }

    // CPU-shared backing store (e.g. --force-cpu-painting, or the Compositor could not share GPU
    // textures): upload the visible part of the bitmap into the render target.
    auto bitmap = paintable->shared_image_buffer->bitmap_if_present();
    if (!bitmap)
        return;

    auto upload_source_width = should_scale_to_fit ? min(paintable->bitmap_size.width(), bitmap->width()) : min(content_width, bitmap->width());
    auto upload_source_height = should_scale_to_fit ? min(paintable->bitmap_size.height(), bitmap->height()) : min(content_height, bitmap->height());
    if (upload_source_width <= 0 || upload_source_height <= 0)
        return;

    auto image = QImage(bitmap->scanline_u8(0), upload_source_width, upload_source_height, bitmap->pitch(), QImage::Format_RGB32)
                     .convertToFormat(QImage::Format_RGBA8888);
    if (image.isNull())
        return;

    QPoint destination_top_left { 0, 0 };
    if (should_scale_to_fit && !fitted_rect.is_empty()) {
        if (fitted_rect.width() != image.width() || fitted_rect.height() != image.height())
            image = image.scaled(fitted_rect.width(), fitted_rect.height(), Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
        destination_top_left = QPoint(fitted_rect.x(), fitted_rect.y());
    }

    QRhiTextureSubresourceUploadDescription subresource_description(image);
    subresource_description.setSourceSize(image.size());
    subresource_description.setDestinationTopLeft(destination_top_left);

    auto* batch = rhi()->nextResourceUpdateBatch();
    batch->uploadTexture(colorTexture(), QRhiTextureUploadDescription({ 0, 0, subresource_description }));
    command_buffer->resourceUpdate(batch);
    m_force_full_repaint = false;
    m_has_pending_frame_damage = false;
    m_pending_frame_damage = {};
}

}
