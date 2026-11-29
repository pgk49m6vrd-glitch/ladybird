/*
 * Copyright (c) 2024, Andreas Kling <andreas@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/Forward.h>
#include <AK/Optional.h>
#include <AK/Span.h>
#include <LibGfx/Forward.h>
#include <LibMediaCodecs/Color/CodingIndependentCodePoints.h>

namespace Gfx {

enum class PNGCompression : u8 {
    Default,
    // Encodes much faster, at the cost of a larger file.
    Fast,
};

enum class PNGSRGBRenderingIntent : u8 {
    Perceptual = 0,
    RelativeColorimetric = 1,
    Saturation = 2,
    AbsoluteColorimetric = 3,
};

// This is not a nested struct to work around https://llvm.org/PR36684
struct PNGWriterOptions {
    // Data for the iCCP chunk. Mutually exclusive with srgb_rendering_intent per the PNG specification.
    Optional<ReadonlyBytes> icc_data;
    // Data for the sRGB chunk.
    Optional<PNGSRGBRenderingIntent> srgb_rendering_intent {};
    // Data for the gAMA chunk, scaled by 100,000 (e.g. 45455 for gamma 1/2.2).
    Optional<u32> gamma {};
    // Data for the cICP chunk, which describes the color space in place of an ICC profile.
    Optional<Media::CodingIndependentCodePoints> cicp {};
    PNGCompression compression { PNGCompression::Default };
};

class PNGWriter {
public:
    using Options = PNGWriterOptions;

    static ErrorOr<ByteBuffer> encode(Gfx::Bitmap const&, Options options = Options {});

private:
    PNGWriter() = default;
};

}
