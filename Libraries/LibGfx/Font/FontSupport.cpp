/*
 * Copyright (c) 2025, Sam Atkins <sam@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibGfx/Font/FontSupport.h>

namespace Gfx {

bool font_format_is_supported(FontFormat const format)
{
    // Reflects the font format decoders compiled into LibGfx (HarfBuzz OpenType/TrueType/TTC plus
    // LibGfx/Font/WOFF and LibGfx/Font/WOFF2). Keep in sync with FONT_FORMAT_SUPPORT in fonts_parser.rs.
    switch (format) {
    case FontFormat::EmbeddedOpenType:
        return false;
    case FontFormat::OpenType:
        return true;
    case FontFormat::SVG:
        return false;
    case FontFormat::TrueType:
        return true;
    case FontFormat::TrueTypeCollection:
        return true;
    case FontFormat::WOFF:
        return true;
    case FontFormat::WOFF2:
        return true;
    }

    return false;
}

}
