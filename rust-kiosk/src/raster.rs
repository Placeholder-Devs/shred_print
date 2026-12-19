//! In-RAM conversion of a JPEG/PNG image into a one-page PWG Raster document (PWG 5102.4).
//!
//! Why: low-cost printers decode and scale JPEGs on a tiny embedded CPU, which can take
//! minutes per page. A desktop driver instead renders a ready-to-print raster on the PC.
//! The kiosk cannot use the OS driver (the Windows spooler writes spool files to disk), so
//! it renders the raster itself, entirely in memory.
//!
//! SECURITY:
//! - Every buffer that holds image pixels (decoded image, scanlines, the encoded raster) is
//!   a [`LockedBuffer`]: page-locked where the OS allows it and zeroized on drop.
//! - The JPEG/PNG decoders keep small internal working buffers on the ordinary heap that this
//!   module cannot lock or wipe. That residue is never written to disk, but it is not wiped
//!   either; [`RenderedRaster::pinned`] only reports the buffers this module owns.
//! - Nothing here logs, prints or stores pixel data.

use std::io::Cursor;

use thiserror::Error;

use crate::locked_mem::LockedBuffer;

/// PWG Raster file synchronization word.
const PWG_SYNC: &[u8; 4] = b"RaS2";
/// Size of one PWG Raster page header.
pub const PWG_HEADER_LEN: usize = 1796;

/// Largest source image accepted (pixels), to bound memory use (about 150 MB at RGB).
pub const MAX_SOURCE_PIXELS: usize = 50_000_000;
/// Largest source width or height accepted.
const MAX_SOURCE_DIM: usize = 20_000;
/// Lowest and highest raster resolution the kiosk will render at.
const MIN_DPI: u32 = 72;
const MAX_DPI: u32 = 600;
/// White margin on every side, in 1/100 inch (0.25 in), so nothing lands in the
/// printer's unprintable border.
const MARGIN_HUNDREDTHS_IN: u32 = 25;

/// Errors from decoding or rendering an image.
#[derive(Debug, Error)]
pub enum RasterError {
    #[error("document is not a JPEG or PNG image")]
    UnsupportedFormat,

    #[error("image could not be decoded: {0}")]
    Decode(String),

    #[error("image is too large to print ({width}x{height} pixels)")]
    TooLarge { width: usize, height: usize },

    #[error("printer raster settings are invalid: {0}")]
    InvalidTarget(String),
}

/// Paper size for the rendered page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageSize {
    A4,
    Letter,
}

impl PageSize {
    /// Maps an IPP `media` keyword (e.g. `iso_a4_210x297mm`, `na_letter_8.5x11in`).
    /// Anything that is not clearly US Letter falls back to A4.
    pub fn from_media_keyword(keyword: &str) -> Self {
        let lower = keyword.to_ascii_lowercase();
        if lower.starts_with("na_letter") || lower.contains("letter_8.5x11") {
            PageSize::Letter
        } else {
            PageSize::A4
        }
    }

    /// Page size in PostScript points (1/72 inch), width x height, portrait.
    fn points(self) -> (u32, u32) {
        match self {
            PageSize::A4 => (595, 842),
            PageSize::Letter => (612, 792),
        }
    }

    /// Page size in 1/100 mm, width x height, portrait (exact, for pixel maths).
    fn hundredths_mm(self) -> (u32, u32) {
        match self {
            PageSize::A4 => (21_000, 29_700),
            PageSize::Letter => (21_590, 27_940),
        }
    }

    /// PWG self-describing media name.
    fn pwg_name(self) -> &'static str {
        match self {
            PageSize::A4 => "iso_a4_210x297mm",
            PageSize::Letter => "na_letter_8.5x11in",
        }
    }
}

/// Pixel format of the rendered raster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RasterColor {
    /// `srgb_8`: 3 bytes per pixel.
    Srgb8,
    /// `sgray_8`: 1 byte per pixel.
    Sgray8,
}

impl RasterColor {
    fn bytes_per_pixel(self) -> usize {
        match self {
            RasterColor::Srgb8 => 3,
            RasterColor::Sgray8 => 1,
        }
    }

    /// PWG 5102.4 ColorSpace enum value.
    fn color_space(self) -> u32 {
        match self {
            RasterColor::Srgb8 => 19,
            RasterColor::Sgray8 => 18,
        }
    }
}

/// What to render for: resolution, colour and paper, taken from the printer's attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasterTarget {
    pub dpi: u32,
    pub color: RasterColor,
    pub page: PageSize,
}

/// A rendered one-page PWG Raster document held in locked RAM.
pub struct RenderedRaster {
    buf: LockedBuffer,
    len: usize,
    width_px: u32,
    height_px: u32,
    /// Every buffer this module filled with pixels (decoded image, scanlines, output) was
    /// OS page-locked.
    all_pinned: bool,
}

impl RenderedRaster {
    /// The encoded document bytes (sync word, header, compressed page).
    pub fn as_slice(&self) -> &[u8] {
        &self.buf.as_slice()[..self.len]
    }

    /// Page width in pixels.
    pub fn width_px(&self) -> u32 {
        self.width_px
    }

    /// Page height in pixels.
    pub fn height_px(&self) -> u32 {
        self.height_px
    }

    /// True only if the OS page-locked *every* buffer this module filled with pixels: the
    /// decoded image, the scanlines and the encoded raster (honest telemetry). The decoders'
    /// own internal buffers are never locked and are not counted.
    pub fn pinned(&self) -> bool {
        self.all_pinned
    }
}

impl std::fmt::Debug for RenderedRaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedRaster")
            .field("len", &self.len)
            .field("width_px", &self.width_px)
            .field("height_px", &self.height_px)
            .finish_non_exhaustive()
    }
}

/// Returns true if `data` starts with a JPEG or PNG signature.
pub fn is_convertible_image(data: &[u8]) -> bool {
    is_jpeg(data) || is_png(data)
}

fn is_jpeg(data: &[u8]) -> bool {
    data.starts_with(&[0xFF, 0xD8, 0xFF])
}

fn is_png(data: &[u8]) -> bool {
    data.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
}

/// A decoded image in locked RAM. `channels` is 1 (gray), 2 (gray+alpha), 3 (RGB) or 4 (RGBA).
struct DecodedImage {
    pixels: LockedBuffer,
    width: usize,
    height: usize,
    channels: usize,
    /// EXIF orientation 1..=8 (1 = upright).
    orientation: u8,
}

fn check_dimensions(width: usize, height: usize) -> Result<(), RasterError> {
    if width == 0 || height == 0 {
        return Err(RasterError::Decode("image has no pixels".to_string()));
    }
    if width > MAX_SOURCE_DIM
        || height > MAX_SOURCE_DIM
        || width.saturating_mul(height) > MAX_SOURCE_PIXELS
    {
        return Err(RasterError::TooLarge { width, height });
    }
    Ok(())
}

fn decode_jpeg(data: &[u8]) -> Result<DecodedImage, RasterError> {
    use zune_core::bytestream::ZCursor;
    use zune_core::colorspace::ColorSpace;
    use zune_core::options::DecoderOptions;
    use zune_jpeg::JpegDecoder;

    let options = DecoderOptions::default()
        .jpeg_set_out_colorspace(ColorSpace::RGB)
        .set_max_width(MAX_SOURCE_DIM)
        .set_max_height(MAX_SOURCE_DIM);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(data), options);
    decoder
        .decode_headers()
        .map_err(|e| RasterError::Decode(format!("JPEG header: {e}")))?;
    let (width, height) = decoder
        .dimensions()
        .ok_or_else(|| RasterError::Decode("JPEG has no dimensions".to_string()))?;
    check_dimensions(width, height)?;
    let orientation = decoder
        .exif()
        .map(|exif| exif_orientation(exif))
        .unwrap_or(1);
    let size = decoder
        .output_buffer_size()
        .ok_or_else(|| RasterError::Decode("JPEG output size unknown".to_string()))?;
    if size != width * height * 3 {
        return Err(RasterError::Decode(
            "JPEG did not decode to 8-bit RGB".to_string(),
        ));
    }
    let mut pixels = LockedBuffer::new_zeroed_best_effort(size);
    decoder
        .decode_into(pixels.as_mut_slice())
        .map_err(|e| RasterError::Decode(format!("JPEG data: {e}")))?;
    Ok(DecodedImage {
        pixels,
        width,
        height,
        channels: 3,
        orientation,
    })
}

fn decode_png(data: &[u8]) -> Result<DecodedImage, RasterError> {
    let limits = png::Limits {
        bytes: MAX_SOURCE_PIXELS * 4,
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(data), limits);
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder
        .read_info()
        .map_err(|e| RasterError::Decode(format!("PNG header: {e}")))?;
    let (width, height) = {
        let info = reader.info();
        (info.width as usize, info.height as usize)
    };
    check_dimensions(width, height)?;
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| RasterError::Decode("PNG output size unknown".to_string()))?;
    let mut pixels = LockedBuffer::new_zeroed_best_effort(size);
    let out = reader
        .next_frame(pixels.as_mut_slice())
        .map_err(|e| RasterError::Decode(format!("PNG data: {e}")))?;
    if out.bit_depth != png::BitDepth::Eight {
        return Err(RasterError::Decode(
            "PNG did not decode to 8 bits".to_string(),
        ));
    }
    let channels = match out.color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => {
            return Err(RasterError::Decode(
                "PNG palette was not expanded".to_string(),
            ))
        }
    };
    if out.line_size != width * channels {
        return Err(RasterError::Decode(
            "PNG rows have unexpected padding".to_string(),
        ));
    }
    Ok(DecodedImage {
        pixels,
        width,
        height,
        channels,
        orientation: 1,
    })
}

/// Reads the EXIF Orientation tag (0x0112) from a JPEG APP1 payload. Returns 1 if absent or
/// malformed. Accepts the payload with or without the leading `Exif\0\0`.
pub fn exif_orientation(exif: &[u8]) -> u8 {
    let tiff = exif.strip_prefix(b"Exif\0\0").unwrap_or(exif);
    if tiff.len() < 8 {
        return 1;
    }
    let little = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return 1,
    };
    let rd16 = |off: usize| -> Option<u16> {
        let b = tiff.get(off..off + 2)?;
        Some(if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let rd32 = |off: usize| -> Option<u32> {
        let b = tiff.get(off..off + 4)?;
        Some(if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    let Some(ifd0) = rd32(4) else { return 1 };
    let ifd0 = ifd0 as usize;
    let Some(count) = rd16(ifd0) else { return 1 };
    for i in 0..count as usize {
        let entry = ifd0 + 2 + i * 12;
        let (Some(tag), Some(kind)) = (rd16(entry), rd16(entry + 2)) else {
            return 1;
        };
        if tag == 0x0112 && kind == 3 {
            return match rd16(entry + 8) {
                Some(v @ 1..=8) => v as u8,
                _ => 1,
            };
        }
    }
    1
}

impl DecodedImage {
    /// Width and height after applying the EXIF orientation.
    fn oriented_dims(&self) -> (usize, usize) {
        if self.orientation >= 5 {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        }
    }

    /// Maps an upright (oriented) coordinate to the stored pixel coordinate.
    fn source_coord(&self, x: usize, y: usize) -> (usize, usize) {
        let (w, h) = (self.width, self.height);
        match self.orientation {
            2 => (w - 1 - x, y),
            3 => (w - 1 - x, h - 1 - y),
            4 => (x, h - 1 - y),
            5 => (y, x),
            6 => (y, h - 1 - x),
            7 => (w - 1 - y, h - 1 - x),
            8 => (w - 1 - y, x),
            _ => (x, y),
        }
    }

    /// RGB value of an upright coordinate, with any alpha composited over white.
    fn rgb(&self, x: usize, y: usize) -> [f32; 3] {
        let (sx, sy) = self.source_coord(x, y);
        let px = self.pixels.as_slice();
        let i = (sy * self.width + sx) * self.channels;
        let over_white = |v: u8, a: u8| -> f32 {
            let a = f32::from(a) / 255.0;
            f32::from(v) * a + 255.0 * (1.0 - a)
        };
        match self.channels {
            1 => {
                let g = f32::from(px[i]);
                [g, g, g]
            }
            2 => {
                let g = over_white(px[i], px[i + 1]);
                [g, g, g]
            }
            4 => [
                over_white(px[i], px[i + 3]),
                over_white(px[i + 1], px[i + 3]),
                over_white(px[i + 2], px[i + 3]),
            ],
            _ => [f32::from(px[i]), f32::from(px[i + 1]), f32::from(px[i + 2])],
        }
    }
}

/// Where the image goes on the page and how layout coordinates map back to the image.
struct Layout {
    /// Rotate the upright image 90° counter-clockwise so a landscape image fills a
    /// portrait page.
    rotate: bool,
    /// Size of the image after optional rotation.
    lw: usize,
    lh: usize,
    /// Placement box on the page, in page pixels.
    x0: usize,
    y0: usize,
    box_w: usize,
    box_h: usize,
}

impl Layout {
    fn new(img: &DecodedImage, page_w: usize, page_h: usize, margin: usize) -> Self {
        let (ow, oh) = img.oriented_dims();
        let rotate = ow > oh;
        let (lw, lh) = if rotate { (oh, ow) } else { (ow, oh) };
        let avail_w = page_w.saturating_sub(2 * margin).max(1);
        let avail_h = page_h.saturating_sub(2 * margin).max(1);
        let scale = (avail_w as f64 / lw as f64).min(avail_h as f64 / lh as f64);
        let box_w = ((lw as f64 * scale).round() as usize).clamp(1, avail_w);
        let box_h = ((lh as f64 * scale).round() as usize).clamp(1, avail_h);
        Layout {
            rotate,
            lw,
            lh,
            x0: (page_w - box_w) / 2,
            y0: (page_h - box_h) / 2,
            box_w,
            box_h,
        }
    }

    /// Maps a layout coordinate to an upright image coordinate.
    fn upright(&self, img: &DecodedImage, lx: usize, ly: usize) -> (usize, usize) {
        if self.rotate {
            let (ow, _) = img.oriented_dims();
            (ow - 1 - ly, lx)
        } else {
            (lx, ly)
        }
    }

    /// Bilinear sample at a fractional layout coordinate.
    fn sample(&self, img: &DecodedImage, fx: f32, fy: f32) -> [f32; 3] {
        let fx = fx.clamp(0.0, (self.lw - 1) as f32);
        let fy = fy.clamp(0.0, (self.lh - 1) as f32);
        let x0 = fx.floor() as usize;
        let y0 = fy.floor() as usize;
        let x1 = (x0 + 1).min(self.lw - 1);
        let y1 = (y0 + 1).min(self.lh - 1);
        let tx = fx - x0 as f32;
        let ty = fy - y0 as f32;
        let p = |lx: usize, ly: usize| {
            let (ux, uy) = self.upright(img, lx, ly);
            img.rgb(ux, uy)
        };
        let (a, b, c, d) = (p(x0, y0), p(x1, y0), p(x0, y1), p(x1, y1));
        let mut out = [0.0f32; 3];
        for k in 0..3 {
            let top = a[k] + (b[k] - a[k]) * tx;
            let bottom = c[k] + (d[k] - c[k]) * tx;
            out[k] = top + (bottom - top) * ty;
        }
        out
    }
}

fn put_u32(header: &mut [u8], offset: usize, value: u32) {
    header[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_str(header: &mut [u8], offset: usize, value: &str) {
    let bytes = value.as_bytes();
    let n = bytes.len().min(63);
    header[offset..offset + n].copy_from_slice(&bytes[..n]);
}

/// Builds the 1796-byte PWG Raster page header (PWG 5102.4 section 4.3).
fn build_header(
    target: &RasterTarget,
    width_px: u32,
    height_px: u32,
    image_box: (u32, u32, u32, u32),
) -> [u8; PWG_HEADER_LEN] {
    let mut h = [0u8; PWG_HEADER_LEN];
    let bpp = target.color.bytes_per_pixel() as u32;
    let (pt_w, pt_h) = target.page.points();
    put_str(&mut h, 0, "PwgRaster"); // MediaClass (required value)
    put_u32(&mut h, 276, target.dpi); // HWResolution x
    put_u32(&mut h, 280, target.dpi); // HWResolution y
    put_u32(&mut h, 340, 1); // NumCopies
    put_u32(&mut h, 352, pt_w); // PageSize width (points)
    put_u32(&mut h, 356, pt_h); // PageSize height (points)
    put_u32(&mut h, 372, width_px); // Width
    put_u32(&mut h, 376, height_px); // Height
    put_u32(&mut h, 384, 8); // BitsPerColor
    put_u32(&mut h, 388, 8 * bpp); // BitsPerPixel
    put_u32(&mut h, 392, width_px * bpp); // BytesPerLine
    put_u32(&mut h, 396, 0); // ColorOrder: chunky
    put_u32(&mut h, 400, target.color.color_space()); // ColorSpace
    put_u32(&mut h, 420, bpp); // NumColors
    put_u32(&mut h, 452, 1); // TotalPageCount
    put_u32(&mut h, 456, 1); // CrossFeedTransform
    put_u32(&mut h, 460, 1); // FeedTransform
    put_u32(&mut h, 464, image_box.0); // ImageBoxLeft
    put_u32(&mut h, 468, image_box.1); // ImageBoxTop
    put_u32(&mut h, 472, image_box.2); // ImageBoxRight
    put_u32(&mut h, 476, image_box.3); // ImageBoxBottom
    put_u32(&mut h, 480, 0x00FF_FFFF); // AlternatePrimary: white
    put_str(&mut h, 1732, target.page.pwg_name()); // PageSizeName
    h
}

/// Appends one PWG-compressed line (runs of repeated pixels / literal pixels) to `out`
/// at `*pos`. `out` must have room for the worst case (see [`worst_case_line_len`]).
fn encode_line(row: &[u8], bpp: usize, out: &mut [u8], pos: &mut usize) {
    let n = row.len() / bpp;
    let px = |i: usize| &row[i * bpp..(i + 1) * bpp];
    let mut push = |bytes: &[u8], pos: &mut usize| {
        out[*pos..*pos + bytes.len()].copy_from_slice(bytes);
        *pos += bytes.len();
    };
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && j - i < 128 && px(j) == px(i) {
            j += 1;
        }
        if j - i >= 2 {
            push(&[(j - i - 1) as u8], pos);
            push(px(i), pos);
            i = j;
            continue;
        }
        let start = i;
        i += 1;
        while i < n && i - start < 128 {
            if i + 1 < n && px(i) == px(i + 1) {
                break;
            }
            i += 1;
        }
        let count = i - start;
        if count == 1 {
            push(&[0], pos);
        } else {
            push(&[(257 - count) as u8], pos);
        }
        push(&row[start * bpp..i * bpp], pos);
    }
}

/// Worst-case encoded size of one line group, including its line-repeat byte.
///
/// Raw pixels, plus one control byte per literal block. A literal block is either 128
/// pixels long, ends the line, or is followed by a run of at least 2 pixels (which never
/// costs more than its raw pixels), so there are at most `w/128 + w/3 + 1` of them. With
/// 1-byte pixels the pattern `A BB C DD ...` really does cost 4 bytes per 3 pixels.
fn worst_case_line_len(width_px: usize, bpp: usize) -> usize {
    2 + width_px.div_ceil(128) + width_px.div_ceil(3) + width_px * bpp
}

/// True if every buffer was page-locked by the OS.
fn all_locked(bufs: &[&LockedBuffer]) -> bool {
    bufs.iter().all(|b| b.has_os_mlock())
}

/// Page size in pixels at `dpi`, portrait.
fn page_pixels(page: PageSize, dpi: u32) -> (usize, usize) {
    let (w, h) = page.hundredths_mm();
    // pixels = mm / 25.4 * dpi = (hundredths_mm * dpi) / 2540
    let px = |v: u32| ((u64::from(v) * u64::from(dpi) + 1270) / 2540) as usize;
    (px(w), px(h))
}

/// Decodes a JPEG/PNG `image` and renders it, fitted and centred on one page, as a PWG
/// Raster document in locked RAM. Landscape images are rotated to fill the portrait page.
pub fn render_image_to_pwg(
    image: &[u8],
    target: &RasterTarget,
) -> Result<RenderedRaster, RasterError> {
    if !(MIN_DPI..=MAX_DPI).contains(&target.dpi) {
        return Err(RasterError::InvalidTarget(format!(
            "resolution {} dpi is outside {MIN_DPI}..={MAX_DPI}",
            target.dpi
        )));
    }
    let img = if is_jpeg(image) {
        decode_jpeg(image)?
    } else if is_png(image) {
        decode_png(image)?
    } else {
        return Err(RasterError::UnsupportedFormat);
    };

    let (page_w, page_h) = page_pixels(target.page, target.dpi);
    let margin = (target.dpi * MARGIN_HUNDREDTHS_IN / 100) as usize;
    let layout = Layout::new(&img, page_w, page_h, margin);
    let bpp = target.color.bytes_per_pixel();

    let image_box = (
        layout.x0 as u32,
        layout.y0 as u32,
        (layout.x0 + layout.box_w) as u32,
        (layout.y0 + layout.box_h) as u32,
    );
    let header = build_header(target, page_w as u32, page_h as u32, image_box);

    let capacity = PWG_SYNC.len() + PWG_HEADER_LEN + page_h * worst_case_line_len(page_w, bpp);
    let mut out = LockedBuffer::new_zeroed_best_effort(capacity);
    {
        let dst = out.as_mut_slice();
        dst[..4].copy_from_slice(PWG_SYNC);
        dst[4..4 + PWG_HEADER_LEN].copy_from_slice(&header);
    }
    let mut pos = 4 + PWG_HEADER_LEN;

    // Per-column source x positions inside the placement box (layout coordinates).
    let sx_scale = layout.lw as f32 / layout.box_w as f32;
    let sy_scale = layout.lh as f32 / layout.box_h as f32;

    let mut row = LockedBuffer::new_zeroed_best_effort(page_w * bpp);
    let mut prev = LockedBuffer::new_zeroed_best_effort(page_w * bpp);
    let mut repeat: usize = 0; // lines buffered in `prev` beyond the first
    let mut have_prev = false;

    for y in 0..page_h {
        {
            let r = row.as_mut_slice();
            r.fill(0xFF);
            if y >= layout.y0 && y < layout.y0 + layout.box_h {
                let fy = (y - layout.y0) as f32 * sy_scale + (sy_scale - 1.0) / 2.0;
                for bx in 0..layout.box_w {
                    let fx = bx as f32 * sx_scale + (sx_scale - 1.0) / 2.0;
                    let [cr, cg, cb] = layout.sample(&img, fx, fy);
                    let idx = (layout.x0 + bx) * bpp;
                    match target.color {
                        RasterColor::Srgb8 => {
                            r[idx] = cr.round().clamp(0.0, 255.0) as u8;
                            r[idx + 1] = cg.round().clamp(0.0, 255.0) as u8;
                            r[idx + 2] = cb.round().clamp(0.0, 255.0) as u8;
                        }
                        RasterColor::Sgray8 => {
                            let lum = 0.2126 * cr + 0.7152 * cg + 0.0722 * cb;
                            r[idx] = lum.round().clamp(0.0, 255.0) as u8;
                        }
                    }
                }
            }
        }

        if have_prev && repeat < 255 && row.as_slice() == prev.as_slice() {
            repeat += 1;
            continue;
        }
        if have_prev {
            let dst = out.as_mut_slice();
            dst[pos] = repeat as u8;
            pos += 1;
            encode_line(prev.as_slice(), bpp, dst, &mut pos);
        }
        std::mem::swap(&mut row, &mut prev);
        have_prev = true;
        repeat = 0;
    }
    if have_prev {
        let dst = out.as_mut_slice();
        dst[pos] = repeat as u8;
        pos += 1;
        encode_line(prev.as_slice(), bpp, dst, &mut pos);
    }

    let all_pinned = all_locked(&[&img.pixels, &row, &prev, &out]);
    // `img`, `row` and `prev` are LockedBuffers: zeroized and unlocked when dropped here.
    drop(img);
    Ok(RenderedRaster {
        buf: out,
        len: pos,
        width_px: page_w as u32,
        height_px: page_h as u32,
        all_pinned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_line_runs_and_literals_round_trip() {
        // 3 identical pixels, then 2 distinct, then 1 more.
        let row = [1u8, 1, 1, 2, 3, 3];
        let mut out = vec![0u8; worst_case_line_len(6, 1)];
        let mut pos = 0;
        encode_line(&row, 1, &mut out, &mut pos);
        // run of 3 "1" -> [2,1]; literal "2" -> [0,2]; run of 2 "3" -> [1,3]
        assert_eq!(&out[..pos], &[2, 1, 0, 2, 1, 3]);
    }

    #[test]
    fn encode_line_literal_block_uses_257_minus_count() {
        let row = [1u8, 2, 3, 4];
        let mut out = vec![0u8; worst_case_line_len(4, 1)];
        let mut pos = 0;
        encode_line(&row, 1, &mut out, &mut pos);
        assert_eq!(&out[..pos], &[253, 1, 2, 3, 4]);
    }

    /// Pixel `k` of the worst-case pattern `A BB C DD ...` (single literal, then a 2-run).
    fn worst_case_pixel(k: usize) -> u8 {
        let g = k / 3;
        if k.is_multiple_of(3) {
            ((2 * g) % 200) as u8
        } else {
            ((2 * g + 1) % 200) as u8
        }
    }

    #[test]
    fn encode_line_never_exceeds_worst_case_bound() {
        // Regression: the old bound (raw pixels + 1 byte per 128 pixels) was too small for
        // 1-byte (sgray_8) pixels, so a crafted image could panic the renderer.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for bpp in [1usize, 3] {
            for width in [1usize, 2, 3, 4, 5, 127, 128, 129, 300, 2480] {
                let mut rows: Vec<Vec<u8>> = Vec::new();
                rows.push(
                    (0..width)
                        .flat_map(|k| std::iter::repeat_n(worst_case_pixel(k), bpp))
                        .collect(),
                );
                // Random rows with few distinct values (many short runs and literals).
                for _ in 0..20 {
                    let row = (0..width * bpp)
                        .map(|_| {
                            seed ^= seed << 13;
                            seed ^= seed >> 7;
                            seed ^= seed << 17;
                            (seed % 3) as u8
                        })
                        .collect();
                    rows.push(row);
                }
                for row in rows {
                    let bound = worst_case_line_len(width, bpp);
                    let mut out = vec![0u8; bound];
                    let mut pos = 1; // the line-repeat byte comes first
                    encode_line(&row, bpp, &mut out, &mut pos);
                    assert!(pos <= bound, "width {width} bpp {bpp}: {pos} > {bound}");
                }
            }
        }
        // The pattern really needs more than the old bound.
        let row: Vec<u8> = (0..300).map(worst_case_pixel).collect();
        let mut out = vec![0u8; worst_case_line_len(300, 1)];
        let mut pos = 0;
        encode_line(&row, 1, &mut out, &mut pos);
        assert!(pos > 300 + 300usize.div_ceil(128) + 1);
    }

    #[test]
    fn pinned_requires_every_buffer_locked() {
        let unlocked = LockedBuffer::new_zeroed_best_effort(0);
        assert!(!unlocked.has_os_mlock());
        assert!(!all_locked(&[&unlocked]));
        let small = LockedBuffer::new_zeroed_best_effort(16);
        assert_eq!(all_locked(&[&small]), small.has_os_mlock());
        assert!(
            !all_locked(&[&small, &unlocked]),
            "one unlocked buffer makes it false"
        );
    }

    #[test]
    fn page_pixels_a4_and_letter_at_300_dpi() {
        assert_eq!(page_pixels(PageSize::A4, 300), (2480, 3508));
        assert_eq!(page_pixels(PageSize::Letter, 300), (2550, 3300));
    }

    #[test]
    fn media_keyword_mapping() {
        assert_eq!(
            PageSize::from_media_keyword("iso_a4_210x297mm"),
            PageSize::A4
        );
        assert_eq!(
            PageSize::from_media_keyword("na_letter_8.5x11in"),
            PageSize::Letter
        );
        assert_eq!(PageSize::from_media_keyword("something_else"), PageSize::A4);
    }

    #[test]
    fn exif_orientation_reads_little_and_big_endian() {
        // Minimal TIFF: header + IFD0 with one Orientation entry = 6.
        let mut le = b"Exif\0\0II*\0\x08\0\0\0".to_vec();
        le.extend_from_slice(&[1, 0, 0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(exif_orientation(&le), 6);
        let mut be = b"MM\0*\0\0\0\x08".to_vec();
        be.extend_from_slice(&[0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0]);
        assert_eq!(exif_orientation(&be), 8);
        assert_eq!(exif_orientation(b"garbage"), 1);
    }
}
