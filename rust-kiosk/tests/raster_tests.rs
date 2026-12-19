//! In-RAM JPEG/PNG -> PWG Raster rendering (src/raster.rs). Fixtures are tiny synthetic images.

use zerotrace_core::raster::{
    render_image_to_pwg, PageSize, RasterColor, RasterError, RasterTarget, PWG_HEADER_LEN,
};

const LANDSCAPE_RED_BLUE_JPG: &[u8] = include_bytes!("fixtures/landscape_red_blue.jpg");
const EXIF_ROT6_GREEN_YELLOW_JPG: &[u8] = include_bytes!("fixtures/exif_rot6_green_yellow.jpg");
const TRANSPARENT_BLACK_SQUARE_PNG: &[u8] = include_bytes!("fixtures/transparent_black_square.png");

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn c_str(b: &[u8], off: usize) -> String {
    let field = &b[off..off + 64];
    let end = field.iter().position(|&c| c == 0).unwrap_or(64);
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Minimal PWG Raster decoder for tests: returns (width, height, bytes_per_pixel, pixels).
fn decode_pwg(doc: &[u8]) -> (usize, usize, usize, Vec<u8>) {
    assert_eq!(&doc[0..4], b"RaS2", "sync word");
    let h = &doc[4..4 + PWG_HEADER_LEN];
    let width = be32(h, 372) as usize;
    let height = be32(h, 376) as usize;
    let bpp = (be32(h, 388) / 8) as usize;
    assert_eq!(be32(h, 392) as usize, width * bpp, "BytesPerLine");

    let mut pos = 4 + PWG_HEADER_LEN;
    let mut out = Vec::with_capacity(width * height * bpp);
    let mut rows = 0;
    while rows < height {
        let repeat = doc[pos] as usize + 1;
        pos += 1;
        let mut line = Vec::with_capacity(width * bpp);
        while line.len() < width * bpp {
            let c = doc[pos];
            pos += 1;
            if c <= 127 {
                let px = &doc[pos..pos + bpp];
                pos += bpp;
                for _ in 0..=c {
                    line.extend_from_slice(px);
                }
            } else {
                assert_ne!(c, 128, "control byte 128 is never emitted");
                let n = 257 - c as usize;
                line.extend_from_slice(&doc[pos..pos + n * bpp]);
                pos += n * bpp;
            }
        }
        assert_eq!(line.len(), width * bpp, "line must not overrun");
        for _ in 0..repeat {
            out.extend_from_slice(&line);
        }
        rows += repeat;
    }
    assert_eq!(
        rows, height,
        "line repeats must end exactly at the page height"
    );
    assert_eq!(pos, doc.len(), "no trailing bytes after the page");
    (width, height, bpp, out)
}

fn pixel(pixels: &[u8], width: usize, bpp: usize, x: usize, y: usize) -> Vec<u8> {
    let i = (y * width + x) * bpp;
    pixels[i..i + bpp].to_vec()
}

fn close(actual: &[u8], expected: &[u8], tolerance: i32) -> bool {
    actual
        .iter()
        .zip(expected)
        .all(|(a, e)| (*a as i32 - *e as i32).abs() <= tolerance)
}

const A4_72: RasterTarget = RasterTarget {
    dpi: 72,
    color: RasterColor::Srgb8,
    page: PageSize::A4,
};

#[test]
fn header_fields_match_pwg_5102_4() {
    let r = render_image_to_pwg(TRANSPARENT_BLACK_SQUARE_PNG, &A4_72).expect("render");
    let doc = r.as_slice();
    let h = &doc[4..4 + PWG_HEADER_LEN];
    assert_eq!(c_str(h, 0), "PwgRaster");
    assert_eq!((be32(h, 276), be32(h, 280)), (72, 72), "HWResolution");
    assert_eq!(
        (be32(h, 352), be32(h, 356)),
        (595, 842),
        "PageSize in points"
    );
    assert_eq!(
        (be32(h, 372), be32(h, 376)),
        (595, 842),
        "Width/Height in pixels"
    );
    assert_eq!(
        (be32(h, 384), be32(h, 388)),
        (8, 24),
        "8 bits per colour, 24 per pixel"
    );
    assert_eq!(be32(h, 400), 19, "ColorSpace sRGB");
    assert_eq!(be32(h, 420), 3, "NumColors");
    assert_eq!(be32(h, 452), 1, "TotalPageCount");
    assert_eq!(be32(h, 480), 0x00FF_FFFF, "AlternatePrimary white");
    assert_eq!(c_str(h, 1732), "iso_a4_210x297mm");
    assert_eq!((r.width_px(), r.height_px()), (595, 842));
}

#[test]
fn landscape_jpeg_is_rotated_to_fill_portrait_page() {
    // 40x20 image: left half red, right half blue. Rotated 90° counter-clockwise, the right
    // (blue) half ends up on top and the left (red) half at the bottom.
    let r = render_image_to_pwg(LANDSCAPE_RED_BLUE_JPG, &A4_72).expect("render");
    let (w, h, bpp, px) = decode_pwg(r.as_slice());
    assert!(
        close(&pixel(&px, w, bpp, w / 2, h / 4), &[0, 0, 255], 40),
        "top is blue"
    );
    assert!(
        close(&pixel(&px, w, bpp, w / 2, 3 * h / 4), &[255, 0, 0], 40),
        "bottom is red"
    );
    assert_eq!(
        pixel(&px, w, bpp, 2, 2),
        vec![255, 255, 255],
        "margin stays white"
    );
}

#[test]
fn exif_orientation_6_is_applied() {
    // Stored 40x20 (left yellow, right green) with Orientation=6: shown as 20x40 portrait,
    // yellow on top, green below. Portrait, so no extra layout rotation.
    let r = render_image_to_pwg(EXIF_ROT6_GREEN_YELLOW_JPG, &A4_72).expect("render");
    let (w, h, bpp, px) = decode_pwg(r.as_slice());
    assert!(
        close(&pixel(&px, w, bpp, w / 2, h / 4), &[255, 255, 0], 40),
        "top is yellow"
    );
    assert!(
        close(&pixel(&px, w, bpp, w / 2, 3 * h / 4), &[0, 160, 0], 40),
        "bottom is green"
    );
}

#[test]
fn png_alpha_is_composited_over_white_and_gray_output_works() {
    let target = RasterTarget {
        color: RasterColor::Sgray8,
        ..A4_72
    };
    let r = render_image_to_pwg(TRANSPARENT_BLACK_SQUARE_PNG, &target).expect("render");
    let (w, h, bpp, px) = decode_pwg(r.as_slice());
    assert_eq!(bpp, 1);
    assert!(
        pixel(&px, w, bpp, w / 2, h / 2)[0] < 40,
        "centre square is black"
    );
    // The image is square, fitted to the page width: near the box edges it is transparent.
    let box_left = 18; // 0.25 in margin at 72 dpi
    assert!(
        pixel(&px, w, bpp, box_left + 5, h / 2)[0] > 215,
        "transparent area prints white"
    );
}

#[test]
fn non_image_documents_are_rejected() {
    let err = render_image_to_pwg(b"%PDF-1.7\n...", &A4_72).unwrap_err();
    assert!(matches!(err, RasterError::UnsupportedFormat));
    let err = render_image_to_pwg(&[0xFF, 0xD8, 0xFF, 0x00, 0x01], &A4_72).unwrap_err();
    assert!(
        matches!(err, RasterError::Decode(_)),
        "truncated JPEG fails cleanly"
    );
}

#[test]
fn out_of_range_resolution_is_rejected() {
    let target = RasterTarget { dpi: 4800, ..A4_72 };
    let err = render_image_to_pwg(TRANSPARENT_BLACK_SQUARE_PNG, &target).unwrap_err();
    assert!(matches!(err, RasterError::InvalidTarget(_)));
}

#[test]
fn full_a4_page_at_300_dpi_compresses_white_space() {
    let target = RasterTarget { dpi: 300, ..A4_72 };
    let r = render_image_to_pwg(TRANSPARENT_BLACK_SQUARE_PNG, &target).expect("render");
    assert_eq!((r.width_px(), r.height_px()), (2480, 3508));
    // Uncompressed this page is 2480*3508*3 = 26 MB; mostly white, it must be far smaller.
    assert!(
        r.as_slice().len() < 2_000_000,
        "got {} bytes",
        r.as_slice().len()
    );
    let (w, h, bpp, px) = decode_pwg(r.as_slice());
    assert!(pixel(&px, w, bpp, w / 2, h / 2).iter().all(|&c| c < 40));
}

/// Speed check on a realistic screenshot-sized image (run with `--release -- --ignored`).
#[test]
#[ignore]
fn render_speed_screenshot_1366x724_at_300_dpi() {
    let (w, h) = (1366u32, 724u32);
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            rgb.extend_from_slice(&[(x % 256) as u8, (y % 256) as u8, ((x ^ y) % 256) as u8]);
        }
    }
    let mut png_bytes = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut png_bytes, w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&rgb).unwrap();
    }
    let target = RasterTarget { dpi: 300, ..A4_72 };
    let t = std::time::Instant::now();
    let r = render_image_to_pwg(&png_bytes, &target).expect("render");
    eprintln!(
        "rendered {}x{} page from {}x{} image in {:?}, {} bytes",
        r.width_px(),
        r.height_px(),
        w,
        h,
        t.elapsed(),
        r.as_slice().len()
    );
}
