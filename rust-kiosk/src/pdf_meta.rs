//! Pure in-RAM PDF metadata helpers (no disk writes, no logging, no panics).

/// Returns true for ISO 32000-1 PDF whitespace bytes (NUL, HT, LF, FF, CR, SP).
fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

/// Returns true for ISO 32000-1 PDF delimiter bytes.
fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

/// Estimates the page count of a PDF directly from an in-RAM byte slice.
///
/// Counts `/Type /Page` dictionary entries (allowing optional PDF whitespace
/// between `/Type` and `/Page`) while strictly excluding `/Type /Pages`,
/// `/Type /PageLabel`, `/Type /PageMode`, and other longer names.
///
/// Returns `None` if `bytes` does not start with `%PDF-` or if zero page
/// dictionaries are found. Does not allocate or log any document bytes.
pub fn estimate_pdf_pages(bytes: &[u8]) -> Option<usize> {
    const PDF_MAGIC: &[u8] = b"%PDF-";
    const TYPE_KEY: &[u8] = b"/Type";
    const PAGE_NAME: &[u8] = b"/Page";

    if !bytes.starts_with(PDF_MAGIC) {
        return None;
    }

    let mut count: usize = 0;
    let mut i = PDF_MAGIC.len();

    while let Some(rel) = bytes
        .get(i..)
        .and_then(|s| s.iter().position(|&b| b == b'/'))
    {
        i += rel;
        let Some(slice) = bytes.get(i..) else {
            break;
        };
        if !slice.starts_with(TYPE_KEY) {
            i += 1;
            continue;
        }

        let mut j = i + TYPE_KEY.len();
        while let Some(&b) = bytes.get(j) {
            if is_pdf_whitespace(b) {
                j += 1;
            } else {
                break;
            }
        }

        let Some(after_ws) = bytes.get(j..) else {
            break;
        };
        if after_ws.starts_with(PAGE_NAME) {
            let end = j + PAGE_NAME.len();
            let is_exact_page_token = match bytes.get(end) {
                None => true,
                Some(&b) => is_pdf_whitespace(b) || is_pdf_delimiter(b),
            };
            if is_exact_page_token {
                count = count.saturating_add(1);
                i = end;
                continue;
            }
        }

        // Advance to j (always >= i + TYPE_KEY.len()) so adjacent `/Type` tokens are still seen.
        i = j;
    }

    if count == 0 {
        None
    } else {
        Some(count)
    }
}

/// Formats an estimated page count for display in the kiosk UI.
pub fn format_page_estimate(estimate: Option<usize>) -> String {
    match estimate {
        Some(n) => format!("about {n}"),
        None => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{estimate_pdf_pages, format_page_estimate};

    #[test]
    fn minimal_one_page_pdf_excludes_pages_parent() {
        let pdf = b"%PDF-1.4\n\
            1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
            2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
            3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n\
            %%EOF\n";
        assert_eq!(estimate_pdf_pages(pdf), Some(1));
    }

    #[test]
    fn three_page_pdf_handles_varying_whitespace_and_delimiters() {
        let pdf = b"%PDF-1.7\n\
            1 0 obj << /Type /Pages /Count 3 >> endobj\n\
            2 0 obj <</Type/Page/Parent 1 0 R>> endobj\n\
            3 0 obj << /Type /Page\n /Parent 1 0 R >> endobj\n\
            4 0 obj << /Type  \t\r\n /Page>> endobj\n\
            %%EOF\n";
        assert_eq!(estimate_pdf_pages(pdf), Some(3));
    }

    #[test]
    fn excludes_pages_pagelabel_and_pagemode() {
        let pdf = b"%PDF-1.5\n\
            << /Type /Pages /Count 2 >>\n\
            << /Type /PageLabel >>\n\
            << /Type /PageMode /UseNone >>\n\
            << /Type /Page2 >>\n\
            << /Type /Page_Extra >>\n\
            << /Type /Page >>\n\
            << /Type /Type /Page>>\n";
        assert_eq!(estimate_pdf_pages(pdf), Some(2));
    }

    #[test]
    fn page_token_at_eof_is_counted() {
        let pdf = b"%PDF-1.4\n<< /Type /Page";
        assert_eq!(estimate_pdf_pages(pdf), Some(1));
    }

    #[test]
    fn non_pdf_inputs_return_none() {
        assert_eq!(estimate_pdf_pages(b""), None);
        assert_eq!(estimate_pdf_pages(b"plain text with /Type /Page"), None);
        assert_eq!(
            estimate_pdf_pages(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
            None
        );
        // Strict: leading whitespace before %PDF- is rejected.
        assert_eq!(estimate_pdf_pages(b" %PDF-1.4\n<< /Type /Page >>"), None);
    }

    #[test]
    fn pdf_with_only_pages_parent_returns_none() {
        let pdf = b"%PDF-1.4\n\
            1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
            2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n\
            %%EOF\n";
        assert_eq!(estimate_pdf_pages(pdf), None);
    }

    #[test]
    fn formats_page_estimate() {
        assert_eq!(format_page_estimate(Some(1)), "about 1");
        assert_eq!(format_page_estimate(Some(12)), "about 12");
        assert_eq!(format_page_estimate(None), "unknown");
    }
}
