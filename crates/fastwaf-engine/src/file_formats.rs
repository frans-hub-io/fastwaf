//! Whether a body is one whole file of a common format.
//!
//! The first bytes do not decide: the parts of the file have to fit together up to its end, so
//! that text with a file signature in front is no file.

fn le16(b: &[u8], at: usize) -> Option<usize> {
    let v = b.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes(v.try_into().ok()?)))
}

fn le32(b: &[u8], at: usize) -> Option<usize> {
    let v = b.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(v.try_into().ok()?)).ok()
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    le16(b, at).map(|v| usize::from((v as u16).swap_bytes()))
}

fn be32(b: &[u8], at: usize) -> Option<usize> {
    le32(b, at).map(|v| (v as u32).swap_bytes() as usize)
}

/// Whether `body` is a whole ZIP (also Office and Java archives), PDF, PNG, JPEG, GIF, RIFF
/// (WebP, WAV), ELF, PE, TrueType, OpenType or WebAssembly file.
pub(crate) fn is_file(body: &[u8]) -> bool {
    match body {
        [b'P', b'K', 3, 4, ..] => is_zip(body),
        [b'%', b'P', b'D', b'F', b'-', ..] => {
            let end = body.trim_ascii_end();
            end.ends_with(b"%%EOF")
                && memchr::memmem::rfind(&end[end.len().saturating_sub(64)..], b"startxref")
                    .is_some()
        }
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => is_png(body),
        [0xff, 0xd8, 0xff, ..] => is_jpeg(body),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => is_gif(body).is_some(),
        [b'R', b'I', b'F', b'F', ..] => {
            le32(body, 4).is_some_and(|n| (n + 8..=n + 9).contains(&body.len()))
        }
        [0x7f, b'E', b'L', b'F', 1 | 2, 1, 1, ..] => is_elf(body).is_some(),
        [b'M', b'Z', ..] => is_pe(body).is_some(),
        [0, 1, 0, 0, ..] | [b'O', b'T', b'T', b'O', ..] => is_font(body).is_some(),
        [0, b'a', b's', b'm', 1, 0, 0, 0, ..] => is_wasm(body),
        _ => false,
    }
}

/// The last record of the archive ends with the body and points to its directory.
fn is_zip(body: &[u8]) -> bool {
    let from = body.len().saturating_sub(22 + 0xffff);
    let Some(end) = memchr::memmem::rfind(&body[from..], b"PK\x05\x06").map(|i| i + from) else {
        return false;
    };
    let directory = le32(body, end + 16).unwrap_or(usize::MAX);
    le16(body, end + 20).is_some_and(|comment| end + 22 + comment == body.len())
        && directory < end
        && body[directory..].starts_with(b"PK\x01\x02")
}

fn is_png(body: &[u8]) -> bool {
    let mut at = 8;
    while let (Some(len), Some(kind)) = (be32(body, at), body.get(at + 4..at + 8)) {
        at += 12 + len;
        if kind == b"IEND" {
            return at == body.len();
        }
    }
    false
}

/// Segments with their lengths up to the picture data, and the end marker at the end.
fn is_jpeg(body: &[u8]) -> bool {
    let mut at = 2;
    while let (Some([0xff, kind]), Some(len)) = (body.get(at..at + 2), be16(body, at + 2)) {
        if *kind == 0xda {
            return body.ends_with(&[0xff, 0xd9]);
        }
        at += 2 + len;
    }
    false
}

/// Every block of the picture, up to the end mark that is the last byte.
fn is_gif(body: &[u8]) -> Option<()> {
    let colors = |flags: u8| {
        if flags & 0x80 == 0 {
            0
        } else {
            6 << (flags & 7)
        }
    };
    let mut at = 13 + colors(*body.get(10)?);
    loop {
        at += match body.get(at)? {
            b';' => return (at + 1 == body.len()).then_some(()),
            b'!' => 2,
            b',' => 11 + colors(*body.get(at + 9)?),
            _ => return None,
        };
        loop {
            let len = usize::from(*body.get(at)?);
            at += 1 + len;
            if len == 0 {
                break;
            }
        }
    }
}

/// The tables of segments and sections lie inside the body.
fn is_elf(body: &[u8]) -> Option<()> {
    let wide = body[4] == 2;
    let (header, segments, sections, sizes) = if wide {
        (64, 32, 40, 52)
    } else {
        (52, 28, 32, 40)
    };
    let inside = |table: usize, sizes: usize| {
        if wide && le32(body, table + 4)? != 0 {
            return None;
        }
        let len = le16(body, sizes)? * le16(body, sizes + 2)?;
        (le32(body, table)?.checked_add(len)? <= body.len()).then_some(len)
    };
    let tables = inside(segments, sizes + 2)? + inside(sections, sizes + 6)?;
    (le16(body, sizes)? == header && tables > 0).then_some(())
}

/// The raw data of every section lies inside the body.
fn is_pe(body: &[u8]) -> Option<()> {
    let pe = le32(body, 60)?;
    let (sections, options) = (
        le16(body, pe.checked_add(6)?)?,
        le16(body, pe.checked_add(20)?)?,
    );
    for i in 0..sections {
        let section = pe + 24 + options + 40 * i;
        let end = le32(body, section + 20)?.checked_add(le32(body, section + 16)?)?;
        if end > body.len() {
            return None;
        }
    }
    (sections > 0 && body[pe..].starts_with(b"PE\0\0")).then_some(())
}

/// Every table of the font lies inside the body, and the last one ends with it.
fn is_font(body: &[u8]) -> Option<()> {
    let mut end = 0;
    for i in 0..be16(body, 4)? {
        let table = 12 + 16 * i;
        end = end.max(be32(body, table + 8)?.checked_add(be32(body, table + 12)?)?);
    }
    (end > 12 && (end..end + 4).contains(&body.len())).then_some(())
}

fn is_wasm(body: &[u8]) -> bool {
    let mut at = 8;
    while at < body.len() {
        let mut len = 0usize;
        let mut read = 1;
        loop {
            let Some(b) = body.get(at + read).filter(|_| read <= 5) else {
                return false;
            };
            len |= usize::from(b & 0x7f) << (7 * (read - 1));
            read += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        if body[at] > 13 {
            return false;
        }
        at += read + len;
    }
    at == body.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_alone_is_no_file() {
        for start in [
            &b"PK\x03\x04"[..],
            b"%PDF-1.7\n",
            b"\x89PNG\r\n\x1a\n",
            b"\xff\xd8\xff\xe0",
            b"GIF89a",
            b"RIFF\x20\0\0\0WEBP",
            b"\x7fELF\x02\x01\x01",
            b"MZ",
            b"\0\x01\0\0\0\x01",
            b"OTTO",
            b"\0asm\x01\0\0\0",
        ] {
            for text in [
                "",
                "=1&q=some text",
                &"text ".repeat(40),
                "text\0;",
                "text\0\u{7f}",
            ] {
                let body = [start, text.as_bytes()].concat();
                let empty_module = body == b"\0asm\x01\0\0\0";
                assert_eq!(is_file(&body), empty_module, "{body:?}");
                for cut in 0..body.len() {
                    is_file(&body[..cut]);
                }
            }
        }
    }

    #[test]
    fn whole_files() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(b"\0\0\0\x04tEXtabcd\0\0\0\0\0\0\0\0IEND\xae\x42\x60\x82");
        let mut zip = b"PK\x03\x04data".to_vec();
        let directory = zip.len() as u8;
        zip.extend(b"PK\x01\x02PK\x05\x06\0\0\0\0\x01\0\x01\0\x04\0\0\0");
        zip.extend([directory, 0, 0, 0, 2, 0, b'h', b'i']);
        let pdf = b"%PDF-1.7\n1 0 obj\nstartxref\n9\n%%EOF\n".to_vec();
        let wasm = b"\0asm\x01\0\0\0\x00\x81\0x".to_vec();
        let gif = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xfe\x02hi\0\
            ,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;"
            .to_vec();
        let jpeg = b"\xff\xd8\xff\xe0\0\x04hi\xff\xda\0\x02data\xff\xd9".to_vec();
        for file in [png, zip, pdf, wasm, gif, jpeg] {
            assert!(is_file(&file), "{file:?}");
            assert!(!is_file(&[&file[..], b"more text"].concat()), "{file:?}");
            assert!(!is_file(&file[..file.len() - 1]) || file.ends_with(b"\n"));
        }
    }
}
