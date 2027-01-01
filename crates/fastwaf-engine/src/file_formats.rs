//! Whether a body is one whole file of a common format.
//!
//! The first bytes do not decide: the parts of the file have to fit together up to its end, so
//! that text with a file signature in front is no file.

/// Bytes between two files of an archive: sizes written after a file.
const ZIP_GAP: usize = 24;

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
/// (WebP, WAV), ELF, PE, TrueType, OpenType or WebAssembly file. The work is linear in the body.
pub(crate) fn is_file(body: &[u8]) -> bool {
    match body {
        [b'P', b'K', 3, 4, ..] => is_zip(body).is_some(),
        [b'%', b'P', b'D', b'F', b'-', ..] => is_pdf(body).is_some(),
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => is_png(body).is_some(),
        [0xff, 0xd8, 0xff, ..] => is_jpeg(body).is_some(),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => is_gif(body).is_some(),
        [b'R', b'I', b'F', b'F', ..] => is_riff(body).is_some(),
        [0x7f, b'E', b'L', b'F', 1 | 2, 1, 1, ..] => is_elf(body).is_some(),
        [b'M', b'Z', ..] => is_pe(body).is_some(),
        [0, 1, 0, 0, ..] | [b'O', b'T', b'T', b'O', ..] => is_font(body).is_some(),
        [0, b'a', b's', b'm', 1, 0, 0, 0, ..] => is_wasm(body).is_some(),
        _ => false,
    }
}

/// The directory lists every file of the archive, and the files fill the space before it.
fn is_zip(body: &[u8]) -> Option<()> {
    let from = body.len().saturating_sub(22 + 0xffff);
    let end = memchr::memmem::rfind(&body[from..], b"PK\x05\x06")? + from;
    let directory = le32(body, end + 16)?;
    let mut files = Vec::new();
    let mut at = directory;
    for _ in 0..le16(body, end + 10)? {
        let sizes = le16(body, at + 28)? + le16(body, at + 30)? + le16(body, at + 32)?;
        if !body.get(at..)?.starts_with(b"PK\x01\x02") {
            return None;
        }
        files.push((le32(body, at + 42)?, le32(body, at + 20)?));
        at += 46 + sizes;
    }
    files.sort_unstable();
    let mut free = 0;
    for (start, packed) in files {
        if !(free..=free + ZIP_GAP).contains(&start)
            || !body.get(start..)?.starts_with(b"PK\x03\x04")
        {
            return None;
        }
        free = start + 30 + le16(body, start + 26)? + le16(body, start + 28)? + packed;
    }
    let whole = end + 22 + le16(body, end + 20)? == body.len() && at == end;
    (whole && free > 0 && (free..=free + ZIP_GAP).contains(&directory)).then_some(())
}

/// The mark at the end points to the table of the objects.
fn is_pdf(body: &[u8]) -> Option<()> {
    let end = body.trim_ascii_end().strip_suffix(b"%%EOF")?;
    let tail = &end[end.len().saturating_sub(64)..];
    let mark = memchr::memmem::rfind(tail, b"startxref")? + 9;
    let table: usize = std::str::from_utf8(tail[mark..].trim_ascii())
        .ok()?
        .parse()
        .ok()?;
    let table = body.get(table..end.len())?.trim_ascii_start();
    let object = || {
        let head = &table[..memchr::memmem::find(&table[..table.len().min(24)], b" obj")?];
        head.iter()
            .all(|b| b.is_ascii_digit() || *b == b' ')
            .then_some(())
    };
    (table.starts_with(b"xref"))
        .then_some(())
        .or_else(object)
        .filter(|()| body[5].is_ascii_digit() && body[6] == b'.')
}

/// Chunks with a name of letters from the header to the end, with a picture in them.
fn is_png(body: &[u8]) -> Option<()> {
    let mut at = 8;
    let mut picture = false;
    loop {
        let (len, kind) = (be32(body, at)?, body.get(at + 4..at + 8)?);
        if !kind.iter().all(u8::is_ascii_alphabetic) || (at == 8) != (kind == b"IHDR") {
            return None;
        }
        picture |= kind == b"IDAT";
        at += 12 + len;
        if kind == b"IEND" {
            return (len == 0 && picture && at == body.len()).then_some(());
        }
    }
}

/// Segments with their lengths up to the picture data, which has no other mark up to the end.
fn is_jpeg(body: &[u8]) -> Option<()> {
    let mut at = 2;
    let mut size = false;
    loop {
        let (mark, len) = (body.get(at..at + 2)?, be16(body, at + 2)?);
        if mark[0] != 0xff || mark[1] < 0xc0 || len < 2 {
            return None;
        }
        size |= matches!(mark[1], 0xc0..=0xc3);
        at += 2 + len;
        if mark[1] == 0xda {
            break;
        }
    }
    (size && at < body.len() && body.ends_with(&[0xff, 0xd9])).then_some(())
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
    let mut picture = false;
    loop {
        at += match body.get(at)? {
            b';' => return (picture && at + 1 == body.len()).then_some(()),
            b'!' if matches!(body.get(at + 1)?, 1 | 0xf9 | 0xfe | 0xff) => 2,
            b',' => {
                picture = true;
                11 + colors(*body.get(at + 9)?)
            }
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

/// A known kind of file, and chunks up to the end.
fn is_riff(body: &[u8]) -> Option<()> {
    if !matches!(body.get(8..12)?, b"WEBP" | b"WAVE" | b"AVI ") {
        return None;
    }
    let mut at = 12;
    while at < body.len() {
        let len = le32(body, at + 4)?;
        if !body[at..at + 4].iter().all(|b| (b' '..0x7f).contains(b)) {
            return None;
        }
        at += 8 + len + len % 2;
    }
    let size = le32(body, 4)? + 8;
    (at > 12 && at - body.len() < 2 && at - size.min(at) < 2).then_some(())
}

/// The last segment, section or table of them ends with the body, or a few zeros do.
fn is_elf(body: &[u8]) -> Option<()> {
    let wide = body[4] == 2;
    let word = |at: usize| match le32(body, at + 4) {
        _ if !wide => le32(body, at),
        Some(0) => le32(body, at),
        _ => None,
    };
    // Places of the tables, of the sizes, and of offset and size in the entries.
    let (header, tables, sizes, segment, section) = if wide {
        (64, [32, 40], 52, (8, 32), (24, 32))
    } else {
        (52, [28, 32], 40, (4, 16), (16, 20))
    };
    let mut end = 0;
    for (table, count, (offset, size), sections) in [
        (tables[0], sizes + 2, segment, false),
        (tables[1], sizes + 6, section, true),
    ] {
        let (table, each) = (word(table)?, le16(body, count)?);
        let n = le16(body, count + 2)?;
        if n > 0 && each < 32 {
            return None;
        }
        end = end.max(if n > 0 { table + each * n } else { 0 });
        for entry in (0..n).map(|i| table + each * i) {
            // A section of kind 8 takes no space in the file.
            if !sections || le32(body, entry + 4)? != 8 {
                end = end.max(word(entry + offset)? + word(entry + size)?);
            }
        }
    }
    let rest = body.get(end..)?;
    (le16(body, sizes)? == header && rest.len() < 8 && rest.iter().all(|b| *b == 0)).then_some(())
}

/// The last section, or the symbols or the signature after it, ends with the body.
fn is_pe(body: &[u8]) -> Option<()> {
    let pe = le32(body, 60)?;
    let (sections, options) = (le16(body, pe + 6)?, le16(body, pe + 20)?);
    let mut end = 0;
    for i in 0..sections {
        let section = pe + 24 + options + 40 * i;
        end = end.max(le32(body, section + 20)? + le32(body, section + 16)?);
    }
    let (symbols, count) = (le32(body, pe + 12)?, le32(body, pe + 16)?);
    if count > 0 && symbols == end {
        let names = symbols + 18 * count;
        end = names + le32(body, names)?;
    }
    let signature = pe
        + 24
        + if le16(body, pe + 24)? == 0x20b {
            144
        } else {
            128
        };
    let (start, len) = (le32(body, signature)?, le32(body, signature + 4)?);
    if len > 0 && (end..end + 8).contains(&start) {
        end = start + len;
    }
    (sections > 0 && body[pe..].starts_with(b"PE\0\0") && end == body.len()).then_some(())
}

/// The tables of the font fill the body.
fn is_font(body: &[u8]) -> Option<()> {
    let count = be16(body, 4)?;
    let mut tables = Vec::with_capacity(count.min(64));
    for table in (0..count).map(|i| 12 + 16 * i) {
        let name = body.get(table..table + 4)?;
        if !name.iter().all(|b| (b' '..0x7f).contains(b)) {
            return None;
        }
        tables.push((be32(body, table + 8)?, be32(body, table + 12)?));
    }
    tables.sort_unstable();
    let mut free = 12 + 16 * count;
    for (start, len) in tables {
        if !(free..free + 4).contains(&start) {
            return None;
        }
        free = start + len;
    }
    (count > 0 && (free..free + 4).contains(&body.len())).then_some(())
}

/// Known sections up to the end, each but those with a name at most once.
fn is_wasm(body: &[u8]) -> Option<()> {
    let mut at = 8;
    let mut seen = 1u16;
    while at < body.len() {
        let kind = *body.get(at)?;
        let mut len = 0usize;
        for i in 0.. {
            let b = *body.get(at + 1 + i).filter(|_| i < 5)?;
            len |= usize::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                at += 2 + i + len;
                break;
            }
        }
        if kind > 13 || kind > 0 && seen & (1 << kind) != 0 {
            return None;
        }
        seen |= 1 << kind;
    }
    (at == body.len()).then_some(())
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

    /// One small whole file of each kind, with `text` inside.
    fn files(text: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let le = |n: usize| (n as u32).to_le_bytes();
        let be = |n: usize| (n as u32).to_be_bytes();
        let chunk = |kind: &[u8], data: &[u8]| [&be(data.len()), kind, data, b"crc!"].concat();
        let png = [
            b"\x89PNG\r\n\x1a\n".to_vec(),
            chunk(b"IHDR", &[0; 13]),
            chunk(b"tEXt", text),
            chunk(b"IDAT", b"data"),
            chunk(b"IEND", b""),
        ]
        .concat();
        let local = [
            &b"PK\x03\x04"[..],
            &[0; 22],
            b"\x01\0\0\0n",
            text,
            b"crc and sizes   ",
        ]
        .concat();
        let mut entry = [&b"PK\x01\x02"[..], &[0; 42], b"n"].concat();
        entry[20..24].copy_from_slice(&le(text.len()));
        entry[28] = 1;
        let zip = [
            &local[..],
            &entry,
            b"PK\x05\x06\0\0\0\0\x01\0\x01\0",
            &le(entry.len()),
            &le(local.len()),
            b"\x02\0hi",
        ]
        .concat();
        let pdf = [b"%PDF-1.7\n\x01", text, b"\n"].concat();
        let end = format!("xref\n0 0\ntrailer\nstartxref\n{}\n%%EOF\n", pdf.len());
        let pdf = [&pdf, end.as_bytes()].concat();
        let wasm = [
            &b"\0asm\x01\0\0\0\0"[..],
            &[text.len() as u8 | 0x80, 0],
            text,
            b"\x01\x01\0",
        ]
        .concat();
        let gif = [
            &b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xfe"[..],
            &[text.len() as u8],
            text,
            b"\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;",
        ]
        .concat();
        let jpeg = [
            &b"\xff\xd8\xff\xfe\0"[..],
            &[text.len() as u8 + 2],
            text,
            b"\xff\xc0\0\x03\x08\xff\xda\0\x02data\xff\xd9",
        ]
        .concat();
        let data = [
            &b"WEBPVP8 "[..],
            &le(text.len()),
            text,
            &[0][..text.len() % 2],
        ]
        .concat();
        let riff = [&b"RIFF"[..], &le(data.len()), &data].concat();
        let mut elf = [&b"\x7fELF\x02\x01\x01"[..], &[0; 113], text].concat();
        elf[32] = 64;
        elf[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
        elf[64 + 8] = 120;
        elf[64 + 32..64 + 36].copy_from_slice(&le(text.len()));
        let mut pe = [&b"MZ"[..], &[0; 62], b"PE\0\0", &[0; 212], text].concat();
        pe[60] = 64;
        pe[64 + 6] = 1;
        pe[64 + 20] = 152;
        let section = 64 + 24 + 152;
        pe[section + 16..section + 20].copy_from_slice(&le(text.len()));
        pe[section + 20..section + 24].copy_from_slice(&le(section + 40));
        let font = [
            &b"\0\x01\0\0\0\x01\0\0\0\0\0\0name\0\0\0\0"[..],
            &be(28),
            &be(text.len()),
            text,
        ]
        .concat();
        vec![
            ("png", png),
            ("zip", zip),
            ("pdf", pdf),
            ("wasm", wasm),
            ("gif", gif),
            ("jpeg", jpeg),
            ("riff", riff),
            ("elf", elf),
            ("pe", pe),
            ("font", font),
        ]
    }

    #[test]
    fn whole_files() {
        for (kind, file) in files(b"some text") {
            assert!(is_file(&file), "{kind} {file:?}");
            assert!(!is_file(&[&file[..], b"more text"].concat()), "{kind}");
            // The last byte may be a line feed or padding, and a module needs no section.
            for cut in (0..file.len() - 1).filter(|_| kind != "wasm") {
                assert!(!is_file(&file[..cut]), "{kind} {cut}");
            }
            // No length or offset leads out of the body.
            for at in 0..file.len() {
                for b in [0, 0x7f, 0xff] {
                    let mut file = file.clone();
                    let end = (at + 4).min(file.len());
                    file[at..end].fill(b);
                    is_file(&file);
                }
            }
        }
    }
}
