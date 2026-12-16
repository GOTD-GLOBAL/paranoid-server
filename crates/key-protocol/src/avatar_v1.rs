//! The photo of a nickname (ADR-0034, docs/protocol/profile.md): the
//! manifest whose digest the profile record holds, and the checks every
//! receiver of the two files applies before it keeps, serves or decodes
//! them. One implementation for the phones, the servers and the account
//! service.
//!
//! Nothing here decodes a picture. A file is walked marker by marker, which
//! needs no memory beyond the file itself.
use sha2::{Digest, Sha256};

/// First bytes of a manifest.
pub const LABEL: &[u8; 18] = b"paranoid-avatar-v1";
/// A manifest is exactly this long: label, salt, then SHA-256 and length
/// (u32 big-endian) of `small` and of `large`.
pub const MANIFEST_SIZE: usize = 18 + 32 + 36 + 36;

/// The two files of one photo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The circle in lists, chats and calls.
    Small,
    /// Shown when the profile or the circle is opened.
    Large,
}

impl Kind {
    /// Most bytes a file of this kind has.
    pub const fn max_bytes(self) -> usize {
        match self {
            Kind::Small => 32 * 1024,
            Kind::Large => 512 * 1024,
        }
    }
    /// Smallest and largest side of the square, in pixels.
    pub const fn sides(self) -> (u16, u16) {
        match self {
            Kind::Small => (192, 192),
            Kind::Large => (1, 1024),
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Small => "small",
            Kind::Large => "large",
        }
    }
}

/// SHA-256 and length of one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub sha256: [u8; 32],
    pub size: u32,
}

/// What the digest on chain stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// 32 random bytes: two nicknames with the same picture get different
    /// digests.
    pub salt: [u8; 32],
    pub small: Entry,
    pub large: Entry,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn entry(kind: Kind, bytes: &[u8]) -> crate::Result<Entry> {
    check_picture(kind, bytes)?;
    Ok(Entry {
        sha256: sha256(bytes),
        size: bytes.len() as u32,
    })
}

impl Manifest {
    /// The manifest of two files that pass [`check_picture`], with a salt
    /// drawn here.
    pub fn create(small: &[u8], large: &[u8]) -> crate::Result<Self> {
        let mut salt = [0u8; 32];
        getrandom::getrandom(&mut salt).map_err(|_| "random_unavailable")?;
        Self::with_salt(salt, small, large)
    }

    /// As [`Manifest::create`] with a given salt; for tests and vectors.
    pub fn with_salt(salt: [u8; 32], small: &[u8], large: &[u8]) -> crate::Result<Self> {
        Ok(Self {
            salt,
            small: entry(Kind::Small, small)?,
            large: entry(Kind::Large, large)?,
        })
    }

    pub fn entry(&self, kind: Kind) -> &Entry {
        match kind {
            Kind::Small => &self.small,
            Kind::Large => &self.large,
        }
    }

    /// The exact bytes of the manifest.
    pub fn encode(&self) -> [u8; MANIFEST_SIZE] {
        let mut out = [0u8; MANIFEST_SIZE];
        out[..18].copy_from_slice(LABEL);
        out[18..50].copy_from_slice(&self.salt);
        for (at, e) in [(50, &self.small), (86, &self.large)] {
            out[at..at + 32].copy_from_slice(&e.sha256);
            out[at + 32..at + 36].copy_from_slice(&e.size.to_be_bytes());
        }
        out
    }

    /// Reads a manifest: the exact size, the label, and for each file a
    /// length within the limit of its kind. Any 122 bytes that pass are
    /// what [`Manifest::encode`] gives back.
    pub fn parse(bytes: &[u8]) -> crate::Result<Self> {
        if bytes.len() != MANIFEST_SIZE || bytes[..18] != *LABEL {
            return Err("invalid_manifest");
        }
        let read = |at: usize, kind: Kind| {
            let size = u32::from_be_bytes(bytes[at + 32..at + 36].try_into().expect("4 bytes"));
            if size == 0 || size as usize > kind.max_bytes() {
                return Err("invalid_manifest");
            }
            Ok(Entry {
                sha256: bytes[at..at + 32].try_into().expect("32 bytes"),
                size,
            })
        };
        Ok(Self {
            salt: bytes[18..50].try_into().expect("32 bytes"),
            small: read(50, Kind::Small)?,
            large: read(86, Kind::Large)?,
        })
    }

    /// What the profile record holds: SHA-256 of the manifest's bytes.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.encode())
    }

    /// Whether `bytes` is the file of `kind` this manifest names and a
    /// picture a receiver may keep: the length and the digest of the
    /// manifest, then every rule of [`check_picture`]. The byte limit of
    /// the kind comes first, whatever length the manifest names, so nothing
    /// longer than the limit is hashed.
    pub fn check(&self, kind: Kind, bytes: &[u8]) -> crate::Result<()> {
        if bytes.len() > kind.max_bytes() {
            return Err("picture_size");
        }
        let e = self.entry(kind);
        if bytes.len() != e.size as usize || sha256(bytes) != e.sha256 {
            return Err("file_mismatch");
        }
        check_picture(kind, bytes)
    }
}

/// The rules of a file of `kind`, whatever a manifest says about it: at
/// most [`Kind::max_bytes`], and a JPEG as [`jpeg_side`] accepts whose side
/// is within [`Kind::sides`].
pub fn check_picture(kind: Kind, bytes: &[u8]) -> crate::Result<()> {
    if bytes.is_empty() || bytes.len() > kind.max_bytes() {
        return Err("picture_size");
    }
    let side = jpeg_side(bytes)?;
    let (least, most) = kind.sides();
    if side < least || side > most {
        return Err("picture_side");
    }
    Ok(())
}

const SOI: u8 = 0xd8;
const EOI: u8 = 0xd9;
const SOS: u8 = 0xda;
const COMMENT: u8 = 0xfe;
/// The restart interval: exactly two bytes.
const INTERVAL: u8 = 0xdd;
const QUANTISATION: u8 = 0xdb;
const HUFFMAN: u8 = 0xc4;
/// Most scans a file has. A progressive picture is drawn again with every
/// scan, so their number bounds what decoding costs; encoders write about
/// ten.
pub const MAX_SCANS: u32 = 32;
/// Frame headers taken: baseline, extended sequential, progressive.
const FRAMES: [u8; 3] = [0xc0, 0xc1, 0xc2];

/// Whether an application segment is one of the two a plain picture has,
/// judged by its content and not by its number: the JFIF header without a
/// thumbnail (APP0, exactly 14 bytes, both thumbnail sides zero), or
/// Adobe's colour marker (APP14, exactly 12 bytes). Everything else an
/// application segment can carry, a JFXX thumbnail, Exif, XMP, a colour
/// profile, IPTC, FlashPix, is extra.
fn plain_application(marker: u8, body: &[u8]) -> bool {
    match marker {
        0xe0 => body.len() == 14 && body[..5] == *b"JFIF\0" && body[12..] == [0, 0],
        0xee => body.len() == 12 && body[..5] == *b"Adobe",
        _ => false,
    }
}

/// The component identifiers a frame header names.
struct Frame {
    side: u16,
    ids: [u8; 3],
    count: usize,
}

impl Frame {
    /// Precision, height, width, number of components, then three bytes
    /// for each component.
    fn parse(body: &[u8]) -> crate::Result<Self> {
        if body.len() < 6 {
            return Err("invalid_jpeg");
        }
        let height = u16::from_be_bytes([body[1], body[2]]);
        let width = u16::from_be_bytes([body[3], body[4]]);
        let count = usize::from(body[5]);
        if body[0] != 8
            || !(count == 1 || count == 3)
            || body.len() != 6 + 3 * count
            || width == 0
            || width != height
        {
            return Err("invalid_jpeg");
        }
        let mut ids = [0u8; 3];
        for (i, id) in ids.iter_mut().enumerate().take(count) {
            *id = body[6 + 3 * i];
            if body[6..6 + 3 * i].chunks(3).any(|c| c[0] == *id) {
                return Err("invalid_jpeg");
            }
        }
        Ok(Self {
            side: width,
            ids,
            count,
        })
    }

    /// A scan header of this frame: the number of components in the scan,
    /// two bytes for each (a component of the frame, none twice), then
    /// three bytes of spectral selection and approximation.
    fn scan_header(&self, body: &[u8]) -> crate::Result<()> {
        let n = usize::from(*body.first().ok_or("invalid_jpeg")?);
        if n == 0 || n > self.count || body.len() != 1 + 2 * n + 3 {
            return Err("invalid_jpeg");
        }
        for i in 0..n {
            let id = body[1 + 2 * i];
            if !self.ids[..self.count].contains(&id)
                || (0..i).any(|earlier| body[1 + 2 * earlier] == id)
            {
                return Err("invalid_jpeg");
            }
        }
        Ok(())
    }
}

/// The position in a JPEG file during the walk.
struct Walk<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Walk<'a> {
    /// The next marker and the body of its segment (empty for a marker
    /// that has none). The marker must stand exactly here: fill bytes
    /// before a marker, which the JPEG standard allows, are not accepted.
    fn segment(&mut self) -> crate::Result<(u8, &'a [u8])> {
        let b = self.bytes;
        if self.at + 2 > b.len() || b[self.at] != 0xff {
            return Err("invalid_jpeg");
        }
        let marker = b[self.at + 1];
        self.at += 2;
        if marker == SOI || marker == EOI {
            return Ok((marker, &[]));
        }
        if self.at + 2 > b.len() {
            return Err("invalid_jpeg");
        }
        let length = usize::from(u16::from_be_bytes([b[self.at], b[self.at + 1]]));
        if length < 2 || self.at + length > b.len() {
            return Err("invalid_jpeg");
        }
        let body = &b[self.at + 2..self.at + length];
        self.at += length;
        Ok((marker, body))
    }

    /// Skips the entropy-coded data of a scan, up to the next marker that
    /// is not a restart marker. A scan has data: at least one byte that is
    /// not part of a restart marker (a stuffed `FF 00` is one byte of data).
    fn scan(&mut self) -> crate::Result<()> {
        let b = self.bytes;
        let mut data = false;
        while self.at + 1 < b.len() {
            match (b[self.at], b[self.at + 1]) {
                (0xff, 0) => {
                    data = true;
                    self.at += 2;
                }
                (0xff, 0xd0..=0xd7) => self.at += 2,
                (0xff, _) => return if data { Ok(()) } else { Err("invalid_jpeg") },
                _ => {
                    data = true;
                    self.at += 1;
                }
            }
        }
        Err("invalid_jpeg")
    }
}

/// Walks a whole JPEG file and calls `keep` with the bytes of every part
/// that stays. Returns the side of the square the frame header gives.
/// `extras` says what happens to a comment or an application segment that
/// is not plain: taken out (`true`) or the file refused (`false`).
fn walk(bytes: &[u8], extras: bool, mut keep: impl FnMut(&[u8])) -> crate::Result<u16> {
    let mut w = Walk { bytes, at: 0 };
    if w.segment()?.0 != SOI {
        return Err("invalid_jpeg");
    }
    keep(&bytes[..2]);
    let (mut frame, mut scans) = (None::<Frame>, 0u32);
    // Whether a quantisation table and a Huffman table have been seen.
    let (mut quantisation, mut huffman) = (false, false);
    loop {
        let start = w.at;
        let (marker, body) = w.segment()?;
        match marker {
            EOI => {
                keep(&bytes[start..w.at]);
                break;
            }
            m if m == COMMENT || (0xe0..=0xef).contains(&m) => {
                if !plain_application(m, body) {
                    if !extras {
                        return Err("picture_metadata");
                    }
                    continue;
                }
            }
            QUANTISATION => quantisation = true,
            HUFFMAN => huffman = true,
            INTERVAL => {
                if body.len() != 2 {
                    return Err("invalid_jpeg");
                }
            }
            m if FRAMES.contains(&m) => {
                if frame.is_some() {
                    return Err("invalid_jpeg");
                }
                frame = Some(Frame::parse(body)?);
            }
            SOS => {
                // A scan is decoded with tables: a file that brings none
                // before its first scan is not a picture by itself.
                if !(quantisation && huffman) || scans == MAX_SCANS {
                    return Err("invalid_jpeg");
                }
                frame.as_ref().ok_or("invalid_jpeg")?.scan_header(body)?;
                scans += 1;
                w.scan()?;
            }
            _ => return Err("invalid_jpeg"),
        }
        keep(&bytes[start..w.at]);
    }
    // Nothing may follow the end marker, and a picture has a scan.
    match frame {
        Some(frame) if scans != 0 && w.at == bytes.len() => Ok(frame.side),
        _ => Err("invalid_jpeg"),
    }
}

/// The side, in pixels, of the square picture in a JPEG file, read from its
/// frame header without decoding.
///
/// The whole file must be one well-formed sequence of segments from the
/// start marker to the end marker with nothing after it and no fill bytes
/// between them: one frame header (baseline, extended sequential or
/// progressive, 8 bits, one or three components, width equal to height),
/// then at least one scan and at most [`MAX_SCANS`], the first after a
/// quantisation table and a Huffman table, each with a header that names components of the
/// frame and with data, and besides them only tables, a restart interval
/// of two bytes, the JFIF header
/// without a thumbnail and Adobe's colour marker. A comment or any other
/// application segment (Exif, XMP, a thumbnail, a colour profile, IPTC) is
/// refused with `picture_metadata`: a receiver neither keeps nor shows
/// what a person's phone should not have sent.
pub fn jpeg_side(bytes: &[u8]) -> crate::Result<u16> {
    walk(bytes, false, |_| {})
}

/// `bytes` without its comments and its application segments other than
/// the JFIF header without a thumbnail and Adobe's colour marker, for the
/// phone that publishes a photo: what its encoder added is taken out
/// before the file is hashed. Every other byte stays, so the picture is
/// the same but for what those segments said about showing them: the
/// colour profile and the Exif orientation go too. Nothing here converts
/// colours or turns a picture: the caller gives one already encoded in
/// sRGB with the orientation applied to its pixels, or it looks different
/// once they are gone. The result
/// passes [`jpeg_side`] whenever the input would but for those segments.
pub fn without_metadata(bytes: &[u8]) -> crate::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    walk(bytes, true, |part| out.extend_from_slice(part))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut s = vec![0xff, marker];
        s.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        s.extend_from_slice(body);
        s
    }

    fn frame(marker: u8, width: u16, height: u16, components: u8) -> Vec<u8> {
        let mut body = vec![8];
        body.extend_from_slice(&height.to_be_bytes());
        body.extend_from_slice(&width.to_be_bytes());
        body.push(components);
        for c in 0..components {
            body.extend_from_slice(&[c + 1, 0x11, 0]);
        }
        segment(marker, &body)
    }

    /// A file with the structure of a JPEG of `side` pixels and `fill`
    /// bytes of scan data. It is not a picture a decoder would show; the
    /// walk does not decode.
    fn jpeg(side: u16, fill: usize) -> Vec<u8> {
        let mut j = vec![0xff, SOI];
        j.extend(segment(0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
        j.extend(segment(0xdb, &[0u8; 65]));
        j.extend(frame(0xc0, side, side, 3));
        j.extend(segment(0xc4, &[0u8; 20]));
        j.extend(segment(SOS, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]));
        // Scan data with a stuffed zero and a restart marker inside.
        j.extend_from_slice(&[0x12, 0xff, 0x00, 0x34, 0xff, 0xd0]);
        j.extend(std::iter::repeat_n(0x55, fill));
        j.extend_from_slice(&[0xff, EOI]);
        j
    }

    fn with(marker: u8, body: &[u8], side: u16) -> Vec<u8> {
        let mut j = jpeg(side, 8);
        let extra = segment(marker, body);
        j.splice(2..2, extra);
        j
    }

    #[test]
    fn the_side_is_read_from_the_frame_header() {
        assert_eq!(jpeg_side(&jpeg(192, 8)), Ok(192));
        assert_eq!(jpeg_side(&jpeg(1024, 8)), Ok(1024));
        // Progressive and extended sequential frames.
        for marker in [0xc1, 0xc2] {
            let mut j = jpeg(640, 8);
            let at = j.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
            j[at + 1] = marker;
            assert_eq!(jpeg_side(&j), Ok(640));
        }
        // Adobe's colour marker is part of a plain picture, and so is a
        // file without the JFIF header.
        assert_eq!(
            jpeg_side(&with(0xee, b"Adobe\0d\0\0\0\0\x01", 300)),
            Ok(300)
        );
        let mut bare = jpeg(300, 8);
        bare.drain(2..20);
        assert_eq!(jpeg_side(&bare), Ok(300));
    }

    /// A file with the structure of a progressive JPEG: one scan with the
    /// first coefficient of all three components, then `more` scans of the
    /// other coefficients, one component each.
    fn progressive(side: u16, more: u32) -> Vec<u8> {
        let mut j = vec![0xff, SOI];
        j.extend(segment(QUANTISATION, &[0u8; 65]));
        j.extend(frame(0xc2, side, side, 3));
        j.extend(segment(HUFFMAN, &[0u8; 20]));
        j.extend(segment(SOS, &[3, 1, 0, 2, 0x10, 3, 0x10, 0, 0, 0]));
        j.extend_from_slice(&[0x12, 0x34]);
        for i in 0..more {
            j.extend(segment(SOS, &[1, 1 + (i % 3) as u8, 0x01, 1, 63, 0]));
            j.extend_from_slice(&[0x56, 0xff, 0x00]);
        }
        j.extend_from_slice(&[0xff, EOI]);
        j
    }

    #[test]
    fn a_progressive_file_has_several_scans_but_not_without_end() {
        assert_eq!(jpeg_side(&progressive(256, 0)), Ok(256));
        assert_eq!(jpeg_side(&progressive(256, 9)), Ok(256));
        assert_eq!(jpeg_side(&progressive(256, MAX_SCANS - 1)), Ok(256));
        assert_eq!(jpeg_side(&progressive(256, MAX_SCANS)), Err("invalid_jpeg"));
        assert_eq!(
            without_metadata(&progressive(256, MAX_SCANS)),
            Err("invalid_jpeg")
        );
    }

    #[test]
    fn a_scan_comes_after_the_tables_it_is_decoded_with() {
        let good = jpeg(192, 8);
        let without = |marker: u8| {
            let mut j = good.clone();
            let at = j.windows(2).position(|w| w == [0xff, marker]).unwrap();
            let length = usize::from(u16::from_be_bytes([j[at + 2], j[at + 3]]));
            j.drain(at..at + 2 + length);
            j
        };
        assert_eq!(jpeg_side(&without(QUANTISATION)), Err("invalid_jpeg"));
        assert_eq!(jpeg_side(&without(HUFFMAN)), Err("invalid_jpeg"));
        // A table that comes only after the first scan is too late.
        let mut late = without(QUANTISATION);
        let end = late.len() - 2;
        late.splice(end..end, segment(QUANTISATION, &[0u8; 65]));
        assert_eq!(jpeg_side(&late), Err("invalid_jpeg"));
    }

    #[test]
    fn what_is_not_one_whole_plain_jpeg_is_refused() {
        let good = jpeg(192, 8);
        let bad = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut j = good.clone();
            change(&mut j);
            jpeg_side(&j)
        };
        let frame_at = good.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        assert_eq!(bad(&|j| j.clear()), Err("invalid_jpeg"));
        assert_eq!(bad(&|j| j.truncate(1)), Err("invalid_jpeg"));
        assert_eq!(bad(&|j| j[1] = 0xd9), Err("invalid_jpeg"));
        assert_eq!(bad(&|j| j.insert(0, 0)), Err("invalid_jpeg"));
        // Cut anywhere, the file is not whole.
        for cut in 2..good.len() {
            assert!(jpeg_side(&good[..cut]).is_err(), "cut at {cut}");
        }
        // Bytes after the end marker.
        assert_eq!(bad(&|j| j.push(0)), Err("invalid_jpeg"));
        assert_eq!(
            bad(&|j| j.extend_from_slice(&[0xff, EOI])),
            Err("invalid_jpeg")
        );
        // Not a square, no size, 12 bits, four components.
        assert_eq!(bad(&|j| j[frame_at + 6] ^= 1), Err("invalid_jpeg"));
        assert_eq!(
            bad(&|j| j[frame_at + 5..frame_at + 9].fill(0)),
            Err("invalid_jpeg")
        );
        assert_eq!(bad(&|j| j[frame_at + 4] = 12), Err("invalid_jpeg"));
        assert_eq!(bad(&|j| j[frame_at + 9] = 4), Err("invalid_jpeg"));
        // Lossless, arithmetic and differential frames; a second frame.
        for marker in [0xc3, 0xc5, 0xc9, 0xca, 0xcf] {
            assert_eq!(bad(&|j| j[frame_at + 1] = marker), Err("invalid_jpeg"));
        }
        assert_eq!(
            bad(&|j| {
                let again = frame(0xc0, 192, 192, 3);
                j.splice(frame_at..frame_at, again);
            }),
            Err("invalid_jpeg")
        );
        // A scan before the frame, and no scan at all.
        let mut early = vec![0xff, SOI];
        early.extend(segment(SOS, &[1, 1, 0, 0, 63, 0]));
        early.extend_from_slice(&[0x11, 0xff, EOI]);
        assert_eq!(jpeg_side(&early), Err("invalid_jpeg"));
        let mut none = vec![0xff, SOI];
        none.extend(frame(0xc0, 192, 192, 3));
        none.extend_from_slice(&[0xff, EOI]);
        assert_eq!(jpeg_side(&none), Err("invalid_jpeg"));
        // Segments that are neither tables nor application data: a number
        // of lines, a hierarchical frame, reserved markers, a fill byte.
        for marker in [0xdc, 0xde, 0xdf, 0xf0, 0xfd, 0xff, 0x00, 0x01, 0xc8] {
            assert_eq!(
                jpeg_side(&with(marker, b"abcd", 192)),
                Err("invalid_jpeg"),
                "{marker:02x}"
            );
        }
        // A segment whose length runs past the file, and one shorter than
        // its own length field.
        let dqt = good.windows(2).position(|w| w == [0xff, 0xdb]).unwrap();
        assert_eq!(
            bad(&|j| j[dqt + 2..dqt + 4].copy_from_slice(&[0xff, 0xff])),
            Err("invalid_jpeg")
        );
        assert_eq!(
            bad(&|j| j[dqt + 2..dqt + 4].copy_from_slice(&[0, 1])),
            Err("invalid_jpeg")
        );
    }

    #[test]
    fn metadata_is_refused_by_receivers_and_removed_by_the_publisher() {
        let plain = jpeg(192, 8);
        // Judged by content, not by the number of the segment: a second
        // picture hides as easily in APP0 as Exif does in APP1.
        let mut thumbnail = b"JFIF\0\x01\x01\0\0\x01\0\x01\x01\x01".to_vec();
        thumbnail.extend_from_slice(&[9, 9, 9]);
        let cases: [(u8, &[u8]); 12] = [
            (0xe1, b"Exif\0\0MM\0*"),
            (0xe1, b"http://ns.adobe.com/xap/1.0/\0<x/>"),
            (0xed, b"Photoshop 3.0\0"),
            (0xfe, b"taken at home"),
            (0xe0, b"JFXX\0\x10\xff\xd8\xff\xd9"),
            (0xe0, &thumbnail),
            (0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0"),
            (0xe2, b"ICC_PROFILE\0\x01\x01"),
            (0xe2, b"FPXR\0\0"),
            (0xee, b"Adobe\0d\0\0\0\0\x01\0"),
            (0xee, b"Other\0d\0\0\0\0\x01"),
            (0xe7, b"anything"),
        ];
        for (marker, body) in cases {
            let tagged = with(marker, body, 192);
            assert_eq!(jpeg_side(&tagged), Err("picture_metadata"), "{marker:02x}");
            assert_eq!(check_picture(Kind::Small, &tagged), Err("picture_metadata"));
            assert_eq!(without_metadata(&tagged).unwrap(), plain, "{marker:02x}");
        }
        // Several of them, also between the tables and after the frame.
        let mut many = plain.clone();
        let frame_at = many.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        let after = frame_at + 4 + 15;
        many.splice(after..after, segment(0xfe, b"x"));
        many.splice(2..2, segment(0xe1, b"Exif\0\0"));
        many.splice(2..2, segment(0xed, b"y"));
        assert_eq!(without_metadata(&many).unwrap(), plain);
        // A plain file comes back unchanged, a broken one is not repaired.
        assert_eq!(without_metadata(&plain).unwrap(), plain);
        assert_eq!(without_metadata(&plain[..40]), Err("invalid_jpeg"));
        // Bytes that look like a marker inside scan data are scan data
        // only when stuffed; the walk does not take them for a segment.
        let mut stuffed = plain.clone();
        let end = stuffed.len() - 2;
        stuffed.splice(end..end, [0xff, 0x00, 0xe1, 0x00, 0x04]);
        assert_eq!(jpeg_side(&stuffed), Ok(192));
        assert_eq!(without_metadata(&stuffed).unwrap(), stuffed);
    }

    #[test]
    fn a_scan_names_components_of_the_frame_and_has_data() {
        let good = jpeg(192, 8);
        let sos = good.windows(2).position(|w| w == [0xff, SOS]).unwrap();
        let header = |body: &[u8]| {
            let mut j = good.clone();
            j.splice(sos..sos + 14, segment(SOS, body));
            jpeg_side(&j)
        };
        assert_eq!(header(&[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]), Ok(192));
        assert_eq!(header(&[1, 2, 0, 0, 63, 0]), Ok(192));
        assert_eq!(header(&[2, 3, 0, 1, 0, 0, 63, 0]), Ok(192));
        // No components, more than the frame has, one the frame does not
        // have, one twice, a header too short or too long, none at all.
        for body in [
            &[0u8, 0, 63, 0][..],
            &[4, 1, 0, 2, 0, 3, 0, 4, 0, 0, 63, 0],
            &[1, 9, 0, 0, 63, 0],
            &[2, 1, 0, 1, 0, 0, 63, 0],
            &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63],
            &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0, 0],
            &[],
        ] {
            assert_eq!(header(body), Err("invalid_jpeg"), "{body:?}");
        }
        // A scan header followed at once by the end marker, or by another
        // segment, is a scan without data.
        let data = sos + 14;
        let mut empty = good.clone();
        empty.drain(data..good.len() - 2);
        assert_eq!(jpeg_side(&empty), Err("invalid_jpeg"));
        let mut one = good.clone();
        one.drain(data + 1..good.len() - 2);
        assert_eq!(jpeg_side(&one), Ok(192));
        // Restart markers are not data; a stuffed byte is.
        let scan = |data: &[u8]| {
            let mut j = empty.clone();
            let end = j.len() - 2;
            j.splice(end..end, data.iter().copied());
            jpeg_side(&j)
        };
        assert_eq!(scan(&[0xff, 0xd0]), Err("invalid_jpeg"));
        assert_eq!(scan(&[0xff, 0xd0, 0xff, 0xd7]), Err("invalid_jpeg"));
        assert_eq!(scan(&[0xff, 0x00]), Ok(192));
        assert_eq!(scan(&[0xff, 0xd0, 0x01]), Ok(192));
        assert_eq!(scan(&[0xff, 0xd3, 0xff, 0x00, 0xff, 0xd4]), Ok(192));
        // A restart interval is two bytes.
        for (body, expected) in [
            (&[0u8, 8][..], Ok(192)),
            (&[], Err("invalid_jpeg")),
            (&[8], Err("invalid_jpeg")),
            (&[0, 8, 0], Err("invalid_jpeg")),
        ] {
            assert_eq!(jpeg_side(&with(INTERVAL, body, 192)), expected, "{body:?}");
        }
        // Two components of a frame with the same identifier.
        let frame_at = good.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        let mut twice = good.clone();
        twice[frame_at + 13] = twice[frame_at + 10];
        assert_eq!(jpeg_side(&twice), Err("invalid_jpeg"));
    }

    /// Files a real encoder writes: the test runs
    /// `tests/avatar_fixtures/Gen.java`, which makes them with the JDK's
    /// JPEG writer, a baseline one of 192 pixels and a progressive one of
    /// 512 with several scans. The walk follows real tables and real scan
    /// data to the end marker.
    #[test]
    fn files_from_a_real_encoder_pass_and_no_part_of_one_does() {
        // A directory of this run alone: runs side by side do not see
        // each other's files.
        let out = std::env::temp_dir().join(format!(
            "paranoid-avatar-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&out).unwrap();
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/avatar_fixtures/Gen.java"
        );
        let made = std::process::Command::new("java")
            .arg("-Djava.awt.headless=true")
            .arg(source)
            .arg(&out)
            .output()
            .expect("the test needs the JDK of the dev container to encode two pictures");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let read = |name: &str| std::fs::read(out.join(name)).unwrap();
        let (small, large) = (read("small.jpg"), read("large.jpg"));
        std::fs::remove_dir_all(&out).unwrap();
        let (small, large) = (small.as_slice(), large.as_slice());
        // The second really is progressive, with more than one scan.
        assert!(large.windows(2).any(|w| w == [0xff, 0xc2]));
        assert!(large.windows(2).filter(|w| *w == [0xff, SOS]).count() > 1);
        assert_eq!(jpeg_side(small), Ok(192));
        assert_eq!(jpeg_side(large), Ok(512));
        assert_eq!(check_picture(Kind::Small, small), Ok(()));
        assert_eq!(check_picture(Kind::Large, large), Ok(()));
        assert_eq!(check_picture(Kind::Small, large), Err("picture_side"));
        let m = Manifest::with_salt([3u8; 32], small, large).unwrap();
        assert_eq!(m.check(Kind::Small, small), Ok(()));
        assert_eq!(m.check(Kind::Large, large), Ok(()));
        for file in [small, large] {
            assert_eq!(without_metadata(file).unwrap(), file);
            for cut in 0..file.len() {
                assert!(jpeg_side(&file[..cut]).is_err(), "cut at {cut}");
            }
            let mut tagged = file.to_vec();
            tagged.splice(2..2, segment(0xe1, b"Exif\0\0II*\0"));
            assert_eq!(jpeg_side(&tagged), Err("picture_metadata"));
            assert_eq!(without_metadata(&tagged).unwrap(), file);
        }
    }

    #[test]
    fn each_kind_has_its_limits() {
        assert_eq!(check_picture(Kind::Small, &jpeg(192, 8)), Ok(()));
        assert_eq!(
            check_picture(Kind::Small, &jpeg(191, 8)),
            Err("picture_side")
        );
        assert_eq!(
            check_picture(Kind::Small, &jpeg(193, 8)),
            Err("picture_side")
        );
        assert_eq!(check_picture(Kind::Large, &jpeg(192, 8)), Ok(()));
        // The large file has no smallest side: a small source is not
        // enlarged for it.
        assert_eq!(check_picture(Kind::Large, &jpeg(100, 8)), Ok(()));
        assert_eq!(check_picture(Kind::Large, &jpeg(1, 8)), Ok(()));
        assert_eq!(check_picture(Kind::Large, &jpeg(1024, 8)), Ok(()));
        assert_eq!(
            check_picture(Kind::Large, &jpeg(1025, 8)),
            Err("picture_side")
        );
        assert_eq!(check_picture(Kind::Small, &[]), Err("picture_size"));
        // Exactly the limit passes, one byte more does not, for both kinds.
        for kind in [Kind::Small, Kind::Large] {
            let base = jpeg(192, 0).len();
            let most = jpeg(192, kind.max_bytes() - base);
            assert_eq!(most.len(), kind.max_bytes());
            assert_eq!(check_picture(kind, &most), Ok(()));
            let over = jpeg(192, kind.max_bytes() - base + 1);
            assert_eq!(check_picture(kind, &over), Err("picture_size"));
        }
    }

    #[test]
    fn a_manifest_names_exactly_its_two_files() {
        let (small, large) = (jpeg(192, 100), jpeg(800, 5000));
        let m = Manifest::with_salt([7u8; 32], &small, &large).unwrap();
        assert_eq!(m.small.size as usize, small.len());
        assert_eq!(m.large.size as usize, large.len());
        assert_eq!(m.check(Kind::Small, &small), Ok(()));
        assert_eq!(m.check(Kind::Large, &large), Ok(()));
        // The other file, a changed byte, a missing or added byte.
        assert_eq!(m.check(Kind::Small, &large), Err("file_mismatch"));
        assert_eq!(m.check(Kind::Large, &small), Err("file_mismatch"));
        let mut changed = small.clone();
        changed[60] ^= 1;
        assert_eq!(m.check(Kind::Small, &changed), Err("file_mismatch"));
        assert_eq!(
            m.check(Kind::Small, &small[..small.len() - 1]),
            Err("file_mismatch")
        );
        // Files that break the rules give no manifest.
        assert!(Manifest::with_salt([7u8; 32], &large, &large).is_err());
        assert!(Manifest::with_salt([7u8; 32], &small, &jpeg(2000, 8)).is_err());
        assert!(Manifest::with_salt([7u8; 32], &small, b"not a picture").is_err());
    }

    #[test]
    fn a_manifest_that_names_a_bad_file_does_not_make_it_good() {
        // A manifest somebody else wrote may name any bytes: the file is
        // still checked as a picture.
        let small = jpeg(192, 8);
        let wide = jpeg(500, 8);
        let m = Manifest {
            salt: [1u8; 32],
            small: Entry {
                sha256: sha256(&wide),
                size: wide.len() as u32,
            },
            large: Entry {
                sha256: sha256(&small),
                size: small.len() as u32,
            },
        };
        assert_eq!(m.check(Kind::Small, &wide), Err("picture_side"));
        // A manifest built by hand may name a length above the limit; the
        // limit still comes first.
        let huge = jpeg(192, Kind::Small.max_bytes());
        let m = Manifest {
            small: Entry {
                sha256: sha256(&huge),
                size: huge.len() as u32,
            },
            ..m
        };
        assert_eq!(m.check(Kind::Small, &huge), Err("picture_size"));
        assert_eq!(m.check(Kind::Large, &small), Ok(()));
    }

    #[test]
    fn the_digest_of_a_known_manifest() {
        // Computed apart from this code: SHA-256 of the label, 32 bytes
        // 0x07, 32 bytes 0x11, 1000 as four bytes, 32 bytes 0x22, 200000
        // as four bytes.
        let m = Manifest {
            salt: [7u8; 32],
            small: Entry {
                sha256: [0x11; 32],
                size: 1000,
            },
            large: Entry {
                sha256: [0x22; 32],
                size: 200_000,
            },
        };
        let hex: String = m.digest().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "90267c2dc10d32fb4c02bdee7aceb475e94166a911efad7af756d15756c8b233"
        );
        assert_eq!(Manifest::parse(&m.encode()), Ok(m));
    }

    #[test]
    fn the_manifest_bytes_and_the_digest_are_fixed() {
        let (small, large) = (jpeg(192, 100), jpeg(800, 5000));
        let m = Manifest::with_salt([7u8; 32], &small, &large).unwrap();
        let bytes = m.encode();
        assert_eq!(bytes.len(), 122);
        assert_eq!(&bytes[..18], b"paranoid-avatar-v1");
        assert_eq!(bytes[18..50], [7u8; 32]);
        assert_eq!(bytes[50..82], sha256(&small));
        assert_eq!(bytes[82..86], (small.len() as u32).to_be_bytes());
        assert_eq!(bytes[86..118], sha256(&large));
        assert_eq!(bytes[118..], (large.len() as u32).to_be_bytes());
        assert_eq!(Manifest::parse(&bytes), Ok(m));
        assert_eq!(m.digest(), sha256(&bytes));
        // The salt alone changes the digest: the same picture under two
        // nicknames is not the same value on chain.
        let other = Manifest::with_salt([8u8; 32], &small, &large).unwrap();
        assert_ne!(other.digest(), m.digest());
        assert_eq!((other.small, other.large), (m.small, m.large));
        let (a, b) = (
            Manifest::create(&small, &large).unwrap(),
            Manifest::create(&small, &large).unwrap(),
        );
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.digest(), b.digest());
    }

    #[test]
    fn every_deviation_of_a_manifest_is_refused() {
        let (small, large) = (jpeg(192, 100), jpeg(800, 5000));
        let good = Manifest::with_salt([7u8; 32], &small, &large)
            .unwrap()
            .encode();
        assert!(Manifest::parse(&good[..121]).is_err());
        let mut long = good.to_vec();
        long.push(0);
        assert!(Manifest::parse(&long).is_err());
        let mut label = good;
        label[17] = b'2';
        assert!(Manifest::parse(&label).is_err());
        // A length of zero, and one above the limit of its kind.
        for (at, most) in [(82usize, 32 * 1024u32), (118, 512 * 1024)] {
            let mut d = good;
            d[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
            assert!(Manifest::parse(&d).is_err());
            d[at..at + 4].copy_from_slice(&(most + 1).to_be_bytes());
            assert!(Manifest::parse(&d).is_err());
            d[at..at + 4].copy_from_slice(&most.to_be_bytes());
            assert!(Manifest::parse(&d).is_ok());
        }
        // Any other change gives another manifest with another digest.
        let digest = Manifest::parse(&good).unwrap().digest();
        for at in [18usize, 49, 50, 81, 86, 117] {
            let mut d = good;
            d[at] ^= 1;
            assert_ne!(Manifest::parse(&d).unwrap().digest(), digest, "{at}");
        }
    }
}
