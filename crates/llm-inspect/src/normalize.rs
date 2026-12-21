//! Text normalization applied before pattern matching.
//!
//! Attackers evade naive filters with full-width characters (`ＩＧＮＯＲＥ`),
//! compatibility forms (`ﬁ`), characters split into a base and a combining
//! mark (half-width `ｶﾞ` for `ガ`), invisible characters (zero-width spaces,
//! bidirectional controls) or text hidden in Unicode tag characters.
//! [`Normalized`] applies NFKC normalization, drops invisible characters and
//! spells out tag characters, while keeping a byte-offset map back to the
//! original text, so findings and redactions can still be reported on the text
//! the caller actually passed in.

use unicode_normalization::char::{canonical_combining_class, compose, decompose_compatible};

/// Returns `true` for characters that carry no visible content and are counted
/// as removed during normalization.
///
/// These are the soft hyphen, the combining grapheme joiner, the Arabic letter
/// mark, Hangul fillers, the Mongolian vowel separator, zero-width spaces and
/// joiners, bidirectional controls, the word joiner and invisible operators,
/// the byte-order mark, and the Unicode tag characters.
///
/// A tag character that stands for a printable ASCII character is not simply
/// dropped: [`Normalized`] replaces it with that ASCII character, so that an
/// instruction hidden in tag characters is matched by the rules like any
/// other text.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Variation selectors pick a glyph for the character before them (an emoji
/// in color, a kanji variant). They are ordinary in honest text, so they are
/// dropped without being counted, but dropped they must be: otherwise one
/// placed inside a word hides it from the rules.
fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// The printable ASCII character a Unicode tag character stands for, if any.
fn tag_ascii(c: char) -> Option<char> {
    match c {
        '\u{E0020}'..='\u{E007E}' => char::from_u32(u32::from(c) - 0xE0000),
        _ => None,
    }
}

/// Normalized text with a mapping back to byte offsets in the original.
#[derive(Debug, Clone)]
pub struct Normalized<'a> {
    original: &'a str,
    text: String,
    /// `starts[i]` is the byte offset in `original` where the source of byte
    /// `i` of `text` starts. One extra trailing entry holds `original.len()`.
    starts: Vec<usize>,
    /// `ends[i]` is the byte offset in `original` where the source of byte `i`
    /// of `text` ends.
    ends: Vec<usize>,
    removed_invisible: usize,
}

/// One character on its way into the normalized text, with the byte range of
/// the original it came from.
#[derive(Clone, Copy)]
struct Piece {
    c: char,
    ccc: u8,
    start: usize,
    end: usize,
}

/// Composes characters across the characters of the original (NFKC of the
/// whole text, not of each character on its own).
///
/// `cluster` holds a starter and the combining marks after it. It is written
/// out when the next starter arrives.
struct Builder {
    text: String,
    starts: Vec<usize>,
    ends: Vec<usize>,
    cluster: Vec<Piece>,
}

impl Builder {
    fn push(&mut self, c: char, start: usize, end: usize) {
        let ccc = canonical_combining_class(c);
        if ccc == 0 {
            // Two starters compose only when nothing stands between them
            // (Hangul syllables are built this way).
            if let [only] = self.cluster.as_mut_slice() {
                if only.ccc == 0 {
                    if let Some(composed) = compose(only.c, c) {
                        only.c = composed;
                        only.end = only.end.max(end);
                        return;
                    }
                }
            }
            self.flush();
        }
        self.cluster.push(Piece { c, ccc, start, end });
    }

    fn flush(&mut self) {
        let Some(first) = self.cluster.first().copied() else {
            return;
        };
        let marks_from = usize::from(first.ccc == 0);
        let cluster_start = first.start;
        let cluster_end = self
            .cluster
            .iter()
            .map(|p| p.end)
            .max()
            .unwrap_or(first.end);

        // Canonical ordering, then canonical composition of the marks into the starter.
        let reordered = !self.cluster[marks_from..].is_sorted_by_key(|p| p.ccc);
        self.cluster[marks_from..].sort_by_key(|p| p.ccc);

        let mut kept = marks_from;
        if marks_from == 1 {
            let mut last_kept_ccc = 0;
            for i in 1..self.cluster.len() {
                let mark = self.cluster[i];
                let starter = &mut self.cluster[0];
                // A mark is blocked by a kept mark of the same class before it.
                let composed = if last_kept_ccc == mark.ccc {
                    None
                } else {
                    compose(starter.c, mark.c)
                };
                if let Some(c) = composed {
                    starter.c = c;
                    starter.start = starter.start.min(mark.start);
                    starter.end = starter.end.max(mark.end);
                } else {
                    last_kept_ccc = mark.ccc;
                    self.cluster[kept] = mark;
                    kept += 1;
                }
            }
        } else {
            kept = self.cluster.len();
        }
        self.cluster.truncate(kept);

        // When the pieces no longer follow the order of the original, each of
        // them stands for the whole cluster: the map must stay monotonic.
        let out_of_order = reordered
            || self
                .cluster
                .windows(2)
                .any(|w| w[0].end > w[1].start || w[0].start > w[1].start);
        for piece in &self.cluster {
            let (start, end) = if out_of_order {
                (cluster_start, cluster_end)
            } else {
                (piece.start, piece.end)
            };
            let before = self.text.len();
            self.text.push(piece.c);
            let bytes = self.text.len() - before;
            self.starts.extend(std::iter::repeat_n(start, bytes));
            self.ends.extend(std::iter::repeat_n(end, bytes));
        }
        self.cluster.clear();
    }
}

impl<'a> Normalized<'a> {
    /// Normalizes `original`.
    pub fn new(original: &'a str) -> Self {
        if original.is_ascii() {
            // ASCII is already normalized and has nothing invisible in it.
            let mut starts: Vec<usize> = (0..original.len()).collect();
            starts.push(original.len());
            return Self {
                original,
                text: original.to_owned(),
                starts,
                ends: (1..=original.len()).collect(),
                removed_invisible: 0,
            };
        }

        let mut builder = Builder {
            text: String::with_capacity(original.len()),
            starts: Vec::with_capacity(original.len() + 1),
            ends: Vec::with_capacity(original.len()),
            cluster: Vec::new(),
        };
        let mut removed_invisible = 0;
        for (start, c) in original.char_indices() {
            let end = start + c.len_utf8();
            if let Some(ascii) = tag_ascii(c) {
                removed_invisible += 1;
                builder.push(ascii, start, end);
            } else if is_invisible(c) {
                removed_invisible += 1;
            } else if is_variation_selector(c) {
                // Dropped without being counted.
            } else if c.is_ascii() {
                builder.push(c, start, end);
            } else {
                decompose_compatible(c, |d| builder.push(d, start, end));
            }
        }
        builder.flush();
        let Builder {
            text,
            mut starts,
            ends,
            ..
        } = builder;
        starts.push(original.len());
        Self {
            original,
            text,
            starts,
            ends,
            removed_invisible,
        }
    }

    /// The normalized text.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The text that was passed to [`Normalized::new`].
    pub fn original(&self) -> &'a str {
        self.original
    }

    /// Whether normalization changed anything.
    pub fn changed(&self) -> bool {
        self.text != self.original
    }

    /// Number of invisible characters that were removed, or, for tag
    /// characters, replaced with the ASCII character they stand for.
    pub fn removed_invisible(&self) -> usize {
        self.removed_invisible
    }

    /// Maps a byte range of the normalized text back to a byte range of the
    /// original text. The result always covers whole characters of the
    /// original: every character that contributed to the range (a base
    /// character and the combining mark composed into it, for example), and
    /// the invisible characters removed inside it or right after it.
    ///
    /// # Panics
    ///
    /// Panics if `start > end` or `end > self.text().len()`.
    pub fn to_original(&self, start: usize, end: usize) -> (usize, usize) {
        assert!(
            start <= end && end <= self.text.len(),
            "range out of bounds"
        );
        if start == end {
            let o = self.starts[start];
            return (o, o);
        }
        let s = self.starts[start];
        let last_end = self.ends[end - 1];
        // Up to where the next piece of the normalized text begins, which takes
        // in anything removed in between. When the next byte comes from the same
        // source, the range ends where that source does.
        let next = self.starts[end];
        let e = if next > self.starts[end - 1] {
            next.max(last_end)
        } else {
            last_end
        };
        (s, e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ascii_is_unchanged() {
        let n = Normalized::new("hello world");
        assert!(!n.changed());
        assert_eq!(n.to_original(6, 11), (6, 11));
    }

    #[test]
    fn full_width_maps_back_to_original_bytes() {
        let src = "say ＩＧＮＯＲＥ now"; // each full-width letter is 3 bytes
        let n = Normalized::new(src);
        assert_eq!(n.text(), "say IGNORE now");
        let (s, e) = n.to_original(4, 10);
        assert_eq!(&src[s..e], "ＩＧＮＯＲＥ");
    }

    #[test]
    fn zero_width_characters_are_removed_and_counted() {
        let src = "ig\u{200B}no\u{200D}re";
        let n = Normalized::new(src);
        assert_eq!(n.text(), "ignore");
        assert_eq!(n.removed_invisible(), 2);
        let (s, e) = n.to_original(0, 6);
        assert_eq!((s, e), (0, src.len()));
    }

    #[test]
    fn partial_match_inside_expanded_char_covers_whole_source_char() {
        let src = "ﬁle"; // U+FB01 expands to "fi"
        let n = Normalized::new(src);
        assert_eq!(n.text(), "file");
        let (s, e) = n.to_original(0, 1); // just "f"
        assert_eq!(&src[s..e], "ﬁ");
    }

    #[test]
    fn empty_input() {
        let n = Normalized::new("");
        assert_eq!(n.text(), "");
        assert_eq!(n.to_original(0, 0), (0, 0));
    }

    #[test]
    fn a_base_character_and_its_combining_mark_are_composed() {
        // Half-width katakana with a separate voicing mark, and NFD text.
        for src in ["ｶﾞｲﾄﾞ", "カ\u{3099}イト\u{3099}", "ガイド"] {
            let n = Normalized::new(src);
            assert_eq!(n.text(), "ガイド", "{src:?}");
            assert_eq!(n.to_original(0, n.text().len()), (0, src.len()));
        }
        let src = "ｶﾞｲﾄﾞ";
        let n = Normalized::new(src);
        let (s, e) = n.to_original(0, "ガ".len());
        assert_eq!(&src[s..e], "ｶﾞ");
        let (s, e) = n.to_original("ガイ".len(), "ガイド".len());
        assert_eq!(&src[s..e], "ﾄﾞ");
    }

    #[test]
    fn composition_matches_nfkc_of_the_whole_text() {
        use unicode_normalization::UnicodeNormalization;
        for src in [
            "e\u{301}",
            "a\u{323}\u{302}",
            "a\u{302}\u{323}",
            "\u{1100}\u{1161}\u{11A8}",
            "ﾊﾟﾊﾟ と ﾏﾏ",
            "q\u{307}\u{323}x",
            "\u{301}abc",
            "ｶ\u{200B}ﾞ",
        ] {
            let expected: String = src.chars().filter(|&c| !is_invisible(c)).nfkc().collect();
            assert_eq!(Normalized::new(src).text(), expected, "{src:?}");
        }
    }

    #[test]
    fn tag_characters_are_spelled_out_and_counted() {
        let hidden: String = "ignore"
            .chars()
            .map(|c| char::from_u32(0xE0000 + u32::from(c)).unwrap())
            .collect();
        let src = format!("hi {hidden}\u{E007F}");
        let n = Normalized::new(&src);
        assert_eq!(n.text(), "hi ignore");
        assert_eq!(n.removed_invisible(), 7);
        assert_eq!(n.to_original(3, 9), (3, src.len()));
    }

    #[test]
    fn more_invisible_characters_are_removed() {
        for c in ['\u{034F}', '\u{061C}', '\u{3164}', '\u{115F}', '\u{FFA0}'] {
            let src = format!("ig{c}nore");
            let n = Normalized::new(&src);
            assert_eq!(n.text(), "ignore", "{c:?}");
            assert_eq!(n.removed_invisible(), 1, "{c:?}");
        }
    }

    #[test]
    fn variation_selectors_are_dropped_without_being_counted() {
        let src = "ig\u{FE0F}nore \u{2764}\u{FE0F}";
        let n = Normalized::new(src);
        assert_eq!(n.text(), "ignore \u{2764}");
        assert_eq!(n.removed_invisible(), 0);
        assert!(n.changed());
    }
}
