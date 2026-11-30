//! Folding of fullwidth forms to ASCII before the built-in detectors read a
//! text, as the TypeScript reference does (`src/internal/width.ts`).
//!
//! Fullwidth forms (U+FF01–U+FF5E) and the ideographic space (U+3000) read as
//! ASCII to people and to language models, but the detectors' patterns only
//! match ASCII: `alice＠example.com` would otherwise pass through every one.
//! A fullwidth form takes three bytes in UTF-8 and its ASCII character one, so
//! the folded text keeps, for every byte, the offset it came from: a match
//! found in the folded text is reported at the offsets of the original.

use std::borrow::Cow;

use crate::detectors::Match;

/// The ASCII character of a fullwidth form, a space for the ideographic space.
fn fold(c: char) -> Option<char> {
    match c {
        '\u{3000}' => Some(' '),
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        _ => None,
    }
}

/// A text with fullwidth forms folded to ASCII, and the way back to the
/// offsets of the original.
#[derive(Debug)]
pub(crate) struct Folded<'t> {
    text: Cow<'t, str>,
    /// For each byte offset of the folded text and for its end, the byte
    /// offset in the original. Empty when nothing was folded.
    origin: Vec<usize>,
}

impl<'t> Folded<'t> {
    /// Fold `text`. A text without fullwidth forms is borrowed as it is.
    pub(crate) fn new(text: &'t str) -> Self {
        if text.is_ascii() || !text.chars().any(|c| fold(c).is_some()) {
            return Folded {
                text: Cow::Borrowed(text),
                origin: Vec::new(),
            };
        }
        let mut folded = String::with_capacity(text.len());
        let mut origin = Vec::with_capacity(text.len() + 1);
        for (at, c) in text.char_indices() {
            match fold(c) {
                Some(ascii) => {
                    folded.push(ascii);
                    origin.push(at);
                }
                None => {
                    folded.push(c);
                    origin.extend(at..at + c.len_utf8());
                }
            }
        }
        origin.push(text.len());
        Folded {
            text: Cow::Owned(folded),
            origin,
        }
    }

    /// The folded text.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The byte offset in the original of byte offset `offset` of the folded text.
    pub(crate) fn original(&self, offset: usize) -> usize {
        if self.origin.is_empty() {
            offset
        } else {
            self.origin[offset]
        }
    }

    /// `m`, found in the folded text, at the offsets of the original. Its
    /// value stays in ASCII, as the reference reports it.
    pub(crate) fn restore(&self, mut m: Match) -> Match {
        m.start = self.original(m.start);
        m.end = self.original(m.end);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrows_text_without_fullwidth_forms() {
        for text in ["alice@example.com", "東京 alice@example.com", ""] {
            let folded = Folded::new(text);
            assert!(matches!(folded.text, Cow::Borrowed(_)));
            assert_eq!(folded.text(), text);
            assert_eq!(folded.original(3.min(text.len())), 3.min(text.len()));
        }
    }

    #[test]
    fn folds_fullwidth_forms_and_the_ideographic_space() {
        let text = "連絡 ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ\u{3000}！～";
        let folded = Folded::new(text);
        assert_eq!(folded.text(), "連絡 alice@example.com !~");
    }

    #[test]
    fn maps_offsets_back_to_the_original() {
        let text = "連絡 ａｌｉｃｅ＠ｘ．ｊｐ end";
        let folded = Folded::new(text);
        let start = folded.text().find("alice").unwrap();
        let end = folded.text().find(" end").unwrap();
        let (start, end) = (folded.original(start), folded.original(end));
        assert_eq!(&text[start..end], "ａｌｉｃｅ＠ｘ．ｊｐ");
        assert_eq!(folded.original(folded.text().len()), text.len());
        // A character that is not folded keeps its own bytes.
        assert_eq!(folded.original(3), 3);
    }

    #[test]
    fn leaves_other_wide_characters_alone() {
        let text = "ｱ｟｠";
        assert_eq!(Folded::new(text).text(), text);
    }
}
