/**
 * @module internal/width
 * @description Folding of fullwidth forms to ASCII before the built-in
 * detectors read a text.
 *
 * Fullwidth forms (U+FF01–U+FF5E) and the ideographic space (U+3000) look like
 * ASCII to a reader and to a language model, but the patterns of the built-in
 * detectors only match ASCII. `alice＠example.com` or `４１１１ １１１１ …`
 * would otherwise pass through every detector. Each of these characters is
 * one UTF-16 code unit, as is its ASCII form, so the folded text has the same
 * length and every offset found in it is an offset in the original text.
 * @internal
 */

/** A character that {@link foldWidth} changes. */
const FULLWIDTH = /[\u3000\uFF01-\uFF5E]/;

/** Every character that {@link foldWidth} changes. */
const FULLWIDTH_ALL = /[\u3000\uFF01-\uFF5E]/g;

/**
 * Distance from a fullwidth form to its ASCII character: U+FF01 − 0xFEE0 = U+0021 (`!`) and
 * U+FF5E − 0xFEE0 = U+007E (`~`), so the block maps one to one onto printable ASCII.
 */
const FULLWIDTH_OFFSET = 0xfee0;

let lastInput: string | undefined;
let lastOutput = "";

/** The ASCII character of a fullwidth form, a space for the ideographic space. */
function fold(char: string): string {
  return char === "\u3000" ? " " : String.fromCharCode(char.charCodeAt(0) - FULLWIDTH_OFFSET);
}

/**
 * Replace each fullwidth form (U+FF01–U+FF5E) by its ASCII character and each
 * ideographic space (U+3000) by a space.
 *
 * The result has the length of `text`, and the character at each offset is
 * the character of `text` at that offset or its ASCII form, so the offsets of
 * a match found in the result are the offsets of the same characters in
 * `text`. Text without these characters is returned as it is. The result for
 * the most recent text is kept: every built-in detector folds the text it
 * reads, and a pipeline runs many of them on the same text.
 *
 * @param text - The text a built-in detector is about to read.
 * @returns `text` with fullwidth forms folded to ASCII.
 * @internal
 */
export function foldWidth(text: string): string {
  if (text !== lastInput) {
    lastInput = text;
    lastOutput = FULLWIDTH.test(text) ? text.replace(FULLWIDTH_ALL, fold) : text;
  }
  return lastOutput;
}
