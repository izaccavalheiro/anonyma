/**
 * @module detectors/tax-id
 * @description Detector for tax identification numbers.
 *
 * Covered:
 * - US EIN: XX-XXXXXXX
 * - US ITIN: 9XX-XX-XXXX (where second group is 50-65, 70-88, 90-92, 94-99)
 * - UK UTR: 10 digits (Unique Taxpayer Reference)
 * - EU VAT numbers: country prefix + digits/letters
 * - Australia TFN: XXX XXX XXX (shared with national-id, context disambiguates)
 * - Australia ABN: 11 digits XX XXX XXX XXX
 * - Brazil CNPJ: XX.XXX.XXX/XXXX-XX, numeric or alphanumeric (from July 2026),
 *   with valid check digits
 */

import type { PiiMatch } from "../types.js";
import { cnpjChecksum } from "../validators.js";
import { labelBefore } from "../internal/labels.js";
import { foldWidth } from "../internal/width.js";

/**
 * Brazil CNPJ as written: XX.XXX.XXX/XXXX-XX. The first twelve characters may
 * be letters since July 2026.
 * @internal
 */
const BR_CNPJ_PATTERN = /\b[A-Z0-9]{2}\.[A-Z0-9]{3}\.[A-Z0-9]{3}\/[A-Z0-9]{4}-\d{2}\b/gi;

/**
 * Brazil CNPJ without punctuation: 14 characters. Requires context.
 * @internal
 */
const BR_CNPJ_BARE_PATTERN = /\b[A-Z0-9]{12}\d{2}\b/gi;

/**
 * US EIN: XX-XXXXXXX (Employer Identification Number)
 * @internal
 */
const US_EIN_PATTERN = /\b\d{2}-\d{7}\b/g;

/**
 * US ITIN: 9XX-XX-XXXX (Individual Taxpayer ID, second group 50-65,70-88,90-92,94-99)
 * @internal
 */
const US_ITIN_PATTERN = /\b9\d{2}[\s-](?:5[0-9]|6[0-5]|7[0-9]|8[0-8]|90|91|92|9[4-9])[\s-]\d{4}\b/g;

/**
 * UK UTR: 10 digits (Unique Taxpayer Reference). Requires context.
 * @internal
 */
const UK_UTR_PATTERN = /\b\d{10}\b/g;

/**
 * EU VAT prefixes + number patterns:
 * Each EU country has a specific format, but we use a general pattern + country code prefix.
 * @internal
 */
const EU_VAT_PATTERN =
  /\b(?:AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|GB|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK)[\s-]?[A-Z0-9]{8,12}\b/g;

/**
 * Australia ABN: XX XXX XXX XXX (11 digits)
 * @internal
 */
const AU_ABN_PATTERN = /\b\d{2}[\s]?\d{3}[\s]?\d{3}[\s]?\d{3}\b/g;

/**
 * Tax ID context keywords.
 * @internal
 */
const TAX_CONTEXT_RE =
  /\b(?:tax(?:\s+(?:id(?:entification)?|number|no\.?|#|reference))?|T\.?I\.?N\.?|EIN|ITIN|UTR|VAT(?:\s+(?:number|no\.?|reg(?:istration)?|#))?|ABN|TFN|CNPJ)\s*:?\s*/gi;

/**
 * Detect tax identification numbers in `text`.
 *
 * @param text - The input string to scan.
 * @returns An array of {@link PiiMatch} objects with `category: "tax-id"`.
 */
export function detectTaxId(text: string): PiiMatch[] {
  text = foldWidth(text);
  const matches: PiiMatch[] = [];
  const seen = new Set<string>();

  const contextPositions: number[] = [];
  const ctxRe = new RegExp(TAX_CONTEXT_RE.source, "gi");
  let cm: RegExpExecArray | null;
  while ((cm = ctxRe.exec(text)) !== null) {
    contextPositions.push(cm.index + cm[0].length);
  }

  function hasContext(index: number): boolean {
    return labelBefore(contextPositions, index, 30);
  }

  function push(value: string, start: number, end: number, confidence: number): void {
    const key = `${String(start)}-${String(end)}`;
    // Tax-id patterns never produce overlapping ranges in practice.
    /* v8 ignore next */
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({ category: "tax-id", value, start, end, confidence });
  }

  let m: RegExpExecArray | null;

  // US EIN: XX-XXXXXXX — distinctive format
  const einRe = new RegExp(US_EIN_PATTERN.source, "g");
  while ((m = einRe.exec(text)) !== null) {
    push(m[0], m.index, m.index + m[0].length, hasContext(m.index) ? 0.92 : 0.8);
  }

  // US ITIN — distinctive format
  const itinRe = new RegExp(US_ITIN_PATTERN.source, "g");
  while ((m = itinRe.exec(text)) !== null) {
    push(m[0], m.index, m.index + m[0].length, 0.9);
  }

  // EU VAT — distinctive format
  const vatRe = new RegExp(EU_VAT_PATTERN.source, "g");
  while ((m = vatRe.exec(text)) !== null) {
    push(m[0], m.index, m.index + m[0].length, hasContext(m.index) ? 0.9 : 0.78);
  }

  // AU ABN — distinctive format
  const abnRe = new RegExp(AU_ABN_PATTERN.source, "g");
  // Matches count only after a label: without one, the scan is skipped.
  while (contextPositions.length > 0 && (m = abnRe.exec(text)) !== null) {
    if (hasContext(m.index)) push(m[0], m.index, m.index + m[0].length, 0.82);
  }

  // Brazil CNPJ — distinctive punctuation, and the check digits must hold
  const cnpjRe = new RegExp(BR_CNPJ_PATTERN.source, "gi");
  while ((m = cnpjRe.exec(text)) !== null) {
    if (cnpjChecksum(m[0])) push(m[0], m.index, m.index + m[0].length, 0.95);
  }

  // Brazil CNPJ without punctuation — requires context and the check digits
  const cnpjBareRe = new RegExp(BR_CNPJ_BARE_PATTERN.source, "gi");
  // Matches count only after a label: without one, the scan is skipped.
  while (contextPositions.length > 0 && (m = cnpjBareRe.exec(text)) !== null) {
    if (hasContext(m.index) && cnpjChecksum(m[0])) {
      push(m[0], m.index, m.index + m[0].length, 0.9);
    }
  }

  // UK UTR — requires context (plain 10 digits too generic)
  const utrRe = new RegExp(UK_UTR_PATTERN.source, "g");
  // Matches count only after a label: without one, the scan is skipped.
  while (contextPositions.length > 0 && (m = utrRe.exec(text)) !== null) {
    if (hasContext(m.index)) push(m[0], m.index, m.index + m[0].length, 0.85);
  }

  return matches;
}
