/**
 * Fullwidth forms (U+FF01–U+FF5E) and the ideographic space (U+3000) read as
 * ASCII to people and to language models. The built-in detectors fold them to
 * ASCII before matching, so `alice＠example.com` is detected like
 * `alice@example.com`, at the same offsets.
 */
import { describe, expect, it } from "vitest";
import { createLlmGuard } from "../src/ai/index.js";
import { anonymize, detect, hasPII } from "../src/anonymize.js";
import {
  builtinDetectors,
  createPipeline,
  creditCardDetector,
  emailDetector,
  LEGACY_DETECTORS,
  redactWith,
} from "../src/engine/index.js";
import { foldWidth } from "../src/internal/width.js";
import { sanitizeForLLM, restoreFromLLM } from "../src/llm.js";
import type { PiiCategory } from "../src/types.js";

/** `text` with every printable ASCII character in its fullwidth form and spaces as U+3000. */
function fullwidth(text: string): string {
  return text.replace(/[!-~ ]/g, (char) =>
    char === " " ? "\u3000" : String.fromCharCode(char.charCodeAt(0) + 0xfee0),
  );
}

/** `text` with only its digits in their fullwidth form. */
function fullwidthDigits(text: string): string {
  return text.replace(/[0-9]/g, (char) => String.fromCharCode(char.charCodeAt(0) + 0xfee0));
}

const SAMPLES: readonly (readonly [PiiCategory, string])[] = [
  ["email", "Write to alice@example.com today"],
  ["phone", "Call (555) 010-0199 now"],
  ["ssn", "SSN 123-45-6789 on file"],
  ["credit-card", "Card 4111 1111 1111 1111 expires"],
  ["ipv4", "Host 192.0.2.10 is up"],
  ["ipv6", "Route 2001:db8::1 added"],
  ["url", "See https://example.com/profile/alice for more"],
  ["iban", "IBAN GB82 WEST 1234 5698 7654 32 please"],
  ["date-of-birth", "DOB: 1990-04-12"],
  ["passport", "Passport number: X12345678"],
  ["social-media", "Follow @alice_example on Twitter"],
  ["vin", "VIN 1HGCM82633A004352"],
  ["medical-record", "MRN: 12345678"],
  ["tax-id", "EIN 12-3456789"],
  ["bank-account", "Account number: 123456789012"],
  ["tracking-number", "UPS 1Z999AA10123456784"],
];

/** The report's input, with a phone number in a format the phone detector reads. */
const REPORTED = [
  "連絡先 alice＠example.co.jp",
  "電話 ＋１ ５５５－０１０－０１９９",
  "SSN ５５５－１２－３４５６",
  "Card ４１１１ １１１１ １１１１ １１１１",
  "Host １９２．０．２．１",
].join("\n");

describe("width folding", () => {
  describe("foldWidth", () => {
    it("returns text without fullwidth forms unchanged", () => {
      const text = "alice@example.com, 東京";
      expect(foldWidth(text)).toBe(text);
    });

    it("folds fullwidth forms to ASCII and the ideographic space to a space", () => {
      expect(foldWidth("ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ\u3000０９０")).toBe(
        "alice@example.com 090",
      );
      expect(foldWidth("！～")).toBe("!~");
    });

    it("keeps the length, so offsets carry over", () => {
      const text = fullwidth("Card 4111 1111 1111 1111");
      expect(foldWidth(text)).toHaveLength(text.length);
      expect(foldWidth(text)).toBe("Card 4111 1111 1111 1111");
    });

    it("leaves other wide characters alone", () => {
      // Halfwidth katakana and the fullwidth brackets beyond U+FF5E have no ASCII form.
      expect(foldWidth("ｱ｟｠")).toBe("ｱ｟｠");
    });
  });

  describe("detect", () => {
    it.each(SAMPLES)("finds %s written in fullwidth forms", (category, text) => {
      const ascii = detect(text, [category]);
      expect(ascii.length).toBeGreaterThan(0);
      for (const variant of [fullwidth(text), fullwidthDigits(text)]) {
        expect(detect(variant, [category])).toEqual(ascii);
      }
    });

    it("reports the offsets of the original text and the value in ASCII", () => {
      const text = "Mail ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ now";
      const [match] = detect(text, ["email"]);
      expect(match).toMatchObject({ category: "email", start: 5, end: 22 });
      expect(match?.value).toBe("alice@example.com");
      expect(text.slice(match?.start, match?.end)).toBe("ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ");
    });

    it("finds every value of the reported input", () => {
      const categories = detect(REPORTED).map((match) => match.category);
      expect(categories).toEqual(
        expect.arrayContaining(["email", "phone", "ssn", "credit-card", "ipv4"]),
      );
      expect(hasPII("電話 ＋１ ５５５－０１０－０１９９")).toBe(true);
    });

    it("leaves custom patterns to read the text as it is", () => {
      const result = anonymize("会員番号 ＡＢ－１２３", {
        enabledCategories: {},
        customPatterns: [{ pattern: /ＡＢ－[０-９]{3}/, label: "[MEMBER]" }],
      });
      expect(result.text).toBe("会員番号 [MEMBER]");
    });
  });

  describe("anonymize", () => {
    it("redacts the reported input", () => {
      const card = anonymize("Card ４１１１ １１１１ １１１１ １１１１", { preset: "pci-dss" });
      expect(card.text).toBe("Card ***************1111");
      const all = anonymize(REPORTED);
      expect(all.text).not.toContain("＠");
      expect(all.text).not.toMatch(/[０-９]/);
    });

    it("masks a fullwidth value from its ASCII form", () => {
      const result = anonymize("Card ４１１１ １１１１ １１１１ １１１１", {
        rules: [{ category: "credit-card", strategy: { strategy: "mask", keepTrailing: 4 } }],
      });
      expect(result.text).toBe("Card ***************1111");
    });

    it("tokenizes a fullwidth value and restores its ASCII form", () => {
      const { text, mapping } = sanitizeForLLM("Mail ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ");
      expect(text).not.toContain("ａｌｉｃｅ");
      expect(restoreFromLLM(text, mapping).text).toBe("Mail alice@example.com");
    });
  });

  describe("engine", () => {
    it("finds fullwidth values with the validating detectors", () => {
      const pipeline = createPipeline({
        detectors: builtinDetectors(),
        replace: { fallback: redactWith() },
      });
      const result = pipeline.transform(REPORTED);
      expect(result.text).not.toContain("＠");
      expect(result.text).not.toMatch(/[０-９]{3}/);
    });

    it("runs the prefilters on the folded text", () => {
      expect(emailDetector.prefilter?.("ａ＠ｂ．ｃｏ")).toBe(true);
      expect(creditCardDetector.prefilter?.("４１１１")).toBe(true);
      expect(LEGACY_DETECTORS.email.prefilter?.("ａ＠ｂ")).toBe(true);
      expect(LEGACY_DETECTORS.ipv4.prefilter?.("１．２")).toBe(true);
      expect(LEGACY_DETECTORS.ipv6.prefilter?.("ａ：ｂ")).toBe(true);
      expect(LEGACY_DETECTORS.url.prefilter?.("ｈｔｔｐｓ：／／ｘ")).toBe(true);
    });

    it("finds fullwidth values with the 1.x detectors", () => {
      const pipeline = createPipeline({
        detectors: builtinDetectors(undefined, { detection: "legacy" }),
        replace: { fallback: redactWith() },
      });
      const result = pipeline.transform(REPORTED);
      expect(result.text).not.toContain("＠");
      expect(result.text).not.toMatch(/[０-９]{3}/);
    });

    it("hands the replacer the original characters", () => {
      const seen: string[] = [];
      createPipeline({
        detectors: [emailDetector],
        replace: {
          fallback: (value) => {
            seen.push(value);
            return "[EMAIL]";
          },
        },
      }).transform("Mail ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ");
      expect(seen).toEqual(["ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ"]);
    });

    it("sanitizes fullwidth values in chat messages", () => {
      const exchange = createLlmGuard().begin();
      const { messages, replaced } = exchange.sanitizeMessages([
        { role: "user", content: REPORTED },
      ]);
      expect(replaced).toBe(5);
      expect(JSON.stringify(messages)).not.toContain("＠");
      expect(exchange.restoreText(String(messages[0]?.content)).text).toBe(REPORTED);
    });
  });
});
