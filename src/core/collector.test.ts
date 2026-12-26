import { describe, expect, it } from "vitest";
import { sanitizeHeaders, sanitizeSensitiveUrl } from "./collector.js";

describe("workflow evidence redaction", () => {
  it("redacts authentication headers but preserves the research identifier", () => {
    expect(sanitizeHeaders({
      Authorization: "Bearer user-token",
      Cookie: "session=private",
      "X-HackerOne-Research": "researcher",
    })).toEqual({
      authorization: "[REDACTED]",
      cookie: "[REDACTED]",
      "x-hackerone-research": "researcher",
    });
  });

  it("redacts sensitive URL query values while retaining ordinary parameters", () => {
    expect(sanitizeSensitiveUrl("https://example.com/page?access_token=secret&lang=en"))
      .toBe("https://example.com/page?access_token=%5BREDACTED%5D&lang=en");
  });
});
