import { describe, expect, it } from "vitest";
import { errorResult } from "../src/tools.js";
import { PangolinClientError } from "../src/pangolin.js";
import { REDACTED } from "../src/redaction.js";

describe("errorResult", () => {
  it("redacts secrets in unexpected internal errors", () => {
    const result = errorResult(new Error("boom with Bearer abc123def456ghi789"));
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain(REDACTED);
    expect(result.content[0]!.text).not.toContain("abc123def456ghi789");
  });

  it("passes through already-redacted client errors", () => {
    const result = errorResult(new PangolinClientError("HTTP 404: not found", 404));
    expect(result.content[0]!.text).toBe("HTTP 404: not found");
  });
});
