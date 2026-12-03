import { describe, expect, it } from "vitest";

import { timeAgo } from "./timeAgo";

describe("timeAgo", () => {
  it("says it in the units a person reads", () => {
    const now = 1_796_308_298_000;
    expect(timeAgo(now - 2_000, now)).toBe("just now");
    expect(timeAgo(now - 38_000, now)).toBe("38 s ago");
    expect(timeAgo(now - 119_000, now)).toBe("119 s ago");
    expect(timeAgo(now - 240_000, now)).toBe("4 min ago");
    expect(timeAgo(now - 3 * 3_600_000, now)).toBe("3 h ago");
    expect(timeAgo(now - 3 * 86_400_000, now)).toBe("3 days ago");
  });

  it("never says a time in the future", () => {
    expect(timeAgo(2_000, 1_000)).toBe("just now");
  });
});
