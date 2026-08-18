import { describe, it, expect } from "vitest";
import { run } from "../src/workflow.js";

describe("End To End Contract Review Pipeline", () => {
  it("should execute workflow", async () => {
    const r = await run({test: true});
    expect(r).toBeDefined();
    expect(r).toHaveProperty("configured");
    expect(r).toHaveProperty("decision");
    expect(r).toHaveProperty("analysis");
  });
});
