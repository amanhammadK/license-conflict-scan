import { llm, configured } from "../llm.js";

export async function extractText(raw: string): Promise<string> {
  // In production, call an OCR service for scanned PDFs. Here we accept text directly.
  return raw;
}

export async function analyze(text: string, jurisdiction?: string): Promise<any> {
  if (!configured()) return { risks: ["Analysis skipped (no LLM key)."], jurisdiction: jurisdiction || "unspecified" };
  const out = await llm(
    `Analyze this contract. Return JSON: {{ risks: [{{clause, severity, note}}], missingClauses: [string] }}.\n\n${text}\n\nJurisdiction: ${jurisdiction || "unspecified"}`,
    "You are a contract lawyer."
  );
  try { return JSON.parse(out.replace(/^```json/i, "").replace(/```$/i, "").trim()); } catch { return { risks: [out], jurisdiction: jurisdiction || "unspecified" }; }
}

export async function route(analysis: any): Promise<string> {
  const high = (analysis.risks || []).filter((r: any) => r.severity === "high").length;
  return high > 0 ? "legal-review" : "approved";
}
