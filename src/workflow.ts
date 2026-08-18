import { extractText, analyze, route } from "./activities/index.js";

export async function run(args: any): Promise<any> {
  const text = await extractText(args.contractText);
  const analysis = await analyze(text, args.jurisdiction);
  const decision = await route(analysis);
  return { configured: configured(), decision, analysis };
}
