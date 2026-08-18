import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { run } from "./workflow.js";

export const server = new Server(
  { name: "end-to-end-contract-review-pipeline", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

server.setRequestHandler("list_tools", async () => ({
  tools: [
    {
      name: "review_contract",
      description: "Review a contract end-to-end: extract text, analyze risks, route",
      inputSchema: { type: "object", properties: {          contractText: { type: "string", description: "Contract text" },
          jurisdiction: { type: "string", description: "Governing law" },
      }, required: ["contractText"] },
    },
  ],
}));

server.setRequestHandler("call_tool", async (request) => {
  const { name, arguments: args } = request.params;
  if (name === "review_contract") {
    const result = await run(args);
    return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
  }
  throw new Error("Unknown tool");
});
