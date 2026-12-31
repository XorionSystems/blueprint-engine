/** Zero-dep stdio MCP transport: newline-delimited JSON-RPC on stdin -> handleMcpRequest -> stdout. Diagnostics go to stderr only. */
import { createInterface } from "node:readline";
import { handleMcpRequest, type QueryPlaneDeps, type RequestContext } from "./mcp.ts";

export async function runStdio(deps: QueryPlaneDeps, input: NodeJS.ReadableStream = process.stdin, out: { write(s: string): unknown } = process.stdout, err: { write(s: string): unknown } = process.stderr, ctx: RequestContext = {}): Promise<void> {
  for await (const line of createInterface({ input, crlfDelay: Infinity })) {
    if (!line.trim()) continue;
    try {
      const res = await handleMcpRequest(deps, line, ctx);
      if (res.body !== "") out.write(`${res.body}\n`); // notifications (202) produce no output
    } catch (e) { err.write(`${JSON.stringify({ event: "stdio_error", error: e instanceof Error ? e.message : String(e) })}\n`); }
  }
}
