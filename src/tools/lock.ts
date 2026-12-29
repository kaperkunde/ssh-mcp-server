import type { McpServer } from "@modelcontextprotocol/server";
import { signedInRequest } from "../login/session.js";

/** Login mode only. */
export function registerLockTool(server: McpServer): void {
  server.registerTool(
    "lock",
    {
      description:
        "End this sign-in now: forget the SSH key and close all SSH connections. " +
        "Use it when the work is done. The user has to sign in again before anything else works.",
    },
    async () => {
      signedInRequest.getStore()?.lock();
      return { content: [{ type: "text", text: "Locked. Sign in again to continue." }] };
    },
  );
}
