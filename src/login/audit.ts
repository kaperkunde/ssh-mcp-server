import { SSHConnectionManager } from "../services/ssh-connection-manager.js";
import { Logger } from "../utils/logger.js";
import { ToolError } from "../utils/tool-error.js";
import { signedInRequest } from "./session.js";

function hostOf(connectionName?: string): string | undefined {
  try {
    return SSHConnectionManager.getInstance().getConfig(connectionName).host;
  } catch {
    return connectionName;
  }
}

/**
 * In login mode, logs one line for each action on a host, also when it fails. The command is
 * logged as it was sent, so a secret typed into a command ends up in the log.
 */
export async function audited<T>(
  tool: string,
  connectionName: string | undefined,
  command: string,
  run: () => Promise<T>,
): Promise<T> {
  const request = signedInRequest.getStore();
  if (!request) return run();
  const { clientIp } = request;
  const log = (result: { exitCode?: number; error?: string }) =>
    Logger.log(`AUDIT ${JSON.stringify({ event: "command", clientIp, host: hostOf(connectionName), tool, command, ...result })}`);
  try {
    const value = await request.hold(run);
    log(tool === "execute-command" ? { exitCode: 0 } : {});
    return value;
  } catch (error) {
    const exitCode = error instanceof ToolError ? error.exitCode : undefined;
    log(exitCode === undefined ? { error: error instanceof ToolError ? error.code : "UNKNOWN_ERROR" } : { exitCode });
    throw error;
  }
}
