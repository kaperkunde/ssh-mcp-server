// Healthy: the server answers, and refuses a caller without the token.
const response = await fetch("http://127.0.0.1:3000/mcp", { method: "POST" }).catch(() => undefined);
process.exit(response?.status === 401 ? 0 : 1);
