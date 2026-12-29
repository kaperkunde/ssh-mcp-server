# Docker image

Serves Streamable HTTP on port 3000 at `/mcp`, as a non-root user. Put a TLS reverse proxy in front of it. It does not start without a token of at least 32 characters, or [login mode](../docs/en/reference.md#login-mode).

| Variable | Meaning |
| --- | --- |
| `SSH_MCP_HTTP_TOKEN` | Required, except in login mode. Clients send `Authorization: Bearer <token>` |
| `SSH_MCP_PUBLIC_HOST` | The `Host` the proxy passes on, such as `mcp.example.com` |
| `SSH_MCP_CONFIG_FILE` | Mounted connection file, default `/run/config/ssh.json` |
| `SSH_MCP_CONFIG_JSON` | The connection file's content, instead of a mount |
| `SSH_MCP_PRIVATE_KEY_BASE64` | With `SSH_MCP_CONFIG_JSON`: the private key file, base64 encoded |

For login mode, leave out the token and the private key, and set:

| Variable | Meaning |
| --- | --- |
| `SSH_MCP_ENCRYPTED_KEY` | The encrypted key that `keygen` prints |
| `SSH_MCP_LOGIN_URL` | Public address, such as `https://mcp.example.com` |
| `SSH_MCP_LOGIN_CLIENT_ID` | The client ID that `keygen` prints |
| `SSH_MCP_LOGIN_MINUTES`, `SSH_MCP_LOGIN_IDLE_MINUTES` | Limits of a sign-in (default 60 and 15) |
| `SSH_MCP_TRUST_PROXY` | `1` behind a proxy that sets `X-Forwarded-For` |

One sign-in attempt needs 128 MiB of memory on top of the server itself.

Mounted files must be readable by uid 1000. Example connection:

```json
{
  "default": {
    "host": "192.0.2.10",
    "port": 22,
    "username": "rescue",
    "hostKeyFingerprint": "SHA256:<43 characters>",
    "allowedLocalPaths": [],
    "pty": false
  }
}
```

Run it with a read-only root and a tmpfs for `/tmp`:

```bash
docker run --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --env-file ./env ghcr.io/OWNER/ssh-mcp-server
```
