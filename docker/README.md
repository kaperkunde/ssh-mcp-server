# Docker image

Serves Streamable HTTP on port 3000 at `/mcp`, as a non-root user. Put a TLS reverse proxy in front of it. It does not start without a token of at least 32 characters.

| Variable | Meaning |
| --- | --- |
| `SSH_MCP_HTTP_TOKEN` | Required. Clients send `Authorization: Bearer <token>` |
| `SSH_MCP_PUBLIC_HOST` | The `Host` the proxy passes on, such as `mcp.example.com` |
| `SSH_MCP_CONFIG_FILE` | Mounted connection file, default `/run/config/ssh.json` |
| `SSH_MCP_CONFIG_JSON` | The connection file's content, instead of a mount |
| `SSH_MCP_PRIVATE_KEY_BASE64` | With `SSH_MCP_CONFIG_JSON`: the private key file, base64 encoded |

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
