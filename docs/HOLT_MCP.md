# holt-mcp

`holt-mcp` (`/home/dev/src/holt/mcp/server.mjs`, symlinked at `/home/dev/.local/bin/holt-mcp`) is a zero-dependency Node ESM JSON-RPC 2.0 stdio MCP server for managing Holt, its filter engine, edge runtime state, and the Discord bot (`Meal` / `1557636591579828304`).

It is registered in `/home/dev/.gemini/config/mcp_config.json` under `"holt-mcp"`.

## Security model

- Filter check and health calls hit Holt's public REST API (`https://fracit.al/_holt/*`).
- Extension mutations, Redis BYOD/ban/cache operations, and Discord API v10 admin actions run over SSH on `edge`.
- Remote Python helpers read `COMMUNITY_DISCORD_BOT_TOKEN`, `HOLYWISP_CTRL_TOKEN`, and Redis credentials strictly from `/proc/$PID/environ` of the running `abulxt-edge-wisp.service` process. Tokens never leave `edge`, never appear on command lines, and are never returned in MCP responses.
- All Discord snowflake arguments are validated against `/^\d{15,22}$/`.

## Tools (31)

### Health and filter checks
- `holt_health`: check `https://fracit.al/_holt/health` and edge `.so` status.
- `holt_filter_vendors`: list all 43 supported vendors and role weights.
- `holt_filter_check`: check one URL against one vendor or `all` (`json` or `discord` format).
- `holt_filter_bulkcheck`: paginated bulk check for comma or newline separated URLs.

### Chrome extension runtime
- `holt_ext_list`: list loaded extensions on `edge`.
- `holt_ext_install`: install an unpacked extension directory on `edge`.
- `holt_ext_uninstall`: uninstall an extension by 32-character ID.
- `holt_ext_policy`: seed `chrome.storage.managed` JSON policy for an extension.

### Edge admin (BYOD, bans, cache, logs)
- `holt_byod_list`, `holt_byod_set`, `holt_byod_delete`: manage Redis `linkroute:v1` entries.
- `holt_byod_check`: test Holt's in-process `/ask` on-demand TLS gate.
- `holt_bans_list`, `holt_ban_add`, `holt_ban_remove`: manage Redis `holt:bans:v1` IP bans.
- `holt_cache_flush`: delete all Redis `holt:fcheck:v1:*` cache keys.
- `holt_logs`: pull filtered `holt` / `fracital_bot` journald logs from `edge`.

### Discord platform admin (API v10)
- `holt_discord_app`: inspect application metadata (`id`, `name`, `bot_public`, `integration_types_config`).
- `holt_discord_commands_list`: list globally registered slash commands.
- `holt_discord_commands_sync`: clear `/tmp/fracital-bot-commands.sha256` and restart `abulxt-edge-wisp.service`.
- `holt_discord_guilds`, `holt_discord_channels`, `holt_discord_roles`: inspect servers, channels, and roles.
- `holt_discord_messages_read`, `holt_discord_message_send`, `holt_discord_message_edit`, `holt_discord_message_delete`: full channel message management.
- `holt_discord_member_get`, `holt_discord_member_role`: inspect members and add/remove roles.
- `holt_discord_mod`: kick, ban, unban, or timeout members.
- `holt_discord_audit_log`: fetch recent guild audit log entries.

## Testing

```sh
node --test /home/dev/src/holt/mcp/server.test.mjs
```
