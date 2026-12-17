# TDSQL 与 MySQL 只读审计连接器（`tdsql-mcp` `v1.0.0`）

- **资产版本**：`v1.0.0`
- **依赖指令**：`python3`（`Python >= 3.10`）
- **外部软件依赖**：无（纯 Python 标准库即可启动与离线自检；如环境已安装 `pymysql` 自动优先使用以支持 TLS / `caching_sha2_password`）。
- **核心能力**：提供 6 个通用只读与审计 MCP 工具（`tdsql_health_check`、`tdsql_list_databases`、`tdsql_list_tables`、`tdsql_describe_table`、`tdsql_readonly_query`、`tdsql_audit_sql`），通过环境变量 `TDSQL_HOST` / `TDSQL_PORT` / `TDSQL_USER` / `TDSQL_PASSWORD` / `TDSQL_DATABASE` 参数化连接任意腾讯云 TDSQL / TDSQL-C 实例。
