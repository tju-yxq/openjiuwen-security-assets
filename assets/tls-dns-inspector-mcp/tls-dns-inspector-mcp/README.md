# TLS 证书与 DNS 站点安全诊断连接器（`tls-dns-inspector-mcp` `v1.0.0`）

| 项目 | 说明 |
| --- | --- |
| 资产版本 | `v1.0.0` |
| 依赖指令 | `python3`（`Python >= 3.10`） |
| 外部软件要求 | **无需预装任何外部软件或第三方 pip 包即可启动与运行**（100% 纯 Python 标准库） |

## 工具清单（4 个）

1. `inspect_tls_certificate`：检测公网 HTTPS 站点的 TLS 协议版本、加密套件、签发机构、SAN 域名、过期时间与剩余天数。
2. `resolve_dns_records`：解析域名 IPv4 / IPv6 记录及可选 PTR 反查，标记非公网 IP。
3. `audit_https_endpoint`：带 SSRF 防护的 HTTP/HTTPS 重定向链与安全响应头（HSTS/CSP/X-Content-Type-Options/X-Frame-Options/Referrer-Policy）巡检。
4. `audit_pem_certificate_text`：离线校验 PEM 证书文本并检测是否误包含私钥块。

## 本地自检

```bash
python3 scripts/tls_dns_inspector_mcp.py --self-test
```
