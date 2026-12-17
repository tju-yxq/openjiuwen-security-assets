# 飞书企微钉钉统一告警推送连接器（`webhook-notify-mcp` `v1.0.0`）

| 项目 | 说明 |
| --- | --- |
| 资产版本 | `v1.0.0` |
| 依赖指令 | `python3`（`Python >= 3.10`） |
| 外部软件要求 | **无需预装任何外部软件或第三方 pip 包即可启动与运行**（100% 纯 Python 标准库） |

## 工具清单（4 个）

1. `webhook_preview_payload`：纯离线生成并预览飞书卡片 / 企微 Markdown / 钉钉 Markdown 载荷。
2. `webhook_send_feishu`：推送飞书交互卡片（环境变量 `FEISHU_WEBHOOK_URL`、`FEISHU_WEBHOOK_SECRET`，支持 `dry_run`）。
3. `webhook_send_wecom`：推送企业微信机器人 Markdown（环境变量 `WECOM_WEBHOOK_URL`，支持 `dry_run`）。
4. `webhook_send_dingtalk`：推送钉钉机器人 Markdown 与 HMAC-SHA256 加签（环境变量 `DINGTALK_WEBHOOK_URL`、`DINGTALK_WEBHOOK_SECRET`，支持 `dry_run`）。

## 安全边界

- 强制 HTTPS + 官方 Webhook 域名白名单（`open.feishu.cn` / `open.larksuite.com` / `qyapi.weixin.qq.com` / `oapi.dingtalk.com`），阻断任意内网 SSRF。

## 本地自检

```bash
python3 scripts/webhook_notify_mcp.py --self-test
```
