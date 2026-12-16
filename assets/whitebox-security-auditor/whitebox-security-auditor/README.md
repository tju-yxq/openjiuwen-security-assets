# 白盒安全审计专家

源自 **AutoVulMine** 的证据分级白盒代码安全审计专家模板。

## 核心能力

1. **AST 高危 Sink 预检（`scripts/sink_prescan.py`）**：自动扫描 Python 代码中的命令注入（`CWE-78`）、动态代码执行（`CWE-94`）、不安全反序列化（`CWE-502`）、不安全 YAML 加载与危险文件删除等高危调用点，输出精确文件与行号。
2. **Source -> Sink 可达性审计（`persona/persona.md`）**：从 HTTP / WebSocket / RPC / CLI 入口追踪不可信输入至危险 Sink，剔除不可达或已被鉴权拦截的误报。
3. **漏洞证据契约校验（`--validate-finding`）**：强制校验输出 JSON 包含完整 `finding_id`、`cwe`、`cvss_score`、`cvss_vector`、`evidence_grade`、`source`、`sink` 与 `repro_steps`。
