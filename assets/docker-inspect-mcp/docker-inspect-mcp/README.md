# Docker 容器巡检与配置安全审计连接器（`docker-inspect-mcp` `v1.0.0`）

| 项目 | 说明 |
| --- | --- |
| 资产版本 | `v1.0.0` |
| 依赖指令 | `python3`（`Python >= 3.10`） |
| 外部软件要求 | **无需预装任何外部软件、docker CLI 或第三方 pip 包即可启动与运行离线审计**（100% 纯 Python 标准库） |

## 工具清单（5 个）

1. `docker_list_containers`：通过本机 Docker Engine API 列出容器状态与端口映射。
2. `docker_inspect_container`：查看容器配置、特权标志、挂载点与自动脱敏后的环境变量。
3. `docker_container_logs`：抓取容器尾部日志（上限 200 行）。
4. `audit_dockerfile`：纯离线审计 Dockerfile（root 运行、`:latest` 镜像、`curl|bash`、硬编码密钥、`chmod 777`）。
5. `audit_docker_compose`：纯离线审计 `docker-compose.yml`（`privileged: true`、`docker.sock` 挂载、宿主机命名空间、明文密钥）。

## 本地自检

```bash
python3 scripts/docker_inspect_mcp.py --self-test
```
