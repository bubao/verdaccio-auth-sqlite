# 部署示例

可直接复制改用的部署文件。

| 文件                 | 用途                                                                  |
| -------------------- | --------------------------------------------------------------------- |
| `config.yaml`        | Verdaccio 完整配置示例（含 `auth.auth-sqlite` 段）                    |
| `config.docker.yaml` | Docker Compose 专用配置（storage/SQLite 均在 `/verdaccio/storage`）   |
| `Dockerfile`         | 基于 `verdaccio/verdaccio:6` 并全局安装本插件                         |
| `docker-compose.yml` | 一键启动模板（端口 4873 + named volume 持久化）                       |
| `verdaccio.service`  | systemd 单元示例，开机自启 + 崩溃重启                                 |
| `e2e/run.mjs`        | 真实 Verdaccio 端到端冒烟（版本矩阵，详见 `../doc/deployment.md` §4） |

## 快速上手（源码部署）

```bash
# 1) 准备部署目录
mkdir -p /opt/verdaccio/{data,storage}
cp examples/config.yaml /opt/verdaccio/
vim /opt/verdaccio/config.yaml      # 修改 url / password_secret 为绝对路径与随机 secret

# 2) 安装本插件与 Verdaccio（示例：同目录本地安装）
cd /opt/verdaccio
npm install verdaccio verdaccio-auth-sqlite
# 或从本仓库源码安装：pnpm install && pnpm build

# 3) 确认依赖已安装（插件首次启动时会自动建表，无需任何初始化命令）
cd /opt/verdaccio/node_modules/verdaccio-auth-sqlite  # 若为源码仓库则在仓库根
pnpm install

# 4) 前台验证后交给 systemd
npx verdaccio --config /opt/verdaccio/config.yaml
# 冒烟测试：npm adduser / npm login / npm publish（见 doc/deployment.md）

# 5) 使用示例单元
sudo cp examples/verdaccio.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now verdaccio
```

## 快速上手（Docker Compose）

```bash
cd examples
docker compose up -d --build     # 首次构建镜像并启动
# 打开 http://localhost:4873；账号需由管理命令创建（见 doc/deployment.md §6）
docker compose logs -f verdaccio
```

首次启动自动建表；SQLite 库位于 `verdaccio-storage` 卷内的
`/verdaccio/storage/verdaccio.db`。修改 `password_secret` 请先编辑
`config.docker.yaml`。发布前请确认镜像内插件已更新到最新版本
（重新 `docker compose build --no-cache`）。

## 注意事项

- `config.yaml` 与单元文件中的路径均为**绝对路径**示例；相对路径以 Verdaccio
  进程 cwd 为基准，详见 `../doc/deployment.md`。
- `password_secret` 请使用 `openssl rand -hex 32` 生成的随机值，且不要提交到
  版本库或公开示例中。
- 数据目录需保证 `verdaccio` 用户可读写（SQLite 文件权限建议 `600`）。
