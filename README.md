# 枢钥 · Keynest

Keynest（枢钥）是一个面向自建服务的配置管理中心，使用 Go、Iris 和 SQLite。后台页面通过 `go:embed` 随二进制一起发布；配置按项目、环境、服务组织，字段 Schema 与服务环境的结构化配置值分开管理。

## 开发运行

当前版本：`v0.5.0`。

需要 Go 1.27 或更新版本。`-d/--db`（或 `KEYNEST_DB`）为必填项，三种启动方式任选其一：

```powershell
# 1. 全部通过参数传入
go run .\cmd\keynest -d .\data\keynest.db -p "管理员密码" -s "至少32字节的随机值" -k "独立的至少32字节随机值"

# 2. 全部通过环境变量传入
$env:KEYNEST_DB = ".\data\keynest.db"
$env:KEYNEST_ADMIN_PASSWORD = "替换为管理员密码"
$env:KEYNEST_AUTH_SECRET = "替换为至少 32 字节的随机值"
$env:KEYNEST_ENCRYPTION_KEY = "替换为至少 32 字节的独立随机值"
go run .\cmd\keynest

# 3. 仅指定数据库路径，首次启动自动生成密钥并打印到控制台
go run .\cmd\keynest -d .\data\keynest.db
```

优先级为「命令行参数 > 环境变量 > 默认值」，短名与长名等价；完整清单见[环境变量与参数](#环境变量与参数)，分组说明用 `keynest -h` 查看。

配置中心默认监听 `:8080`，可用 `-a` 或 `KEYNEST_ADDR` 修改。生产环境请通过 TLS 反向代理访问，并持久化、备份 SQLite 文件。

**密钥与已有数据库**：自动生成只发生在数据库不存在时。数据库已存在时三个密钥都必须显式提供，启动前会用库内的校验记录比对：

- 加密密钥不匹配 → 拒绝启动（继续启动会导致历史配置无法解密）；
- 会话签名密钥不匹配 → 拒绝启动；确认要轮换时加 `--rotate-auth-secret`，所有登录会话会失效。

从旧版本升级的数据库首次启动时会写入校验记录，之后即可校验。`KEYNEST_ENCRYPTION_KEY` 用于加密数据库中的配置值，必须妥善备份；丢失后已保存配置无法解密。不要与数据库文件放在同一备份介质或提交到版本库。管理员密码、会话签名密钥和加密密钥都应使用独立的随机值。

**语言**：命令行输出跟随当前 shell 的 locale（`LC_ALL` > `LC_MESSAGES` > `LANG` > `LANGUAGE`），不提供应用级语言开关。默认英文；locale 为 `zh_*` 时输出中文，`C`/`POSIX` 视为未指定语言并回落英文。

### 环境变量与参数

所有启动配置都有同名参数，短名与长名等价；`keynest -h` 会按分组打印当前语言下的完整说明。

| 参数 | 短名 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|---|
| `--addr` | `-a` | `KEYNEST_ADDR` | `:8080` | 监听地址 |
| `--db` | `-d` | `KEYNEST_DB` | **必填** | SQLite 数据库路径 |
| `--admin-password` | `-p` | `KEYNEST_ADMIN_PASSWORD` | 首次启动生成 | 管理员登录密码 |
| `--auth-secret` | `-s` | `KEYNEST_AUTH_SECRET` | 首次启动生成 | 会话签名密钥，≥32 字节 |
| `--encryption-key` | `-k` | `KEYNEST_ENCRYPTION_KEY` | 首次启动生成 | 配置加密密钥，≥32 字节 |
| `--trusted-proxies` | `-t` | `KEYNEST_TRUSTED_PROXIES` | 空 | 信任的反向代理 IP/CIDR，逗号分隔 |
| `--public-url` | `-u` | `KEYNEST_PUBLIC_URL` | 空 | 本实例的规范 HTTPS 地址 |
| `--cloudflare-enabled` | — | `KEYNEST_CLOUDFLARE_ENABLED` | `false` | 发布后刷新 CDN 缓存 |
| `--cloudflare-api-token` | — | `KEYNEST_CLOUDFLARE_API_TOKEN` | 空 | Zone 级 API Token |
| `--cloudflare-zone-id` | — | `KEYNEST_CLOUDFLARE_ZONE_ID` | 空 | 目标 Zone ID |
| `--rotate-auth-secret` | — | — | `false` | 为已有数据库接受新的签名密钥 |
| `--help` | `-h` | — | — | 打印帮助并退出 |

短名只给高频项；`--cloudflare-*` 与 `--rotate-auth-secret` 语义敏感或含密钥，不提供短名。参数值会出现在进程列表与 shell 历史中，生产部署优先使用环境变量或 `.env`。

构建单二进制：

```powershell
go build -ldflags="-X main.version=0.5.0 -X github.com/shybily/keynest/web.Version=0.5.0" -o .\bin\keynest.exe .\cmd\keynest
```

构建机需要 Go 和依赖下载能力；运行机器只需部署二进制、提供 `-d` 指向的数据目录与三个密钥。

下文覆盖 Docker 部署、配置导入与管理、服务凭证、Cloudflare 刷新与 Go SDK 的完整用法。

### Docker 部署

在项目根目录创建 `compose.yaml`：

```yaml
services:
  keynest:
    image: ${KEYNEST_IMAGE:-keynest:latest}
    restart: unless-stopped
    env_file:
      - .env
    environment:
      KEYNEST_ADDR: ":8080"
      KEYNEST_DB: /var/lib/keynest/keynest.db
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - keynest-data:/var/lib/keynest

volumes:
  keynest-data:
```

在同一目录创建仅部署账号可读的 `.env`，填入独立生成的随机密钥；不要提交该文件：

```dotenv
KEYNEST_ADMIN_PASSWORD=replace-with-a-strong-password
KEYNEST_AUTH_SECRET=replace-with-at-least-32-random-bytes
KEYNEST_ENCRYPTION_KEY=replace-with-a-different-32-byte-random-key
# Optional Cloudflare cache purge configuration:
# KEYNEST_CLOUDFLARE_ENABLED=true
# KEYNEST_CLOUDFLARE_API_TOKEN=replace-with-a-zone-scoped-token
# KEYNEST_CLOUDFLARE_ZONE_ID=your-cloudflare-zone-id
# KEYNEST_PUBLIC_URL=https://config.example.com
```

镜像已内置 `KEYNEST_DB=/var/lib/keynest/keynest.db`，无需额外传 `-d`。容器首次启动若未提供三项密钥，Keynest 会生成并打印到 `docker compose logs keynest`；请立即把这些值写入 `.env` 并重启固定下来，否则重建容器会生成新密钥，导致已保存配置无法解密。数据卷已有内容时必须显式提供原密钥，启动前会校验，不匹配直接拒绝启动。

本地构建并启动：

```powershell
docker compose build keynest
docker compose up -d keynest
docker compose ps keynest
docker compose logs --tail=100 keynest
```

若部署环境使用私有镜像仓库，通过 `KEYNEST_IMAGE` 指定镜像名，不要把仓库地址写进本仓库文件：

```powershell
$env:KEYNEST_IMAGE = "shybily/keynest:latest"
docker compose pull keynest
docker compose up -d keynest
```

单独构建本地镜像：

```powershell
docker build --build-arg VERSION=0.5.0 -t keynest:latest .
```

### 自动构建与发布（GitHub Actions）

`.github/workflows/docker-publish.yml` **仅在推送 `v*` 标签时执行**（如 `v0.5.1`，建议从 `main` 分支打标签），构建镜像并推送到 Docker Hub 的 `shybily/keynest`（对应网页地址 `https://hub.docker.com/r/shybily/keynest`），每个版本推送完整版本号（如 `0.5.1`）与 `latest` 两个标签。分支 push、Pull Request 和手动触发均不会执行。

发布流程：在 `main` 分支代码就绪后打标签并推送，例如 `git tag v0.5.1 && git push origin v0.5.1`。标签名即版本号（去掉 `v` 前缀），会同时写入二进制版本和前端静态资源版本号。

首次使用前在仓库 **Settings → Secrets and variables → Actions → Secrets** 添加：

| Secret | 说明 |
| --- | --- |
| `REGISTRY_USERNAME` | Docker Hub 用户名 |
| `REGISTRY_PASSWORD` | Docker Hub 密码或 Access Token（推荐在 Docker Hub → Account Settings → Security 生成令牌，不要用账号密码） |

如需更换目标仓库，在同一页面的 **Variables** 中配置 `REGISTRY`（默认 `docker.io`，即 Docker Hub 的 Registry API 地址；注意 `hub.docker.com` 只是网页地址，不能用于登录/推送）与 `IMAGE_NAME`（默认 `shybily/keynest`），无需修改 workflow。镜像 `VERSION` 构建参数取标签版本号（如 `v0.5.1` → `0.5.1`）。部署时用 `KEYNEST_IMAGE` 指向实际推送的地址即可。

管理页面仅映射到宿主机 `127.0.0.1:8080`，本机访问 `http://127.0.0.1:8080/`；若该端口已占用，可修改端口映射左侧的宿主机端口。远程管理请使用 SSH 本地端口转发。其他加入同一个 Compose 网络的服务可通过 `http://keynest:8080` 访问 Keynest。不要直接将管理端口公开到公网；对外提供服务时应配置 TLS 反向代理。备份 Compose 卷中的 SQLite 数据库，并单独安全备份 `.env` 中的 `KEYNEST_ENCRYPTION_KEY`。Keynest 不会自动重启其他服务。

## 管理配置

管理页面按“项目 → 环境 → 服务”组织资源：

- 项目包含多个环境；删除项目会级联删除其环境、服务和密钥。
- 环境包含多个服务；删除环境会级联删除该环境下的配置和密钥。
- 新建服务时原子生成该服务的访问令牌及 RSA 密钥。
- 服务密钥可重新生成或删除；重新生成后旧令牌和私钥立即失效。
- 配置直接绑定到项目、环境和服务，并按草稿、发布版本、历史版本管理。

登录后选择项目、环境和服务，服务页提供三个视图：

- **配置文件（默认）**：以 YAML 多层级树展示当前环境配置，支持 `database.pool.maxOpenConns` 这类点分路径建树、缩进导引线、分支折叠、行号与字段索引定位；也可切换为 `.env` 平铺视图。右栏显示当前行说明、校验问题和字段索引。
- **环境矩阵**：按“字段 × 环境”对照取值，当前环境列可直接编辑，差异高亮、斜纹标出未参与对照的环境；支持跨环境保存。矩阵表头和左侧字段列在滚动时保持浮动。
- **发布历史**：查看版本差异并恢复历史草稿。

字段类型包括字符串、整数、数字、布尔、枚举、密钥和 JSON；字段可映射到 `.env` 变量名和 YAML 路径。也可导入 `.env`、YAML 或 JSON 文件，导入结果先保存为草稿，不会自动发布。宽屏下左侧资源栏常驻展开，窄屏自动收为抽屉。

草稿保存不会影响服务读取结果。发布前会校验字段路径、类型、必填值及重复映射；发布成功后产生递增版本。发布历史可恢复为草稿，再次发布后成为新版本。环境矩阵中的“允许差异”是本机偏好，保存在浏览器 `localStorage`，不会同步给团队。

### 界面主题

管理页面和登录页都提供「跟随系统 / 浅色 / 深色」主题选择器，位于顶部工具栏与登录页右上角。默认跟随系统 `prefers-color-scheme`；手动选择后写入浏览器 `localStorage` 的 `keynest.theme`，刷新后保持；切回「跟随系统」会清除覆盖。页面在 `<head>` 首屏同步应用主题，避免深色模式闪白。所有视图共用同一套语义色 token，深色模式不是只反转颜色，而是单独校准了文字、边框、按钮、Toast 与代码行的对比度。主题引导内联脚本通过精确 CSP 哈希放行，未启用 `unsafe-inline`。

### Cloudflare CDN 刷新

Cloudflare 缓存刷新默认关闭。需要时在部署环境中设置以下变量并重启 Keynest（也可用上表中的同名参数传入，参数优先）：

- `KEYNEST_CLOUDFLARE_ENABLED=true`：启用发布后的 CDN 刷新；未设置或为 `false` 时关闭。
- `KEYNEST_CLOUDFLARE_API_TOKEN`：Cloudflare API Token。
- `KEYNEST_CLOUDFLARE_ZONE_ID`：目标 Zone ID。
- `KEYNEST_PUBLIC_URL`：Keynest 的规范 HTTPS 公开地址，不带查询参数或片段。

Token 至少需要目标 Zone 的 `Zone:Read` 和 `Cache Purge` 权限，用于校验 Zone 访问权及清理缓存。Token 只从启动配置（环境变量或命令行参数）读取，不保存到数据库或后台页面。

开关开启后，Keynest 会校验配置、Token 状态及 Zone 访问权。必要配置缺失或校验无效时，Keynest 仍正常启动和发布配置，但自动暂停 CDN 刷新；暂时无法连接 Cloudflare 时会显示为不可用并定期重试校验。Token 还必须具有 `Cache Purge` 权限；若 Cloudflare 在首次实际刷新时拒绝该权限，刷新会自动暂停，修正 Token 权限后重启 Keynest。管理后台侧栏展示 CDN 状态、待刷新任务数及最近错误。

发布配置与针对该服务的三条 CDN 刷新 URL（加密配置、`.env` 渲染、YAML 渲染）会在同一 SQLite 事务中记录。刷新在后台执行，失败会保留任务并退避重试，不会回滚发布版本。此功能只清理缓存，不会自动启用 Cloudflare 缓存规则；多 Keynest 公开域名部署时，当前只刷新 `KEYNEST_PUBLIC_URL` 指定的规范地址。

### 服务读取凭证与传输加密

访问密钥随服务创建：新建服务时自动生成令牌和 RSA 密钥。凭证明文只在创建或重新生成时显示一次；数据库只保存 SHA-256 摘要和加密私钥。私钥可在后台通过管理员认证下载。读取 API 的凭证范围为项目、环境和服务。

访问凭证页按“项目 → 环境 → 服务”分组为卡片列表，右侧显示所选凭证详情与操作（查看/下载私钥、换令牌、换密钥对、全部重生成、撤销凭证）。列表支持搜索和环境/状态筛选，窄屏下详情改为全宽浮层并带遮罩与关闭按钮。新建凭证使用单独表单，只有尚未分配凭证的服务可选。

配置内容由随机 AES-256-GCM 密钥加密，再用服务公钥通过 RSA-OAEP-SHA256 加密该 AES 密钥。读取 API 只返回加密信封；SDK 使用服务私钥解密。凭证授权与内容加密是两层独立保护。下载私钥会被审计，发生泄露时撤销凭证并重新创建密钥。此加密不替代 TLS：生产环境仍必须使用 HTTPS 来认证服务端并保护访问凭证。

配置 JSON：

```text
GET /api/v1/configs/{project}/{environment}/{service}
Authorization: Bearer <token>
```

该接口响应为加密信封 JSON，不会直接返回配置明文；密钥 ID 和版本号用于 SDK 解密及客户端版本判断。

渲染已发布配置：

```text
GET /api/v1/configs/{project}/{environment}/{service}/render/env
GET /api/v1/configs/{project}/{environment}/{service}/render/yaml
Authorization: Bearer <token>
```

管理端接口以 `/api/v1/admin` 为前缀，使用登录 Cookie。登录后会话空闲 30 分钟、最长 12 小时，写操作必须同时通过 CSRF Cookie/请求头双提交和 Origin/Referer 校验。同一 IP 在 15 分钟内连续 5 次登录失败会被锁定 15 分钟，并返回 `429` 与 `Retry-After`。反向代理部署时设置 `KEYNEST_TRUSTED_PROXIES` 为代理 IP 或 CIDR，否则按直连地址限流。配置列表、草稿、发布、历史、渲染预览和访问凭证管理均由管理端鉴权保护。`GET /healthz` 提供健康检查。

## Go SDK

```go
import (
    "context"
    "log"
    "os"

    "github.com/shybily/keynest/sdk"
)

func readConfig() {
ctx := context.Background()
privateKeyPEM, err := os.ReadFile("keynest-private.pem")
if err != nil {
    log.Fatal(err)
}
client, err := sdk.New(
    "https://config.example.internal",
    os.Getenv("KEYNEST_ACCESS_TOKEN"),
    privateKeyPEM,
    nil,
)
if err != nil {
    log.Fatal(err)
}

var settings struct {
    HTTP struct {
        Port int `json:"port"`
    } `json:"http"`
}
version, err := client.Get(ctx, sdk.Address{
    Project: "my-project",
    Environment: "prod",
    Service: "my-service",
}, &settings)
_ = version
_ = settings
}
```

SDK 构造时需提供本地私钥 PEM；`Fetch` 解密后返回结构化文档；`Get` 将配置值解码到业务结构体；`Watch` 周期拉取版本变化并调用业务回调。抓取或回调失败时 `Watch` 只记录告警并在下个周期重试，不会因单次错误退出；只有传入的 context 取消才会结束。需要「首次拉取失败就拒绝启动」的业务请先调用一次 `Get`，再用 `Watch` 接管后续更新。可选的本地加密缓存通过 `sdk.Options.CacheDir` 开启，配置中心短暂不可用时继续使用上次成功获取的配置。

SDK 默认使用专用 HTTP 长连接池（`MaxIdleConns=100`、`MaxIdleConnsPerHost=32`、`IdleConnTimeout=90s`，并开启 HTTP/2 与 TCP keepalive），响应体读完后再关闭，以复用连接并减少重复握手。传入自定义 `*http.Client` 时会保留其 `Jar`、重定向策略、超时和 Transport；仅在未指定 Transport 时补充长连接池。

使用 `sdk` 包时，业务项目可将 `github.com/shybily/keynest` 作为 Go module 依赖引入。服务自身的连接密钥、配置中心地址、读取凭证和下载的私钥属于启动引导配置，不应依赖配置中心提供。

SDK 日志可接入 `slog` 或其他日志库。第三方 logger 可通过 `LoggerFunc` 适配，例如 zerolog：

```go
logger := zerolog.New(os.Stdout)

client, err := sdk.NewWithOptions(baseURL, token, privateKeyPEM, nil, sdk.Options{
    Logger: sdk.LoggerFunc(func(level sdk.LogLevel, event, message string, fields sdk.LogFields) {
        var entry *zerolog.Event
        switch level {
        case sdk.LogLevelDebug:
            entry = logger.Debug()
        case sdk.LogLevelWarn:
            entry = logger.Warn()
        case sdk.LogLevelError:
            entry = logger.Error()
        default:
            entry = logger.Info()
        }
        entry.Str("event", event).Interface("fields", fields).Msg(message)
    }),
})
```

## 当前限制

- 首版采用 SQLite 单实例，不适用于多写入节点共享同一数据库文件的部署方式。
- 发布配置不会直接修改正在运行进程的环境变量，也不会重启容器。
- `.env` / YAML 只渲染 Schema 中声明且映射的字段。
- 环境矩阵的“允许差异”只保存在当前浏览器，不跨设备或团队共享。
- 配置值加密使用单一部署密钥，暂不支持轮换；会话签名密钥可用 `--rotate-auth-secret` 轮换（会使所有登录会话失效）。
- 配置中心不管理证书、Caddy/nginx 等配置，也不执行远程部署命令。

## 验证

```powershell
go vet ./...
go test ./...
node --check web/static/app.js
go build .\cmd\keynest
```

设计原则与界面规范见 [DESIGN.md](./DESIGN.md)。配置管理采用「配置文件 / 环境矩阵 / 发布历史」三视图，访问凭证采用分组卡片列表 + 详情侧栏；交互视觉稿只在本地迭代，不纳入版本库。
