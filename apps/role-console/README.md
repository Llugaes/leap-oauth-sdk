# Leap 权限管理

本目录可独立部署在 Linux。`leap-oauth-sdk 0.6.3` 为正式版，`0.6.4.dev1` 的业务入口与签名切源演练见[候选接入指南](../../README.md#按应用选择鉴权来源)。管理员在网页中按姓名、邮箱或账号搜索在职员工，确认身份后维护中央 Owner 名单。页面展示名单来源、发布状态和最近 100 次变更。业务继续从自己的固定地址读取签名文件。

## 授权

- 当前登录和员工目录由 `role_console/identity.py` 接入 Sakamoto。网页只使用同源接口。平台 Owner 来自当前员工的有效证明。平台 Owner 和部署方指定的 `operators` 能维护中央名单。旧配置中的 `managers` 保留读取，不能赋予名单管理权。
- 各业务自行决定如何使用中央 Owner 名单，业务独立授权由原系统维护。中央 Dev 和旧业务例外已退役，历史记录仍可查阅。v1 和 v2 签名名单均保留兼容字段 `"developers": []` 和 `"apps": {}`。
- `POST /api/changes` 接受 `scope=central` 和 `add-owner`、`remove-owner`。仍提交旧 Dev 操作的页面会收到 422，提交业务范围的 Owner 操作会收到 403。
- 添加角色时，服务端按搜索时的在职员工账号重新查询，核对身份指纹。移除可按已存记录操作，最后一位中央 Owner 不可移除。写入时再次核对操作人、范围和页面版本。两个管理员同时提交时，后提交的人需要刷新后重新确认。
- `role_key(User(authority, account))` 只用于已核验身份的精确匹配。Sakamoto 的来源为 `<issuer 去尾斜杠>/feishu/<tenant>`，账号使用目录返回的完整 person_key。登录、搜人和授权复核由同一个身份适配器提供。更换来源前应准备新适配器，核对每人新旧账号，先验证新来源的独立管理入口和业务读取能力。
- 历史 Owner 可通过搜索目录并选择精确账号补充资料。操作前服务端重新核对在职状态与身份指纹，单租户配置会同时关联匹配的旧摘要。移除时必须保留另一位身份已核实的中央 Owner，未知摘要不计入保底人数。

## 服务器配置

在仓库根构建镜像，或在部署机载入已验收的镜像包。运行时使用单个进程和持久的本地 SQLite 卷。服务用户为 `10001:10001`。

```sh
docker build -f apps/role-console/Dockerfile -t leap-roles:local .
```

1. 分配独立 HTTPS 站点，例如 `https://roles.example.com`。按[网页接入指南](../../README.md#新业务接入网页登录)在反向代理的 `/.well-known/sakamoto-client.json` 路径直接托管公开声明。填入在职负责人邮箱，回调使用 `https://roles.example.com/auth/callback`，`resources` 填 `[]`。其余请求反代到环回端口，保留 Host 和 Origin。搜人另需部署方提供目录只读凭据。回调访问日志要省略查询参数。
2. 准备 `/etc/leap-roles`，仅授予服务读取权限。角色签名密钥使用无口令 PKCS#8 Ed25519 PEM，公钥使用 32 字节原值的十六进制。接管既有信任时复用已钉住的角色公钥，私钥由服务器密钥托管挂载。身份源配置的签名密钥单独保管。Cookie 密钥用独立高熵随机值，跨重启持久保存。两个文本凭据文件均为单行。
3. 准备服务可写的 `/srv/leap-roles/state` 和 `/srv/leap-roles/feed`。state 权限 0700，含人员资料、历史、签名原文和待发布记录。静态站点只读挂载 feed，只暴露配置好的精确文件路径。角色摘要能被猜测，读取范围限业务客户端。
4. 在 `/etc/leap-roles/access.json` 的可选 `operators` 数组填写精确账号摘要。旧 `applications` 用于显示历史记录的名称，`managers` 只做格式校验。修改准入后重启服务。

```json
{
  "operators": []
}
```

`/etc/leap-roles/service.env` 示例

```dotenv
ROLE_ORIGIN=https://roles.example.com
ROLE_ACCESS_FILE=/config/access.json
ROLE_STATE_DIR=/state
ROLE_EXPORT_DIR=/feed
ROLE_SIGNING_KEY_FILE=/config/roles.pem
ROLE_PUBLIC_KEY=<角色公钥十六进制>
ROLE_CONSOLE_COOKIE_SECRET_FILE=/config/cookie
ROLE_CONSOLE_DIRECTORY_TOKEN_FILE=/config/directory
ROLE_CONSOLE_AUTH_ISSUER=https://auth.example.com
ROLE_CONSOLE_AUTH_TENANT=<飞书租户>
ROLE_CONSOLE_AUTH_CLIENT_ID=https://roles.example.com/.well-known/sakamoto-client.json
ROLE_CONSOLE_AUTH_RESOURCE=https://roles.example.com/.well-known/sakamoto-client.json
ROLE_CONSOLE_AUTH_AUDIENCE=https://roles.example.com/.well-known/sakamoto-client.json
ROLE_LEGACY_ENABLED=true
```

- 首次启动前固定可信签发地址和飞书租户。使用新域名从本站 `/auth/login` 发起首次授权，Sakamoto 自动登记。完成回调后再核对元数据、管理资格和目录访问。验收时手工提交次数应为零。已有部署继续沿用原 client、resource、audience、回调和 Cookie 密钥。
- 可选的 `ROLE_CONSOLE_AUTH_JWKS_URL` 和 `ROLE_CONSOLE_AUTH_API_BASE_URL` 要求使用 HTTPS。已有 v1 镜像时，填写 `ROLE_MIRROR_URL=https://replica.example.com/config/roles.jws`。镜像须支持按前一版摘要比较写入及发布证明，响应为 `application/jose` 和 `Cache-Control: no-store`。
- 只有确认该签发方的所有旧版 `StoredSite` 消费者都绑定同一租户，才填写 `ROLE_CONSOLE_SINGLE_TENANT_STORED_SITE=https://auth.example.com/feishu/<飞书租户>`。值必须精确匹配登录来源。启用后，同一次目录核验产生租户来源和原始 issuer 两个账号摘要，一起授予和撤回，页面显示一人。跨租户场景应先迁移旧消费者。历史摘要无法反推员工资料，遇到已存在的关联冲突会拒绝合并。

## 首次接管与运行

在部署机用 Bash 定义运行参数。先停止旧名单写入工具的写入，保留在线读服务。核对原站、镜像当前版本、生效期及 SHA-256 一致。从原站取当前原文存入 `/etc/leap-roles/roles.jws`，使用独立核对过的摘要初始化一次。镜像配置存在时，初始化也会核对镜像原文。已存在的数据库会拒绝再次初始化。

```bash
opts=(--read-only --cap-drop ALL --security-opt no-new-privileges
  --tmpfs /tmp:rw,mode=1777 --env-file /etc/leap-roles/service.env
  -v /etc/leap-roles:/config:ro -v /srv/leap-roles/state:/state
  -v /srv/leap-roles/feed:/feed)
docker run --rm "${opts[@]}" leap-roles:local python -m role_console.initialize \
  --import-v1 /config/roles.jws --sha256 "$VERIFIED_ROSTER_SHA256"
```

全新部署可将初始化参数改成 `--empty`。启动服务时，先核对导出目录和镜像，再切换反代中的角色文件路径。保留原 SDK URL 和已有身份文件的读取路径。运行期间只允许一个发布者写这份名单和镜像。

```bash
docker run -d --name leap-roles --restart unless-stopped "${opts[@]}" \
  -p 127.0.0.1:8187:8080 leap-roles:local
curl -i http://127.0.0.1:8187/health
```

## 发布与恢复

- 每次变更在一个事务中保存角色、人员和审计记录，唤醒发布任务。任务也在启动及每分钟执行一次。`/health` 返回 204 表示已导出当前版本且配置的镜像已核对，503 表示未就绪或需要重试。页面的已发布状态表示服务端已完成分发。各业务以 `runtime.configuration_status()` 或 `X-Leap-Auth-Roles` 的实际读回为准。
- `roles-v2.jws` 保存长期名单。内容未改就沿用相同签名和版本。v1 的 `roles.jws` 独立计数，新增授权时有效期七天，剩余两天时服务自动签发下一版。兼容副本依赖发布服务和镜像连通。中断超过剩余有效期时，旧业务会暂停使用到期的增量角色。
- 镜像失败时保留已提交的名单和待发原文，超时先回读再重试。发生冲突时，核对镜像、原站与数据库，禁止同号改写或倒退版本。两个站点和业务缓存存在同步间隔。需要紧急撤权时核对每一端实际版本，离线客户端须恢复同步或用自身的停用机制处理。
- 启动检测到旧中央 Dev 或业务例外时，服务验签已有文件，沿原流程签发仅含 Owner 的替代名单。旧审计和历史签名保留原文。若旧待发版本已送达镜像，以实读版本为前序签发下一版。若镜像仍在前一版，以该前一版签发下一版，旧草稿作废。遇到未知签名、版本冲突或镜像不可达时，发布保持待重试，`/health` 返回 503。升级后以原站和镜像读回新版本为准。
- 备份使用 SQLite 在线备份及独立的密钥托管。恢复时先隔离发布任务，核对已发行的最高版本、待发原文和镜像。要恢复历史内容，用新版本提交。服务卷缺失会阻止启动。
- 客户端在确认 v2 站点可达后改用 `SharedTrust(..., roles_version=2)`。v2 默认保留离线缓存，可选择 `roles_max_stale_seconds`。全部客户端读到 v2 且待发任务清空后，下线 v1 路由并移除 `ROLE_MIRROR_URL`，设置 `ROLE_LEGACY_ENABLED=false` 即可停止 v1 续签。

## 验证

在本目录执行。浏览器回放使用临时 HTTPS 站点、合成员工和真实 SDK，覆盖登录、同名选择、中央 Owner 变更、最后一位 Owner 保护、历史 Dev 审计和退出。可设 `HEADLESS_SHELL` 指定已安装的 Chromium headless shell 路径，`ROLE_QA_OUTPUT` 指定截图目录。

```sh
uv run --locked --extra dev python -m pytest -q
uv run --locked --extra dev --with playwright python -m pytest -q tests/browser_qa.py
```
