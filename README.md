# leap-oauth-sdk

业务服务接入 Sakamoto 和 Keystone 的 Python SDK。Sakamoto 入口通过 **Feishu native v2** 验证员工 access token。Keystone 支持受信网关身份或独立网页登录。业务根据身份判断本地角色、数据范围和操作权限。

**`leap-oauth-sdk 0.7.2.dev1`** 需要 Python 3.12+。新业务可用 [AppAccess](#按应用选择鉴权来源)，已接入的服务可用 [AppAccess.existing](#存量业务接入) 继续使用原有会话和授权。

本分支是本地候选版。验证时请使用同批 wheel 和源码包。下面按版本号安装或下载的命令适用于该版本正式发布之后。

## 先选要接入的功能

| 实际需要 | 使用内容 |
| --- | --- |
| 新业务按应用切换登录、验票和委托 | [AppAccess 和 delegated_token](#按应用选择鉴权来源) |
| 保留已有路由、会话和任务 | [AppAccess.existing](#存量业务接入) |
| 统一 ASGI 员工登录验证和目录调用 | [Auth 和 Provider](#统一员工入口) |
| 已通过 Keystone 网关保护的 Web 或 MCP 员工入口 | [KeystoneAuth](#keystone)，按请求读取员工账号 |
| 新 API、MCP 或 OBO 接收端 | [首次授权自动登记](#从零发布-apimcp-或-bot-委托资源) |
| 业务自行验证 Sakamoto 的 MCP 调用 | [Resource 与 MCPBinding](#mcp-资源端) |
| 业务后台统一网页登录 | [从零接入](#新业务接入网页登录)、[WebAuth](#网页回调和续期) 或 [Keystone 独立网页登录](#keystone-独立网页登录) |
| 客户端、Bot 和安装授权 | [设备登录、委托和安装资格](#设备登录委托和安装资格) |
| 浏览器只保留随机 SID，凭据存在业务库 | [服务端会话](#服务端会话) |
| 后台选择人员 | 按需增加原生目录客户端 |
| 可选采用中央 Owner | [业务授权示例](#中央名单与业务授权)，对已验证的员工调用 `runtime.is_central_owner(user)` |
| 已有机器调用 | 独立机器 verifier；不能用于人员登录 |
| Java 后端参考实现 | [Java 接入与跨语言验收](https://github.com/Llugaes/leap-oauth-sdk/blob/main/docs/java-integration.md) |

人员接入无需复制旧人员 Principal、别名、双收、自助绑定或一次性迁移工具。旧描述已移入 [历史归档](https://github.com/Llugaes/leap-oauth-sdk/blob/main/docs/archive/README.md)。

<a id="install"></a>
## 安装

候选验收使用同批构建的 wheel 与源码包。将两个文件放在空目录中，运行 `python -m pip install ./leap_oauth_sdk-0.7.2.dev1-py3-none-any.whl fastapi uvicorn`，再用 `python -m tarfile -e leap_oauth_sdk-0.7.2.dev1.tar.gz .` 解压进入 `leap_oauth_sdk-0.7.2.dev1/examples/`。正式发布后可从 PyPI 安装指定版本。

```bash
python -m pip install "leap-oauth-sdk==0.7.2.dev1"
```

从 0.5 系列升级前请核对已退役的人员接口，见[版本记录](https://github.com/Llugaes/leap-oauth-sdk/blob/main/CHANGELOG.md)。

示例随源码包发布。运行 `python -m pip download --no-deps --no-binary leap-oauth-sdk "leap-oauth-sdk==0.7.2.dev1"`，解压 `leap_oauth_sdk-0.7.2.dev1.tar.gz`，进入 `examples/` 目录后按下文启动。

## 新业务接入网页登录

默认使用 `LEAP_WEB_MODE=direct`。员工浏览器能访问两个站点、后端之间无法互通时，用[浏览器中转登录](#浏览器中转登录)。

**直连先确认两个方向的网络。** 业务后端需要访问 Sakamoto 换票、检查会话和续期。Sakamoto 还要从签发服务所在网络匿名读取业务声明。默认取件要求域名全部解析到允许的公网地址。办公网浏览器能打开两个站点，只能证明该浏览器可达。

满足上述条件后，从业务发起首次登录。默认 Provider 提供声明，Sakamoto 核验负责人和回调，自动登记应用并建立 `feishu_native_v2` 签发配置。员工按提示确认授权。业务自己管理权限，也可以选择采用[中央 Owner](#中央名单与业务授权)。

已有受管网页沿用原客户端、回调和受众。短名资源或旧会话登录成功只验证原绑定。准备改为 `AppAccess.web` 时，单独验证新声明地址和对应的首次登录。

### 1. 一次启动声明和登录

把同版 `examples/web_login.py` 放到工作目录。准备业务 HTTPS 域名和在职负责人的公司用户名。开发和生产使用不同域名。示例把应用名固定为 `reports`，正式接入时改为自己的稳定应用名，之后切源只更新部署配置。

从部署环境的可信配置取得本组织的签发地址 `AUTH_ISSUER` 和飞书企业标识 `FEISHU_TENANT`。同一环境的应用可以共用这两个值。请在首次启动前固定它们，避免从待验证的令牌推断租户。替换下面的示例值，生产环境从密钥管理注入本业务独有的 `COOKIE_SECRET`，至少 32 字符，在重启和多副本之间保持一致。

```bash
python -m pip install "leap-oauth-sdk==0.7.2.dev1" fastapi uvicorn
export APP_ORIGIN=https://app.example.com
export APP_NAME="工单查询"
export APP_DEVELOPER=alice.dev
# 旧站可继续使用原有配置，例如 export APP_CONTACT=owner@example.com
export AUTH_ISSUER=https://auth.example.com
export FEISHU_TENANT='替换为本组织的飞书企业标识'
# 仅本地演示时在当前终端生成一次，重启复用
export COOKIE_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python -m uvicorn web_login:app --host 127.0.0.1 --port 8000 --no-access-log
```

`APP_ORIGIN` 只含 HTTPS 协议和主机名。业务反向代理保留完整路径，关闭回调查询串的访问日志。默认 Provider 已在登录保护之外提供以下路由。让 Sakamoto 从其所在网络直接 GET `https://app.example.com/.well-known/sakamoto-client.json`，应收到 HTTP 200 和如下 JSON。

```json
{
  "client_id": "https://app.example.com/.well-known/sakamoto-client.json",
  "client_name": "工单查询",
  "redirect_uris": ["https://app.example.com/auth/callback"],
  "contacts": ["username:alice.dev"],
  "resources": []
}
```

纯网页的 `client_id`、`audience` 和 `resource` 都用声明文件的完整地址，回调必须同源并逐字匹配。`APP_DEVELOPER` 填公司 username。已有 `APP_CONTACT` 优先沿用原声明，保持原绑定。`contacts` 用于识别负责人，首次登录的员工可以是其他人。首次登记失败时检查签发端返回的错误码。

- `manifest_dns_failed` 表示签发端无法解析域名。`manifest_dns_not_public` 表示默认取件遇到非公网地址。仅需网页登录且内网浏览器可达两边时可选择中转。手工提交同一地址也要从签发端取件。
- `manifest_timeout` 或 `manifest_connection_failed` 需要从签发服务侧检查网络和 TLS。匿名读取应直接返回 200 JSON，避免重定向和登录拦截。
- `manifest_owner_required` 表示首次登记时未能确认有效负责人。检查 `APP_DEVELOPER`、已有的 `APP_CONTACT` 和 `contacts`，确认账号在飞书能唯一匹配到在职负责人。遇到 `native_owner_directory_unavailable` 时，请签发方维护人检查目录服务，恢复后重试。
- `consent_revision_conflict` 表示授权页对应的登记版本已经变化。核对各实例返回的声明、审核状态和签发端版本，确认后从业务重新发起登录。

### 2. 从业务发起首次登录

用一个从未登记的业务地址验收。全新浏览器访问 `/me` 应得到 401。打开业务的 `/login`，示例用授权码和 PKCE S256 发起授权。已有中央登录可以复用，首次登录按提示完成飞书认证。未审核的应用会要求用户确认。回到 `/me` 后应看到当前员工的 `account`、`name` 和可选的 `email`。

验收时只走业务登录入口。若曾预先建应用、调用登记接口或在管理站提交声明，请换一个全新的业务地址重新验证自动登记。

### 3. 登录后核对结果

在签发服务上查询这次登录产生的记录。以下命令只做核对。

```bash
curl --fail --get "$AUTH_ISSUER/api/identity/resources/metadata" \
  --data-urlencode "resource=$APP_ORIGIN/.well-known/sakamoto-client.json"
```

核对 `issuer`、`feishu_tenant` 与启动配置一致，`audience` 和 `resource` 等于声明地址，`sakamoto_identity_contract` 为 `feishu_native_v2`，`allowed_purposes` 包含 `access`。若返回 `principal_v1`，核对原有登记及迁移进度。

短票到期后再次访问 `/me`，应返回同一员工。在本站页面发起 `fetch("/logout", {method: "POST"})` 应返回 204，再访问 `/me` 应返回 401。示例使用 `scope="current"`，仅退出本站会话。用 HTTP 客户端验收时，POST 要携带本站 Cookie 和与 `APP_ORIGIN` 完全一致的 `Origin` 请求头，缺失或不匹配会返回 403。

内置网页入口在单进程内保存五分钟的登录事务，回调只消费一次。SDK 核对 state、交换授权码并校验身份。多进程部署需让登录和回调落到同一进程，或沿用已有共享事务存储的 WebAuth 适配。缺少 `FEISHU_TENANT` 时只提供声明，补全配置后重启再登录。Cookie 模式由 SDK 中间件回写轮换结果。若单个 Cookie 超过浏览器或代理限制，使用下方的[服务端会话](#服务端会话)。

### 4. 给业务接口加权限

网页示例自带 `/orders`。先让 `APP_READERS` 留空，已登录的员工访问会得到 403。把 `/me` 返回的完整账号（例如 `alice.dev`）加入 `APP_READERS` 并重启服务，保持原密钥，再用同一浏览器访问应得到 200。多个值用英文逗号分隔。路由只做业务判断。

```python
from leap_oauth_sdk import AppAccess, Forbidden, OAuthSDKError

login = AppAccess.web("reports", origin=origin)
api.add_exception_handler(OAuthSDKError, login.error_response)

@api.get("/orders")
async def orders(request: Request):
    user = await login.require_user(request)
    if not login.account_in(user, readers):
        raise Forbidden("read_not_allowed", "A local read grant is required")
    return {"orders": []}

app = login.middleware(api)
```

`account_in` 支持将已验证员工的 `role_key(user)` 放在业务名单中，按 `(authority, account)` 精确匹配。默认 Sakamoto 单租户部署兼容原名单中的完整账号。采用其他来源时只认来源匹配的角色键。已有权限表可直接按两列精确查询，移交账号需先确认可信对应关系。业务可以选择采用[中央 Owner](#中央名单与业务授权)。

### 已有应用升级

从 0.6.3 等旧版本升级时保留原登记参数、Cookie 名称、加密上下文、密钥和会话存储。先用已有会话验证受保护请求及续期。员工登录使用原生 v2，已登记的机器调用沿用相应受众和凭据。已有独立 API 或 MCP 资源须分别核对真实资源 URI 和受众，见 [MCP 资源端](#mcp-资源端)。

## 浏览器中转登录

当业务后端和签发端无法互访，员工浏览器能打开两个 HTTPS 站点时，沿用上面的 `examples/web_login.py`。确认证书可信、业务域名已获签发方允许，签发端已启用中转。接入只登记这个部署的网页登录，开发者确认不会取得业务权限。API、MCP、委托、CLI 设备登录和定时任务沿用原有在线通道。

1. 设置上面的 `AUTH_ISSUER`、`FEISHU_TENANT`、`APP_ORIGIN`、`COOKIE_SECRET` 和 `APP_DEVELOPER`。同站各副本共用稳定密钥，环境之间分别生成。
2. 在能访问签发端的可信部署机获取 `/.well-known/jwks.json`，核对签发地址后把**公钥集合**作为 `LEAP_RELAY_JWKS` 注入各副本。轮换前先分发含新旧公钥的集合。只允许已固定的签发方与公钥。
3. 单机演示使用持久目录的绝对路径。多副本使用同一 PostgreSQL 库或独立 schema，安装 `psycopg[binary]`，授予建表权限。SDK 只保存一次性请求和会话的摘要及有效期。数据库故障时拒绝新登录和会话校验。

~~~bash
# 在可信部署机读取，分发到业务部署环境
export LEAP_RELAY_JWKS="$(curl --fail --silent --show-error "$AUTH_ISSUER/.well-known/jwks.json")"
# 在业务启动环境执行，沿用上面的配置
export LEAP_WEB_MODE=relay
export APP_DEVELOPER=alice.dev
export LEAP_RELAY_STORE="$PWD/relay.sqlite"
python -m uvicorn web_login:app --host 127.0.0.1 --port 8000 --no-access-log
~~~

4. 先用普通员工访问 `/login`，预期 `relay_developer_confirmation_required`。由配置的开发者从同一入口登录并确认一次，登记随即生效。员工再访问时确认自己的授权。每次都由浏览器把短时签名凭证 POST 到 `/auth/callback`。代理要保留 `Origin`、表单和 Cookie，关闭正文日志。回调拒绝错误站点、租户、签名、过期和重复使用。中转无需读取业务声明或查询 OAuth 资源元数据。
5. 验收 `/me`、`/orders` 授权和撤销，验证同源 POST `/logout` 后会话在所有副本失效。两端时钟应保持同步，签发时间允许最多五秒正偏差。凭证到期立即失效，本站会话最长五分钟。到期后回到登录落地页可再次经过中央会话，接口请求收到 401 时由页面导航到 `/login`。中央停用和 Owner 撤权最多滞后一个会话，本地权限按业务实时判断。采用中央 Owner 的路由可调用 `await login.is_central_owner(request)`。中转只携带本人资料和判断结果。在线搜人、后台同步和续票仍需对应接口可达。

部署身份由本站密钥、签发方、站点、租户和开发者共同决定。这些参数有变化时先在新部署核对登记和授权，再交接旧部署。普通升级保留原参数。切换传输模式需要建立目标模式的会话，可复用有效中央登录。

### 办公网 HTTP 登录与操作确认

只有签发端已允许本业务域名，且业务能接受明文站点的会话冒用和内容篡改风险时才启用。办公网页面及其 Cookie、普通请求、业务数据仍可能暴露。员工须在可信 HTTPS 窗口核对地址、开发者、操作人、项目和目标。只在该窗口填入或领取密钥。对普通 HTTP 页面、日志、URL 和返回值里的敏感数据，SDK 无法补救。

1. 安装 `python -m pip install 'leap-oauth-sdk[office-http]==0.7.2.dev1'`。沿用中转配置，保持签发端 HTTPS。为此站单独设置 `APP_ORIGIN=http://app.example.com`、`LEAP_WEB_MODE=relay` 和 `LEAP_RELAY_ALLOW_HTTP=1`。使用稳定的专用 `COOKIE_SECRET` 和共享登录存储，避免同一主机承载其他站点。
2. 仅首次启用 HTTP 中转时，由 `APP_DEVELOPER` 指定的开发者在签发端 HTTPS 窗口核对站点并填入 16 位部署指纹。同配置升级和扩容沿用原登记。普通员工、直连和 HTTPS 中转免填。浏览器须允许弹窗、Web Crypto 及写入剪贴板。HTTP 会话最长 120 秒，敏感操作超时后重新发起。普通员工无法抢先登记。

在业务容器或受信发布终端执行下列命令。终端须使用该部署的 `AUTH_ISSUER`、`FEISHU_TENANT`、`APP_DEVELOPER`、`COOKIE_SECRET` 和上面的 HTTP 中转配置。命令只在本地计算指纹，无需联网或连接数据库。使用密钥管理注入原密钥，避免将密钥放进命令行。

~~~bash
python -m leap_oauth_sdk.fingerprint
~~~

若应用自行提供站点地址且未设置 `APP_ORIGIN`，请加 `--origin http://app.example.com`，使用实际业务地址，省略路径和末尾斜杠。若无法进入容器，可由发布人员在加载相同配置的受控发布步骤运行，仅将结果交给指定开发者。现有 Python 入口 `login.actions.activation_code` 返回相同值。请勿从 HTTP 页面取值或把指纹写入公共日志。

3. 服务接入 `app = AppAccess.web("reports", origin=...)` 并挂载 `app.middleware`。浏览器加载同源 `/auth/relay.js`。业务端核验本地权限，按实际操作生成 `operation`、可读的 `context` 和完整非密输入 `payload`，确认前后传入相同参数。浏览器首次请求不带 `grant`，服务返回 HTTP 428 和 `{"relay": await app.actions.begin_action(request, **params)}`。前端调用 `LeapRelay.run(send)`，其中 `send(grant)` 把相同业务请求和可选的 `grant` 同源 POST 到原地址并返回 Fetch Response。已取得 428 时可以传第二个参数 `initialResponse`。业务端执行 `decision = await app.actions.confirm_action(request, grant=grant, **params)`，核对 `decision.username`、最新角色和目标版本，再写入。SDK 绑定本站会话、操作内容和一次性请求。不要把 `grant` 本身放进 `payload`。
4. 默认 `mode="confirm"` 只确认操作。写入新凭据时用 `mode="input"` 和 `fields={"api_key":"新 API Key"}`，从 `decision.secrets` 读取，仅允许覆盖。领取新凭据时用 `mode="deliver"`，服务生成随机回执，保存其摘要并将凭据置为待启用，返回 `{"id": key_id, "delivery": decision.deliver_secret(secret, receipt)}`。同一确认窗口最多有 60 秒领取。复制成功后 `send` 收到 `{id, receipt}`，服务须核对员工、权限、项目、凭据、有效期和回执摘要，原子地消费回执并启用。确认、复制或回执失败时保持停用，过期后重新创建。业务端负责这些持久化和授权规则。
5. 升级到 HTTPS 或更换域名时，按新站点登记，验证原账号、权限、登录和退出后停用旧入口。HTTPS 部署移除 `LEAP_RELAY_ALLOW_HTTP`。HTTP Cookie 只用于原站，已交付的凭据继续禁止回看。

## 业务账号与旧授权

同一登录来源内可使用 `(user.authority, employee_account(user))`，新授权优先采用签发方验证的 `username`。展示用姓名和邮箱，部门可空。`user.account`、`sub` 和原始目录键继续承载现有协议值，已有短票缺少用户名时可按原键使用。只要签发方确认同一账号，切换企业邮箱域名不会改变授权。

从 `leap_oauth_sdk` 导入 `employee_account`、`employee_aliases`，从 `leap_oauth_sdk.shared` 导入 `role_keys`。同一来源可用 `employee_aliases(user)` 和 `role_keys(user)` 核对已有权限。跨来源请使用下文的 `company_account(user)`，将归属与本次任职的授权分开核对。授权仍要复核在职状态和原绑定，撤权应在同一事务里清理已核准的两种键。来源、旧键归属或企业账号存在冲突时先解决冲突。`account_migration.plan_employee_migration` 根据可信目录出具核对结果，只有 `matched` 才能自动迁移。机器凭据、授权码和后台任务的令牌存储继续沿用原协议。

## 按应用选择鉴权来源

`AppAccess` 按应用名选择本机 Provider。默认来源是 Sakamoto。首次引入时由业务确定受保护的路径与本地权限，部署方提供可信配置。SDK 负责发现文档、登录与回调、续期和退出、请求验票、委托换票与来源校验。已有 `WebAuth`、`Auth(provider)`、`Resource` 及自定义协议仍可独立使用。直接构造固定验证器的业务需要先迁到动态入口。

| 业务调用 | 本地 Provider 操作 | 操作返回值 |
| --- | --- | --- |
| `AppAccess.web("reports", origin=...)` | `app.web(origin=...)` | 提供 `middleware(app)` 和异步 `require_user(request)` 的网页登录适配器 |
| `AppAccess.api("reports", resource=...)` | `app.api(resource=...)` | `ResourceEndpoint`，含精确资源、签发地址和 `Auth` 或 `Resource` |
| `AppAccess.mcp("reports", resource=...)` | `app.mcp(resource=...)` | `ResourceEndpoint`，用 `Resource` 提供本人证明和已验证的 OAuth 客户端 ID |
| `AppAccess.obo("reports", resource=...)` | `app.obo(resource=...)` | `ResourceEndpoint`，用 `Resource` 验证委托证明，`check_delegation(actor)` 校验委托方及来源 |
| `delegated_token("reports", subject_token=..., target=...)` | `app.exchange(subject_token=..., target=...)` | 可直接发给指定 HTTPS 目标的 Bearer 字符串 |

**如何换源。** 在部署环境中安装可信适配包，配置下文的[显式签名清单](#显式签名清单与本地-provider)和本地允许列表。先选 `sakamoto`，确认服务已加载当前修订号。切换时为同一应用发布更高修订号的签名清单。原请求沿用进入时的版本，新请求使用生效版本。换源后按新来源完成授权。原账号权限、浏览器会话和各服务收到的票要分别核对。

**如何验收。** 冻结业务文件与依赖，记录摘要并在两种来源下复用。检查 `/login`、回调、`/me`、`/orders`、续期和退出。对 API 和 MCP 核对发现地址、401、403、授权成功与实际工具结果。OBO 双端用源票换目标票并请求业务，源票直达目标或委托方不符须拒绝。换源后旧票、未完成的旧回调和异源同名账号均须拒绝。再发布一个更高版本切回原来源。

### 存量业务接入

保留原来的回调地址、Cookie 名和密钥、会话存储、客户端标识、权限表及任务命令。将原有的登录和验票装配放在同一个应用入口。下面的 `settings` 是已有的 `BrowserSettings` 或返回配置的无参函数，`trust` 为下文的 `SharedTrust`。

```python
from leap_oauth_sdk import AppAccess

access = AppAccess.existing("reports", features=("bearer",), trust=trust)
site = access.bearer_site(settings)
app.add_middleware(access.middleware)

async def current_employee(token):
    identity = await site.current().verify(token)
    return identity.user
```

| 原入口 | features 的取值 | 使用方式 |
| --- | --- | --- |
| 浏览器会话 | `cookie`、`stored` 或 `bearer` | 使用 `access.browser`、`access.stored_site(...)` 或 `access.bearer_site(...)` 接续原会话 |
| API、MCP 与网页管理端 | 按需组合 `resource`、`browser`、`directory` | `access.resource`、`access.resource_browser`、`access.directory(authority=...)` |
| 设备码与网页登录并存 | `portal` | `access.portal` 管理凭据格式、设备授权和本人验票 |
| 设备端、服务端换票 | `client` 或 `delegation` | 让设备会话或委托客户端共用 `access.runtime`，以 `with access.pin():` 包住一次任务 |

`features` 在接受新清单前检查插件提供的方法。额外操作写入 `requires=(...)`。绑定对象留在应用，`.current()` 放在请求或任务内调用。长驻服务的中间件固定本次来源，下一次请求读取新版本。短命 CLI 传入 `short_lived=True`，沿用本机签名缓存。登录后的角色判断和授权操作仍由业务执行。

### 当前用户和人员资料

员工登录、目录候选和授权名单都使用 `User` 的 `authority` 与 `account`。例如登录只返回 `Case.Name2` 时，Provider 交付 `User("office", "Case.Name2")`。姓名、邮箱、头像和部门均可缺省。页面优先显示姓名和邮箱，两者都缺失时才显示账号。角色、在职状态和是否可撤销由对应接口单独给出。

~~~python
from leap_oauth_sdk import User, complete_profiles, user_profile

async def me(request):
    user = await login.current_user(request)
    return {"name": user.display_name, "email": user.email, "label": user.label}

async def members(accounts, directory):
    users = [User(directory.authority, key) for key in accounts]
    profiles = await complete_profiles(users, lookup=directory.lookup_many)
    return [{"account": p.account, "name": p.display_name, "email": p.email} for p in profiles]
~~~

`Auth.current_user` 用本次请求中已验证的员工和同来源的可见目录补全资料。并发调用共享同一份结果。使用 `AppAccess.current_user` 时，提供 `current_user` 的网页插件和资源入口自动使用它。只实现 `require_user` 的网页插件继续返回登录资料。原来的 `require_user` 只负责认证，授权判断和定时任务无需查资料。

已有目录候选可直接用 `user_profile(candidate)`，登录后还可调用 `await complete_profile(user, lookup=directory.lookup_many)`。读目录的函数绑定本次查看人的可见范围，接收关键字参数 `accounts`，返回 `LookupResult` 序列。批量查询按同一来源的精确账号去重，每批最多 100 人。姓名和邮箱齐全就跳过查询。部门为空时 `department_path` 为 `()`。异步展示查询共用两秒超时，插件应使用非阻塞 I/O 并设置网络超时，目录失败、同一账号重复、来源冲突或账号不匹配时保留已有资料。结果按原顺序返回，跨请求重新读取。

保留旧会话的网页使用 `await access.site_profile(site, user)`。外部服务要求真实邮箱时可传 `require_active=True`，仅从在职目录记录补充资料，调用方仍须检查邮箱有效。`await access.site_owner_accounts(site)` 返回通过签名名单核对的账号集合和完整性标记，供已有服务端会话的成员页回显。

搜索和展示资料仅供选择人员。新增权限时用原始账号重新调用 `resolve_for_grant`，对要求在职的业务传入 `require_active=True`，有绑定时核对 `expected_binding`。撤销按业务授权记录操作，已离职人员也应能移除。姓名、邮箱和部门缺省不改变现有角色。

### 账号迁移

业务有成员表时，权限、项目、历史任务和投递继续关联原成员。跨来源查人用公司范围和已核实的 `username`。只有一个签发方时，`(user.authority, employee_subject(user))` 仍适合追溯原始凭据。同源旧票在验签通过、绑定一致且无停用或冲突时可沿用已有授权。`employee_account` 有时会返回原始账号，切源时用 `company_account` 取严格结果。

~~~python
from leap_oauth_sdk import company_account, company_role_key

actor = await auth.require_employee(request)
employee = company_account(actor.user)
if employee is not None:
    member = members.lookup(employee.scope, employee.username)
    allowed = member is not None and member.permits(action, generation=employee.generation)
    owner_index = company_role_key(employee)
~~~

只传 SDK 已验员工或受信目录刚复核的结果。`User` 是资料对象，业务应从可信适配器取得。只提供用户名的目录可返回 `User(authority, name, username=name)`。与原主体绑定一起检查，精确比较小写公司账号。姓名、邮箱、头像、部门及未核实的请求参数都不能用于认领。返回 `None` 时只走原来源的已有绑定。冲突、停用、来源不受信返回 403，签名数据不可用时保留原会话、原单和任务并按 503 重试。

部署方在原有来源验证和签名清单之外，按需设置 `LEAP_EMPLOYEE_TRUST`。下例的公钥替换成部署方独立核实的名单验签公钥，`authorities` 填入允许共同识别员工的精确来源。默认继续使用原登录方式。

~~~json
{
  "scope": "example",
  "authorities": ["https://auth.example.com/feishu/tenant", "directory.example"],
  "location": "https://auth.example.com/sdk/employment.jws",
  "public_key": "<32 字节公钥的十六进制>"
}
~~~

1. 先对在用成员做只读核对。用 `leap_oauth_sdk.account_migration.plan_company_migration(existing_accounts, before=old_candidates, after=new_candidates, old_authority=source, new_authority=target)`，两端均提供完整、权威的 `Candidate` 列表。逐项处理缺名、重名、停用、重聘和双键已占用。旧 `plan_accounts` 仍提供基于完整邮箱的人工核对结果。任何匹配都不能直接产生授权。
2. 保留原始来源和成员存储主键，给已核实成员增加唯一的公司账号索引。新授权记录本次 `generation`，旧授权按 0 读取。平面权限表可使用 `access_key`。离职时由可信流程登记停权，重聘后只恢复历史归属，业务成员权限、中央 Owner 和个人委托都要重新授予。机器身份按原授权单独处理。用户名相同无法推断中间是否离过职。重聘后的凭据须有晚于重聘记录的原始登录时间，秒级时间相同请重新取得证明。提供自定义网页登录时使用 `verified_employee(request)` 返回已验的 `VerifiedEmployee` 和 `issued_at`。Keystone 的会话读取器可返回 `(user, expires_at, issued_at)`，原二元组兼容连续在职员工。
3. 切换前先升级所有写入方，检查同一成员的授权版本、撤销和冲突。按原单号续传、保存原回执，未知发送结果先核单。实际执行、下载、重试与写入前重新核对本次证明及当前授权。切回也要沿用同一份最新数据。设备登录按来源分开保存，首次使用另一来源时需该来源接受的凭据。
4. 清单支持 HTTPS 或可信本地绝对路径。联网读取按 15 秒复核，超过 60 秒缺少有效更新时暂停依赖该证据的访问。高权名单写入前调用 `runtime.refresh_roles_for_write()`，版本不一致时等待两份清单对齐。应用仍可自行选择接入中央 Owner。纯中转站点可单独配置 `"location": "relay"`，省略 `public_key`，使用原中转登录公钥，先启用签发端的任职证明。此模式仅核实当前交互式员工。先让签发端随会话返回证明，等旧版短会话自然过期后再启用中转信任，缺少证明的旧登录不能获得跨源授权。HTTP 会话最长 120 秒，HTTPS 最长 300 秒。其他任务入口使用已签名的独立清单。

### 已有站点切换浏览器中转

已有独立中转路由改用 `RelayLogin.for_app("reports", origin=origin, success_path="/admin")`。它和其他员工入口读取同一份签名选择，每次请求固定一个版本。只用当前签发端的应用仍可使用 `RelayLogin.from_env(...)`。首次切到不同来源需通过该来源登录，切回时可复用仍然有效的原会话。

本地安装的适配器实现 `web.relay(origin=..., success_path=..., store=...)`。复用 SDK 的中转协议时，构造 `RelayLogin` 并指定 `username_authority` 为已独立核实的来源，配置该来源的签发地址、单独的验签密钥、租户及重放存储。需要签发方支持同一套短时签名、精确回调与请求绑定，办公网 HTTP 还需要可信确认窗口。用户名来源的声明要求 `sub == username`、`central_owner=false`，禁止夹带其他来源的人员绑定；原生声明仍严格校验飞书主体。用户名以外的公司任职和中央权限由受信的独立签名清单提供。纯离线站点需自行同步受信本地副本及其更新，缺少可验的任职或权限证据时暂停对应授权。不能将能提供用户名等同于支持浏览器中转或自动续期。

### 已有员工入口与人员目录

```python
from leap_oauth_sdk import Auth, SakamotoProvider

# sso、reader 和账号来源沿用现有注册信息
local = Auth(SakamotoProvider(sso, authority="employees-v2", directory=reader))
auth = Auth.for_app("example", default=local)
app.add_middleware(auth.middleware)

async def me(request):
    employee = await auth.require_employee(request)
    return employee.user

async def select_member(request, query):
    return await auth.directory.search(request, query=query)
```

`Auth.for_app` 使用已登记的 `auth.entry` 工厂，工厂返回一个 `Auth` 或 `Resource`。可用 `require_actor` 取得调用方，在员工路由使用 `require_employee`。业务仍应核对当前角色、目标和数据范围。只在请求期使用证明，授权写入前使用 `require_current()`。更换账号来源或账号格式时，先按可信对应关系核对并迁移存量角色与下游绑定。

### 本地 Provider

使用 `for_app(name, requires=(... ,))` 声明应用实际需要的操作。对状态对象使用 `runtime.bind("web.stored", StoredSite, settings, ...).current()` 或 `runtime.bind("web.bearer", BearerSite, settings).current()`，两个类型来自 `leap_oauth_sdk.sites`。对无状态操作使用 `runtime.call(operation, default, *args, **kwargs)`。SDK 只将参数传给选定的实现，未登记的操作会被拒绝。用 `runtime.middleware` 绑定整个 HTTP 请求，定时任务和客户端用 `with runtime.pin():` 包住一次操作。已在 `ApplicationAuth` 中绑定的请求无需再次包裹。

适配包在本机声明入口。包内的 `build_for_app(app_id)` 返回一个 `Provider`。应用需要哪些操作就提供哪些，调用端和接收端可以分开部署。以下名称代表适配包自己的实现。处理器从受信部署配置中读取本来源参数。

```python
from leap_oauth_sdk import Provider

def build_for_app(app_id):
    adapter = load_local_adapter(app_id)
    return Provider("company", {
        "app.web": adapter.web,
        "app.api": adapter.api,
        "app.mcp": adapter.mcp,
        "app.obo": adapter.obo,
        "app.exchange": adapter.exchange,
    })
```

`ResourceEndpoint` 默认提供精确路径的 OAuth 资源发现。专用声明可由 Provider 传入 `discovery` 包装器。MCP 的 `VerifiedResource` 可由适配器显式传 `client_id=`，不透明凭据也能绑定调用方。委托策略与 MCP 的 `authorize(user)` 允许同步或异步函数，通过时返回 `None`，拒绝时抛 `Forbidden`。返回布尔值会被拒绝。

需要同时支持旧入口时，提供 `auth.entry` 等原有操作。也可以由部署初始化代码调用 `runtime.configure(source, providers=(provider,))`。同一应用只启用清单当前选中的来源。凭据、配置公钥和适配代码由部署管理。

```toml
[project.entry-points."leap_oauth_sdk.providers"]
company = "installed_provider:build_for_app"
```

### 公共配置

部署方可以把 HTTPS 目录和两把 Ed25519 公钥放进业务私有配置模块，新业务只需在第一次读取运行时前调用一次。外部使用者按需启用。显式传给 `configure` 的签名清单和原有环境变量配置优先生效。

```python
from leap_oauth_sdk import SharedTrust, for_app

runtime = for_app("example")
trust = SharedTrust("https://auth.example.com/config", provider_public_bytes, roles_public_bytes)
runtime.use_shared(trust)  # 短命进程改用 runtime.use_shared(trust, short_lived=True)
```

服务冷启动先读签名缓存，后台立即拉取，默认每 60 秒更新。短命进程第一次读取会同步检查，缓存有效期内复用已有结果。用 `runtime.configuration_status()` 查看当前来源、版本、角色版本和 SDK 版本。健康接口可附加 `runtime.configuration_headers()`。来源为 `seed` 时使用内置 Sakamoto 校验流程，`remote` 表示已读到远端版本，`cache` 表示复用已验证的配置。

- `provider.jws` 使用下文的来源清单，`apps` 填 `["shared"]`，从版本 2 起递增。默认配置保留版本 1 作为 Sakamoto 离线启动基线。部署方安装插件并设置 `LEAP_AUTH_PROVIDERS` 后，公共目录使用严格模式，按本机允许的插件和应用所需的操作验收来源。没有有效清单或缓存时返回配置不可用。
- 角色清单使用独立的签名密钥和版本号。`owners` 保存 `role_key(user)` 返回的精确账号摘要。摘要可以被猜测，请控制读取范围。v1 和 v2 均保留兼容字段 `developers: []` 和 `apps: {}`。开发者权限由业务自己管理。

显式的应用清单只替换来源选择，已启用的公共名单继续用独立的公钥、缓存和轮询周期。`LEAP_AUTH_SHARED_LOCATION` 可指定公共目录，`SharedTrust.roles_location` 或 `LEAP_AUTH_ROLES_LOCATION` 可单独指定名单目录，环境变量优先。目录支持固定 HTTPS 地址或本机绝对路径。沿用已设置信任根，迁移时先核对签名和修订。`runtime.configure(None)` 用于显式重置整个运行时。

#### 中央名单与业务授权

**业务自行决定是否采用中央 Owner，以及开放哪些操作。** 只需要统一登录时，验证员工后直接查询业务自己的权限表。登录成功、应用登记和读取公共配置都不会自动写入或改变业务角色。

采用中央 Owner 时，向部署方获取可信的配置目录和两把公钥，在启动时一次性配置相应应用的运行时。已使用公共配置的业务直接调整原来的 `SharedTrust` 初始化。

```python
from leap_oauth_sdk import SharedTrust, for_app

runtime = for_app("example")
runtime.use_shared(SharedTrust(
    "https://auth.example.com/sdk", provider_public_bytes, roles_public_bytes,
    central_owners=True,
))
```

在每次员工本人请求里，用 `user = await login.require_user(request)` 取得已验证的身份。运行时与登录入口使用相同应用名。假设 `local_owner` 是本站查到的授权，下面两种策略按需选一种。

| 业务规则 | 判断 |
| --- | --- |
| 只认本站 Owner | `is_owner = local_owner` |
| 同时认可中央 Owner 和本站 Owner | `is_owner = local_owner or runtime.is_central_owner(user)` |

`central_owners=True` 要求以当前已验签名单为准，名单缺失或撤销后不能用旧票的 `platform_owner` 恢复权限。默认值 `False` 兼容旧证明。显式调用 `runtime.is_central_owner(user)` 仍会查名单，旧接口 `runtime.roles(user, local_owner=...)` 也会合并中央 Owner。只认本地授权的业务直接使用第一种判断。

从 `0.6.0` 升级时，如果业务曾依赖中央 Dev，请先把仍需保留的开发者权限授予对应的本地账号。本版继续校验旧名单的完整签名，`is_central_developer(user)` 和 `roles(...).central_developer` 均返回 `False`。`developer` 只取 `local_developer=True`，`exclude_developer` 不影响本地授权。升级前请核对[版本记录](https://github.com/Llugaes/leap-oauth-sdk/blob/main/CHANGELOG.md)。

受保护的中央 Owner 名单页可使用 `runtime.central_owner_accounts(reader, authority=authority)` 或异步的 `await runtime.central_owner_accounts_async(reader, authority=authority)`。内置来源的 `reader` 为 `DirectoryClient`，authority 必须是精确的 `issuer/feishu/tenant`。其他来源允许 `reader=None`，由插件的 `directory.owners(authority=...)` 返回 `revision`、`authority` 和 `accounts`。插件须返回同一版本的完整名单，账号摘要按实际来源逐个核对。响应的版本、租户账号摘要及可选旧 issuer 别名必须与当前验签 v2 名单一致。接口仅用于展示，错误抛出 `OAuthSDKError`，不得用于授权。

成员权限变更前，在业务写锁之外调用 `runtime.refresh_roles_for_write()`，成功后在业务写锁内重新判断现有授权。启用中央 Owner 时必须读取并应用新鲜且已生效的 v2 名单，读取失败、签名冲突或回退时抛出 `Retryable`。未启用中央 Owner 时该方法不执行任何操作。异步应用可通过线程调用此同步方法。

原生票先用业务配置的 `NativeAccessTokenVerifier` 验证，再把得到的 `NativeIdentity` 传给 `runtime.is_native_owner(identity, platform_owner=...)`。接口只接受本人 access 票。`runtime.is_native_owner_probe(identity, platform_owner=...)` 只用于受托资格探测，要求签发的 `sakamoto_platform_owner_probe` 为真，不能授权业务访问。两者均按当前名单重新判断，不应缓存授权结果。默认按精确 `issuer/feishu/tenant` 与人员键匹配。对已确认的单租户旧 `issuer` 名单，可显式设置 `single_tenant_authority` 为完整的 `issuer/feishu/tenant`，并仅允许业务验票器接收该租户。

#### 长期角色名单

`SharedTrust` 默认读取 `roles-v2.jws`（`typ=leap-roles-v2`）。v2 名单随变更重新签发，缓存、签名类型和版本号与 v1 各自独立。仍在运行自有 v1 发布源的部署可以显式设置 `roles_version=1`。采用中央 Owner 的业务请使用 v2。

v2 消费端离线时默认沿用最近一次有效名单，撤销随新版本同步生效。需要限制离线使用时间时，可指定 `roles_max_stale_seconds`，建议大于正常轮询间隔。计时从最近一次成功拉取并验证同版原文或更高版本开始。超时后，启用了 `central_owners=True` 的应用仅保留业务授权，使用兼容模式的应用还可显式提供当次平台证明。此选项无法识别一直返回相同旧版的站点。

管理员通过 Sakamoto 配置中心维护中央 Owner。SDK 按已配置的信任根读取签名名单。业务只采用自己配置的授权策略。

#### 旧目录调用迁出

日常查找、回显和授权复核使用 `Auth.directory` 或现有 v2 目录适配器。已接入 `MemberService` 的业务可以把自己的目录实现作为 `MemberDirectory` 传入，沿用成员存储、Owner 校验和变更审计。如需回放旧人员绑定导出或旧映射，使用归档工具与 0.6.4 的隔离环境。未来跨身份源的离线核对继续使用 `account_migration.plan_accounts`。

### 显式签名清单与本地 Provider

把以下字段写入 JSON，使用当前部署的时间窗口替换示例时间。时间使用 UTC Unix 秒，应用名精确匹配，版本支持 `X.Y.Z` 和 `X.Y.Z.devN`。先发布当前来源的有效清单，确认所有实例能读取它，再提高 revision 并设置新的来源和生效时间。

```json
{
  "revision": 1,
  "apps": ["reports"],
  "provider": "sakamoto",
  "minimum_sdk_version": "0.6.5",
  "effective_at": 1800000000,
  "expires_at": 1800604800
}
```

在签发端使用 Ed25519 PEM 私钥和新的输出文件名。将命令打印的公钥单独部署给应用，发布生成的紧凑 JWS 原始字节。后续每次变更都使用更高版本，包括切回原来源。

```sh
python -m leap_oauth_sdk.sign_manifest provider.json --key signing.pem --out selection.jws
```

| 部署项 | 用途 |
| --- | --- |
| `LEAP_AUTH_MANIFEST` | 固定 HTTPS 对象地址或本机绝对文件路径 |
| `LEAP_AUTH_PUBLIC_KEY` | 受信 Ed25519 公钥的 64 位十六进制文本 |
| `LEAP_AUTH_PROVIDERS` | 逗号分隔的已安装插件名。内置 Sakamoto 始终可选 |
| `LEAP_AUTH_CACHE_DIR` | 本地可写持久目录，默认 `~/.cache/leap-auth`。不同环境使用各自公钥和目录 |
| `LEAP_AUTH_POLL_SECONDS` | 默认 300 秒。0 表示只在启动或显式刷新时读取 |

首次加载时读取受信配置，短进程复用时限内的本地缓存，长进程后台轮询。显式 `runtime.refresh()` 后可检查 `runtime.snapshot().name` 和 `.revision`。缓存按公钥和应用隔离，每次从磁盘加载都重新验签。临时断网、错误签名、未知来源、能力不齐、修订号回退或同号异文会保留仍然有效的上次配置。配置过期且没有有效替代时拒绝认证，HTTP 中间件返回 503，保留用户凭据。计划切换要给各实例预留更新窗口，监控实际生效版本。新来源的会话、账号数据和跨服务调用需在隔离环境验收。

## 统一员工入口

一个受保护的 ASGI 应用在启动时选择一个 Provider。`auth.middleware` 管理请求生命周期，路由或依赖调用 `await auth.require_user(request)` 才执行认证。登录、回调和公开页面可以与受保护的页面共存。应用负责将原有 `OAuthSDKError` 转成 HTTP 响应，并执行本地角色、CSRF 和写入权限检查。

~~~python
from leap_oauth_sdk import Auth, SakamotoProvider, employee_account

# 启动时装配。sso 是原有 BrowserSSO，reader 是可选的 DirectoryClient。
provider = SakamotoProvider(sso, authority="employees-v2", directory=reader)
auth = Auth(provider)
if settings.member_management_enabled:
    auth.directory.require("search", "resolve_for_grant")
application = auth.middleware(app)  # 交给 ASGI 服务器

# 路由中的调用与 Provider 无关。
async def current_user(request):
    user = await auth.current_user(request)
    return {"account": employee_account(user), "display_name": user.display_name, "email": user.email}

async def add_member(request, account, expected_version):
    actor = await auth.require_employee(request)
    roles.require_owner(actor)  # 应用自己的授权和 CSRF 策略
    verify_csrf(request)
    target = await auth.directory.resolve_for_grant(request, account=account)
    return members.add(actor, target, expected_version=expected_version)
~~~

- **Sakamoto**。上例使用浏览器 Bearer，每次请求通过 `BrowserSSO` 在线检查。纯员工 API 改传 `SakamotoProvider(verifier, authority=..., client_id=...)`，需要原生访问验票器，拒绝带浏览器会话的票。两个入口均只接受指定客户端的直接员工。服务凭证、委托访问和资格探测走各自的原有接口。
- **浏览器 Cookie**。将上例的 `sso` 换成 `BrowserCookie(manager, "session", serialize)`，从顶层导入 `BrowserCookie`。`manager` 是原有 `CookieSessionManager`。应用提供的 `serialize(value, max_age) -> bytes` 返回完整的单个 Set-Cookie 值，沿用原 Cookie 名称、路径、域和安全属性。续期时中间件在响应头发出前追加该值，应用显式写回同名 Cookie 时以应用为准。登录、回调和退出继续调用已有接口。
- **存量会话**。双向保留原格式可使用下文的 `CookieCodec`。只需单向迁入 SDK 格式时，继续使用 `legacy_loader`。成功验票后通过 `auth.current_cookie_session(request)` 读取本请求会话及 `extra` 中的 CSRF 等应用字段。
- **部门展示**。搜索和批量回显中的 `candidate.departments` 按原顺序提供 `DirectoryDepartment(id, name)`。页面默认只展示姓名和邮箱，部门缺省时隐藏。原 `candidate.department_path` 仍是过滤空值、去掉首尾空白后的名称元组。
- **Keystone**。从顶层导入 `KeystoneProvider`，受信网关后的登录类应用可改用 `Auth(KeystoneProvider(authority="company", app_id="reports"))`，网关需覆盖外来身份头且后端只允许网关访问。若具备同来源且按查看人过滤的目录，可将其作为 `directory=` 参数传入。网关身份头本身只负责员工身份。需要搜人和授权复核的应用在启动时通过 `auth.directory.require(...)` 核对能力。
- **账号和证明**。`User` 只保存资料。同源旧授权按 `(user.authority, employee_subject(user))` 精确定位，跨来源按[账号迁移](#账号迁移)回到原成员。来源在启动时配置，同一个值必须始终对应相同的签发方、租户和账号规则。变更来源时先转换存量授权。SDK 不分配 ID。旧授权另有指纹时，按原规则核对 `actor.binding` 与目标的 `binding`。
- **写入**。在同一请求中先完成异步认证，同步处理器可以调用 `auth.current_actor(request)`。`members.add` 由业务实现，在本次操作中使用刚复核的目标。每次新授权都要重新解析目标。锁内写前调用 `actor.require_current()`，重读业务权限并检查版本。`actor.has_platform_owner()` 只反映已验证的平台证明。认证必须在发响应头前完成。请求结束、检测到断连或票据过期后，证明失效。Cookie 入口取已校验访问票和登录会话中较早的到期时间。后台任务要独立授权。

`require_employee` 一次返回请求证明。原有的 `await auth.require_user(request)` 和同步 `auth.current_actor(request)` 继续可用。凭据头在认证时绑定到请求，检查到变化后，恢复原值也无法复用旧证明。自定义 Provider 默认绑定 Cookie 与 Authorization，可在类上声明 `credential_headers = frozenset({b"cookie"})` 等小写字节头名，覆盖实际使用的全部身份头。

搜索用 `auth.directory.search(request, query=..., limit=20)`，回显用 `lookup_many(request, accounts=...)`。Sakamoto 每批至多 100 个账号，去重保序。搜索结果仅用于选择，授权时用 `resolve_for_grant` 精确重查。Sakamoto 沿用原目录合同，拒绝已停用人员，`unknown` 仍表示状态未知。目录凭据错误由管理员处理。

目标已有绑定时，把本地保存的值传给 `expected_binding`，缺失或改变都会拒绝。只允许明确在职人员的操作传 `require_active=True`，此时 `unknown` 也会被拒绝。两项可以同时使用，只查一次目录。已有的 `GrantTarget` 可直接调用 `target.require_match(authority=..., account=..., expected_binding=...)` 检查本次结果。新增的 `status` 是仅限关键字的字段，原有位置参数、相等性与原生 `GrantPerson.to_dict()` 输出保持兼容。

接入其他身份客户端时实现 `EmployeeProvider` 的 `authority` 与 `authenticate(request)`，由适配层验证上游并返回 `VerifiedEmployee`。可选的 `directory` 使用相同账号域。业务路由只依赖 `Auth` 和 SDK 自己的数据类型。

## 网页、回调和续期

`WebAuth` 把登录生命周期和受保护路由绑定到同一个 Sakamoto 客户端。下面的 `pending` 代表当前浏览器专属的短期服务端存储。保存时绑定浏览器，取出时原子消费，取不到就终止回调。

~~~python
from leap_oauth_sdk import WebAuth

web = WebAuth(sso, authority="company", directory=reader)
application = web.auth.middleware(app)

def login():
    flow = web.start(explicit=True)
    pending.save(flow)
    return redirect(flow.url)

async def callback(code, state):
    saved = pending.consume()
    if saved is None:
        raise ValueError("login expired")
    session = await web.callback_async(code, saved, state=state)
    return session.to_browser_payload()  # 仅用于已有的浏览器 Bearer 模式
~~~

Cookie 应用把已有 `BrowserCookie` 传给 `WebAuth`，在回调中把 `session.cookie` 写回原来的安全 Cookie。原有请求通过 `web.auth.require_user` 验证，自动续期按 [Cookie 设置](#cookie) 执行。显式续期和登出分别调用 `web.refresh_async(value)`、`web.logout_async(value)`。旧回调若已独立消费并核对 state，可单独传 `code_verifier`。保持原客户端、回调地址、Cookie 编解码和有效期，避免升级时丢失已有会话。

### 服务端会话

浏览器只保存随机 SID 时，在 `WebAuth` 中装配 `StoredBrowser`。沿用原来的 SID 读取和存储键转换、加密密钥、上下文及会话表。下面的 `read_key(request)` 返回存储键，`store.issue`、`set_sid` 和 `pending` 由应用实现。

~~~python
from leap_oauth_sdk import StoredBrowser, WebAuth

# sessions 是已有的 CookieSessionManager。选定此入口后只读取 SID。
web = WebAuth(StoredBrowser(sessions, store, read_key), authority="company", directory=reader)
application = web.auth.middleware(app)

async def finish_login(code, state):
    saved = pending.consume()
    if saved is None:
        raise ValueError("login expired")
    login = await web.callback_async(code, saved, state=state)
    if login.stored_payload is None:
        raise RuntimeError("expected a server-side session")
    sid = new_random_sid()
    store.issue(store_key(sid), login.stored_payload, login.auth_expires_at or login.expires_at)
    return set_sid(sid)  # 只把 SID 写入 Secure、HttpOnly Cookie

async def current_employee(request):
    return await web.auth.require_employee(request)
~~~

`SessionStore` 只约定三项能力。读写方法可以是同步函数或异步函数。

- `lock(key)` 提供异步上下文管理器，覆盖能刷新同一条记录的所有进程。
- `load(key)` 只读有效密文。不存在、失效或退出时返回 `None` 或抛出 `ReauthRequired`。
- `rotate(key, before, payload, expires)` 只在有效行的密文仍等于 `before` 时原子更新。成功返回 `True` 或 `None`，冲突返回 `False` 或抛出 `ReauthRequired`。禁止用插入补回已退出的记录。存储故障由适配器转换为合适的异常。

同一键串行读取和续期，先落库再逐请求在线验票。请求取消时，正在消费刷新令牌的任务会继续完成提交。旧记录首次成功核验后补齐浏览器绑定，续期保留业务附加字段和原登录期限上限。若在线核验期间另一个请求刚完成同一登录的轮换，SDK 会在线复查新票一次。进程中断或数据库写入失败仍需由应用处理。

服务端模式下 `await web.refresh_async(key)` 和 `await web.logout_async(key, scope="current")` 接收**存储键**。退出成功或已失效后，由应用删除本地记录并清除 SID。临时故障时保留记录。独立回调也可直接用 `sessions.issue_stored(browser_session)` 和 `await sessions.resolve_stored(key, store)`。测试可显式导入 `leap_oauth_sdk.testing.MemorySessionStore`，它用于单事件循环内的合成数据和可控时钟。

## 从零发布 API、MCP 或 Bot 委托资源

从同版源码包取出 `examples/resource_servers.py` 和 `examples/obo_call.py`。每个示例代表一个独立服务，分别使用未登记的 HTTPS 域名。应用名 `reports` 与签名配置对应。三个入口都在原业务路径验收。

~~~bash
python -m pip install "leap-oauth-sdk==0.7.2.dev1" fastapi uvicorn "mcp>=1.26,<2"
export APP_ORIGIN=https://app.example.com
export APP_NAME="Example Reports"
export APP_DEVELOPER=alice.dev
# 旧站可继续使用原有配置，例如 export APP_CONTACT=owner@example.com
export AUTH_ISSUER=https://auth.example.com
export FEISHU_TENANT='替换为本组织的飞书企业标识'
export APP_READERS='example.reader'
python -m uvicorn resource_servers:create_api --factory --host 127.0.0.1 --port 8000 --no-access-log
~~~

FastAPI、Uvicorn 和 MCP 只用于示例。纯 HTTP 示例可省去 `mcp`。从仓库或源码包根目录运行时，模块名改为 `examples.resource_servers`。用已有 HTTPS 入口保留公开 Host 和请求原始路径。签发端需要能匿名读取业务声明和每个目标的资源发现文档。使用单个 `AppAccess` 入口时默认 Provider 已提供声明与发现文档。业务只需选择入口并授权。

~~~python
from leap_oauth_sdk import AppAccess, delegated_token

api = AppAccess.api("reports", resource=origin + "/api")
mcp = AppAccess.mcp("reports", resource=origin + "/mcp")
obo = AppAccess.obo("reports", resource=origin + "/obo")
~~~

- API 用 `api.middleware(app)` 包装路由，在请求中调用 `await api.require_user(request)`。
- MCP 使用 `mcp.mcp_app(server, authorize=require_reader)` 保护 FastMCP 1.x 的无状态 Streamable HTTP 服务。工具用 `mcp.mcp_user(ctx)` 取当前员工。服务路径须与资源一致，传输认证由 SDK 管理。
- OBO 接收端用 `obo.middleware(app)` 和 `actor = await obo.require_delegated(request)`，对 `actor.user` 判断本地权限。调用端从可信配置取精确目标，使用 `delegated_token("reports", subject_token=source, target=target)`，将结果用于该目标的 HTTP 请求。
- FastAPI 的 Web、API 和 OBO 路由注册 `app.add_exception_handler(OAuthSDKError, access.error_response)`，其中 `access` 是该服务对应的入口。

### 同源多资源和已有应用

同一域名下的网页和多种资源共用一份声明。已有业务沿用原回调、资源和升级字段。使用原有 `ResourceDeclaration` 包装组合好的 ASGI 应用，同一声明路径只挂一次。

~~~python
from leap_oauth_sdk import ResourceDeclaration

declaration = ResourceDeclaration(
    issuer="https://auth.example.com",
    origin="https://app.example.com",
    name="Example Reports",
    contacts=("username:alice.dev",),
    resources=("https://app.example.com/api", "https://app.example.com/mcp/"),
)
application = declaration.middleware(application)
~~~

`origin` 是部署配置中的固定 HTTPS 源，形式为小写 DNS 名且无端口和路径。资源 URL 使用相同源和显式路径，包括根资源 `/`。不要删除尾部斜杠、重写百分号编码、动态采用请求 Host 或接受跨源回调。公开 GET/HEAD 路由需直接返回 200，无登录门禁或重定向。现有框架可自行映射 `declaration.manifest()` 和 `declaration.metadata(resource)`，或者直接挂载 ASGI 包装器。

- `/.well-known/sakamoto-client.json` 声明 `client_id`、`client_name`、`contacts`、`redirect_uris` 和 `resources`。纯资源应用用 `redirect_uris: []`。签发端核对在职负责人和每份资源证明，首次登记时自动建立 `feishu_native_v2`。旧资源的 `resource_identity_contracts` 由原应用按升级流程显式维护。
- `/.well-known/oauth-protected-resource/api` 声明 `{"resource":"https://app.example.com/api","authorization_servers":["https://auth.example.com"]}`。`/mcp/` 对应 `/.well-known/oauth-protected-resource/mcp/`；根资源 `https://app.example.com/` 对应无后缀的 `/.well-known/oauth-protected-resource`。保留反向代理转发的原始编码路径。
- 未带票的请求返回 401 和指向上述发现地址的 Bearer challenge。已核验身份缺少本地授权时返回 403。示例默认读取名单为空，`APP_READERS` 用逗号分隔已经授权的完整原生账号。部署时替换示例名单，按当前动作授权。

### 纯员工 API

用已有支持 DCR 的员工 OAuth 公共客户端。通过签发端的 OAuth Authorization Server Metadata 取得 `registration_endpoint`、`authorization_endpoint` 和 `token_endpoint`，注册**调用方**自己的回调。发起员工授权时选 `response_type=code`、PKCE S256、一次性 `state` 及 `resource=https://app.example.com/api`。回调校验 state，再用同一个 `client_id`、回调地址和 `code_verifier` 换票。携带 `Authorization: Bearer …` 请求精确的 `/api`。员工来源是 `feishu_oauth`，audience 为完整 API URL。动态客户端 ID 用于标识调用软件，员工和本地授权按签发端及租户下的已验证身份判断。

### 纯 MCP

把启动入口换成 `resource_servers:create_mcp`，资源为 `https://app.example.com/mcp`。在支持远程 OAuth 的 MCP Host 添加这个 Streamable HTTP URL，Host 根据 401 challenge 发现签发端并自行完成 DCR 与 PKCE。以已获本地读取权限的员工身份调用 `report_status`，结果为 `ready`。样例校验固定公开 Host 和 Origin，并在工具执行时检查已绑定员工证明。账户无本地读取权限时，HTTP 入口返回 403。

### 已登记 Bot 的 OBO

把启动入口换成 `resource_servers:create_obo`，资源为 `https://app.example.com/obo`。服务端与 Bot 都配置 `OBO_BOT_CLIENT_ID` 和 `BOT_SOURCE_AUDIENCE`，取该既有 Bot 自己的客户端 ID 和获准的来源 audience。Bot 进程另由密钥管理提供 `BOT_ISSUE_TOKEN`。在示例目录执行 `python obo_call.py`，从终端输入已经签给这个 Bot 的原生员工源票。在仓库或源码包根目录可执行 `python -m examples.obo_call`。

默认 Provider 先验源票的签名、受众、企业、用途和 Bot 绑定，再以 Bot 的 issue token 调用 `/api/v2/feishu/token/exchange`，请求目标完整 URI 和 `purpose=access`。收到票后检查实际代理、父票 ID、父受众、员工和寿命，再调用目标 API。接收端要求已验证的 OBO 票、精确目标 audience、指定 Bot 和来源 audience，且当前员工有本地读取权限。已有机器身份继续走单独的既有登记和机器验票入口。

### 首次授权后核对

在一个全新资源 URL 上完成上面的真实授权或 OBO 换票，再查精确资源的登记结果：

~~~bash
curl --fail --get "$AUTH_ISSUER/api/identity/resources/metadata" \
  --data-urlencode "resource=$APP_ORIGIN/api"
~~~

MCP 或 OBO 按实际资源更换路径。核对 `issuer`、`feishu_tenant`、`audience`、`resource`、`sakamoto_identity_contract=feishu_native_v2` 和 `allowed_purposes` 中的 `access`。旧客户端在首次授权前用 `?aud=` 查询时，`registration_pending: true` 表示预览。成功授权或换票后用 `?resource=` 确认正式登记。

验收时分别使用全新的 API、MCP 和 OBO 地址。每个业务开始时应用记录为零，首次成功后为一，重复调用仍为一。全程手工登记次数为零。检查匿名请求返回 401、已登录但缺少本地权限返回 403、授权成功返回实际业务数据。验证声明路径或签发方不匹配时没有新记录。OAuth 客户端动态注册自己的回调与业务登记分开计数。

## MCP 资源端

以下为存量客户端和自定义验证器的低层用法。新增可切换入口见 [AppAccess.mcp](#按应用选择鉴权来源)。

业务按自己的框架版本安装 `mcp`。已有的 `NativeAccessTokenVerifier` 要绑定受信签发方、本资源的 audience、企业租户、`access` 用途和允许的来源。下例只允许 `feishu_oauth` 渠道的员工。这里的 `check_session(token, identity)` 是已有的同步在线会话检查，失败必须抛出对应的 SDK 异常。未提供检查器时带 `browser_sid` 的凭据会被拒绝。

~~~python
from leap_oauth_sdk import MCPBinding, Resource, SakamotoResourceProvider

resource = Resource(SakamotoResourceProvider(
    verifier, authority="company", check_session=check_session,
))
binding = MCPBinding(resource)
settings = binding.auth_settings(
    issuer="https://auth.example.com", resource="https://app.example.com/mcp/",
)
~~~

安装 `mcp 1.x` 时，用以下方式构建 FastMCP。子类会在独立启动和子应用挂载时安装中间件。

~~~python
from mcp.server.fastmcp import Context, FastMCP

server = binding.server_class(FastMCP)(
    "Example", auth=settings, token_verifier=binding.token_verifier,
    streamable_http_path="/mcp/", stateless_http=True,
)
application = server.streamable_http_app()
~~~

安装 `mcp 2.x` 时，在对外提供服务的 HTTP 应用上安装中间件。

~~~python
from mcp.server.mcpserver import Context, MCPServer

server = MCPServer("Example", auth=settings, token_verifier=binding.token_verifier)
application = server.streamable_http_app(streamable_http_path="/mcp/", stateless_http=True)
application.add_middleware(binding.middleware)
~~~

两种版本的工具共用同一取人方式。

~~~python
from leap_oauth_sdk import employee_account

@server.tool(name="account")
async def account(ctx: Context) -> str:
    actor = binding.current_actor(ctx)
    actor.require_current()
    return employee_account(actor.user)
~~~

框架提供发现地址和认证挑战。应用沿用原有公开地址、Host 和 Origin 校验。每次请求重新查验凭据，当前请求内复用证明。动态客户端 ID 识别调用软件，员工账号来自签名身份。写操作在本地写锁内复查有效期和业务权限。自定义 scope 或已有业务身份模型可用 `MCPBinding()`，在可信验票回调中用 `binding.access_token(..., scopes=..., current=...)` 绑定已验证身份。内置验票入口适合无需额外 OAuth scope 的服务。

普通 HTTP 路由挂载 `resource.middleware` 后，`await resource.require_user(request)` 只接受本人。每个入口显式装配允许的来源，混合路由用 `await resource.require_actor(request)` 区分员工、受托和机器。用单独的 probe 验证器及 `require_probe` 实现安装资格接口。任何本地成员或 Owner 权限都由业务在对应操作时核对。

`RequestProof` 包含 `EmployeeActor`、`ServiceActor` 和 `DelegatedActor`。分别用 `require_employee`、`require_service`、`require_delegated` 声明路由接受的类型。同步工具可以用 `require_proof(binding.current_actor(ctx), EmployeeActor)` 检查类型和时效。安装资格探测单独走 `require_probe`。

`dict(audit_fields(actor))` 可以在证明有效期间取出审计字段。公共字段为 `kind`、`authority`、`account`、`platform_owner`。机器额外给出 `principal_type`，委托额外给出 `channel` 和 `delegated_by`。应用记录实际动作、目标和授权结果，后台任务使用自己的凭据。

## 设备登录、委托和安装资格

~~~python
from leap_oauth_sdk import (
    DelegationClient, DeviceClient, EligibilityClient, EntitlementProbeDescriptor,
)

issuer = "https://auth.example.com"
device = DeviceClient(issuer, audience="cli")
flow = device.start(renewable_session=True)
show_to_user(flow.verification_uri, flow.user_code)
session = device.wait(flow)
save_session_atomically(session)

delegation = DelegationClient(issuer, allowed_audiences={"records"})
actor, method = delegation.source_actor(verified_source, broker="registered-broker")
issue_credential = configured_credential(actor, method)
token = delegation.exchange(subject_token, "records", issue_credential)
target = records_verifier.verify(token)
delegation.validate_lineage(
    source_claims=verified_source.raw_claims, target_claims=target.raw_claims,
    expected_actor=actor, target_audience="records",
)
~~~

`DeviceClient` 默认发起 Feishu native v2 登录。设备会话用 `refresh` 和 `revoke`，分别传入会话记录中原有的 `refresh_endpoint` 和 `revoke_endpoint`。已转为 v2 的 `drt1` 仍使用原设备地址，续期响应必须是同一客户端的 v2 会话。旧员工设备票和未标明身份合同的存量会话需要重新登录。浏览器代理可调用 `await device.post_device_async(action, payload)` 获取上游响应。本地客户端负责跨进程加锁和原子落盘。

`verified_source` 必须是 `subject_token` 通过来源验票器的结果。代理只使用本地登记的目标和受保护的签发凭据。兼容客户端的机器委托继续使用原签发地址。使用 v2 员工委托时显式传入该资源的身份合同。

普通委托调用默认传 `purpose="access"`。兼容旧客户端时可传 `purpose=None`，SDK 在 `principal_v1` 请求中省略该字段，在原生请求中明确发送 `access`。空字符串或未知用途会在联网前被拒绝。

安装资格单独换取 `purpose="entitlement_probe"` 凭据。只向本地登记的资格端点发送。结果按包区分允许、拒绝与暂时未知。

~~~python
target = EntitlementProbeDescriptor("records", "https://app.example.com/install/check")
results = EligibilityClient().probe(probe_token, ["report"], target)
can_install = results["report"].status == "allowed"
~~~

## Keystone 独立网页登录

服务端保存应用密钥和一次性授权状态，选择独立的 HTTPS 回调。此入口走授权码、PKCE S256 和用户信息接口。实际部署需在平台登记应用和回调，并确认服务端可以访问相应端点。

~~~python
from leap_oauth_sdk import Auth
from leap_oauth_sdk.keystone import KeystoneWeb

login_provider = KeystoneWeb(
    issuer="https://auth.example.com", client_id=client_id, client_secret=secret,
    redirect_uri="https://app.example.com/callback", authority="company",
    load_session=load_local_session,
)
auth = Auth(login_provider)
application = auth.middleware(app)
# 起始请求保存 login_provider.start()，跳转到返回值的 url。
# 回调请求中，pending.consume 只消费这个浏览器的待授权记录。
user = login_provider.callback(code, state=state, consume=pending.consume)
create_local_session(user)
~~~

应用为登录结果创建有期限的本站会话。`load_local_session` 是异步函数，返回已核验的 `(User, expires_at)` 或 `None`，期限为 Unix 秒。账号采用原始 `username`。该流程只提供登录身份。本站的续期、撤销、角色和管理员授权仍需明确配置。

<a id="keystone"></a>
## Keystone 网关接入

受保护的后端只允许可信网关或 Sidecar 访问。网关必须清除或覆盖外部传入的身份头，并负责登录、验票、应用准入和 MCP OAuth 发现。SDK 在本地检查 App ID 和身份头。请求来源的可信性依赖部署隔离。

### 在 Web 的当前用户依赖中读取身份

```python
from leap_oauth_sdk.keystone import KeystoneAuth, KeystoneUser

auth = KeystoneAuth(app_id="example-app")

def current_user(request) -> KeystoneUser:
    return auth.require_user(request.scope["headers"])
```

传入 ASGI 原始字节头对，保留同名头以便检查重复。同步调用无需网络。业务可以沿用现有 `OAuthSDKError` 处理器。返回的只读对象提供 `app_id`、`username`，以及可选的 `display_name`、`avatar`。以精确账号查本地授权，角色和 Owner 由业务维护。

### 包装 ASGI 或 MCP 的 HTTP 子应用

```python
from leap_oauth_sdk.keystone import KeystoneAuth

def protect_mcp(http_app):
    return KeystoneAuth(app_id="example-app").protect(http_app)
```

把返回值挂载到网关保护的路径。每次 HTTP 请求通过检查后，从 `request.state.keystone_user` 或 `scope["state"]["keystone_user"]` 取身份。在 MCP 的统一工具上下文中复用该对象。包装器透传 lifespan 和 HTTP 流式响应，拒绝 WebSocket。按部署或路由明确选择认证方式，保留原 Sakamoto 路由上的验票器和发现地址。Keystone 路由上的旧 Cookie、Bearer 和 `X-Access-User` 均不能替代员工身份头。

| 输入 | 处理 |
| --- | --- |
| `X-Keystone-App` | 与构造时传入的 App ID 精确匹配 |
| `X-Keystone-User` | 最多 16 KiB，无填充 Base64URL 编码的 UTF-8 JSON 对象。必填 `username`，保留大小写，拒绝首尾空白、控制字符及重复 JSON 键 |
| `X-Access-Principal` | 员工入口接受省略、`user` 或 `human`。其他类型或携带 `X-Keystone-Agent-Id` 的请求拒绝进入 |

缺少员工凭据返回 401，应用不匹配或非员工身份返回 403，重复、冲突或损坏的网关身份头返回 502。ASGI 包装器使用 `OAuthSDKError.to_dict()` 的 JSON 结构返回错误，401 携带 `WWW-Authenticate: Bearer`。MCP 对外的资源元数据和认证挑战由网关提供。下游业务的异常交给业务自身处理。

## Sakamoto 接入

没有 SDK 时，维护者要用成熟密码学库组合并维护 JWKS 获取/缓存/轮换、算法与选钥策略、JWT 与 v2 字段校验、网络/认证/权限错误分类。网页场景还要实现 code 交换、refresh、当前 session 检查、退出和 Cookie；前端还要处理自动 SSO、深链接、并发与失败重试。

有 SDK 后，最小 Python MCP 服务传入登记配置、复用一个 verifier，每个请求调用一次 `verify`/`verify_async`，再执行自己的权限函数。网页功能复用现成组件，业务仍要接 HTTP 路由、选会话形式和提供本地授权。SDK 不负责注册应用、不代理业务数据库、不签发 Sakamoto 票，也不决定普通用户能看哪些业务数据。

<a id="feishu-native-v2"></a>
## 人员 v2：最小验签

```python
from leap_oauth_sdk import LeapAuthConfig
from leap_oauth_sdk.native import NativeAccessTokenVerifier

native = NativeAccessTokenVerifier(
    LeapAuthConfig(
        issuer="https://auth.example.com",
        audience="registered-audience",
    ),
    expected_feishu_tenant="registered-tenant",
    required_purpose="access",
    allowed_channels=("feishu_oauth",),
)
# 每个请求从 Authorization: Bearer 提取 token 后调用。
async def authenticate(bearer_token: str):
    return await native.verify_async(bearer_token)
# 本地授权键：identity.authorization_key
# 显示姓名：identity.display.name
```

issuer、audience、tenant 和允许用途/来源必须取本业务实际登记值。只接 Codex direct OAuth 时不默认加入 Bot/OBO；业务确实支持代理时才扩展其接收策略。每个进程复用 verifier，共享 JWKS 缓存与刷新；不要每个请求新建对象或额外查询通讯录。

`verify()` 是同步方法，`verify_async()` 是异步方法；同步网络调用应放工作线程，不阻塞异步事件循环。也可用 `verify_native_access_token(token, *, issuer, audience, jwks, expected_feishu_tenant, required_purpose, allowed_channels)` 传入静态受信公钥验证。

### 严格合同

- header 精确 `typ=at+jwt`，版本为 `sakamoto_feishu_access_token.v2`。
- 验签、固定 issuer、当前单值 audience、整数时间/jti，以及 client_id、purpose、企业、source、person/sub 一致性全部检查。
- person 恰好含 user_id、union_id、status、name、email；早期使用相同版本号但字段不完整的试点票仍拒绝。
- token 上限 16 KiB，严格 JWKS 上限 64 KiB。原生 leeway 限 0—60 秒；算法为受信配置允许的 EdDSA/RS256，默认 EdDSA，不根据传入票自行扩展。
- `identity.authorization_key` 是精确 `(issuer, person_key)`；`person_key=feishu:user_id:<user_id>`。仅移除完整固定前缀，user_id 可含冒号，不做 trim、大小写折叠或 Unicode 规范化。
- 姓名、邮箱、client_id 和 actor 不作为授权主体。unknown 状态保留，inactive 拒绝；可选 union 指纹存在时要求精确非空匹配。

如使用 grant helper，先限定存储 grant 的 issuer，再调用：

```python
from leap_oauth_sdk.native import grant_matches

# identity 已由本请求的 native verifier 验证。
# if grant_matches(stored_person_key, stored_union_fingerprint, identity):
#     apply_local_business_policy(identity)
```

这只判断人员键和可选指纹是否匹配，不替业务授予角色、检查账号代际或建立离职停权机制。

### 最高管理员与安装资格

完整验证当前直接用户 access 后，调用 `native.is_platform_owner(identity)` 判断 Sakamoto 签名的 `sakamoto_platform_owner` 能力。这是旧平台证明。需要当前中央名单的应用应使用上文的 `runtime.is_native_owner(identity)`。调用前要为本请求验票，不长期缓存该身份或 Owner 布尔值；撤销受现有短票到期与正常刷新约束。

Bot/OBO、带 actor 的身份和 probe 不能使用此 Owner 能力。`is_platform_owner_probe(identity)` 判断独立的 `sakamoto_platform_owner_probe`，只能由 `required_purpose="entitlement_probe"` verifier 在允许的非嵌套 OBO 探测路径使用。它只影响安装资格，不能授予业务访问或 Owner 角色。

普通业务 access 与安装探测使用不同 verifier。受管 skill 的 `POST /api/skill-entitlements/check` 由业务实现并返回 JSON boolean `allowed`；SDK 负责身份验证，业务负责资格与每次 tool 的权限。

<a id="native-directory-and-grant-selection"></a>
## 按需接人员目录

仅在后台需要搜索/选择人员时使用服务端目录查询凭据。基础 JWT 验证和最高管理员签名能力不需要目录凭据；优先复用既有适用配置，不为接 SDK 默认增加环境变量。

```python
from leap_oauth_sdk import LeapAuthConfig
from leap_oauth_sdk.native import DirectoryClient

config = LeapAuthConfig(issuer="https://auth.example.com", audience="registered-audience")
# 凭据来自业务原有受保护配置；不能发送到浏览器。
# directory = DirectoryClient(config, lookup_token=existing_reader_credential,
#                             bound_app_id="central-app-id")
# person = directory.resolve(email="person@example.com")
# selected = directory.resolve_for_grant(person_key=person.person_key)
# stored_grant = selected.to_dict()
```

`resolve` 恰好接受 person_key/user_id/email/union_id/open_id 中一个定位器。open_id 必须显式给 app_id 或配置 bound_app_id；冲突在请求前拒绝，外部 App 的 open_id 先由所属 App 转换。失败时不换定位器重试；邮箱/union 查询与 fresh profile 核对，open_id 的来源核对由服务端负责。

- `search(q, limit=20)` 返回 items/has_more；组织资料未返回不代表人员不存在。
- `batch(person_keys)` 按不同请求键顺序返回完整 typed results，拒绝缺项/多项/重复/不一致结果，不回退旧 items/invalid_keys 结构。
- `resolve_for_grant` 总是 fresh resolve 并拒绝 inactive；单凭搜索结果不能建立授权，邮箱重用不重写已选键。
- 同步方法有对应 `_async`。上游故障可重试；reader 凭据拒绝属于配置问题，不要求普通用户重新登录。
- 不支持拿用户 access token 代替 reader，也不支持手机号或工号定位器。

<a id="browser-sign-in"></a>
## 按需接网页登录

新网页用[首次登录自动登记](#新业务接入网页登录)。每个环境使用自己的声明地址，已有应用继续使用原 client、audience、callback 和 resource。浏览器走授权码和 PKCE S256，后端交换授权码。

```python
import os

from leap_oauth_sdk import BrowserClientConfig, BrowserSSO, LeapAuthConfig

client = "https://app.example.com/.well-known/sakamoto-client.json"
sso = BrowserSSO(
    LeapAuthConfig(issuer="https://auth.example.com", audience=client),
    BrowserClientConfig(
        client_id=client,
        redirect_uri="https://app.example.com/auth/callback",
        resource=client,
    ),
    token_profile="feishu_native_v2",
    expected_feishu_tenant=os.environ["FEISHU_TENANT"],
)
```

`BrowserSSO` 仅支持 `feishu_native_v2`，`expected_feishu_tenant` 必填。老应用先核对登记时的协议。验票失败时按错误码处理，避免反复跳转登录。

| 本地路由示例 | 调用 |
| --- | --- |
| `GET {base}/config` | `sso.browser_config()` |
| `POST {base}/exchange`，code/code_verifier | `sso.exchange_code(...).to_browser_payload()` |
| `POST {base}/refresh`，refresh_token | `sso.refresh(...).to_browser_payload()` |
| `POST {base}/logout`，scope + Bearer | `sso.logout(token, scope)` |

这些是业务自己提供的适配路由，不是 Sakamoto 端点地址。`check_session()` 用于每个受保护请求；同一 token 已本地验证时可传 verified 复用。在线状态不能跨请求缓存为永久放行；已结束的登录按幂等退出处理。每条路由将 OAuthSDKError 的 status、headers 和 to_dict() 转为响应。

### 浏览器模块

`leap-sso.js` 随包提供，`leap_oauth_sdk.static_dir()` 返回目录。业务可选择 bearer（sessionStorage）或 cookie（后端加密 HttpOnly，页面不见 token）模式，沿原会话形式接入即可。

```html
<script src="/static/leap-sso.js"></script>
<script type="module">
  const sso = LeapSSO.create({
    endpointBase: "/api/auth/browser",
    credentialMode: "bearer",
    storagePrefix: "example.admin",
    defaultNext: "/admin",
    hooks: {
      onLoading: () => showSpinner(),
      onLogin: (message, retryable) => showSignIn(message, retryable),
      onForbidden: () => showNoAccess(),
    },
  });
  const state = await sso.boot();
  if (state === "ready") render(await (await sso.fetch("/api/me")).json());
  signInButton.onclick = () => sso.login();
  signOutButton.onclick = () => sso.logout().catch(showRetry);
</script>
```

- boot() 处理 callback、恢复深链接或复用已有中央登录；每次页面加载至多一次自动尝试，失败后显示入口，避免循环。
- fetch() 注入 bearer 或使用 Cookie；受控重试仅覆盖 GET/HEAD/OPTIONS，不自动重放业务写请求。
- 显式 `sso.refresh()` 仅 bearer 模式支持，复用同一轮换 promise；Cookie 或退出中拒绝，临时故障保留凭据。
- storageKeys 可保留原存储名，onLoading/onLogin/onForbidden 等 hook 由业务提供；前端成功状态不替代 API 授权。

重复标签页复制已消费的refresh时，bearer模块对refresh_rotation_in_progress丢弃该副本并经已有中央SSO恢复；Cookie模式的并发冲突短暂重试安全读取，非安全方法返回原503。不能把这种模式内恢复说成用户授权已撤销，也不能自动重放业务写入。

### Cookie

使用 `CookieCipher`/`CookieSessionManager` 管理加密 HttpOnly 会话和原 Cookie 迁入。密钥由业务原安全配置管理，需设置 Secure、SameSite、路径和写接口 Origin/CSRF 保护。SDK 的 single-flight 只在当前进程内共享，不能替代多进程/多副本与服务器端刷新事务。

```python
from leap_oauth_sdk import CookieCipher, CookieCodec, CookieSessionManager

# secret 为业务原有安全配置中的至少32字符密钥。
# cookies = CookieSessionManager(sso, CookieCipher(secret))
# result = cookies.resolve(request.cookies.get("example_session"))
# 刷新或迁入后，若 result.cookie 不为空，需设置回响应的安全Cookie。
# cookies.logout(value) 成功后再删除Cookie。
```

resolve() 在短票将过期时续期并在线检查会话。同一旧Cookie在当前进程内复用一次刷新及10秒结果；previous_secrets支持密钥轮换，context隔离不同用途，legacy_loader只用于已有旧Cookie的一次迁入。

应用已有加密 Cookie 时，复用原 `CookieCipher` 的密钥和 context。回调只转换解密后的字段，SDK 负责加密和长度检查。

```python
manager = CookieSessionManager(
    sso, cipher,
    codec=CookieCodec(decode=read_payload, encode=write_payload),
    preserve_session_expiry=True,
    recovery_seconds=300,
)
```

- `read_payload(payload)` 返回 `CookieSession` 或 `None`。将原 SID 写入 `browser_session_id`，原登录上限写入 `auth_expires_at`。开启 `preserve_session_expiry` 后，续期取本地与上游期限的较早值。只有访问票的旧会话传入空刷新值，SDK 会验票并在线检查。
- `write_payload(session, identity)` 返回原格式的字段字典。签发或回写时可以从已验证的 `identity` 读取展示资料。直接调用 `manager.encode(session)` 时该参数为 `None`。可选的 `refresh_when(session) -> bool` 替代默认的提前 60 秒续期策略，仅在有刷新凭据时调用。
- `recovery_seconds` 默认值为 0。启用后，若轮换成功且随后的在线检查临时失败，应用应返回 503。`Auth` 中间件在这次响应中追加 `<原名>_recovery`，通过原序列化函数保留 HttpOnly、Secure、SameSite、路径和域。请让序列化函数支持 `Max-Age=0`，并为两枚 Cookie 留出请求头空间。
- 重试时必须带回原 Cookie 和加密恢复值。有效期取配置窗口、访问票期限和登录期限的最小值。每次重试都重新验票及在线检查，成功后回写原格式并清除恢复值。应用显式登录或退出优先。同一进程的并发合并窗口仍为 10 秒。浏览器未收到恢复响应、提前并发到其他副本或超过恢复期限的请求，需要上游处理轮换重放。
- 直接使用底层方法时，捕获 `CookieRecoveryRequired`，将其 `recovery` 按 `max_age` 作为 HttpOnly 恢复值返回。重试调用 `resolve(value, recovery=...)` 或对应的异步方法，`result.recovered` 为真时清除恢复值。退出也可把该值传给 `logout` 和 `logout_async`。

Cookie 方法和浏览器同步方法均有对应异步能力；接口参数以源码公开签名为准。不要在旧 session 未验证时仅改 subject 或重建另一套登录。临时超时、5xx/429或一般temporarily_unavailable保留原凭据；刷新冲突按上述会话模式处理，真正撤销/过期才正常重新授权。本地 403 不循环登录。

<a id="verify-a-machine-access-token"></a>
## 已有机器调用

`AccessTokenVerifier` 的 v1 wire 合同保留给受信 service/bot 调用。混合入口必须明确拒绝机器分支中的 human，人员走 NativeAccessTokenVerifier；不得把机器验证器作为人员验证失败后的兜底。

```python
from leap_oauth_sdk import AccessTokenVerifier, LeapAuthConfig

machine = AccessTokenVerifier(
    LeapAuthConfig(issuer="https://auth.example.com", audience="registered-machine-audience")
)
# context = await machine.verify_async(bearer_token)
# if context.principal_type not in {"service", "bot"}:
#     reject_request()
```

需要维护已有不同 metadata 形状的机器合同时，可显式使用 verify_claims()/verify_claims_async() 和 `RegisteredClaimsPolicy`。原始已验签 claims 仍不是完整业务身份，调用方必须继续验证其版本、状态、purpose/source、撤销和授权。纯人员新接入不需要这些底层适配入口。

| 规则 | STRICT，默认 | PYJWT_COMPATIBLE，显式既有合同 |
| --- | --- | --- |
| 必填 registered claims | exp/iat/nbf/iss/sub/aud/jti | exp/iat/sub/aud，issuer 校验仍要求 iss |
| audience | 单个精确字符串 | 字符串或含目标的数组 |
| 额外边界 | token 16 KiB、JWKS 64 KiB | 不另加该字节上限 |
| 未知 key | 遵守 fetch cooldown | 首次立即刷新，后续受 cooldown 限制 |

两者始终验证签名、算法、issuer、audience 和时间，不接受任意 JWT options。原生人员 verifier 使用严格合同，不能改用兼容 preset 放宽人员检查。缓存键的形状/用途/私钥材料每次仍校验，失败不换 key 硬试；坏/空 JWKS 属基础设施错误，存在可用公钥但无匹配 key 属凭据错误。同步/异步共享 cache 与在途 fetch，不跟随 HTTP 重定向。

<a id="error-categories"></a>
## 错误分类

接入配置错误可捕获 `ConfigurationError`，它继承自 `ValueError`。请求失败时用 `exc.requires_login` 判断是否需要重新登录，`exc.unavailable` 标识 502 或 503，是否适合重试仍看 `exc.retryable`。

| 异常 | 建议状态 | 含义 | 业务处理 |
| --- | --- | --- | --- |
| Retryable | 503 | 网络、JWKS、5xx/429、暂时不可用或可重试刷新冲突 | 保留凭据，稍后重试 |
| ReauthRequired | 401 | 票无效/过期、撤销、未知 key、根失效或 invalid_grant | 按正常流程重新认证 |
| Forbidden | 403 | 人员 inactive、purpose 不接受或上游拒绝 | 显示无权，不循环登录 |
| InvalidResponse | 502 | 上游坏结构、重定向、invalid_client、浏览器绑定不符 | 修配置/告警，不循环登录 |

均继承 OAuthSDKError，公开 code/message/status/retryable；to_dict() 和 headers（含适用 Retry-After）用于构造本地响应。错误消息不包含 token 或上游原始正文，业务日志也不能加入这些秘密。

## Java 与共同验收

Java 端参考 [Java 接入说明](https://github.com/Llugaes/leap-oauth-sdk/blob/main/docs/java-integration.md)，用成熟 JWT/JWKS 库实现所需部分。共享 [原生向量](https://github.com/Llugaes/leap-oauth-sdk/blob/main/testdata/feishu_native_v2_vectors.json)固定测试时钟并给出完整 header/claims、user_id 和 grant 结果；源码分发包含同一文件，wheel 内位于 leap_oauth_sdk/testdata/。

逐例用本地测试密钥签发 JWT，按 signature=tampered 标记破坏签名并核对 accept。不要只验证 JSON 解析；再补 JWKS 轮换/失败、OAuth、MCP challenge、本地权限和真实业务入口联调。SDK 自身测试成功不证明任何业务已发布或全部用户已覆盖。

<a id="development"></a>
## 开发与验证

```bash
uv sync --extra dev
bash scripts/check.sh
```

check.sh 同时运行 Python 和浏览器模块测试（Node 20+）。文档修改不要求 Docker 构建、版本号升级、打 tag 或 PyPI 发布。现有机器接口、纯恢复解析和旧版本说明分别保留在 [归档索引](https://github.com/Llugaes/leap-oauth-sdk/blob/main/docs/archive/README.md)，不能用历史迁移步骤作为当前登录实现。

<a id="license"></a>
## 许可证

MIT。原 LICENSE 法律文本保留原文。
