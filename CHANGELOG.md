# 版本记录

## 0.7.2.dev1 · 候选

- 员工跨登录来源可通过 `company_account` 找回业务原成员和历史任务。部署方先配置受信公司范围并按[账号迁移](README.md#账号迁移)核对存量记录。原来源的 `employee_subject`、旧会话凭据和机器协议继续可用。
- 已登记的离职会终止该次任职的授权。重聘后需单独重授。中央 Owner 采用与原名单同版本的公司账号证明。隔离站点可随已验证的中转响应接收本人的任职证明。

- 已有中转站点可用 `RelayLogin.for_app` 跟随签名来源切换。原生和用户名来源分别保存短会话；同一员工的中转证明随任职变动失效，其他员工变更不会让他退出。

## 0.7.1

- 新增 `employee_subject`，让后台任务、导出、投递和成员授权能在续签前后识别同一员工。业务按[账号迁移](README.md#账号迁移)将持久键与可选用户名分开，存量数据需同时核对已验证的旧键。原 `employee_account`、`employee_aliases`、登录会话和机器接口继续可用，用户无需重新登录。

## 0.7.0

- 首次接入办公网 HTTP 的开发者可在受信发布终端执行 `python -m leap_oauth_sdk.fingerprint`。旧配置升级沿用原登记。员工登录页支持返回已打开的窗口、弹窗拦截提示和过期后重新登录。

- 办公网 HTTP 网页可安装 `office-http` 并显式开启中转。敏感操作在公司 HTTPS 窗口逐次确认，支持密钥覆盖输入、一次性领取和复制回执。业务校验本地权限并处理领取后启用。见[接入方法与风险](README.md#办公网-http-登录与操作确认)。

- 员工授权优先采用已核实的 `username`，保留同源历史账号、原会话和机器接口。新站用 `APP_DEVELOPER` 指定负责人的公司账号。
- `AppAccess.web` 默认直连。隔离站点可切换到 `LEAP_WEB_MODE=relay`，准备签发公钥、共享登录存储和本站密钥，由配置的负责人确认首次登录。见[接入步骤](README.md#浏览器中转登录)。
- 中转登录允许签发端和业务端有最多五秒的时钟偏差。过期凭证仍会被拒绝，本站会话最长五分钟。
- Python 和 Java 网页接入指南补充签发端取件条件、已有绑定与新登记的验收区别，以及首次登录常见错误的处理方法。接入前请分别核对两个方向的连通性。

## 0.6.5

- 设备登录默认使用 Feishu native v2。旧员工登录与从旧票升级的兼容签名返回重新登录错误。已有 v2 会话继续按保存的地址续期和撤销，包括仍使用原设备地址的会话。
- `SharedTrust` 默认消费 `roles-v2.jws`。中央 Owner 通过 Sakamoto 配置中心维护，SDK 仓库移除独立角色控制台。
- 移除 `PrincipalDirectory`、`transition` 与 `identity_binding_export`。成员管理继续使用 `MemberService` 和业务提供的 `MemberDirectory`。保留选择结果类型、v2 目录和离线 `account_migration`。
- 网页会话、机器验票和已配置 Provider 继续沿用原有接口。自定义 Provider 的客户端能力要求取消 `device.upgrade`。

## 0.6.4

- 新增 `current_user`、`user_profile`、`complete_profile` 与 `complete_profiles`。登录仅提供账号时，可在当前目录的可见范围内按原样账号补齐姓名和邮箱。目录缺少部门或暂不可读时仍可展示原资料。
- 搜人结果、账号和旧登录接口保持兼容。授权仍由业务核对实时目标与原有绑定，展示资料仅用于回显。
- 新增 `AppAccess.existing`，覆盖 Cookie、服务端会话、Bearer、资源服务、设备和委托客户端。业务继续使用原回调路径、会话密钥及本地授权。
- 允许独立指定公共配置和中央 Owner 名单目录。显式配置登录来源时继续刷新名单，插件目录按签名版本精确校验账号。
- 增加 `account_migration.plan_accounts`，离线核对原账号和目标目录账号。
- 新增 `AppAccess.web/api/mcp/obo` 和 `delegated_token`。默认 Provider 提供发现、自动登记、网页登录、本人验票和委托换票校验。业务示例按本地名单授权。
- 沿用现有按应用选择 Provider 的签名清单。请求期固定选择，注册该版本支持的额外操作时复用已建立的登录事务。MCP 允许适配器提供可信客户端 ID，支持不透明凭据。
- 兼容 0.6.3 示例的有效 Cookie、登录与退出地址、原账号名单、OBO 调用签名及原有低层接口。其他来源用精确的身份来源与账号核对权限。无新增运行时依赖。

## 0.6.3

- 增加 `ResourceDeclaration`，发布同源应用声明和 RFC 9728 精确路径发现文档，可挂接到现有 ASGI 应用，无新增运行依赖。
- 新员工 API、远程 MCP 和已登记 Bot 的 OBO 资源使用首次授权自动登记。更新可运行的资源、Bot 调用示例及跨语言接入验收。
- 已有网页登录、机器身份、凭据验证和应用权限仍按现行合同运行。

## 0.6.2

- 新业务一次配置声明、签发地址、飞书租户和 Cookie 密钥，从业务发起首次网页登录即可自动登记。登录后再核对资源元数据。
- 更新 FastAPI 示例、Java 接入说明及验收步骤。兼容旧示例仅发布声明的启动方式，缺少租户配置时会提示登录入口尚未启用。
- 从 0.6.1 升级可沿用现有客户端、权限、Cookie 和会话存储。

## 0.6.1

- 中央名单只维护 Owner。只使用统一登录的业务直接查询本站权限表。`runtime.roles()` 会合并中央 Owner，适用于选择采纳中央名单的业务。
- 中央 Dev 退役。v1、v2 旧签名和缓存仍会完整校验，旧字段不再授权。`is_central_developer(user)` 和 `roles(...).central_developer` 兼容返回 `False`，`roles(...).developer` 仅在业务传入 `local_developer=True` 时成立。曾依赖中央 Dev 的业务请先将仍需要的开发者权限授予对应的本地账号。
- 从 0.6.0 升级时，沿用原客户端登记、Cookie 密钥和会话存储，已有有效会话可继续使用和续期。

## 0.6.0

- 首次接入 Sakamoto 网页登录可从 [FastAPI 示例](https://github.com/Llugaes/leap-oauth-sdk/blob/main/examples/web_login.py) 开始。示例包括自助声明、授权回调、加密 Cookie、会话续期和本站退出。
- 从 dev12 升级时，Python 运行时接口、凭据格式和验证规则一致。保持原客户端登记、回调、Cookie 配置和授权数据。
- 从早期版本升级请先核对下方的人员协议和授权变化。网页登录与 API / MCP 使用 Feishu native v2。旧版人员协议的迁移需要应用单独安排。

## 0.6.0.dev12

- 为已验证的员工提供 `is_central_developer(user)`，与 `is_central_owner(user)` 一起按当前签名名单查询。具体权限由业务决定。
- v1、v2 签名和原有调用方式继续可用。旧清单中按应用追加或排除的记录停止参与授权。升级前请将仍需生效的记录迁到业务本地。独立控制台只维护中央名单。

## 0.6.0.dev11

- 增加中央 Owner 受保护名单页的同步和异步目录读取，严格核对当前已验签名单。
- 增加权限写入前强制刷新角色名单的接口，获取失败或名单尚未生效时拒绝操作。

## 0.6.0.dev10

- 增加显式中央 Owner 接管、原生本人和资格探测入口，保留默认旧授权语义。

## 0.6.0.dev9

- 支持长期有效的 v2 角色名单和可选的离线时限。v1 继续使用原验签、有效期和缓存。
- 仓库增加可独立部署的角色后台，支持搜人、中央角色、单业务例外、审计、自动发布和 v1 兼容副本。SDK 包仅包含消费端。

## 0.6.0.dev8

- 新增 `SharedTrust` 和 `runtime.use_shared`。长驻服务后台更新，短命进程复用签名缓存，健康接口和客户端能回读实际版本。
- 来源与角色清单各自验签。业务可追加 Owner 和开发者，按应用排除继承的开发者。平台签名 Owner 继续生效。
- 共享模式在配置站不可用时保留原 Sakamoto 校验和会话。显式清单沿用严格的来源、版本与有效期检查。

## 0.6.0.dev7

- 新增按应用绑定的鉴权入口，支持员工、资源、网页、人员目录、设备和委托调用按本地登记的能力加载实现。默认使用 Sakamoto，保留旧客户端、Cookie、SID 和令牌格式。
- 支持从 HTTPS 或本地文件读取签名清单。包含离线签发、最低版本和能力检查、定时更新、持久缓存、按时生效和同一请求固定版本。
- 新增服务端会话与 Bearer 管理入口，对跨版本会话、管理员权限和撤权进行复验。

## 0.6.0.dev6

- 新增 `StoredBrowser` 与 `SessionStore`，可用同一个 `WebAuth` 处理服务端 SID 的回调、续期、在线核验和退出。支持旧密文补绑、按原值轮换和请求取消后的提交。测试用内存存储需显式导入。
- `Auth.require_employee`、`Resource.require_service`、`Resource.require_delegated` 和 `require_proof` 区分员工本人、机器和受托调用。检测到凭据变化、请求结束或传输中断后，当前证明失效。`audit_fields` 提供只读审计字段。
- 授权目标返回最新 `status`。可按操作增加 `expected_binding` 和 `require_active` 校验，默认兼容旧目录返回的未知状态。保留原有位置参数、相等性和原生授权结果字典。
- 配置异常 `ConfigurationError` 兼容 `ValueError`。请求异常新增 `requires_login` 和 `unavailable`，原有状态码、重试标记和响应体继续可用。

## 0.6.0.dev5

- 整合 dev3、dev4 的员工入口和目录能力。现有浏览器、Cookie、机器验票、目录及 JavaScript 接口继续可用。
- `WebAuth` 复用已有 Sakamoto 配置处理登录、回调、授权状态校验、续期与退出。既有会话格式及本地权限由调用方保持。
- `Resource` 和可选的 `MCPBinding` 支持 HTTP、MCP 1.x 与 2.x，按请求验证员工、受托调用和机器身份，区分安装资格。请求结束、凭据改变或到期后拒绝复用证明。
- 增加 `DeviceClient`、`DelegationClient` 和 `EligibilityClient`，支持设备会话、目标受限换票、委托来源与身份校验、按包探测资格。
- 通过 `leap_oauth_sdk.keystone.KeystoneWeb` 按需使用独立的授权码登录，应用保管一次性授权状态和本站会话。已有网关模式继续使用 `KeystoneAuth`。
- SDK 的运行依赖保持原有范围，MCP 应用沿用自己的框架版本。升级前请按 [接入说明](README.md) 核对受众、客户端及请求绑定。

## 0.6.0.dev4（候选）

- Cookie 会话支持应用自定义读写、续期条件、浏览器 SID 绑定及本地期限上限。通过 `Auth.current_cookie_session(request)` 读取本次已核验的会话。
- 可选启用跨进程续期恢复。轮换成功后遇到在线检查暂时失败，业务继续返回 503。浏览器带回加密恢复值后重新验票和在线检查。
- 搜索和批量回显新增 `Candidate.departments`，保留缺名节点与原始顺序。旧 `department_path` 仍只包含去空白后的有效名称。

## 0.6.0.dev3（候选）

- 新增可选的 ASGI 员工入口 `Auth(provider)`。Sakamoto 复用原生验票、浏览器在线检查与 Cookie 轮换。Keystone 复用可信网关的员工身份校验。
- 增加 `User`、请求内操作人证明、目录搜索、批量回显与授权前精确复核。平台 Owner 证明与应用角色分别检查。
- 沿用既有模块、同步与异步方法和运行依赖。接入新入口由业务显式选择。

## 0.6.0.dev2

- 新增独立的 `leap_oauth_sdk.keystone`，提供受信网关员工身份解析和 ASGI HTTP 包装器。
- 可按路由选择 Keystone 或原 Sakamoto 入口。沿用原有异常类型和运行依赖，两个入口各自校验凭据。

## 0.6.0.dev1（已发布预发行版）

- 人员接入收拢为Feishu native v2，移除旧人员browser/transition/self-binding公开API；网页tenant仍需明确配置。
- 保留当前机器v1验签、原生目录、正常OAuth、Cookie和refresh语义。
- 纯恢复映射/导出只保留在子模块，待依赖恢复工具退出；它们不提供当前登录或业务授权。
- 这是有不兼容变化的0.x次版本，现有服务先适配人员入口再改变精确依赖锁定；已锁定0.5.x的服务不会因发布自动升级。

## 仓库文档整理（不发布安装包）

README及相关指南已汉化，并增加Java参考、SDK职责和最小接入范围。旧人员v1/早期迁移说明归档，不改变任何Python/JS代码、依赖或包版本；不创建发布tag，也不重新上传PyPI。既有已发包内嵌README与PyPI描述保留原构建内容，随将来实际功能发布再自然更新。

历史完整版本说明见 [0.1—0.5中文记录](docs/archive/CHANGELOG-0.1-0.5.md)。
