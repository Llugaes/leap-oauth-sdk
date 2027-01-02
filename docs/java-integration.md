# Java 后端参考接入 Sakamoto v2

本文说明跨语言实现边界，不包含已交付的 Java SDK。Python `leap-oauth-sdk 0.7.2.dev1` 的 `AppAccess` 和 Provider 演示了如何隔离协议细节。Java 可在自己的适配层处理发现、登录、验票和换票，业务只依赖已验证身份、调用类型和本地授权。

## 只接网页登录

浏览器中转仅适用于网页登录。采用该模式时可复用同站 Python 登录入口，按照[中转流程](../README.md#浏览器中转登录)验收开发者确认、签名回调、跨副本防重放和过期时间。当前 Java 示例覆盖直连。

直连先核对业务后端到签发端的换票和会话请求，以及签发端到业务的公开声明取件。办公网浏览器能访问两个站点只说明客户端可达。受管应用沿用原回调和受众，新增声明地址须单独验收。

从部署配置固定 issuer 和飞书租户，按[网页示例](../README.md#新业务接入网页登录)在业务站点发布公开的 HTTPS 声明。以声明 URL 同时作为 client_id、audience 和 resource，回调与声明逐字匹配，使用授权码和 PKCE S256。首次从业务发起授权时，Sakamoto 读取声明并自动登记。

用全新地址从业务登录，完成回调后再查 resource metadata，核对租户、受众、用途与身份协议。验收应覆盖全程零手工登记、已有中央会话复用、无权拒绝、授权后访问、短票续期及本站退出。

## 从零接 API、MCP 或 OBO 目标

1. 固定可信 issuer、飞书租户及业务 HTTPS 源。在 `/.well-known/sakamoto-client.json` 声明同源 `client_id`、名称、在职负责人 `username:alice.dev` 或原邮箱、精确 `resources`，纯资源端填写 `redirect_uris: []`。首次登记自动建立 `feishu_native_v2`。
2. 每个资源提供 RFC 9728 发现文档。将 `/.well-known/oauth-protected-resource` 插入源和原路径之间，根资源省略后缀，其他路径包括尾部斜杠和编码须保留。返回精确 `resource` 与 `authorization_servers: [issuer]`。无票返回带 `resource_metadata` 的 401 Bearer challenge。
3. API 员工客户端或 MCP Host 使用 DCR 和 PKCE S256，授权请求的 `resource` 为完整 API/MCP URL。OBO 由已有 Bot 使用自己的签发凭据和 Bot 本入口签出的原生员工源票调用 `/api/v2/feishu/token/exchange`，请求精确目标受众和 `purpose=access`。首次成功授权或换票后再按 `?resource=` 读签发端资源元数据。
4. 用 JWT/JWKS 库及下方合同验证签名、精确 audience、企业、用途与来源。OAuth 员工入口要求本人，OBO 入口检查已验证代理及其来源。按 `(authority, username)` 定位业务权限。兼容同源原 `person_key`，仅接受签名或已复核目录中的 username，缺少本地授权返回 403。审计记录已验证的人及真实代理。已有机器身份沿用独立的既有登记与验票入口。

可直接对照 [Python 资源端和 Bot 调用示例](../README.md#从零发布-apimcp-或-bot-委托资源) 的公开文档和请求。切换测试签发方时固定业务路由和数据权限，按 `(authority, account)` 区分不同来源的同名账号，验证旧票、错误代理与过期回调被拒绝。

## 参考源码

| 文件/对象 | 应复用的规则 |
| --- | --- |
| [app_access.py](../src/leap_oauth_sdk/app_access.py) 与 [sakamoto_access.py](../src/leap_oauth_sdk/sakamoto_access.py) | 通用业务入口、请求期固定来源与默认资源适配 |
| [web_login.py](../src/leap_oauth_sdk/web_login.py) 与 [obo.py](../src/leap_oauth_sdk/obo.py) | 默认网页的回调和 Cookie 绑定、委托调用两端的来源核对 |
| [native.py](../src/leap_oauth_sdk/native.py) 的 NativeAccessTokenVerifier | 原生必填字段、企业/用途/来源、sub/person、actor 和寿命检查 |
| [tokens.py](../src/leap_oauth_sdk/tokens.py) 与 JWKS 调用链 | 注册声明、受信选钥、缓存/受控轮换、失败分类 |
| [config.py](../src/leap_oauth_sdk/config.py) | 显式配置、算法白名单、超时和大小边界 |
| [browser.py](../src/leap_oauth_sdk/browser.py) 与 static/leap-sso.js | 仅业务需要网页登录时参考 code/refresh/session/logout |
| [共享测试向量](../testdata/feishu_native_v2_vectors.json) | 跨语言字段/身份与拒绝行为 |

不要仅根据某个 Python 方法名猜协议，也不要只移植 JWT 解码。Java 框架的默认 JWT 验证选项未必等同这里的严格合同。

## 必须对齐的身份规则

- typ=at+jwt；ver=sakamoto_feishu_access_token.v2；固定算法和受信 JWKS，拒绝 none/对称签名。
- 固定 issuer、精确单字符串 audience、整数 iat/nbf/exp、jti、client_id；布尔值不作为整数。
- 固定企业、当前端点 required purpose、显式允许的 source.channel；探测票不进入业务 access。
- person 恰好 user_id/union_id/status/name/email 五字段；sub 必须为固定前缀加完整 user_id。拒绝首尾空白、Cc 控制字符，不大小写转换、Unicode规范化或按冒号截断。
- unknown 保持未知，inactive 拒绝；可空展示字段和可选 union 指纹按同一规则验证。
- token上限16 KiB、严格JWKS上限64 KiB，native leeway不超过60秒；按来源/用途核对寿命和 actor/client 绑定。
- JWKS 冷启动、未知kid受控刷新、缓存共用与超时；不能每个请求联网取目录或JWKS，不能在失败后接受旧人员票。

业务只接登录时，使用已验证的员工账号查询本站权限。要采用中央 Owner，请对照 Python 的 `runtime.is_native_owner(identity)` 和[中央名单与业务授权](https://github.com/Llugaes/leap-oauth-sdk#中央名单与业务授权)，对当前请求验证本人 access，再按已验签、生效的 v2 名单判断。旧票中的平台证明不能恢复已撤销的中央权限。Bot、OBO 和安装资格探测票均不能用来取得员工本人的 Owner 权限。

开发者权限由业务本地授予。读取带有旧字段的名单时仍须校验完整签名，旧中央 Dev 字段不参与授权。

## 验收方法

共享 JSON 给出固定 now、issuer、audience、tenant、purpose、channels 和各例 header/claims。测试使用本地测试密钥生成 JWT；按 signature=tampered 破坏签名并核对 accept。分别跑 user_id_vectors、token_vectors、grant_vectors。

向量之外补充：错误/轮换/未知公钥、网络故障、metadata精确匹配、MCP401发现、有权/无权与撤权、网页实际PKCE/session（如实现）、安装探测与普通access隔离（如实现）。测试密钥不进入生产；输出只含用例ID和安全错误，不输出真实票据。

## SDK 能省到什么程度

Python 服务可以直接调用 verifier.verify_async() 等公开API，因此无需重复实现以上组件；仍提供自己的 HTTP 路由和业务权限。Java 第一次接入需要实现一个小范围协议适配层；同组织后续 Java 服务可复用它，把工作收敛为登记配置、中间件装配和本地授权。本文没有宣布一个 Java SDK 已存在或保证移植只需几行。

网页、目录搜索、Bot转交与安装资格各自按需实现，不能因为 Python 包同时提供这些能力就默认全部搬到 Java。基础验票不需要目录凭据，也无需新增共享管理员密钥。
