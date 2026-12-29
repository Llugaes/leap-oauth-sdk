# Java 后端参考接入 Sakamoto v2

本文说明跨语言实现边界，不包含已交付的 Java SDK。当前参考源码为 Python `leap-oauth-sdk 0.6.2`；业务端无需运行 Python 服务，只需实现自己使用的接收器和可选网页登录适配。

## 只接网页登录

从部署配置固定 issuer 和飞书租户，按[网页示例](../README.md#新业务接入网页登录)在业务站点发布公开的 HTTPS 声明。以声明 URL 同时作为 client_id、audience 和 resource，回调与声明逐字匹配，使用授权码和 PKCE S256。首次从业务发起授权时，Sakamoto 读取声明并自动登记。

用全新地址从业务登录，完成回调后再查 resource metadata，核对租户、受众、用途与身份协议。验收应覆盖全程零手工登记、已有中央会话复用、无权拒绝、授权后访问、短票续期及本站退出。

## 最小 MCP 服务

1. 从实际 Sakamoto resource metadata 取得并核对固定 issuer、单值 audience、feishu_tenant、身份合同 feishu_native_v2 和允许用途；保留精确 canonical MCP URI。
2. 暴露 Protected Resource Metadata；无票返回带 resource_metadata 的 401 OAuth challenge，由 Codex 等 Host 完成 OAuth/刷新。
3. Java 中间件用成熟 JWT/JWKS 库验证签名和 registered claims，补齐 native.py 的严格人员合同，再构造不可变本地身份。
4. 将 `(issuer, person_key)` 交给原业务权限代码；姓名/邮箱只作展示，审计记录已验证的人及真实代理。

这四步不要求实现 OAuth 服务器、飞书扫码、签票、人员全量同步、Python RPC 服务或业务数据库迁移。若确有旧人员引用，单独核对其同人授权转换，不按姓名/邮箱直接继承权限。

## 参考源码

| 文件/对象 | 应复用的规则 |
| --- | --- |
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
