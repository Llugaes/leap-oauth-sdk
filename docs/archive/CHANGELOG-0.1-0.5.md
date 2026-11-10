# 0.1—0.5 历史版本记录

本文保留旧人员协议和演进记录；当前接入看 [README](../../README.md)。下列旧默认值、profile和API只说明对应版本当时的行为，不能覆盖0.6合同。

## 0.5.0.dev7（2026-11-06）

- 增加 is_platform_owner_probe：只对已验证、绑定资源的安装探测识别独立签名能力，要求probe purpose与非嵌套OBO actor，并保留命名空间/到期检查。
- 探测结果不授予代理业务访问或应用Owner角色；直接Owner检查和原浏览器/CLI刷新行为不变。

## 0.5.0.dev6（2026-11-06）

- 增加 is_platform_owner：为当前已验证直接用户access识别中央最高管理员，不增加目录调用、Owner名单或服务凭据。

## 0.5.0.dev5（2026-11-05）

- 增加显式bearer sso.refresh()，复用原refresh凭据及单轮换promise；默认fetch不变。
- logout等待同一凭据对的在途续期（含显式续期）；新的独立登录仍可立即使旧epoch失效。
- Cookie模式/退出中拒绝显式bearer刷新；暂时失败保留凭据，成功刷新不创建另一份登录。

## 0.5.0.dev4（2026-10-25）

- 增加独立C-X export verifier和不可变VerifiedExport，与access验签分开。静态JWKS沿签发端恢复合同；URL单次GET、5秒、无redirect/cache/retry、原始UTF-8 JSON上限64KiB。
- 与签发端共享真实producer向量，覆盖签名混淆、generation0、严格请求绑定及同epoch追加链。
- 复用PyJWT的JWK转换和私钥字段检查，不套用access verifier的额外key-use策略；现有token/browser不变。

## 0.5.0.dev3（2026-10-25）

- 增加显式SelfBindingResolver：先本地验用户Bearer，再调用本人绑定；legacy/native缓存索引分开，freshness有界并按epoch失效。映射失败返回值，不要求新登录；enrollment关闭。
- 增加BrowserSSO(token_profile="dual")及DualAccessTokenVerifier，在已验证两种格式间保留原refresh，不依赖映射；跨profile的expected-subject检查在消费refresh前拒绝。
- 当时既有verifier、静态映射和默认浏览器profile不变。上述旧人员兼容API在0.6已退出。

## 0.5.0.dev2（2026-10-24）

- 将legacy_allowed_channels与严格native channel策略分开；显式指定时可接旧device/bot格式，不扩大native来源。
- 当时transition browser仅允许两边均为feishu_oauth。

## 0.5.0.dev1（2026-10-24）

- 增加显式可移除transition接收器，两种格式分别完整验证、无fallback；受信issuer/tenant内双射映射归一身份，业务在同一grant事务内只选择一种存储格式，不复制/合并授权。
- 保留原签名legacy claims和wire subject；网页刷新/在线检查可在同人键变化后保留原登录，Cookie只在核对同人后重写。
- 原默认v1和严格native verifier保持；transition需要显式可信映射/tenant/purpose/channel，不隐式查目录、同步grant、管理生命周期或激活迁移。

## 0.4.0（2026-10-21）

- 增加native模块：最终Feishu v2严格验签、issuer范围人员键、可选union grant指纹；显式企业/用途/来源，不回退人员v1或早期pilot。
- 增加服务端DirectoryClient，五种定位器、完整batch/search及fresh grant选人。open_id需显式App，profile不返回App/Open-ID和tenant。
- 增加显式native BrowserSSO；当时默认构造仍选人员v1。Cookie/PKCE/state/JS保持，不代表0.6默认仍为v1。
- source/wheel带相同native测试向量，未新增依赖。

## 0.3.0（2026-10-18）

- 增加verify_claims/verify_claims_async、VerifiedTokenClaims和固定STRICT/PYJWT_COMPATIBLE策略，保留原claim值及缺失字段；应用仍核版本/状态/purpose/撤销/权限。
- 完整verify/verify_async仍STRICT并返回原AccessTokenContext；不新增依赖或浏览器方法签名。
- sync/async共用一次在途JWKS fetch，缓存命中也核策略；兼容模式首次未知key可立即受控刷新，失败使旧cache失效。
- 拒绝加密用途或其他非签名key，空/坏/不可用JWKS属基础设施问题，两策略均拒私钥材料。
- 保留严格首次匹配key失败及超大JWKS后的恢复；兼容模式提前拒坏payload和坏混合JWKS，原未分类key构造错误变成InvalidResponse。
- JS只自动重试GET/HEAD/OPTIONS。迟到401保留新凭据；业务写或安全重试耗尽返回原可读响应；Cookie轮换冲突对非安全方法保留原503。尊重Request对象/原method，不重放写入。

## 0.2.1（2026-10-18）

- JS退出先等待同一bearer刷新再使epoch失效，以便撤销轮换后的凭据；新的独立会话立即退出并丢弃旧刷新。无公开API或Python验签变化。

## 0.2.0（2026-10-16）

- 增加旧人员PrincipalDirectory的picker、绑定、validate及全有或全无canonicalize/PrincipalSelectionError；此旧人员接入方式现已归档。
- 增加MemberService/MemberPolicy/MemberStore/JsonFileMemberStore，按当时配置Owner规则管理版本写入和审计，列表/撤销不依赖目录。新人员最高管理员来源以当前native签名能力为准，不复制旧配置名单。
- check_session(verified=)可复用本地验过的context；JWKS失败受refresh cooldown限制。
- JS修四类竞态：并发自动登录、退出后的token到达、退出后刷新完成、旧票请求的迟到401。

## 0.1.0（2026-10-14）

- 显式LeapAuthConfig；sync/async共享JWKS的AccessTokenVerifier。
- 四类错误Retryable/ReauthRequired/Forbidden/InvalidResponse。
- BrowserSSO封装code交换、refresh、在线session与logout，含sync/async及四类上游错误。
- CookieCipher/CookieSessionManager提供加密HttpOnly Cookie、进程内single-flight刷新、密钥轮换及一次性旧Cookie迁入。
- leap-sso.js提供自动SSO、深链接、刷新、多标签页和退出。
