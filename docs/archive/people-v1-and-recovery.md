# 旧人员 API 与纯恢复边界

这是历史说明，不能作为新人员登录实现。0.6.0.dev1 已移除 TransitionAccessTokenVerifier、TransitionIdentity、DualAccessTokenVerifier、SelfBindingResolver 与旧浏览器 profile；新接入只验证 Feishu native v2。

早期人员 PrincipalDirectory 的 picker/resolve/validate、双索引映射、enrollment、旧person storage切换与配置Owner成员示例不适用于当前人员接入。需要选人时使用原生DirectoryClient，需要最高管理员时验证已签platform owner能力，普通业务成员继续由业务维护。

## 纯恢复解析为何保留

历史加密恢复工具依赖的 MigrationIdentityMap 数据类型和 C-X export verifier 保留在各自子模块，已不在顶层导出。它们不接受当前用户登录、不签access、不创建人员或授权，也不能激活迁移。仅在已有授权的恢复工具内验证原材料，并核对固定epoch/generation/chain、请求范围和权限。

verify_identity_binding_export 的JWS不同于access token。jwks和jwks_url只能提供一个；URL读取最多64KiB，5秒、无重定向、无cache/retry；静态选钥沿原恢复合同，不能替代native verifier的公钥用途和身份检查。解析失败固定拒绝，结果和items不可变。任何恢复复核日期均不证明所有旧凭据已到期，也不授权自动删除材料。

旧C-X示例及逐版本调用行为保存在Git历史；维护者新接业务无需复制这些工具、重建usr映射或直接操作业务数据库。
