# 版本记录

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
