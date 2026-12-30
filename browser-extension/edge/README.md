# WindGird OneSync 网页与下载防护扩展（Edge）

- V1.5.0 起 WindGird 会在本机生成签名 CRX 包并写入当前用户 Edge 外部扩展注册表，Edge 重启后自动安装；有管理员权限时同时写强制安装策略。
- 也可在 `edge://extensions` 打开开发人员模式，加载 `%LOCALAPPDATA%\WindGird\EdgeExtension`。
- 扩展只访问 `http://127.0.0.1:18765`：下载前 `/scan` 深检、导航前 `/url-scan` 快速判定；所有网址判定都在本机完成。
