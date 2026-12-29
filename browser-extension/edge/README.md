# WindGird Edge 下载拦截扩展

WindGird 启动时会把扩展文件部署到 `%LOCALAPPDATA%\WindGird\EdgeExtension`，同时在本机启动回环预检服务 `http://127.0.0.1:18765`（只监听 127.0.0.1，不对外暴露）。

## 启用方式
1. 启动 WindGird（标准版/开发版均可）。
2. Edge 地址栏打开 `edge://extensions`，打开“开发人员模式”。
3. 点击“加载解压缩的扩展”，选择 `%LOCALAPPDATA%\WindGird\EdgeExtension`。
4. 可把扩展固定到工具栏；点击图标可开关“下载前预检”并查看 WindGird 在线状态。

之后在 Edge 中下载可执行文件/压缩包/文档等高风险文件时，扩展会先暂停下载并交给 WindGird 预取到沙箱深度扫描：
- 判定恶意：取消并清除下载、隔离样本、显示通知；
- 干净 / 可疑 / WindGird 未运行：自动恢复下载。
