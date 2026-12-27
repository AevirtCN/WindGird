# WindGird Boot Guard (prototype)

UEFI x64 预启动器原型：读取 `\EFI\WindGird\boot.cfg`，校验目标 PE 的 SHA-256 后通过 `LoadImage`/`StartImage` 链式启动 Windows Boot Manager。不修改 `winload.efi` / `ntoskrnl.exe`，也不覆盖原版 `bootmgfw.efi`。

## boot.cfg

```ini
target=\EFI\Microsoft\Boot\bootmgfw.efi
target_sha256=<可选：目标 PE 的 SHA-256；填写后不匹配会尝试 fallback>
fallback=\EFI\Microsoft\Boot\bootmgfw.efi.orig
fallback_sha256=<可选：fallback 的 SHA-256>
timeout_ms=1200
hash_policy=warn   # warn（默认，Windows 更新换了 bootmgfw 仍启动并记录）或 enforce（不匹配则回退）
```

## 构建

```bash
rustup target add x86_64-unknown-uefi
cargo build --release --target x86_64-unknown-uefi --manifest-path Boot/Cargo.toml
```

产物：`Boot/target/x86_64-unknown-uefi/release/WindGirdBoot.efi`。

## 校验与回退

- 读取目标文件后检查 MZ 头、限制最大 32MB；
- 计算 SHA-256 并在控制台输出；配置了 `target_sha256` 时必须一致；
- 主目标读取失败、非 PE 或校验失败时自动尝试 fallback；
- 全部失败时等待 8 秒返回固件，不进入死循环；
- 测试用 `EfiTarget` 仅用于验证 QEMU 链式启动，不随安装包发布。

## 集成

- For Development 安装器会写入 `\EFI\WindGird\WindGirdBoot.efi` 与 `boot.cfg`，创建独立启动项 `WindGird Boot Guard` 并设为第一启动项，不覆盖原 Windows Boot Manager。
- 安装过程中严禁断电或强制关机；卸载时会删除独立启动项与 `\EFI\WindGird`。
- QEMU/OVMF 验证覆盖哈希匹配与哈希不匹配回退路径。


## GPT 逻辑锁自检（v0.2）
- `gpt_guard=enforce|warn|off`，默认 `enforce`。
- Boot Guard 直接通过 UEFI Block I/O 读取主/备 GPT 与分区项数组，不经过 Windows 存储栈。
- 正常判定：GPT 头 CRC 正确、条目数组 CRC 正确、活动分区 ≤ 100、没有越界条目。
- 异常时把 MBR、主备 GPT 头及分区项写入 `\EFI\WindGird\GPTQUAR.BIN`：
  - 备份 GPT 完好 → 用它恢复主 GPT；
  - 两侧都异常但主表可解析 → 只保留 ESP/MSR/Windows 数据/恢复分区等条目并重建 128 项标准主备 GPT；
  - 两侧 GPT 头都损坏 → 尝试探测 LBA2 的常规 128 项表，识别到合法 ESP 才重建；
  - 无法可信恢复 → enforce 下阻止 chainload。
- 注意：如果固件本身在加载本 EFI 之前就因坏 GPT 拒绝挂载 ESP，Boot Guard 不会被加载；因此 Windows 侧仍需对 GPT 原始扇区做写保护/运行时看门狗。
