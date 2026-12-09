# 实现说明

## 为什么每个任务都要重编

如果所有用户共用一个预编译的解密 so，那么一份 so 被逆出来，等于全体用户的密钥布局都被逆出来。所以这里每次上传都在任务独立目录里重跑一遍：

1. `tool/pine16k` 的固定源码 + patch → 交叉编译 ARM64 / ARMv7 的 Pine。
2. `tool/engine/runtime.c` + `monocypher.c` → 解密运行库，`-z max-page-size=16384`。
3. `tool/engine/java/assetcrypt/template` 的 Boot / Bridge → 用 dx 编成模板 DEX，再由 `RuntimeDex.java` 针对本任务重写。
4. `AssetCrypt.java` 把上述产物和加密后的 assets 一起塞进新 APK，`apksig` 对齐并签名。

编译是确定性的：同样的源码和参数会得到相同的机器码，所以"重编"不代表每包二进制必然不同。真正每包变化的是密钥份额、nonce、目录和注入点偏移。

## 目录密钥为什么不直接嵌入

早期做法是把目录密钥写死在 so 的只读段里，`strings` 就能捞到。现在改成：每包、每 ABI 生成两个随机份额 `k1`、`k2`，`k1 ^ k2 = key`，分别放在不同位置；运行时先做 Poly1305 认证，认证通过才在栈上重组密钥，用完立即 `crypto_wipe`。

效果是静态扫描拿不到完整密钥，但份额毕竟随包分发，运行时一定能拼出来 —— 会动态调试的人照样能拿。所以这只是抬高门槛。

## 读写路径

- 密文仍放在 `assets/ac/`，目录 `ac/catalog.bin` 记录每项的偏移、长度、tag。
- 读取时 `openFd` 拿 fd，`memfd_create` 建匿名文件，解密后写入，再把 fd 交给上层。明文不进应用私有目录。
- 原 APK 里的 `assets/` 目录在注入后由 Boot 接管，业务侧代码不需要改调用方式。

## 注入点

- `Boot.java`：`<clinit>` 阶段加载 `libacruntime.so`，初始化目录，注册 Bridge。
- `Bridge.java`：把 Java 侧的 assets 访问导向 native。

只重写模板 DEX，用户自己的 DEX 不进 writer —— 避免改动业务代码的指令与调试信息。

## 构建证据

`data/<job>/build-evidence.json` 记录每个 ABI 的输入哈希、编译命令、产物 SHA256、注入的类与方法。想核对"这次产物到底怎么来的"，看这个文件就够，不用翻日志。
