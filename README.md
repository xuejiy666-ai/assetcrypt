# AssetCrypt · APK assets 加密网页端

![界面预览](docs/images/ui.png)

给 APK 里的 `assets/` 加一层透明加密的在线服务：上传原包、拿回一个能直接安装运行的加密包，游戏资源、视频、配置表都不再是明文躺在压缩包里。

核心做法不是"打包时加密、运行时解密"那么简单 —— 每次上传都会**为这个包单独重编一个解密运行库**，连目录密钥的存放方式都是每包每 ABI 独立生成。

## 处理流程

```
上传 APK
  └─ 建独立任务目录
       ├─ 重编 Pine ARM64 / ARMv7（源码在 tool/pine16k）
       ├─ 重编解密运行库 runtime-<abi>.so（tool/engine，Monocypher + memfd）
       ├─ 重编入口 DEX（tool/engine/java/assetcrypt/template，只重写注入用的模板）
       ├─ 本任务专用 JAR
       ├─ 逐文件加密 assets → ac/catalog.bin 目录
       ├─ 注入 Boot / Bridge 调用 + 库加载
       └─ zip 对齐 + 签名 → 下载
```

每条任务的构建证据落在 `data/<job>/build-evidence.json`，含每一步的输入输出与 SO 的 SHA256，方便自己核查这次到底编了什么。

## 加密细节

| 项 | 做法 |
|---|---|
| 算法 | XChaCha20-Poly1305（Monocypher 实现，纯 C，不依赖 OpenSSL） |
| 密钥 | 逐文件随机，不共用 |
| nonce | 每文件 24 字节随机 |
| 目录 | `ac/catalog.bin`，含文件名、偏移、长度、tag |
| 目录密钥 | 每包每 ABI 生成两个随机异或份额，运行时认证通过后重组，用完 `crypto_wipe` 清栈 |
| 读取 | `openFd` + `memfd`，明文不落磁盘 |

说清楚这层保护能做到什么、做不到什么：

- 能挡住：直接解压看资源、批量 dump `assets/`、静态翻 so 找密钥字符串（份额是分离的，so 里没有完整密钥）。
- 挡不住：同进程 Hook、`/proc/self/fd` 读取、运行时内存 dump。两个份额终归随 APK 分发，有经验的逆向仍可重组。**这是提高成本，不是不可破。**

## 环境要求

Linux + Python 3.10+ + JDK 17+，以及：

```
clang-18 / clang++-18 / lld / patch / tar / unzip / zip / sha256sum
Android NDK r27d（只需 sysroot 与 compiler-rt）
```

Debian / Ubuntu：

```bash
sudo apt install -y python3 openjdk-17-jdk clang-18 lld-18 patch unzip zip
# NDK 解到任意位置
export NDK_PREBUILT=/opt/android-ndk-r27d/toolchains/llvm/prebuilt/linux-x86_64
```

`NDK_PREBUILT` 指向 NDK 的 llvm prebuilt 目录即可 —— 构建主机是 ARM64 也没关系，只取里面的目标 sysroot 和静态归档，交叉编译由主机 clang18 完成。

## 跑起来

```bash
bash start.sh          # 先自检命令是否齐全，再启动服务
# 或
python3 server.py
```

默认 `http://127.0.0.1:8080`，最多同时 2 个任务，单步上限 600 秒。

**任务运行期间不要重启服务**，worker 是子进程，重启会留下半成品目录。

## 配置

全走环境变量，不用改代码。

| 变量 | 默认 | 说明 |
|---|---|---|
| `ASSETWEB_HOST` | `127.0.0.1` | 监听地址 |
| `ASSETWEB_PORT` | `8080` | 端口 |
| `ASSETWEB_MAX_MB` | `300` | 上传上限，记得同步改 Nginx |
| `ASSETWEB_TOOL` | `./tool` | 工具目录 |
| `NDK_PREBUILT` | 必填 | NDK llvm prebuilt 路径 |
| `CLANG` / `CLANGXX` | `clang-18` / `clang++-18` | 主机编译器 |
| `ANDROID_API` | r27d 默认 | 目标 API |
| `STRIPPER` | 自动探测 | 用于裁剪 so |
| `DX_JAR` `DEXLIB2_JAR` `GUAVA_JAR` `APKSIG_JAR` `JSR305_JAR` | `deps/` | 想换版本时覆盖 |

`deps/` 里已带齐这几个 jar，正常不用管。

## 接口

| 接口 | 说明 |
|---|---|
| `POST /api/upload` | multipart 上传 APK，返回 32 位任务 ID |
| `GET /api/jobs/<id>` | 查状态与日志（最多 20000 字节） |
| `GET /api/jobs/<id>/download` | 下载加密后的 APK |

任务 ID 就是下载凭据，没有账号体系。

## 签名

首次处理时自动生成 `private/sign.p12`，密码写在 `private/password`（0600），后续任务复用同一把。

用自己原来的 key（想覆盖安装就必须这样）：

```bash
export ASSETWEB_KEYSTORE=/secure/original.p12
export ASSETWEB_KEY_ALIAS=your_alias
export ASSETWEB_KEY_PASSWORD='your-password'
```

注意：现有 key 需要是 store 密码与 key 密码相同的那种，jar 只按单一密码读取。

`private/` 整个目录要备份 —— 丢了证书，之后的包就无法覆盖升级已装的版本。

## 部署

- 用无特权独立账户跑，`data/` 和 `private/` 必须在静态目录之外。
- 前端只暴露 `public/index.html`，别把项目根当静态站点。
- 默认没有登录，反向代理只放 `127.0.0.1:8080`，外面加 TLS + 认证 + 限速。
- 上传的 APK / DEX 是不可信输入，不要用 root 跑。
- 磁盘会涨：产物留在 `data/`，按保留策略定期清。
- Nginx 记得 `client_max_body_size` 与 `ASSETWEB_MAX_MB` 对齐。

## 已知边界

这些是实际情况，不是免责声明，部署前请自己过一遍：

- 只做 assets 加密，不含 VMP / dex2c / VM 化。加密后的包如果又丢进第三方 VMP 转换器，JNI 类名格式、注入入口契约都可能被破坏 —— 那不是这一层能修的（见下条）。
- Pine 已真实重编为 16KB page 对齐（LOAD/RELRO），但 ART 版本兼容仍有风险；原包里自带的第三方 so 不在重编范围内，它们自己可能不支持 16KB。
- 验证过的范围：ARM64 / ARMv7 运行库与 JAR 编译通过；两种 ABI 的份额都能通过原生 Monocypher 目录认证，篡改目录会被拒；APK 签名校验通过；Android 10 ARM64 真机跑通读取。
- 未验证：Android 11–17 全版本、Android 17 完整启动、16KB 设备实机、enforcing 沙箱、实际视频播放长跑。别把"Android 10 能读"当成"全版本兼容"。

关于 `arm.Loader.registerNativesForClass → libarm.so → FindClass("ebxfacqjvd.skupllnn.zfpy")` 这个报错：`FindClass` 要的是斜杠分隔的内部名，点号是第三方转换器生成的错。本项目入口用的是斜杠，代码里也没有 `arm.Loader` / `libarm.so`。这条日志指向后续转换步骤，不是本服务产出的问题；报错发生在视频解密之前，所以它也不能解释所有播放失败。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 启动即退出 | 少命令或缺 `NDK_PREBUILT` | 直接跑 `bash start.sh`，它会逐个报缺什么 |
| `Missing engine resource` | 没先编引擎 | 跑 `tool/engine/build-engine.sh` |
| 上传 413 | Nginx 限制 | 对齐 `client_max_body_size` |
| 安装提示签名冲突 | 与旧版证书不同 | 卸载旧版，或配 `ASSETWEB_KEYSTORE` 用原 key |
| 装上闪退 | ABI 不匹配或 ART 不兼容 | 看 `data/<job>/build-evidence.json` 与日志确认 ABI |
| 任务一直排队 | 并发已满 | 等前一个跑完，或调 `MAX_ACTIVE` |

## 目录

```
assetcrypt/
├── server.py                  HTTP 服务（纯标准库）
├── worker.py                  单任务流水线
├── start.sh                   环境自检 + 启动
├── public/index.html          唯一对外页面
├── tool/
│   ├── AssetCrypt.java        CLI：inspect / encrypt
│   ├── BinaryManifest.java    清单读写
│   ├── RuntimeDex.java        重写模板 DEX
│   ├── ElfAlignment.java      so 段对齐处理
│   ├── engine/                runtime.c + monocypher + 模板 Java
│   ├── pine16k/               固定版本 Pine 源码、patch、校验和
│   └── licenses/              各依赖许可原文
└── deps/                      dexlib2 / guava / apksig / dx / 编译用 API 声明
```

`deps/compile-api` 里是 `javac` 用的 API 声明桩，只参与编译，不会进产物 DEX。

## 许可

本项目代码 MIT，见 [LICENSE](LICENSE)。Pine 带 Anti996 附加条款，其余第三方许可见 `tool/THIRD-PARTY-NOTICES.txt` 与 `tool/licenses/`。

只对自己拥有版权的应用使用。
