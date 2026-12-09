# 参与贡献

## 能改的地方

- `server.py` / `worker.py`：调度、超时、日志、清理策略。
- `tool/AssetCrypt.java`：加密格式与打包逻辑。
- `tool/engine/runtime.c`：解密运行库。
- `public/index.html`：前端页面。

## 不要动的地方

- `tool/pine16k/vendor/` 是固定版本的 Pine 源码，带 patch 与 SHA256SUMS。要升级请整包替换并更新校验和，不要零散改。
- `deps/*.jar` 是锁定版本，换版本请说明原因并跑一遍完整流程。

## 提交前

```bash
python3 -m py_compile server.py worker.py
bash -n start.sh
javac -version   # 确认 17+
```

涉及加密格式的改动，请在 PR 里说明：新格式是否向后兼容旧产物、`catalog.bin` 版本号怎么处理。

## 安全

不要在 issue 里贴真实 APK、真实任务 ID 或服务器地址。密钥相关问题请私下联系。
