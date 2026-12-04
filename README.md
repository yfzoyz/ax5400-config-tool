# AX5400ConfigTool

中兴 AX5400 Pro / Pro+ 路由器配置解密与一键开启 Telnet 工具。
零依赖单文件 Windows 二进制 (Go 编译, 无需安装 Python 或任何运行时),
由 GitHub Actions 自动构建。

## 支持机型

| 机型 | 型号 | Key 种子 | IV 种子 |
| --- | --- | --- | --- |
| 中兴 AX5400 Pro | ZXHN E3630 | `E3630Key18410001` | `E3630Iv18410001` |
| 中兴 AX5400 Pro+ | ZXSLC SR6211 | `SR6211Key18416211` | `SR6211Iv18416211` |

两款机型共用 Type-4 容器格式 (AES-256-CBC + zlib 分块),
仅派生种子不同, 工具会自动识别机型。

## 使用方法 (简单模式)

1. 在路由器后台导出配置文件 `config.bin`。
2. 把 `config.bin` 放到 `AX5400ConfigTool.exe` 同目录。
3. 双击运行工具, 自动完成:
   识别机型 → 解密 → 开启局域网 Telnet + 关闭自动升级 → 重新加密 → 回环校验,
   生成 `patched_config.bin`。
4. 浏览器登录路由器后台, 在恢复/导入配置处上传 `patched_config.bin`。
5. 等路由器重启后 Telnet 登录 23 端口:
   - 用户名: `root`
   - 密码: `AX5400#2026`
   - 首次登录 Telnet 请立即修改密码, 修改命令: `passwd`

也可以把 `config.bin` 直接拖到工具图标上打开。

## 命令行模式

```text
AX5400ConfigTool.exe [输入文件] [-o 输出文件] [-model auto|e3630|sr6211]
                     [-user root] [-password AX5400#2026]
                     [-decrypt | -encrypt] [-nopause]
```

- 默认 (无开关): 一键开启 Telnet, 输出 `patched_config.bin`
- `-decrypt`: 仅解密 bin 为 XML (默认输出 `config.xml`)
- `-encrypt`: 仅加密 XML 为 bin, 需用 `-model` 指定机型
- `-user` / `-password`: 自定义 Telnet 账号密码

## 修改内容说明

- `TelnetCfg`: `TS_Enable=1`, `Lan_Enable=1`, `Wan_Enable=0` (仅局域网, 不暴露 WAN 侧 23 端口),
  `TS_Port=23`, 用户名/密码设为 `root` / `AX5400#2026`, `Level=3`, 关闭超时与安全校验
- `UpgradeCtrl=0`: 关闭官方自动 OTA 升级, 防止升级覆盖 Telnet 设置

## 构建

GitHub Actions: 推送到 `main` 分支或手动触发 `Build Windows Binary` 工作流,
在 Artifacts 中下载 `AX5400ConfigTool-windows-amd64`;
推送 `v*` 标签会自动创建 Release 并附带 exe。

本地构建 (需要 Go 1.23+):

```bash
go test ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o AX5400ConfigTool.exe .
```
