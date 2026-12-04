// AX5400ConfigTool: 中兴 AX5400 Pro (ZXHN E3630) / AX5400 Pro+ (ZXSLC SR6211)
// 路由器 Type-4 配置解密与一键开启 Telnet 工具 (零依赖, 单文件 Windows 二进制)。
//
// 用法 (简单模式):
//
//	把路由器导出的 config.bin 放到工具同目录, 双击运行即可:
//	自动识别机型 -> 解密 -> 开启局域网 Telnet (root / AX5400#2026) + 关闭自动升级
//	-> 重新加密生成 patched_config.bin -> 回环校验。
//	再到路由器后台恢复/导入 patched_config.bin, 重启后即可 Telnet 登录,
//	首次登录请立即执行 passwd 修改密码。
//
// 命令行模式:
//
//	AX5400ConfigTool.exe [输入文件] [-o 输出文件] [-model auto|e3630|sr6211]
//	                     [-user root] [-password AX5400#2026]
//	                     [-decrypt | -encrypt] [-nopause]
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		modelFlag   = flag.String("model", "auto", "机型: auto / e3630 / sr6211")
		userFlag    = flag.String("user", DefaultTelnetUser, "Telnet 用户名")
		pwdFlag     = flag.String("password", DefaultTelnetPassword, "Telnet 密码")
		outFlag     = flag.String("o", "", "输出文件 (默认自动命名)")
		decryptFlag = flag.Bool("decrypt", false, "仅解密 bin 为 XML")
		encryptFlag = flag.Bool("encrypt", false, "仅加密 XML 为 bin (需 -model 指定机型)")
		nopauseFlag = flag.Bool("nopause", false, "结束时不暂停等待回车")
	)
	flag.Parse()

	// 双击运行 (无参数) 时结束暂停, 避免窗口一闪而过。
	doubleClick := len(os.Args) == 1
	pause := func() {
		if doubleClick && !*nopauseFlag {
			fmt.Print("\n按回车键退出...")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}
	}

	fmt.Println("============================================================")
	fmt.Println("  中兴 AX5400 Pro / Pro+ 配置工具 (E3630 / SR6211)")
	fmt.Println("  Type-4 解密 + 一键开启局域网 Telnet")
	fmt.Println("============================================================")

	input := flag.Arg(0)
	if input == "" {
		input = findDefaultConfig()
		if input == "" {
			fmt.Println("[错误] 未找到 config.bin")
			fmt.Println("       请把路由器导出的 config.bin 放到工具同目录下再运行,")
			fmt.Println("       或把 config.bin 拖到工具图标上打开。")
			pause()
			return 1
		}
	}

	switch {
	case *decryptFlag:
		return doDecrypt(input, *outFlag, *modelFlag, pause)
	case *encryptFlag:
		return doEncrypt(input, *outFlag, *modelFlag, pause)
	default:
		// 拖放 .xml 文件时按加密处理, 其余按一键开 Telnet 处理。
		if strings.HasSuffix(strings.ToLower(input), ".xml") {
			return doEncrypt(input, *outFlag, *modelFlag, pause)
		}
		return doPatch(input, *outFlag, *modelFlag, *userFlag, *pwdFlag, pause)
	}
}

// findDefaultConfig 在 exe 同目录与当前目录中查找 config.bin。
func findDefaultConfig() string {
	candidates := []string{"config.bin"}
	if exe, err := os.Executable(); err == nil {
		candidates = append([]string{filepath.Join(filepath.Dir(exe), "config.bin")}, candidates...)
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// resolveModel 按 -model 参数解析机型; auto 时自动识别并返回解密后的 XML。
func resolveModel(raw []byte, modelFlag string) (Model, []byte, error) {
	if modelFlag == "auto" || modelFlag == "" {
		return DetectModel(raw)
	}
	m, ok := ModelByID(strings.ToLower(modelFlag))
	if !ok {
		return Model{}, nil, fmt.Errorf("未知机型 %q (可选: auto / e3630 / sr6211)", modelFlag)
	}
	xmlBytes, err := DecryptType4(raw, m)
	if err != nil {
		return Model{}, nil, err
	}
	return m, xmlBytes, nil
}

func doPatch(input, outFlag, modelFlag, user, password string, pause func()) int {
	raw, err := os.ReadFile(input)
	if err != nil {
		fmt.Printf("[错误] 读取 %s 失败: %v\n", input, err)
		pause()
		return 1
	}
	model, xmlBytes, err := resolveModel(raw, modelFlag)
	if err != nil {
		fmt.Printf("[错误] 解密失败: %v\n", err)
		pause()
		return 1
	}
	fmt.Printf("[+] 识别机型: %s\n", model.Display)
	fmt.Printf("[+] 解密成功: %d 字节 XML\n", len(xmlBytes))

	patchedXML, err := PatchTelnetAndOTA(string(xmlBytes), user, password)
	if err != nil {
		fmt.Printf("[错误] 修改配置失败: %v\n", err)
		pause()
		return 1
	}
	fmt.Printf("[+] 已开启局域网 Telnet: 用户 %s, 端口 23 (WAN 侧保持关闭)\n", user)
	fmt.Println("[+] 已关闭自动 OTA 升级 (UpgradeCtrl=0)")

	out, err := EncryptType4([]byte(patchedXML), model)
	if err != nil {
		fmt.Printf("[错误] 加密失败: %v\n", err)
		pause()
		return 1
	}
	// 回环自检, 确保生成文件可被正常解密解析。
	verify, err := DecryptType4(out, model)
	if err != nil || len(verify) == 0 {
		fmt.Printf("[错误] 回环校验失败: %v\n", err)
		pause()
		return 1
	}

	output := outFlag
	if output == "" {
		output = filepath.Join(filepath.Dir(input), "patched_config.bin")
	}
	if err := os.WriteFile(output, out, 0o644); err != nil {
		fmt.Printf("[错误] 写入 %s 失败: %v\n", output, err)
		pause()
		return 1
	}
	fmt.Printf("[+] 已生成并通过回环校验: %s (%d 字节)\n", output, len(out))
	fmt.Println()
	fmt.Println("下一步:")
	fmt.Println("  1. 浏览器登录路由器后台, 在恢复/导入配置处上传 patched_config.bin")
	fmt.Println("  2. 等路由器重启完成")
	fmt.Printf("  3. Telnet 登录路由器 23 端口: 用户名 %s, 密码 %s\n", user, password)
	fmt.Println("  4. 首次登录 Telnet 请立即修改密码, 修改命令: passwd")
	pause()
	return 0
}

func doDecrypt(input, outFlag, modelFlag string, pause func()) int {
	raw, err := os.ReadFile(input)
	if err != nil {
		fmt.Printf("[错误] 读取 %s 失败: %v\n", input, err)
		pause()
		return 1
	}
	model, xmlBytes, err := resolveModel(raw, modelFlag)
	if err != nil {
		fmt.Printf("[错误] 解密失败: %v\n", err)
		pause()
		return 1
	}
	output := outFlag
	if output == "" {
		output = filepath.Join(filepath.Dir(input), "config.xml")
	}
	if err := os.WriteFile(output, xmlBytes, 0o644); err != nil {
		fmt.Printf("[错误] 写入 %s 失败: %v\n", output, err)
		pause()
		return 1
	}
	fmt.Printf("[+] 识别机型: %s\n", model.Display)
	fmt.Printf("[+] 解密成功: %s (%d 字节)\n", output, len(xmlBytes))
	pause()
	return 0
}

func doEncrypt(input, outFlag, modelFlag string, pause func()) int {
	if modelFlag == "auto" || modelFlag == "" {
		fmt.Println("[错误] 加密 XML 需要指定机型: -model e3630 或 -model sr6211")
		pause()
		return 1
	}
	model, ok := ModelByID(strings.ToLower(modelFlag))
	if !ok {
		fmt.Printf("[错误] 未知机型 %q (可选: e3630 / sr6211)\n", modelFlag)
		pause()
		return 1
	}
	xmlBytes, err := os.ReadFile(input)
	if err != nil {
		fmt.Printf("[错误] 读取 %s 失败: %v\n", input, err)
		pause()
		return 1
	}
	out, err := EncryptType4(xmlBytes, model)
	if err != nil {
		fmt.Printf("[错误] 加密失败: %v\n", err)
		pause()
		return 1
	}
	output := outFlag
	if output == "" {
		output = filepath.Join(filepath.Dir(input), "patched_config.bin")
	}
	if err := os.WriteFile(output, out, 0o644); err != nil {
		fmt.Printf("[错误] 写入 %s 失败: %v\n", output, err)
		pause()
		return 1
	}
	fmt.Printf("[+] 机型: %s\n", model.Display)
	fmt.Printf("[+] 加密成功: %s (%d 字节)\n", output, len(out))
	pause()
	return 0
}
