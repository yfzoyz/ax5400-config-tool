package main

import (
	"fmt"
	"regexp"
	"strings"
)

// 默认 Telnet 账号 (首次登录后请立即修改密码)。
const (
	DefaultTelnetUser     = "root"
	DefaultTelnetPassword = "AX5400#2026"
)

var (
	telnetTblRe   = regexp.MustCompile(`(?s)<Tbl\s+name="TelnetCfg"[^>]*>.*?</Tbl>`)
	upgradeCtrlRe = regexp.MustCompile(`(<DM\s+name="UpgradeCtrl"\s+val=")[^"]*(")`)
)

// xmlAttrEscape 转义 XML 属性值中的特殊字符。
func xmlAttrEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
	)
	return r.Replace(s)
}

// setDMVal 把 tblXML 中指定 DM 的 val 改为 newVal, 返回改后文本与是否命中。
func setDMVal(tblXML, dmName, newVal string) (string, bool) {
	re := regexp.MustCompile(`(<DM\s+name="` + regexp.QuoteMeta(dmName) + `"\s+val=")[^"]*(")`)
	if !re.MatchString(tblXML) {
		return tblXML, false
	}
	return re.ReplaceAllString(tblXML, "${1}"+newVal+"${2}"), true
}

// PatchTelnetAndOTA 在配置 XML 中开启局域网 Telnet 并关闭自动升级:
//   - TelnetCfg: TS_Enable=1, Lan_Enable=1, Wan_Enable=0 (严禁暴露 WAN 侧 23 端口),
//     TS_Port=23, 用户名/密码设为 user/password, Level=3, 关闭超时与安全校验
//   - UpgradeCtrl=0: 关闭官方自动 OTA 升级, 防止升级覆盖 Telnet 设置
func PatchTelnetAndOTA(xmlText, user, password string) (string, error) {
	if strings.TrimSpace(user) == "" {
		return "", fmt.Errorf("Telnet 用户名不能为空")
	}
	if password == "" {
		return "", fmt.Errorf("Telnet 密码不能为空")
	}
	escUser := xmlAttrEscape(user)
	escPwd := xmlAttrEscape(password)

	updates := []struct{ k, v string }{
		{"TS_Enable", "1"},
		{"Lan_Enable", "1"},
		{"Wan_Enable", "0"},
		{"TS_Port", "23"},
		{"TS_UName", escUser},
		{"TS_UPwd", escPwd},
		{"TSLan_UName", escUser},
		{"TSLan_UPwd", escPwd},
		{"Level", "3"},
		{"TimeoutEnable", "0"},
		{"SecurityEnable", "0"},
	}

	nTel := 0
	patched := telnetTblRe.ReplaceAllStringFunc(xmlText, func(blk string) string {
		nTel++
		for _, u := range updates {
			blk, _ = setDMVal(blk, u.k, u.v)
		}
		return blk
	})
	if nTel == 0 {
		return "", fmt.Errorf("未在配置 XML 中找到 TelnetCfg 表, 请确认固件型号")
	}

	patched = upgradeCtrlRe.ReplaceAllString(patched, "${1}0${2}")
	return patched, nil
}
