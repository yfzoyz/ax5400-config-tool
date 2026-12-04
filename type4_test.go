package main

import (
	"strings"
	"testing"
)

func sampleXML() string {
	pad := "<!-- " + strings.Repeat("x", 2000) + " -->\n"
	return `<?xml version="1.0" encoding="UTF-8"?>
<Config>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
<DM name="Lan_Enable" val="0"/>
<DM name="Wan_Enable" val="1"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="old"/>
<DM name="TS_UPwd" val="oldpwd"/>
<DM name="TSLan_UName" val="old"/>
<DM name="TSLan_UPwd" val="oldpwd"/>
<DM name="Level" val="1"/>
<DM name="TimeoutEnable" val="1"/>
<DM name="SecurityEnable" val="1"/>
</Row>
</Tbl>
<DM name="UpgradeCtrl" val="1"/>
` + pad + `</Config>
`
}

func TestRoundTripBothModels(t *testing.T) {
	xmlText := sampleXML()
	for _, m := range SupportedModels {
		enc, err := EncryptType4([]byte(xmlText), m)
		if err != nil {
			t.Fatalf("%s encrypt: %v", m.ID, err)
		}
		dec, err := DecryptType4(enc, m)
		if err != nil {
			t.Fatalf("%s decrypt: %v", m.ID, err)
		}
		if string(dec) != xmlText {
			t.Fatalf("%s roundtrip mismatch", m.ID)
		}
		// 错种子必须解密失败, 保证自动识别可靠。
		for _, other := range SupportedModels {
			if other.ID == m.ID {
				continue
			}
			if _, err := DecryptType4(enc, other); err == nil {
				t.Fatalf("%s config decrypted with wrong model %s", m.ID, other.ID)
			}
		}
	}
}

func TestDetectModel(t *testing.T) {
	xmlText := sampleXML()
	for _, m := range SupportedModels {
		enc, err := EncryptType4([]byte(xmlText), m)
		if err != nil {
			t.Fatalf("%s encrypt: %v", m.ID, err)
		}
		got, dec, err := DetectModel(enc)
		if err != nil {
			t.Fatalf("detect %s: %v", m.ID, err)
		}
		if got.ID != m.ID {
			t.Fatalf("detect mismatch: got %s want %s", got.ID, m.ID)
		}
		if string(dec) != xmlText {
			t.Fatalf("detect %s xml mismatch", m.ID)
		}
	}
}

func TestPatchTelnet(t *testing.T) {
	patched, err := PatchTelnetAndOTA(sampleXML(), DefaultTelnetUser, DefaultTelnetPassword)
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	for _, want := range []string{
		`<DM name="TS_Enable" val="1"/>`,
		`<DM name="Lan_Enable" val="1"/>`,
		`<DM name="Wan_Enable" val="0"/>`,
		`<DM name="TS_UName" val="root"/>`,
		`<DM name="TS_UPwd" val="AX5400#2026"/>`,
		`<DM name="UpgradeCtrl" val="0"/>`,
	} {
		if !strings.Contains(patched, want) {
			t.Fatalf("patched xml missing %s", want)
		}
	}
	// 打过补丁的 XML 重新加密后仍可解密。
	for _, m := range SupportedModels {
		enc, err := EncryptType4([]byte(patched), m)
		if err != nil {
			t.Fatalf("%s encrypt patched: %v", m.ID, err)
		}
		dec, err := DecryptType4(enc, m)
		if err != nil {
			t.Fatalf("%s decrypt patched: %v", m.ID, err)
		}
		if string(dec) != patched {
			t.Fatalf("%s patched roundtrip mismatch", m.ID)
		}
	}
}
