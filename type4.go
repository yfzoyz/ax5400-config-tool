package main

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

// Type-4 配置格式 (ZTE ZXHN E3630 / ZXSLC SR6211 通用容器, 仅种子不同):
//   外层 72 字节头: Magic(0x01020304) + Type(4) + 52B保留 + PlainLen + PaddedLen + 0
//   算法: AES-256-CBC, 零填充至 16 字节对齐
//     KEY = SHA256(keySeed)        (32 bytes)
//     IV  = SHA256(ivSeed)[:16]    (16 bytes)
//   内层容器: 60 字节头 (含压缩块链式 CRC32 与头 CRC32) + 64KB 分块 zlib 流

const (
	type4Magic    = 0x01020304
	type4OuterTyp = 4
	type4ChunkSz  = 65536
)

// Model 是一款机型的 Type-4 派生种子 (型号内置常量, 同型号通用, 非个人密钥)。
type Model struct {
	ID      string // 命令行标识: e3630 / sr6211
	Display string // 展示名
	KeySeed string
	IvSeed  string
}

// SupportedModels 支持的机型列表, 自动识别时按顺序逐个尝试解密。
var SupportedModels = []Model{
	{ID: "e3630", Display: "中兴 AX5400 Pro (ZXHN E3630)", KeySeed: "E3630Key18410001", IvSeed: "E3630Iv18410001"},
	{ID: "sr6211", Display: "中兴 AX5400 Pro+ (ZXSLC SR6211)", KeySeed: "SR6211Key18416211", IvSeed: "SR6211Iv18416211"},
}

// ModelByID 按标识查找机型。
func ModelByID(id string) (Model, bool) {
	for _, m := range SupportedModels {
		if m.ID == id {
			return m, true
		}
	}
	return Model{}, false
}

func deriveKeyIV(m Model) (key, iv []byte) {
	k := sha256.Sum256([]byte(m.KeySeed))
	v := sha256.Sum256([]byte(m.IvSeed))
	return k[:], v[:16]
}

// DecryptType4 用指定机型种子解密 Type-4 配置, 返回明文 XML。
func DecryptType4(raw []byte, m Model) ([]byte, error) {
	if len(raw) < 72 {
		return nil, fmt.Errorf("文件过短, 不是有效的 Type-4 配置文件")
	}
	magic := binary.BigEndian.Uint32(raw[0:4])
	ptype := binary.BigEndian.Uint32(raw[4:8])
	plainLen := binary.BigEndian.Uint32(raw[60:64])
	padLen := binary.BigEndian.Uint32(raw[64:68])
	if magic != type4Magic || ptype != type4OuterTyp {
		return nil, fmt.Errorf("文件头不匹配: magic=0x%08x, type=%d (期望 0x01020304, type=4)", magic, ptype)
	}
	if int64(len(raw)) < 72+int64(padLen) || padLen%16 != 0 {
		return nil, fmt.Errorf("密文长度异常: file_len=%d, pad_len=%d", len(raw), padLen)
	}

	key, iv := deriveKeyIV(m)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	inner := make([]byte, padLen)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(inner, raw[72:72+padLen])
	if int64(len(inner)) < int64(plainLen) {
		return nil, fmt.Errorf("明文长度异常: plain_len=%d", plainLen)
	}
	inner = inner[:plainLen]

	if len(inner) < 60 {
		return nil, fmt.Errorf("解密失败或型号种子不匹配: 内层容器过短")
	}
	imagic := binary.BigEndian.Uint32(inner[0:4])
	iptype := binary.BigEndian.Uint32(inner[4:8])
	uncompSz := binary.BigEndian.Uint32(inner[8:12])
	crcData := binary.BigEndian.Uint32(inner[20:24])
	crcHdr := binary.BigEndian.Uint32(inner[24:28])
	if imagic != type4Magic || iptype != 0 {
		return nil, fmt.Errorf("解密失败或型号种子不匹配: 内层 zlib 容器魔数校验未通过")
	}
	if calc := crc32.ChecksumIEEE(inner[:24]); calc != crcHdr {
		return nil, fmt.Errorf("内层头 CRC32 校验失败: 0x%08x != 0x%08x", calc, crcHdr)
	}

	pos := 60
	var crcComp uint32
	var out bytes.Buffer
	for pos < len(inner) {
		if pos+12 > len(inner) {
			return nil, fmt.Errorf("内层分块头不完整")
		}
		uLen := binary.BigEndian.Uint32(inner[pos : pos+4])
		cLen := binary.BigEndian.Uint32(inner[pos+4 : pos+8])
		pos += 12
		if pos+int(cLen) > len(inner) {
			return nil, fmt.Errorf("内层分块数据不完整")
		}
		cdata := inner[pos : pos+int(cLen)]
		crcComp = crc32.Update(crcComp, crc32.IEEETable, cdata)
		zr, err := zlib.NewReader(bytes.NewReader(cdata))
		if err != nil {
			return nil, fmt.Errorf("分块 zlib 解压失败: %w", err)
		}
		udata, err := io.ReadAll(zr)
		zr.Close()
		if err != nil {
			return nil, fmt.Errorf("分块 zlib 解压失败: %w", err)
		}
		if uint32(len(udata)) != uLen {
			return nil, fmt.Errorf("分块解压长度不一致: %d != %d", len(udata), uLen)
		}
		out.Write(udata)
		pos += int(cLen)
	}
	if crcComp != crcData {
		return nil, fmt.Errorf("压缩块 CRC32 校验失败: 0x%08x != 0x%08x", crcComp, crcData)
	}
	xmlBytes := out.Bytes()
	if uint32(len(xmlBytes)) != uncompSz {
		return nil, fmt.Errorf("总解压长度不一致: %d != %d", len(xmlBytes), uncompSz)
	}
	return xmlBytes, nil
}

// EncryptType4 用指定机型种子把明文 XML 加密为 Type-4 配置。
func EncryptType4(xmlBytes []byte, m Model) ([]byte, error) {
	var rawChunks [][]byte
	if len(xmlBytes) == 0 {
		rawChunks = [][]byte{{}}
	} else {
		for i := 0; i < len(xmlBytes); i += type4ChunkSz {
			end := i + type4ChunkSz
			if end > len(xmlBytes) {
				end = len(xmlBytes)
			}
			rawChunks = append(rawChunks, xmlBytes[i:end])
		}
	}

	compChunks := make([][]byte, len(rawChunks))
	var crcComp uint32
	for i, ch := range rawChunks {
		var buf bytes.Buffer
		zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
		if err != nil {
			return nil, err
		}
		if _, err := zw.Write(ch); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		compChunks[i] = buf.Bytes()
		crcComp = crc32.Update(crcComp, crc32.IEEETable, compChunks[i])
	}

	offsets := make([]int, len(compChunks))
	cur := 60
	for i, cd := range compChunks {
		offsets[i] = cur
		cur += 12 + len(cd)
	}
	lastChunkOff := offsets[len(offsets)-1]

	var body bytes.Buffer
	for i := range rawChunks {
		var nextOff uint32
		if i+1 < len(offsets) {
			nextOff = uint32(offsets[i+1])
		}
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(rawChunks[i])))
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(compChunks[i])))
		binary.BigEndian.PutUint32(hdr[8:12], nextOff)
		body.Write(hdr[:])
		body.Write(compChunks[i])
	}

	hdr24 := make([]byte, 24)
	binary.BigEndian.PutUint32(hdr24[0:4], type4Magic)
	binary.BigEndian.PutUint32(hdr24[4:8], 0)
	binary.BigEndian.PutUint32(hdr24[8:12], uint32(len(xmlBytes)))
	binary.BigEndian.PutUint32(hdr24[12:16], uint32(lastChunkOff))
	binary.BigEndian.PutUint32(hdr24[16:20], type4ChunkSz)
	binary.BigEndian.PutUint32(hdr24[20:24], crcComp)
	crcHdr := crc32.ChecksumIEEE(hdr24)

	var inner bytes.Buffer
	inner.Write(hdr24)
	var crcBytes [4]byte
	binary.BigEndian.PutUint32(crcBytes[:], crcHdr)
	inner.Write(crcBytes[:])
	inner.Write(make([]byte, 32))
	inner.Write(body.Bytes())

	plainLen := inner.Len()
	padLen := (plainLen + 15) &^ 15
	padded := make([]byte, padLen)
	copy(padded, inner.Bytes())

	key, iv := deriveKeyIV(m)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, padLen)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	outer := make([]byte, 72)
	binary.BigEndian.PutUint32(outer[0:4], type4Magic)
	binary.BigEndian.PutUint32(outer[4:8], type4OuterTyp)
	binary.BigEndian.PutUint32(outer[60:64], uint32(plainLen))
	binary.BigEndian.PutUint32(outer[64:68], uint32(padLen))
	binary.BigEndian.PutUint32(outer[68:72], 0)

	return append(outer, ciphertext...), nil
}

// DetectModel 逐个机型种子尝试解密, 返回命中的机型与明文 XML。
func DetectModel(raw []byte) (Model, []byte, error) {
	var lastErr error
	for _, m := range SupportedModels {
		xmlBytes, err := DecryptType4(raw, m)
		if err == nil {
			return m, xmlBytes, nil
		}
		lastErr = err
	}
	return Model{}, nil, fmt.Errorf("无法识别机型 (E3630 / SR6211 种子均解密失败): %w", lastErr)
}
