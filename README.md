# FMO 日志签名验证工具

## 简介

本工具用于验证 FMO QSO 日志的数字签名。它使用 ECDSA (Elliptic Curve Digital Signature Algorithm) 算法和 SHA256 哈希函数来验证日志数据库的完整性和真实性。

**工具特性：**
- 支持 ECDSA with secp256r1 (P-256) 签名算法
- Base64 编码的签名和公钥
- 数据库 SHA256 完整性校验
- 两种使用模式：交互式和命令行模式
- 详细的验证过程输出

## 环境要求

- Python 3.6+
- cryptography 库

## 安装

### 1. 安装依赖

```bash
python -m pip install cryptography
```

### 2. 获取工具

将 `verify_qso_signature.py` 文件下载到本地即可使用。

## 使用方法

### 方式一：交互式模式（推荐新手使用）

```bash
python verify_qso_signature.py
```

或显式指定交互模式：

```bash
python verify_qso_signature.py --interactive
```

**交互式步骤：**

1. 输入签名 JSON 数据
   - 可以输入 JSON 文件路径
   - 或直接粘贴 JSON 字符串
   - 多行 JSON 时，输入完后敲空行结束

2. 输入数据库文件路径（例如：`qso.db`）

3. 输入公钥（Base64 编码）

### 方式二：命令行模式

```bash
python verify_qso_signature.py <json_file> <database_file> <public_key>
```

**参数说明：**
- `<json_file>` - 包含签名信息的 JSON 文件路径
- `<database_file>` - QSO 日志数据库文件路径
- `<public_key>` - Base64 编码的 ECDSA 公钥

**示例：**

```bash
python verify_qso_signature.py sign.json qso.db "AxYZ1234567890abcdefghijklmnopqrstuvwxyz..."
```

## 快速开始

### 第一步：下载数据库和获取签名

1. 登录 FMO 后台管理系统
2. 进入 QSO 日志页面
3. 下载数据库文件（通常命名为 `qso.db`）
4. 使用"生成签名"功能生成签名 JSON
5. 使用"获取公钥"功能获取验证公钥

### 第二步：验证签名

使用本工具验证下载的数据库和生成的签名：

```bash
python verify_qso_signature.py sign.json qso.db "您的公钥"
```

### 验证成功示例

```
============================================================
验证信息：
  呼号:      BA1XXX
  时间戳:    1707528960
  声明哈希:  abc123def456...
  签名:      xyz789...
============================================================

[1/3] 计算数据库哈希值...
  实际哈希: abc123def456...

[2/3] 验证数据库完整性...
  ✓ 数据库哈希匹配

[3/3] 验证签名...
  ✓ 签名验证通过

============================================================
结果: YES - 签名有效 ✓
============================================================
```

## JSON 文件格式

签名 JSON 文件应包含以下字段：

```json
{
  "dbHash": "数据库文件的SHA256哈希值（十六进制）",
  "callsign": "用户呼号",
  "timestamp": 时间戳（秒），
  "signature": "ECDSA签名（Base64编码）"
}
```

**字段说明：**
- `dbHash` - 数据库文件的 SHA256 哈希值（64 个十六进制字符）
- `callsign` - FMO 用户的呼号
- `timestamp` - Unix 时间戳（秒）
- `signature` - Base64 编码的签名（应为 88 个字符）

**示例：**

```json
{
  "dbHash": "a1b2c3d4e5f6789012345678901234567890abcd1234567890abcd12345678",
  "callsign": "BA1XXX",
  "timestamp": 1707528960,
  "signature": "AxYZ1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRST=="
}
```

## 工作原理

签名验证过程分为三个步骤：

### 1. 计算数据库哈希值
- 对上传的 QSO 日志数据库文件进行 SHA256 哈希计算
- 结果为 64 个十六进制字符的字符串

### 2. 验证数据库完整性
- 将计算出的哈希值与 JSON 中声明的 `dbHash` 值进行比较
- 如果不匹配，说明数据库在传输或存储过程中被修改

### 3. 验证数字签名
- 拼接验证消息：`dbHash + callsign + timestamp`
- 使用 ECDSA (secp256r1) 算法和公钥验证签名
- 如果验证通过，证明签名由持有对应私钥的 FMO 服务器生成

## 故障排除

### 错误：找不到 cryptography 库

```
错误: 需要安装 cryptography 库
请运行: python -m pip install cryptography
```

**解决方案：**
```bash
python -m pip install cryptography
```

### 错误：找不到数据库文件

确保数据库文件路径正确，可以使用完整路径：
```bash
python verify_qso_signature.py sign.json "C:\path\to\qso.db" "public_key"
```

### 错误：JSON 格式错误

检查 JSON 文件内容，确保：
- 使用有效的 JSON 格式
- 所有必需字段都存在（dbHash、callsign、timestamp、signature）
- 字符串值使用双引号

### 签名验证失败

可能原因：
1. **数据库被修改** - 哈希值不匹配，说明数据库文件已被修改
2. **公钥不正确** - 使用了错误的公钥
3. **签名被篡改** - 签名数据不完整或被修改
4. **使用了错误的数据库或签名对** - 确保数据库和签名配对正确

## 返回值

### 交互式模式
- 显示验证结果（YES 或 NO）

### 命令行模式
- 返回码 0：签名验证成功
- 返回码 1：签名验证失败或发生错误

## 技术细节

### 签名算法
- **曲线：** secp256r1 (P-256/NIST P-256)
- **哈希：** SHA256
- **签名格式：** ECDSA (r || s)，64 字节原始格式，Base64 编码后约 88 字符

### 公钥格式
- **格式：** 65 字节未压缩格式（0x04 + X 坐标 + Y 坐标）
- **编码：** Base64
- **长度：** Base64 编码后约 88 字符

## 安全
1. **验证公钥来源** - 确保从 FMO 里获取公钥

## 许可证
见 LICENSE 文件

