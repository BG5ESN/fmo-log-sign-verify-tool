#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
QSO日志签名验证工具

验证 QSO 日志签名的有效性
签名算法：ECDSA with secp256r1 (P-256)
编码方式：Base64

签名验证过程：
1. 计算数据库文件的 SHA256 哈希值
2. 拼接待验证字符串：dbHash + callsign + timestamp
3. 使用公钥验证签名

使用方法：
    python verify_qso_signature.py <json_file> <database_file> <public_key>

    或者使用交互式方式：
    python verify_qso_signature.py --interactive

示例：
    python verify_qso_signature.py sign.json qso.db "Axxx...xxx"
"""

import sys
import json
import hashlib
import base64
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.exceptions import InvalidSignature
except ImportError:
    print("错误: 需要安装 cryptography 库")
    print("请运行: python -m pip install cryptography")
    sys.exit(1)


def calculate_db_hash(db_file_path):
    """
    计算数据库文件的 SHA256 哈希值（十六进制小写字符串）
    
    Args:
        db_file_path: 数据库文件路径
        
    Returns:
        str: 64字符的十六进制哈希字符串
    """
    try:
        sha256_hash = hashlib.sha256()
        
        with open(db_file_path, "rb") as f:
            # 分块读取文件，避免大文件占用过多内存
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        
        return sha256_hash.hexdigest()
    except FileNotFoundError:
        print(f"错误: 找不到数据库文件 '{db_file_path}'")
        return None
    except Exception as e:
        print(f"错误: 计算哈希值时出错: {e}")
        return None


def base64_to_public_key(public_key_base64):
    """
    将 Base64 编码的公钥转换为 cryptography 公钥对象
    
    公钥格式：65字节未压缩格式 (0x04 + X + Y)
    
    Args:
        public_key_base64: Base64 编码的公钥字符串
        
    Returns:
        EllipticCurvePublicKey: 公钥对象
    """
    try:
        # 解码 Base64
        public_key_bytes = base64.b64decode(public_key_base64)
        
        if len(public_key_bytes) != 65:
            raise ValueError(f"公钥长度错误: 期望 65 字节，实际 {len(public_key_bytes)} 字节")
        
        if public_key_bytes[0] != 0x04:
            raise ValueError("公钥格式错误: 应该以 0x04 开头（未压缩格式）")
        
        # 提取 X 和 Y 坐标（各 32 字节）
        x = int.from_bytes(public_key_bytes[1:33], byteorder='big')
        y = int.from_bytes(public_key_bytes[33:65], byteorder='big')
        
        # 创建公钥对象（新版本 cryptography 不再需要 backend 参数）
        public_numbers = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
        try:
            public_key = public_numbers.public_key()
        except TypeError:
            from cryptography.hazmat.backends import default_backend

            public_key = public_numbers.public_key(default_backend())
        
        return public_key
    except Exception as e:
        print(f"错误: 解析公钥时出错: {e}")
        return None


def verify_signature(public_key_base64, message, signature_base64):
    """
    验证 ECDSA 签名
    
    Args:
        public_key_base64: Base64 编码的公钥
        message: 待验证的消息字符串
        signature_base64: Base64 编码的签名
        
    Returns:
        bool: 签名是否有效
    """
    try:
        # 解析公钥
        public_key = base64_to_public_key(public_key_base64)
        if public_key is None:
            return False
        
        # 解码签名
        signature_bytes = base64.b64decode(signature_base64)
        
        if len(signature_bytes) != 64:
            raise ValueError(f"签名长度错误: 期望 64 字节，实际 {len(signature_bytes)} 字节")
        
        # ECDSA 签名格式：R (32字节) + S (32字节)
        # 需要转换为 DER 格式供 cryptography 使用
        r = int.from_bytes(signature_bytes[0:32], byteorder='big')
        s = int.from_bytes(signature_bytes[32:64], byteorder='big')
        
        # 将 r 和 s 编码为 DER 格式
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        der_sig = encode_dss_signature(r, s)
        
        # 验证签名
        message_bytes = message.encode('utf-8')
        public_key.verify(
            der_sig,
            message_bytes,
            ec.ECDSA(hashes.SHA256())
        )
        
        return True
    except InvalidSignature:
        return False
    except Exception as e:
        print(f"错误: 验证签名时出错: {e}")
        return False


def verify_qso_sign(json_data, db_file_path, public_key_base64):
    """
    验证 QSO 日志签名
    
    Args:
        json_data: 包含签名信息的字典
        db_file_path: 数据库文件路径
        public_key_base64: Base64 编码的公钥字符串
        
    Returns:
        bool: 签名是否有效
    """
    # 验证 JSON 数据格式
    required_fields = ["dbHash", "callsign", "timestamp", "signature"]
    for field in required_fields:
        if field not in json_data:
            print(f"错误: JSON 数据缺少必需字段 '{field}'")
            return False
    
    db_hash_claimed = json_data["dbHash"]
    callsign = json_data["callsign"]
    timestamp = json_data["timestamp"]
    signature = json_data["signature"]
    
    print("=" * 60)
    print("验证信息：")
    print(f"  呼号:      {callsign}")
    print(f"  时间戳:    {timestamp}")
    print(f"  声明哈希:  {db_hash_claimed}")
    print(f"  签名:      {signature[:40]}...")
    print("=" * 60)
    
    # 步骤 1: 计算数据库文件的哈希值
    print("\n[1/3] 计算数据库哈希值...")
    db_hash_actual = calculate_db_hash(db_file_path)
    if db_hash_actual is None:
        return False
    
    print(f"  实际哈希: {db_hash_actual}")
    
    # 步骤 2: 对比哈希值
    print("\n[2/3] 验证数据库完整性...")
    if db_hash_claimed.lower() != db_hash_actual.lower():
        print(f"  ✗ 数据库哈希不匹配!")
        print(f"    声明: {db_hash_claimed}")
        print(f"    实际: {db_hash_actual}")
        return False
    else:
        print(f"  ✓ 数据库哈希匹配")
    
    # 步骤 3: 验证签名
    print("\n[3/3] 验证签名...")
    
    # 构造待验证的消息（与 C++ 代码中的拼接方式相同）
    message_to_verify = db_hash_claimed + callsign + str(timestamp)
    print(f"  待验证消息: {message_to_verify[:60]}...")
    
    # 验证签名
    is_valid = verify_signature(public_key_base64, message_to_verify, signature)
    
    if is_valid:
        print(f"  ✓ 签名验证通过")
    else:
        print(f"  ✗ 签名验证失败")
    
    return is_valid


def load_json_file(json_file_path):
    """加载 JSON 文件"""
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"错误: 找不到 JSON 文件 '{json_file_path}'")
        return None
    except json.JSONDecodeError as e:
        print(f"错误: JSON 格式错误: {e}")
        return None
    except Exception as e:
        print(f"错误: 读取 JSON 文件时出错: {e}")
        return None


def interactive_mode():
    """交互式模式"""
    print("=" * 60)
    print("QSO 日志签名验证工具（交互模式）")
    print("=" * 60)
    
    # 输入 JSON 数据
    print("\n请输入签名 JSON 数据：")
    print("- 你可以输入 JSON 文件路径；或直接粘贴 JSON 字符串")
    print("- 如果粘贴多行 JSON：输入完成后再敲一个空行结束")

    first_line = input("> ").strip()

    # 判断是文件路径还是 JSON 字符串
    if Path(first_line).is_file():
        json_data = load_json_file(first_line)
    else:
        raw = first_line
        if raw.startswith("{") and not raw.rstrip().endswith("}"):
            # 允许多行粘贴，直到空行结束
            while True:
                line = input(". ")
                if line.strip() == "":
                    break
                raw += "\n" + line
        try:
            json_data = json.loads(raw)
        except json.JSONDecodeError as e:
            print(f"错误: 无效的 JSON 数据: {e}")
            return
    
    if json_data is None:
        return
    
    # 输入数据库文件路径
    print("\n请输入数据库文件路径:")
    db_file = input("> ").strip()
    
    # 输入公钥
    print("\n请输入公钥（Base64 编码）:")
    public_key = input("> ").strip()
    
    # 执行验证
    result = verify_qso_sign(json_data, db_file, public_key)
    
    # 输出结果
    print("\n" + "=" * 60)
    if result:
        print("结果: YES - 签名有效 ✓")
    else:
        print("结果: NO - 签名无效 ✗")
    print("=" * 60)


def main():
    """主函数"""
    if len(sys.argv) == 1 or (len(sys.argv) == 2 and sys.argv[1] in ['-i', '--interactive']):
        # 交互式模式
        interactive_mode()
    elif len(sys.argv) == 4:
        # 命令行参数模式
        json_file = sys.argv[1]
        db_file = sys.argv[2]
        public_key = sys.argv[3]
        
        # 加载 JSON 文件
        json_data = load_json_file(json_file)
        if json_data is None:
            sys.exit(1)
        
        # 验证签名
        result = verify_qso_sign(json_data, db_file, public_key)
        
        # 输出结果
        print("\n" + "=" * 60)
        if result:
            print("结果: YES")
        else:
            print("结果: NO")
        print("=" * 60)
        
        sys.exit(0 if result else 1)
    else:
        # 显示帮助信息
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
