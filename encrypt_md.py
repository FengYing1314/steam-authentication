#加密示例：python encrypt_md.py --encrypt example.md example.enc mystrongpassword123
#解密示例：python encrypt_md.py --decrypt example.enc example_decrypted.md mystrongpassword123

import argparse
import base64
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet, InvalidToken
import sys

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32, 
        salt=salt,
        iterations=100000, 
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key

def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    """加密 Markdown 文件"""
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"输入文件不存在: {input_path}")
    
    salt = os.urandom(16)
    
    key = derive_key(password, salt)
    fernet = Fernet(key)
    
    with open(input_path, 'rb') as f:
        data = f.read()
    
    encrypted_data = fernet.encrypt(data)
    
    with open(output_path, 'wb') as f:
        f.write(salt + encrypted_data)
    
    print(f"加密完成: {input_path} -> {output_path}")

def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    """解密文件"""
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"输入文件不存在: {input_path}")
    
    with open(input_path, 'rb') as f:
        data = f.read()
    
    salt = data[:16]
    encrypted_data = data[16:]
    
    key = derive_key(password, salt)
    fernet = Fernet(key)
    
    try:
        decrypted_data = fernet.decrypt(encrypted_data)
        
        with open(output_path, 'wb') as f:
            f.write(decrypted_data)
        
        print(f"解密完成: {input_path} -> {output_path}")
    except InvalidToken:
        raise ValueError("密码错误或文件已损坏")

def main():
    parser = argparse.ArgumentParser(description="加密/解密 Markdown 文档")
    parser.add_argument('--encrypt', nargs=2, metavar=('INPUT_MD', 'OUTPUT_ENC'), help='加密: 输入MD文件 输出加密文件')
    parser.add_argument('--decrypt', nargs=2, metavar=('INPUT_ENC', 'OUTPUT_MD'), help='解密: 输入加密文件 输出MD文件')
    parser.add_argument('password', help='密码')
    
    args = parser.parse_args()
    
    if args.encrypt:
        encrypt_file(args.encrypt[0], args.encrypt[1], args.password)
    elif args.decrypt:
        decrypt_file(args.decrypt[0], args.decrypt[1], args.password)
    else:
        parser.print_help()
        sys.exit(1)

if __name__ == "__main__":
    main()