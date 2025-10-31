import hmac
import hashlib
import time
import struct


def generate_steam_code(secret: str) -> str:

    # Steam字符集和Base32字符集
    STEAM_CHARS = "23456789BCDFGHJKMNPQRTVWXY"
    BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    secret = secret.upper().replace(" ", "").replace("-", "")
    if secret.startswith("STM-"):
        secret = secret[4:]

    bits = ""
    padding = 0
    for char in secret:
        if char == "=":
            bits += "00000"
            padding += 1
        else:
            val = BASE32_CHARS.index(char)
            bits += format(val, '05b')

    hex_str = ""
    for i in range(0, len(bits) - 3, 4):
        hex_str += format(int(bits[i:i + 4], 2), 'x')

    padding_map = {0: 0, 6: 8, 4: 6, 3: 4, 1: 2}
    if padding in padding_map and padding_map[padding] > 0:
        hex_str = hex_str[:-padding_map[padding]]

    if len(hex_str) % 2 == 1:
        hex_str = hex_str[:-1] if hex_str[-1] == '0' else hex_str + '0'

    key_bytes = bytes.fromhex(hex_str)
    counter = int(time.time()) // 30
    counter_bytes = struct.pack('>Q', counter)
    hmac_hash = hmac.new(key_bytes, counter_bytes, hashlib.sha1).digest()

    offset = hmac_hash[-1] & 0x0f
    code = struct.unpack('>I', hmac_hash[offset:offset + 4])[0] & 0x7fffffff

    output = ""
    for _ in range(5):
        output += STEAM_CHARS[code % len(STEAM_CHARS)]
        code //= len(STEAM_CHARS)

    return output


def main():
    # 填入steam-secret
    steam_secret = "W3ZB3PUFZRJN56M4XKWDZL2CEXILOKI2"

    steam_code = generate_steam_code(steam_secret)
    print(f"Steam令牌: {steam_code}")
    print(f"生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")


if __name__ == "__main__":
    main()

