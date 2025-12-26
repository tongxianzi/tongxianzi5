from Crypto.Cipher import AES


# 为消息填充字节，使其长度为16的倍数
def pad(msg):
    return msg + bytes([16 - len(msg) % 16 for _ in range(16 - len(msg) % 16)])


# 去除填充字节
def unpad(msg):
    return msg[:-msg[-1]]


# 使用key0和key1进行双重AES加密
def encrypt(key0, key1, msg):
    aes0 = AES.new(key0, AES.MODE_CBC, key1)  # 用key0加密，key1作为CBC模式的IV
    aes1 = AES.new(key1, AES.MODE_CBC, key0)  # 用key1解密，key0作为CBC模式的IV
    return aes1.decrypt(aes0.encrypt(msg))    # 先加密后解密生成密文


# 使用key0和key1进行双重AES解密
def decrypt(key0, key1, ciphertext):
    aes1 = AES.new(key1, AES.MODE_CBC, key0)  # 用key1解密，key0作为CBC模式的IV
    aes0 = AES.new(key0, AES.MODE_CBC, key1)  # 用key0加密，key1作为CBC模式的IV
    return unpad(aes0.decrypt(aes1.encrypt(ciphertext)))


# 已知信息
gift = 64698960125130294692475067384121553664
key1 = "74aeb356c6eb74f364cd316497c0f714"
cipher = b'6\xbf\x9b\xb1\x93\x14\x82\x9a\xa4\xc2\xaf\xd0L\xad\xbb5\x0e|>\x8c|\xf0^dl~X\xc7R\xcaZ\xab\x16\xbe r\xf6Pl\xe0\x93\xfc)\x0e\x93\x8e\xd3\xd6'

# 将key1转换为整数
a1 = int(key1, 16)

# 找出a1中为1的位的位置
set_bits_a1 = [i for i in range(128) if (a1 >> i) & 1]

count = 0
for i in range(2**len(set_bits_a1)):
    if count % 10000 == 0:
        print(f"已尝试 {count} 次")
    a0 = 0
    for j, bit_pos in enumerate(set_bits_a1):
        if (i >> j) & 1:
            a0 |= (1 << bit_pos)
    # 检查是否满足条件
    if (a0 & a1) == gift:
        key0_hex = "{:032x}".format(a0)
        key0 = bytes.fromhex(key0_hex)
        key1_bytes = bytes.fromhex(key1)
        try:
            flag = decrypt(key0, key1_bytes, cipher)
            print("可能的flag:", flag)
        except ValueError as e:
            print(f"解密时出现填充错误: {e}，key0: {key0_hex}")
    count += 1
