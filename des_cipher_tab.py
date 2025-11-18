# des_cipher_tab.py
import os
import time
import struct
from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                             QLabel, QLineEdit, QTextEdit, QPushButton,
                             QComboBox, QGridLayout, QMessageBox, QFileDialog,
                             QProgressBar, QSplitter)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt5.QtGui import QFont
import cv2
import numpy as np

# 尝试导入Crypto库，如果不可用则使用自定义实现
try:
    from Crypto.Cipher import DES as CryptoDES
    from Crypto.Util.Padding import pad, unpad
    from Crypto.Random import get_random_bytes as crypto_get_random_bytes

    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("Crypto库不可用，使用自定义DES实现")


# 自定义DES算法实现
class CustomDES:
    # ... (保持原有的CustomDES类不变)
    # 初始置换表 (IP)
    IP = [
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7,
        56, 48, 40, 32, 24, 16, 8, 0,
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6
    ]

    # 逆初始置换表 (IP^-1)
    IP_INV = [
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25,
        32, 0, 40, 8, 48, 16, 56, 24
    ]

    # 扩展置换表 (E)
    E = [
        31, 0, 1, 2, 3, 4,
        3, 4, 5, 6, 7, 8,
        7, 8, 9, 10, 11, 12,
        11, 12, 13, 14, 15, 16,
        15, 16, 17, 18, 19, 20,
        19, 20, 21, 22, 23, 24,
        23, 24, 25, 26, 27, 28,
        27, 28, 29, 30, 31, 0
    ]

    # P 盒置换表
    P = [
        15, 6, 19, 20, 28, 11, 27, 16,
        0, 14, 22, 25, 4, 17, 30, 9,
        1, 7, 23, 13, 31, 26, 2, 8,
        18, 12, 29, 5, 21, 10, 3, 24
    ]

    # PC-1 置换表 (密钥初始置换)
    PC1 = [
        56, 48, 40, 32, 24, 16, 8,
        0, 57, 49, 41, 33, 25, 17,
        9, 1, 58, 50, 42, 34, 26,
        18, 10, 2, 59, 51, 43, 35,
        62, 54, 46, 38, 30, 22, 14,
        6, 61, 53, 45, 37, 29, 21,
        13, 5, 60, 52, 44, 36, 28,
        20, 12, 4, 27, 19, 11, 3
    ]

    # PC-2 置换表 (密钥压缩置换)
    PC2 = [
        13, 16, 10, 23, 0, 4,
        2, 27, 14, 5, 20, 9,
        22, 18, 11, 3, 25, 7,
        15, 6, 26, 19, 12, 1,
        40, 51, 30, 36, 46, 54,
        29, 39, 50, 44, 32, 47,
        43, 48, 38, 55, 33, 52,
        45, 41, 49, 35, 28, 31
    ]

    # 左移位数表
    SHIFT = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

    # S 盒
    S_BOX = [
        # S1
        [
            [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
            [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
            [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
            [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
        ],
        # S2
        [
            [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
            [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
            [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
            [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
        ],
        # S3
        [
            [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
            [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
            [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
            [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
        ],
        # S4
        [
            [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
            [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
            [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
            [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
        ],
        # S5
        [
            [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
            [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
            [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
            [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
        ],
        # S6
        [
            [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
            [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
            [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
            [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
        ],
        # S7
        [
            [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
            [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
            [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
            [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
        ],
        # S8
        [
            [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
            [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
            [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
            [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
        ]
    ]

    def __init__(self, key, mode, iv=None):
        if len(key) != 8:
            raise ValueError("DES 密钥必须是 8 字节")
        self.key = key
        self.mode = mode
        self.iv = iv
        self.subkeys = self._generate_subkeys(key)

    def _generate_subkeys(self, key):
        """生成16个子密钥"""
        # 将密钥转换为二进制位串
        key_bits = self._bytes_to_bits(key)

        # PC-1 置换
        pc1_key = [key_bits[i] for i in self.PC1]

        # 分割成左右两部分
        left = pc1_key[:28]
        right = pc1_key[28:]

        subkeys = []

        # 生成16个子密钥
        for i in range(16):
            # 左移
            left = self._left_shift(left, self.SHIFT[i])
            right = self._left_shift(right, self.SHIFT[i])

            # 合并
            combined = left + right

            # PC-2 置换
            subkey = [combined[i] for i in self.PC2]
            subkeys.append(subkey)

        return subkeys

    def _left_shift(self, bits, n):
        """循环左移"""
        return bits[n:] + bits[:n]

    def _bytes_to_bits(self, data):
        """将字节数据转换为位列表"""
        bits = []
        for byte in data:
            for i in range(7, -1, -1):
                bits.append((byte >> i) & 1)
        return bits

    def _bits_to_bytes(self, bits):
        """将位列表转换为字节数据"""
        if len(bits) % 8 != 0:
            raise ValueError("位长度必须是8的倍数")

        bytes_data = []
        for i in range(0, len(bits), 8):
            byte = 0
            for j in range(8):
                byte = (byte << 1) | bits[i + j]
            bytes_data.append(byte)
        return bytes(bytes_data)

    def _permute(self, bits, table):
        """根据置换表进行位置换"""
        return [bits[i] for i in table]

    def _xor(self, bits1, bits2):
        """异或操作"""
        return [b1 ^ b2 for b1, b2 in zip(bits1, bits2)]

    def _s_box_substitution(self, bits):
        """S盒替换"""
        if len(bits) != 48:
            raise ValueError("S盒输入必须是48位")

        result = []
        for i in range(8):
            # 每6位一组
            chunk = bits[i * 6:(i + 1) * 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]

            # 从S盒中取值
            val = self.S_BOX[i][row][col]

            # 转换为4位
            for j in range(3, -1, -1):
                result.append((val >> j) & 1)

        return result

    def _f_function(self, right, subkey):
        """F函数"""
        # 扩展置换
        expanded = self._permute(right, self.E)

        # 与子密钥异或
        xored = self._xor(expanded, subkey)

        # S盒替换
        sbox_output = self._s_box_substitution(xored)

        # P盒置换
        return self._permute(sbox_output, self.P)

    def _process_block(self, block, encrypt=True):
        """处理一个64位数据块"""
        # 初始置换
        block_bits = self._bytes_to_bits(block)
        permuted = self._permute(block_bits, self.IP)

        # 分割成左右两部分
        left = permuted[:32]
        right = permuted[32:]

        # 16轮Feistel网络
        if encrypt:
            subkeys = self.subkeys
        else:
            subkeys = self.subkeys[::-1]  # 解密时反向使用子密钥

        for i in range(16):
            new_left = right
            f_result = self._f_function(right, subkeys[i])
            new_right = self._xor(left, f_result)

            left = new_left
            right = new_right

        # 最后交换左右
        combined = right + left

        # 逆初始置换
        result_bits = self._permute(combined, self.IP_INV)

        return self._bits_to_bytes(result_bits)

    def encrypt(self, data):
        """加密数据"""
        if self.mode == 'ECB':
            return self._ecb_encrypt(data)
        elif self.mode == 'CBC':
            return self._cbc_encrypt(data)
        else:
            raise ValueError("不支持的加密模式")

    def decrypt(self, data):
        """解密数据"""
        if self.mode == 'ECB':
            return self._ecb_decrypt(data)
        elif self.mode == 'CBC':
            return self._cbc_decrypt(data)
        else:
            raise ValueError("不支持的加密模式")

    def _ecb_encrypt(self, data):
        """ECB模式加密"""
        if len(data) % 8 != 0:
            raise ValueError("数据长度必须是8字节的倍数")

        result = b''
        for i in range(0, len(data), 8):
            block = data[i:i + 8]
            encrypted_block = self._process_block(block, encrypt=True)
            result += encrypted_block
        return result

    def _ecb_decrypt(self, data):
        """ECB模式解密"""
        if len(data) % 8 != 0:
            raise ValueError("数据长度必须是8字节的倍数")

        result = b''
        for i in range(0, len(data), 8):
            block = data[i:i + 8]
            decrypted_block = self._process_block(block, encrypt=False)
            result += decrypted_block
        return result

    def _cbc_encrypt(self, data):
        """CBC模式加密"""
        if len(data) % 8 != 0:
            raise ValueError("数据长度必须是8字节的倍数")
        if self.iv is None:
            raise ValueError("CBC模式需要IV")

        result = b''
        previous = self.iv

        for i in range(0, len(data), 8):
            block = data[i:i + 8]
            # 与上一块密文异或
            xored = bytes(a ^ b for a, b in zip(block, previous))
            encrypted_block = self._process_block(xored, encrypt=True)
            result += encrypted_block
            previous = encrypted_block

        return result

    def _cbc_decrypt(self, data):
        """CBC模式解密"""
        if len(data) % 8 != 0:
            raise ValueError("数据长度必须是8字节的倍数")
        if self.iv is None:
            raise ValueError("CBC模式需要IV")

        result = b''
        previous = self.iv

        for i in range(0, len(data), 8):
            block = data[i:i + 8]
            decrypted_block = self._process_block(block, encrypt=False)
            # 与上一块密文异或
            xored = bytes(a ^ b for a, b in zip(decrypted_block, previous))
            result += xored
            previous = block

        return result


# 自定义填充函数
def custom_pad(data, block_size):
    """PKCS7填充"""
    padding_len = block_size - (len(data) % block_size)
    padding = bytes([padding_len] * padding_len)
    return data + padding


def custom_unpad(data, block_size):
    """PKCS7去除填充"""
    padding_len = data[-1]
    if padding_len < 1 or padding_len > block_size:
        raise ValueError("无效的填充")
    for i in range(1, padding_len + 1):
        if data[-i] != padding_len:
            raise ValueError("无效的填充")
    return data[:-padding_len]


# 随机字节生成函数
def get_random_bytes(n):
    """生成随机字节"""
    return os.urandom(n)


# DES算法选择器
class DESAlgorithmSelector:
    def __init__(self, use_custom=True):
        self.use_custom = use_custom
        self.block_size = 8

    def create_cipher(self, key, mode, iv=None):
        if self.use_custom:
            return CustomDES(key, mode, iv)
        else:
            if not CRYPTO_AVAILABLE:
                raise ImportError("Crypto库不可用，请使用自定义DES算法")
            if mode == 'ECB':
                return CryptoDES.new(key, CryptoDES.MODE_ECB)
            else:
                return CryptoDES.new(key, CryptoDES.MODE_CBC, iv)

    def pad(self, data):
        if self.use_custom:
            return custom_pad(data, self.block_size)
        else:
            if not CRYPTO_AVAILABLE:
                raise ImportError("Crypto库不可用，请使用自定义DES算法")
            return pad(data, self.block_size)

    def unpad(self, data):
        if self.use_custom:
            return custom_unpad(data, self.block_size)
        else:
            if not CRYPTO_AVAILABLE:
                raise ImportError("Crypto库不可用，请使用自定义DES算法")
            return unpad(data, self.block_size)


class EncryptionThread(QThread):
    """加密解密线程"""
    progress_updated = pyqtSignal(int)
    operation_finished = pyqtSignal(str, float)
    error_occurred = pyqtSignal(str)

    def __init__(self, operation, data, key, mode, iv=None, file_type='text', use_custom_des=True):
        super().__init__()
        self.operation = operation  # 'encrypt' or 'decrypt'
        self.data = data
        self.key = key
        self.mode = mode
        self.iv = iv
        self.file_type = file_type
        self.use_custom_des = use_custom_des
        self.des_selector = DESAlgorithmSelector(use_custom=use_custom_des)

    def run(self):
        try:
            start_time = time.time()

            if self.file_type == 'text':
                result = self.process_text()
            elif self.file_type == 'file':
                result = self.process_file()
            elif self.file_type == 'image':
                result = self.process_image()
            elif self.file_type == 'video':
                result = self.process_video()
            else:
                raise ValueError("不支持的文件类型")

            end_time = time.time()
            execution_time = end_time - start_time

            self.operation_finished.emit(result, execution_time)

        except Exception as e:
            self.error_occurred.emit(str(e))

    def process_text(self):
        """处理文本数据"""
        cipher = self.des_selector.create_cipher(self.key, self.mode, self.iv)

        if self.operation == 'encrypt':
            padded_data = self.des_selector.pad(self.data.encode('utf-8'))
            encrypted = cipher.encrypt(padded_data)
            # 返回加密后的十六进制字符串
            return encrypted.hex()
        else:  # decrypt
            encrypted_data = bytes.fromhex(self.data)
            decrypted = cipher.decrypt(encrypted_data)
            unpadded = self.des_selector.unpad(decrypted)
            # 返回解密后的文本
            return unpadded.decode('utf-8')

    def process_file(self):
        """处理文件"""
        input_file, output_file = self.data

        if self.operation == 'encrypt':
            with open(input_file, 'rb') as f:
                plaintext = f.read()

            cipher = self.des_selector.create_cipher(self.key, self.mode, self.iv)
            padded_data = self.des_selector.pad(plaintext)
            encrypted = cipher.encrypt(padded_data)

            # 保存为 .des 加密文件格式，便于识别
            if not output_file.endswith('.des'):
                output_file += '.des'

            # 保存IV（如果是CBC模式）
            with open(output_file, 'wb') as f:
                if self.mode == 'CBC':
                    f.write(self.iv)
                f.write(encrypted)

            return f"文件加密完成: {output_file}"

        else:  # decrypt
            with open(input_file, 'rb') as f:
                if self.mode == 'CBC':
                    iv = f.read(8)
                    cipher = self.des_selector.create_cipher(self.key, self.mode, iv)
                else:
                    cipher = self.des_selector.create_cipher(self.key, self.mode)
                encrypted = f.read()

            decrypted = cipher.decrypt(encrypted)
            unpadded = self.des_selector.unpad(decrypted)

            # 如果输出文件以 .des 结尾，自动去除扩展名
            if output_file.endswith('.des'):
                output_file = output_file[:-4]

            with open(output_file, 'wb') as f:
                f.write(unpadded)

            return f"文件解密完成: {output_file}"

    def process_image(self):
        """处理图像文件 - 改进版本：保持图像格式"""
        input_file, output_file = self.data

        if self.operation == 'encrypt':
            # 读取原始图像
            img = cv2.imread(input_file)
            if img is None:
                raise ValueError("无法读取图像文件")

            # 保存图像信息
            original_shape = img.shape
            original_dtype = img.dtype
            img_bytes = img.tobytes()

            # 计算需要填充的字节数，确保加密后数据能完整放入原图像形状
            original_size = len(img_bytes)
            block_size = 8
            padded_size = (original_size + block_size - 1) // block_size * block_size

            # 加密
            cipher = self.des_selector.create_cipher(self.key, self.mode, self.iv)

            # 使用自定义填充，避免PKCS7的问题
            padding_needed = padded_size - original_size
            if padding_needed > 0:
                # 使用零填充而不是PKCS7
                padded_data = img_bytes + b'\x00' * padding_needed
            else:
                padded_data = img_bytes

            encrypted = cipher.encrypt(padded_data)

            # 将加密数据转换回图像格式
            # 只使用原始数据长度的部分，避免形状不匹配
            encrypted_img_data = encrypted[:original_size]

            try:
                # 尝试用原始数据重建图像
                encrypted_img = np.frombuffer(encrypted_img_data, dtype=original_dtype)
                encrypted_img = encrypted_img.reshape(original_shape)

                # 保存为正常图像格式
                cv2.imwrite(output_file, encrypted_img)

                # 同时保存元数据文件（用于解密）
                meta_file = output_file + '.meta'
                with open(meta_file, 'wb') as f:
                    f.write(struct.pack('III', *original_shape))
                    dtype_str = original_dtype.name.encode('utf-8')
                    f.write(struct.pack('I', len(dtype_str)))
                    f.write(dtype_str)
                    if self.mode == 'CBC':
                        f.write(self.iv)
                    # 保存原始数据长度，用于正确截断
                    f.write(struct.pack('I', original_size))

                return f"图像加密完成: {output_file} (元数据: {meta_file})"

            except ValueError as e:
                # 如果形状不匹配，使用备用方案：保存为数据文件
                encrypted_file = output_file + '.enc'
                with open(encrypted_file, 'wb') as f:
                    f.write(struct.pack('III', *original_shape))
                    dtype_str = original_dtype.name.encode('utf-8')
                    f.write(struct.pack('I', len(dtype_str)))
                    f.write(dtype_str)
                    if self.mode == 'CBC':
                        f.write(self.iv)
                    f.write(struct.pack('I', original_size))
                    f.write(encrypted)

                return f"图像加密完成（保存为数据文件）: {encrypted_file}"

        else:  # decrypt
            # 检查是否是加密的图像文件
            if input_file.endswith('.enc'):
                # 从数据文件解密
                with open(input_file, 'rb') as f:
                    # 读取元数据
                    shape_data = f.read(12)
                    original_shape = struct.unpack('III', shape_data)

                    dtype_len = struct.unpack('I', f.read(4))[0]
                    dtype_name = f.read(dtype_len).decode('utf-8')
                    original_dtype = np.dtype(dtype_name)

                    if self.mode == 'CBC':
                        iv = f.read(8)
                        cipher = self.des_selector.create_cipher(self.key, self.mode, iv)
                    else:
                        cipher = self.des_selector.create_cipher(self.key, self.mode)

                    original_size = struct.unpack('I', f.read(4))[0]
                    encrypted = f.read()
            else:
                # 从图像文件解密（需要元数据文件）
                meta_file = input_file + '.meta'
                if not os.path.exists(meta_file):
                    raise ValueError(f"找不到元数据文件: {meta_file}，无法解密")

                # 读取加密的图像数据
                encrypted_img = cv2.imread(input_file)
                if encrypted_img is None:
                    raise ValueError("无法读取加密的图像文件")

                encrypted_bytes = encrypted_img.tobytes()

                # 读取元数据
                with open(meta_file, 'rb') as f:
                    shape_data = f.read(12)
                    original_shape = struct.unpack('III', shape_data)

                    dtype_len = struct.unpack('I', f.read(4))[0]
                    dtype_name = f.read(dtype_len).decode('utf-8')
                    original_dtype = np.dtype(dtype_name)

                    if self.mode == 'CBC':
                        iv = f.read(8)
                        cipher = self.des_selector.create_cipher(self.key, self.mode, iv)
                    else:
                        cipher = self.des_selector.create_cipher(self.key, self.mode)

                    original_size = struct.unpack('I', f.read(4))[0]

                # 对图像数据进行填充以匹配块大小
                block_size = 8
                padded_size = (len(encrypted_bytes) + block_size - 1) // block_size * block_size
                padding_needed = padded_size - len(encrypted_bytes)
                if padding_needed > 0:
                    encrypted_bytes = encrypted_bytes + b'\x00' * padding_needed

                encrypted = encrypted_bytes

            # 解密
            decrypted = cipher.decrypt(encrypted)

            # 使用原始数据长度截断
            decrypted_data = decrypted[:original_size]

            # 重建图像
            decrypted_img = np.frombuffer(decrypted_data, dtype=original_dtype)
            decrypted_img = decrypted_img.reshape(original_shape)
            cv2.imwrite(output_file, decrypted_img)

            return f"图像解密完成: {output_file}"

    def process_video(self):
        """处理视频文件（仅加密）"""
        input_file, output_file = self.data

        cap = cv2.VideoCapture(input_file)
        if not cap.isOpened():
            raise ValueError("无法打开视频文件")

        # 获取视频属性
        fps = cap.get(cv2.CAP_PROP_FPS)
        width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))

        # 创建视频写入器 - 使用更通用的编码器
        fourcc = cv2.VideoWriter_fourcc(*'mp4v')  # 使用mp4v编码器，兼容性更好
        out = cv2.VideoWriter(output_file, fourcc, fps, (width, height))

        frame_count = 0

        while True:
            ret, frame = cap.read()
            if not ret:
                break

            # 加密帧
            frame_bytes = frame.tobytes()

            cipher = self.des_selector.create_cipher(self.key, self.mode, self.iv)
            padded_data = self.des_selector.pad(frame_bytes)
            encrypted = cipher.encrypt(padded_data)

            # 重构帧
            encrypted_frame = np.frombuffer(encrypted, dtype=np.uint8)
            encrypted_frame = encrypted_frame[:len(frame_bytes)].reshape(frame.shape)

            out.write(encrypted_frame)

            frame_count += 1
            progress = int((frame_count / total_frames) * 100)
            self.progress_updated.emit(progress)

        cap.release()
        out.release()

        return f"视频加密完成: {output_file}"


class CircularProgressBar(QWidget):
    """环形进度条"""

    def __init__(self):
        super().__init__()
        self.value = 0
        self.max_value = 100
        self.setFixedSize(100, 100)

    def setValue(self, value):
        self.value = value
        self.update()

    def paintEvent(self, event):
        from PyQt5.QtGui import QPainter, QPen, QColor
        from PyQt5.QtCore import QRectF

        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        # 绘制背景圆
        pen = QPen()
        pen.setWidth(8)
        pen.setColor(QColor(200, 200, 200))
        painter.setPen(pen)
        painter.drawEllipse(10, 10, 80, 80)

        # 绘制进度弧
        pen.setColor(QColor(65, 105, 225))
        painter.setPen(pen)

        span = int(360 * self.value / self.max_value)
        painter.drawArc(10, 10, 80, 80, 90 * 16, -span * 16)

        # 绘制文本
        painter.setPen(QColor(0, 0, 0))
        painter.drawText(QRectF(10, 10, 80, 80), Qt.AlignCenter, f"{self.value}%")


class DESCipherTab(QWidget):
    def __init__(self):
        super().__init__()
        self.encryption_thread = None
        self.use_custom_des = True  # 默认使用自定义DES
        self.initUI()

    def initUI(self):
        layout = QVBoxLayout()
        layout.setSpacing(5)
        layout.setContentsMargins(8, 8, 8, 8)

        # 算法选择部分
        algorithm_group = QGroupBox("算法选择")
        algorithm_group.setContentsMargins(5, 8, 5, 8)
        algorithm_layout = QHBoxLayout()

        algorithm_layout.addWidget(QLabel("DES算法实现:"))

        self.algorithm_combo = QComboBox()
        self.algorithm_combo.addItems(["自定义DES算法", "Crypto库DES算法"])
        if not CRYPTO_AVAILABLE:
            self.algorithm_combo.setItemText(1, "Crypto库DES算法 (不可用)")
            self.algorithm_combo.model().item(1).setEnabled(False)
        self.algorithm_combo.currentIndexChanged.connect(self.on_algorithm_changed)
        algorithm_layout.addWidget(self.algorithm_combo)

        self.algorithm_status_label = QLabel("状态: 使用自定义DES算法")
        algorithm_layout.addWidget(self.algorithm_status_label)

        algorithm_layout.addStretch()
        algorithm_group.setLayout(algorithm_layout)

        # 密钥管理部分 - 修改为DES专用
        key_group = QGroupBox("DES密钥管理")
        key_group.setContentsMargins(5, 8, 5, 8)
        key_layout = QGridLayout()

        key_layout.addWidget(QLabel("DES密钥:"), 0, 0)
        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("输入8字节DES密钥（16个十六进制字符）")
        key_layout.addWidget(self.key_input, 0, 1)

        self.generate_key_btn = QPushButton("生成随机密钥")
        self.generate_key_btn.clicked.connect(self.generate_key)
        key_layout.addWidget(self.generate_key_btn, 0, 2)

        key_layout.addWidget(QLabel("加密模式:"), 1, 0)
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["ECB", "CBC"])
        key_layout.addWidget(self.mode_combo, 1, 1)

        key_group.setLayout(key_layout)

        # 文本加解密部分
        text_group = QGroupBox("DES文本加解密")
        text_group.setContentsMargins(5, 8, 5, 8)
        text_layout = QGridLayout()

        self.text_plaintext = QTextEdit()
        self.text_plaintext.setPlaceholderText("请输入明文...")
        self.text_plaintext.setMaximumHeight(50)
        self.text_ciphertext = QTextEdit()
        self.text_ciphertext.setPlaceholderText("密文将显示在这里...")
        self.text_ciphertext.setMaximumHeight(50)

        text_layout.addWidget(QLabel("明文:"), 0, 0)
        text_layout.addWidget(self.text_plaintext, 0, 1)
        text_layout.addWidget(QLabel("密文:"), 0, 2)
        text_layout.addWidget(self.text_ciphertext, 0, 3)

        text_btn_layout = QHBoxLayout()
        self.text_encrypt_btn = QPushButton("加密")
        self.text_decrypt_btn = QPushButton("解密")
        self.text_clear_btn = QPushButton("清空")

        self.text_encrypt_btn.clicked.connect(lambda: self.encrypt_decrypt_text('encrypt'))
        self.text_decrypt_btn.clicked.connect(lambda: self.encrypt_decrypt_text('decrypt'))
        self.text_clear_btn.clicked.connect(self.clear_text)

        text_btn_layout.addWidget(self.text_encrypt_btn)
        text_btn_layout.addWidget(self.text_decrypt_btn)
        text_btn_layout.addWidget(self.text_clear_btn)
        text_btn_layout.addStretch()

        text_layout.addLayout(text_btn_layout, 1, 0, 1, 4)
        text_group.setLayout(text_layout)

        # 文件加解密部分
        file_group = QGroupBox("DES文件加解密")
        file_group.setContentsMargins(5, 8, 5, 8)
        file_layout = QGridLayout()

        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText("选择输入文件...")
        self.file_output = QLineEdit()
        self.file_output.setPlaceholderText("选择输出文件...")

        file_layout.addWidget(QLabel("输入文件:"), 0, 0)
        file_layout.addWidget(self.file_input, 0, 1)
        file_layout.addWidget(QLabel("输出文件:"), 1, 0)
        file_layout.addWidget(self.file_output, 1, 1)

        file_btn_layout = QHBoxLayout()
        self.file_browse_input_btn = QPushButton("浏览...")
        self.file_browse_output_btn = QPushButton("浏览...")
        self.file_encrypt_btn = QPushButton("加密文件")
        self.file_decrypt_btn = QPushButton("解密文件")

        self.file_browse_input_btn.clicked.connect(lambda: self.browse_file('input'))
        self.file_browse_output_btn.clicked.connect(lambda: self.browse_file('output'))
        self.file_encrypt_btn.clicked.connect(lambda: self.encrypt_decrypt_file('encrypt'))
        self.file_decrypt_btn.clicked.connect(lambda: self.encrypt_decrypt_file('decrypt'))

        file_btn_layout.addWidget(self.file_browse_input_btn)
        file_btn_layout.addWidget(self.file_browse_output_btn)
        file_btn_layout.addWidget(self.file_encrypt_btn)
        file_btn_layout.addWidget(self.file_decrypt_btn)
        file_btn_layout.addStretch()

        file_layout.addLayout(file_btn_layout, 2, 0, 1, 2)
        file_group.setLayout(file_layout)

        # 图像加解密部分
        image_group = QGroupBox("DES图像加解密")
        image_group.setContentsMargins(5, 8, 5, 8)
        image_layout = QGridLayout()

        self.image_input = QLineEdit()
        self.image_input.setPlaceholderText("选择输入图像...")
        self.image_output = QLineEdit()
        self.image_output.setPlaceholderText("选择输出图像...")

        image_layout.addWidget(QLabel("输入图像:"), 0, 0)
        image_layout.addWidget(self.image_input, 0, 1)
        image_layout.addWidget(QLabel("输出图像:"), 1, 0)
        image_layout.addWidget(self.image_output, 1, 1)

        image_btn_layout = QHBoxLayout()
        self.image_browse_input_btn = QPushButton("浏览...")
        self.image_browse_output_btn = QPushButton("浏览...")
        self.image_encrypt_btn = QPushButton("加密图像")
        self.image_decrypt_btn = QPushButton("解密图像")

        self.image_browse_input_btn.clicked.connect(lambda: self.browse_image('input'))
        self.image_browse_output_btn.clicked.connect(lambda: self.browse_image('output'))
        self.image_encrypt_btn.clicked.connect(lambda: self.encrypt_decrypt_image('encrypt'))
        self.image_decrypt_btn.clicked.connect(lambda: self.encrypt_decrypt_image('decrypt'))

        image_btn_layout.addWidget(self.image_browse_input_btn)
        image_btn_layout.addWidget(self.image_browse_output_btn)
        image_btn_layout.addWidget(self.image_encrypt_btn)
        image_btn_layout.addWidget(self.image_decrypt_btn)
        image_btn_layout.addStretch()

        image_layout.addLayout(image_btn_layout, 2, 0, 1, 2)
        image_group.setLayout(image_layout)

        # 视频加密部分
        video_group = QGroupBox("DES视频加密")
        video_group.setContentsMargins(5, 8, 5, 8)
        video_layout = QGridLayout()

        self.video_input = QLineEdit()
        self.video_input.setPlaceholderText("选择输入视频...")
        self.video_output = QLineEdit()
        self.video_output.setPlaceholderText("选择输出视频...")

        video_layout.addWidget(QLabel("输入视频:"), 0, 0)
        video_layout.addWidget(self.video_input, 0, 1)
        video_layout.addWidget(QLabel("输出视频:"), 1, 0)
        video_layout.addWidget(self.video_output, 1, 1)

        video_btn_layout = QHBoxLayout()
        self.video_browse_input_btn = QPushButton("浏览...")
        self.video_browse_output_btn = QPushButton("浏览...")
        self.video_encrypt_btn = QPushButton("加密视频")

        self.video_browse_input_btn.clicked.connect(lambda: self.browse_video('input'))
        self.video_browse_output_btn.clicked.connect(lambda: self.browse_video('output'))
        self.video_encrypt_btn.clicked.connect(self.encrypt_video)

        video_btn_layout.addWidget(self.video_browse_input_btn)
        video_btn_layout.addWidget(self.video_browse_output_btn)
        video_btn_layout.addWidget(self.video_encrypt_btn)
        video_btn_layout.addStretch()

        video_layout.addLayout(video_btn_layout, 2, 0, 1, 2)
        video_group.setLayout(video_layout)

        # 进度显示部分
        progress_group = QGroupBox("执行状态")
        progress_group.setContentsMargins(5, 8, 5, 8)
        progress_layout = QHBoxLayout()

        self.progress_bar = CircularProgressBar()
        progress_layout.addWidget(self.progress_bar)

        self.time_label = QLabel("执行时间: --")
        time_font = QFont()
        time_font.setPointSize(12)
        time_font.setBold(True)
        self.time_label.setFont(time_font)
        progress_layout.addWidget(self.time_label)

        self.status_label = QLabel("状态: 就绪")
        progress_layout.addWidget(self.status_label)

        progress_layout.addStretch()
        progress_group.setLayout(progress_layout)

        # 添加到主布局
        layout.addWidget(algorithm_group)
        layout.addWidget(key_group)
        layout.addWidget(text_group)
        layout.addWidget(file_group)
        layout.addWidget(image_group)
        layout.addWidget(video_group)
        layout.addWidget(progress_group)
        layout.addStretch()

        self.setLayout(layout)

    def on_algorithm_changed(self, index):
        """算法选择改变"""
        if index == 0:  # 自定义DES算法
            self.use_custom_des = True
            self.algorithm_status_label.setText("状态: 使用自定义DES算法")
        else:  # Crypto库DES算法
            if not CRYPTO_AVAILABLE:
                QMessageBox.warning(self, "警告", "Crypto库不可用，请安装pycryptodome库")
                self.algorithm_combo.setCurrentIndex(0)
                return
            self.use_custom_des = False
            self.algorithm_status_label.setText("状态: 使用Crypto库DES算法")

    def generate_key(self):
        """生成随机DES密钥"""
        key = get_random_bytes(8)
        self.key_input.setText(key.hex())

    def get_key_and_iv(self):
        """获取密钥和IV"""
        key_text = self.key_input.text().strip()
        if key_text:
            try:
                key = bytes.fromhex(key_text)
                if len(key) != 8:
                    raise ValueError("密钥必须是8字节")
            except:
                QMessageBox.warning(self, "警告", "密钥格式错误！请输入16位十六进制字符串")
                return None, None
        else:
            key = get_random_bytes(8)
            self.key_input.setText(key.hex())

        iv = None
        if self.mode_combo.currentText() == 'CBC':
            iv = get_random_bytes(8)

        return key, iv

    def encrypt_decrypt_text(self, operation):
        """文本加密解密"""
        key, iv = self.get_key_and_iv()
        if key is None:
            return

        if operation == 'encrypt':
            data = self.text_plaintext.toPlainText()
            if not data:
                QMessageBox.warning(self, "警告", "请输入明文！")
                return
        else:
            data = self.text_ciphertext.toPlainText()
            if not data:
                QMessageBox.warning(self, "警告", "请输入密文！")
                return

        self.status_label.setText("状态: 处理中...")
        self.progress_bar.setValue(50)

        self.encryption_thread = EncryptionThread(operation, data, key,
                                                  self.mode_combo.currentText(), iv,
                                                  'text', self.use_custom_des)
        self.encryption_thread.operation_finished.connect(
            lambda result, time: self.on_text_operation_finished(operation, result, time))
        self.encryption_thread.error_occurred.connect(self.on_operation_error)
        self.encryption_thread.start()

    def on_text_operation_finished(self, operation, result, execution_time):
        """文本操作完成"""
        if operation == 'encrypt':
            self.text_ciphertext.setText(result)
        else:
            self.text_plaintext.setText(result)

        self.progress_bar.setValue(100)
        self.time_label.setText(f"执行时间: {execution_time:.3f}秒")
        self.status_label.setText("状态: 完成")

        QTimer.singleShot(2000, lambda: self.progress_bar.setValue(0))

    def clear_text(self):
        """清空文本"""
        self.text_plaintext.clear()
        self.text_ciphertext.clear()

    def browse_file(self, file_type):
        """浏览文件"""
        if file_type == 'input':
            file_path, _ = QFileDialog.getOpenFileName(self, "选择输入文件")
            if file_path:
                self.file_input.setText(file_path)
        else:
            file_path, _ = QFileDialog.getSaveFileName(self, "选择输出文件", "", "所有文件 (*);;DES加密文件 (*.des)")
            if file_path:
                self.file_output.setText(file_path)

    def encrypt_decrypt_file(self, operation):
        """文件加密解密"""
        key, iv = self.get_key_and_iv()
        if key is None:
            return

        input_file = self.file_input.text()
        output_file = self.file_output.text()

        if not input_file or not output_file:
            QMessageBox.warning(self, "警告", "请选择输入和输出文件！")
            return

        self.status_label.setText("状态: 处理中...")
        self.progress_bar.setValue(50)

        self.encryption_thread = EncryptionThread(operation, (input_file, output_file), key,
                                                  self.mode_combo.currentText(), iv,
                                                  'file', self.use_custom_des)
        self.encryption_thread.operation_finished.connect(self.on_file_operation_finished)
        self.encryption_thread.error_occurred.connect(self.on_operation_error)
        self.encryption_thread.start()

    def on_file_operation_finished(self, result, execution_time):
        """文件操作完成"""
        QMessageBox.information(self, "完成", result)
        self.progress_bar.setValue(100)
        self.time_label.setText(f"执行时间: {execution_time:.3f}秒")
        self.status_label.setText("状态: 完成")

        QTimer.singleShot(2000, lambda: self.progress_bar.setValue(0))

    def browse_image(self, file_type):
        """浏览图像文件"""
        if file_type == 'input':
            file_path, _ = QFileDialog.getOpenFileName(self, "选择输入图像", "",
                                                       "图像文件 (*.png *.jpg *.jpeg *.bmp);;加密图像文件 (*.enc)")
            if file_path:
                self.image_input.setText(file_path)
        else:
            file_path, _ = QFileDialog.getSaveFileName(self, "选择输出图像", "",
                                                       "图像文件 (*.png *.jpg *.jpeg *.bmp);;加密图像文件 (*.enc)")
            if file_path:
                self.image_output.setText(file_path)

    def encrypt_decrypt_image(self, operation):
        """图像加密解密"""
        key, iv = self.get_key_and_iv()
        if key is None:
            return

        input_file = self.image_input.text()
        output_file = self.image_output.text()

        if not input_file or not output_file:
            QMessageBox.warning(self, "警告", "请选择输入和输出图像！")
            return

        self.status_label.setText("状态: 处理中...")
        self.progress_bar.setValue(50)

        self.encryption_thread = EncryptionThread(operation, (input_file, output_file), key,
                                                  self.mode_combo.currentText(), iv,
                                                  'image', self.use_custom_des)
        self.encryption_thread.operation_finished.connect(self.on_image_operation_finished)
        self.encryption_thread.error_occurred.connect(self.on_operation_error)
        self.encryption_thread.start()

    def on_image_operation_finished(self, result, execution_time):
        """图像操作完成"""
        QMessageBox.information(self, "完成", result)
        self.progress_bar.setValue(100)
        self.time_label.setText(f"执行时间: {execution_time:.3f}秒")
        self.status_label.setText("状态: 完成")

        QTimer.singleShot(2000, lambda: self.progress_bar.setValue(0))

    def browse_video(self, file_type):
        """浏览视频文件"""
        if file_type == 'input':
            file_path, _ = QFileDialog.getOpenFileName(self, "选择输入视频", "",
                                                       "视频文件 (*.mp4 *.avi *.mov *.mkv *.wmv)")
            if file_path:
                self.video_input.setText(file_path)
        else:
            file_path, _ = QFileDialog.getSaveFileName(self, "选择输出视频", "",
                                                       "MP4文件 (*.mp4);;AVI文件 (*.avi)")
            if file_path:
                self.video_output.setText(file_path)

    def encrypt_video(self):
        """视频加密"""
        key, iv = self.get_key_and_iv()
        if key is None:
            return

        input_file = self.video_input.text()
        output_file = self.video_output.text()

        if not input_file or not output_file:
            QMessageBox.warning(self, "警告", "请选择输入和输出视频！")
            return

        self.status_label.setText("状态: 加密视频中...")
        self.progress_bar.setValue(0)

        self.encryption_thread = EncryptionThread('encrypt', (input_file, output_file), key,
                                                  self.mode_combo.currentText(), iv,
                                                  'video', self.use_custom_des)
        self.encryption_thread.progress_updated.connect(self.progress_bar.setValue)
        self.encryption_thread.operation_finished.connect(self.on_video_operation_finished)
        self.encryption_thread.error_occurred.connect(self.on_operation_error)
        self.encryption_thread.start()

    def on_video_operation_finished(self, result, execution_time):
        """视频操作完成"""
        QMessageBox.information(self, "完成", result)
        self.progress_bar.setValue(100)
        self.time_label.setText(f"执行时间: {execution_time:.3f}秒")
        self.status_label.setText("状态: 完成")

        QTimer.singleShot(2000, lambda: self.progress_bar.setValue(0))

    def on_operation_error(self, error_msg):
        """操作错误处理"""
        QMessageBox.critical(self, "错误", f"操作失败: {error_msg}")
        self.progress_bar.setValue(0)
        self.time_label.setText("执行时间: --")
        self.status_label.setText("状态: 错误")