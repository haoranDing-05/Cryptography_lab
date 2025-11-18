# rsa_cipher_tab.py
import os
import time
import math
import random
import struct
import base64
from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                             QLabel, QLineEdit, QTextEdit, QPushButton,
                             QComboBox, QGridLayout, QMessageBox, QFileDialog,
                             QProgressBar, QSplitter, QTabWidget)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt5.QtGui import QFont

# 尝试导入Crypto库
try:
    from Crypto.PublicKey import RSA as CryptoRSA
    from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5
    from Crypto import Random
    from Crypto.Hash import SHA256

    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("Crypto库不可用，使用自定义RSA实现")


# 自定义RSA算法实现
class CustomRSA:
    def __init__(self, key_size=1024):
        self.key_size = key_size
        self.public_key = None
        self.private_key = None
        self.n = None
        self.e = None
        self.d = None

    def generate_keys(self):
        """生成RSA公钥和私钥"""
        # 生成两个大素数
        p = self._generate_prime(self.key_size // 2)
        q = self._generate_prime(self.key_size // 2)

        # 计算n和φ(n)
        self.n = p * q
        phi = (p - 1) * (q - 1)

        # 选择公钥指数e
        self.e = 65537  # 常用的公钥指数
        while self._gcd(self.e, phi) != 1:
            self.e += 2

        # 计算私钥指数d
        self.d = self._mod_inverse(self.e, phi)

        # 构建密钥对
        self.public_key = (self.n, self.e)
        self.private_key = (self.n, self.d)

        return self.public_key, self.private_key

    def _generate_prime(self, bits):
        """生成指定位数的大素数"""
        while True:
            # 生成随机奇数
            num = random.getrandbits(bits)
            num |= (1 << bits - 1) | 1  # 确保最高位和最低位为1

            if self._is_prime(num):
                return num

    def _is_prime(self, n, k=5):
        """Miller-Rabin素数测试"""
        if n < 2:
            return False
        if n in (2, 3):
            return True
        if n % 2 == 0:
            return False

        # 将n-1写成d*2^r的形式
        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2

        # 进行k次测试
        for _ in range(k):
            a = random.randint(2, n - 2)
            x = pow(a, d, n)

            if x == 1 or x == n - 1:
                continue

            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False

        return True

    def _gcd(self, a, b):
        """计算最大公约数"""
        while b:
            a, b = b, a % b
        return a

    def _mod_inverse(self, a, m):
        """计算模逆元"""

        def extended_gcd(a, b):
            if b == 0:
                return a, 1, 0
            gcd, x1, y1 = extended_gcd(b, a % b)
            x = y1
            y = x1 - (a // b) * y1
            return gcd, x, y

        gcd, x, _ = extended_gcd(a, m)
        if gcd != 1:
            raise ValueError("模逆元不存在")
        return x % m

    def encrypt(self, plaintext, public_key=None):
        """RSA加密"""
        if public_key is None:
            public_key = self.public_key

        n, e = public_key
        plaintext_int = self._bytes_to_int(plaintext)

        # 检查明文是否小于n
        if plaintext_int >= n:
            raise ValueError("明文太大，需要分块加密")

        # 加密：c = m^e mod n
        ciphertext_int = pow(plaintext_int, e, n)
        return self._int_to_bytes(ciphertext_int)

    def decrypt(self, ciphertext, private_key=None):
        """RSA解密"""
        if private_key is None:
            private_key = self.private_key

        n, d = private_key
        ciphertext_int = self._bytes_to_int(ciphertext)

        # 解密：m = c^d mod n
        plaintext_int = pow(ciphertext_int, d, n)
        return self._int_to_bytes(plaintext_int)

    def _bytes_to_int(self, data):
        """将字节转换为整数"""
        return int.from_bytes(data, byteorder='big')

    def _int_to_bytes(self, num):
        """将整数转换为字节"""
        # 计算需要的字节数
        byte_length = (num.bit_length() + 7) // 8
        return num.to_bytes(byte_length, byteorder='big')

    def import_public_key(self, key_str):
        """导入公钥"""
        n_str, e_str = key_str.split(':')
        self.n = int(n_str)
        self.e = int(e_str)
        self.public_key = (self.n, self.e)
        return self.public_key

    def import_private_key(self, key_str):
        """导入私钥"""
        n_str, d_str = key_str.split(':')
        self.n = int(n_str)
        self.d = int(d_str)
        self.private_key = (self.n, self.d)
        return self.private_key


# RSA算法选择器
class RSAAlgorithmSelector:
    def __init__(self, use_custom=True):
        self.use_custom = use_custom
        self.custom_rsa = CustomRSA()  # 总是初始化一个实例
        self.crypto_rsa = None

    def generate_keys(self, key_size=1024):
        """生成密钥对"""
        if self.use_custom:
            self.custom_rsa = CustomRSA(key_size)  # 重新初始化以确保正确的密钥大小
            public_key, private_key = self.custom_rsa.generate_keys()
            # 返回字符串格式的密钥
            return f"{public_key[0]}:{public_key[1]}", f"{private_key[0]}:{private_key[1]}"
        else:
            if not CRYPTO_AVAILABLE:
                raise ImportError("Crypto库不可用，请使用自定义RSA算法")
            self.crypto_rsa = CryptoRSA.generate(key_size)
            public_key = self.crypto_rsa.publickey().export_key().decode('utf-8')
            private_key = self.crypto_rsa.export_key().decode('utf-8')
            return public_key, private_key

    def encrypt(self, data, public_key=None):
        """加密数据"""
        if self.use_custom:
            if public_key:
                # 如果提供了公钥字符串，导入它
                if isinstance(public_key, str):
                    # 创建一个新的CustomRSA实例来使用提供的公钥
                    temp_rsa = CustomRSA()
                    temp_rsa.import_public_key(public_key)
                    return temp_rsa.encrypt(data)
                else:
                    # 使用提供的公钥元组
                    temp_rsa = CustomRSA()
                    temp_rsa.public_key = public_key
                    return temp_rsa.encrypt(data)
            else:
                # 使用当前实例的公钥
                if self.custom_rsa.public_key is None:
                    raise ValueError("未生成密钥对，请先生成密钥对或提供公钥")
                return self.custom_rsa.encrypt(data)
        else:
            if not CRYPTO_AVAILABLE:
                raise ImportError("Crypto库不可用，请使用自定义RSA算法")

            if public_key:
                if isinstance(public_key, str):
                    rsa_key = CryptoRSA.import_key(public_key)
                else:
                    rsa_key = public_key
            else:
                if self.crypto_rsa is None:
                    raise ValueError("未生成密钥对，请先生成密钥对或提供公钥")
                rsa_key = self.crypto_rsa.publickey()

            cipher = PKCS1_OAEP.new(rsa_key)
            return cipher.encrypt(data)

    def decrypt(self, data, private_key=None):
        """解密数据"""
        if self.use_custom:
            if private_key:
                # 如果提供了私钥字符串，导入它
                if isinstance(private_key, str):
                    # 创建一个新的CustomRSA实例来使用提供的私钥
                    temp_rsa = CustomRSA()
                    temp_rsa.import_private_key(private_key)
                    return temp_rsa.decrypt(data)
                else:
                    # 使用提供的私钥元组
                    temp_rsa = CustomRSA()
                    temp_rsa.private_key = private_key
                    return temp_rsa.decrypt(data)
            else:
                # 使用当前实例的私钥
                if self.custom_rsa.private_key is None:
                    raise ValueError("未生成密钥对，请先生成密钥对或提供私钥")
                return self.custom_rsa.decrypt(data)
        else:
            if not CRYPTO_AVAILABLE:
                raise ImportError("Crypto库不可用，请使用自定义RSA算法")

            if private_key:
                if isinstance(private_key, str):
                    rsa_key = CryptoRSA.import_key(private_key)
                else:
                    rsa_key = private_key
            else:
                if self.crypto_rsa is None:
                    raise ValueError("未生成密钥对，请先生成密钥对或提供私钥")
                rsa_key = self.crypto_rsa

            cipher = PKCS1_OAEP.new(rsa_key)
            return cipher.decrypt(data)


# 加密解密线程
class RSAEncryptionThread(QThread):
    progress_updated = pyqtSignal(int)
    operation_finished = pyqtSignal(str, float)
    error_occurred = pyqtSignal(str)

    def __init__(self, operation, data, key_type, key_data, file_type='text', use_custom_rsa=True):
        super().__init__()
        self.operation = operation  # 'encrypt' or 'decrypt'
        self.data = data
        self.key_type = key_type  # 'public' or 'private'
        self.key_data = key_data
        self.file_type = file_type
        self.use_custom_rsa = use_custom_rsa
        self.rsa_selector = RSAAlgorithmSelector(use_custom=use_custom_rsa)

    def run(self):
        try:
            start_time = time.time()

            if self.file_type == 'text':
                result = self.process_text()
            elif self.file_type == 'file':
                result = self.process_file()
            elif self.file_type == 'image':
                result = self.process_image()
            else:
                raise ValueError("不支持的文件类型")

            end_time = time.time()
            execution_time = end_time - start_time

            self.operation_finished.emit(result, execution_time)

        except Exception as e:
            self.error_occurred.emit(str(e))

    def process_text(self):
        """处理文本数据"""
        if self.operation == 'encrypt':
            # 文本加密
            plaintext = self.data.encode('utf-8')

            # RSA加密有长度限制，需要分块处理
            max_block_size = 190 if self.use_custom_rsa else 214  # 根据算法调整

            if len(plaintext) > max_block_size:
                # 分块加密
                encrypted_blocks = []
                for i in range(0, len(plaintext), max_block_size):
                    block = plaintext[i:i + max_block_size]
                    if self.key_type == 'public':
                        encrypted_block = self.rsa_selector.encrypt(block, self.key_data)
                    else:
                        encrypted_block = self.rsa_selector.encrypt(block)
                    # 使用Base64编码使输出可读
                    encrypted_blocks.append(base64.b64encode(encrypted_block).decode('utf-8'))

                return '|'.join(encrypted_blocks)
            else:
                # 单块加密
                if self.key_type == 'public':
                    encrypted = self.rsa_selector.encrypt(plaintext, self.key_data)
                else:
                    encrypted = self.rsa_selector.encrypt(plaintext)
                # 使用Base64编码使输出可读
                return base64.b64encode(encrypted).decode('utf-8')

        else:  # decrypt
            # 文本解密
            if '|' in self.data:
                # 分块解密
                encrypted_blocks = self.data.split('|')
                decrypted_blocks = []

                for block_b64 in encrypted_blocks:
                    encrypted_block = base64.b64decode(block_b64.encode('utf-8'))
                    if self.key_type == 'private':
                        decrypted_block = self.rsa_selector.decrypt(encrypted_block, self.key_data)
                    else:
                        decrypted_block = self.rsa_selector.decrypt(encrypted_block)
                    decrypted_blocks.append(decrypted_block)

                decrypted = b''.join(decrypted_blocks)
            else:
                # 单块解密
                encrypted_data = base64.b64decode(self.data.encode('utf-8'))
                if self.key_type == 'private':
                    decrypted = self.rsa_selector.decrypt(encrypted_data, self.key_data)
                else:
                    decrypted = self.rsa_selector.decrypt(encrypted_data)

            return decrypted.decode('utf-8')

    def process_file(self):
        """处理文件"""
        input_file, output_file = self.data

        if self.operation == 'encrypt':
            with open(input_file, 'rb') as f:
                plaintext = f.read()

            # 分块加密文件
            max_block_size = 190 if self.use_custom_rsa else 214
            encrypted_blocks = []

            total_size = len(plaintext)
            processed = 0

            for i in range(0, total_size, max_block_size):
                block = plaintext[i:i + max_block_size]
                if self.key_type == 'public':
                    encrypted_block = self.rsa_selector.encrypt(block, self.key_data)
                else:
                    encrypted_block = self.rsa_selector.encrypt(block)

                # 使用Base64编码使输出可读
                encrypted_b64 = base64.b64encode(encrypted_block).decode('utf-8')
                encrypted_blocks.append(encrypted_b64)

                processed += len(block)
                progress = int((processed / total_size) * 100)
                self.progress_updated.emit(progress)

            # 写入加密文件（文本格式）
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write('\n'.join(encrypted_blocks))

            return f"文件加密完成: {output_file} (可读文本格式)"

        else:  # decrypt
            with open(input_file, 'r', encoding='utf-8') as f:
                encrypted_lines = f.read().splitlines()

            decrypted_blocks = []
            total_size = len(encrypted_lines)
            processed = 0

            for line in encrypted_lines:
                if line.strip():  # 跳过空行
                    encrypted_block = base64.b64decode(line.encode('utf-8'))
                    if self.key_type == 'private':
                        decrypted_block = self.rsa_selector.decrypt(encrypted_block, self.key_data)
                    else:
                        decrypted_block = self.rsa_selector.decrypt(encrypted_block)
                    decrypted_blocks.append(decrypted_block)

                processed += 1
                progress = int((processed / total_size) * 100)
                self.progress_updated.emit(progress)

            # 写入解密文件
            with open(output_file, 'wb') as f:
                f.write(b''.join(decrypted_blocks))

            return f"文件解密完成: {output_file}"

    def process_image(self):
        """处理图像文件（混合加密）"""
        input_file, output_file = self.data

        if self.operation == 'encrypt':
            # 读取图像
            try:
                from PIL import Image
                import numpy as np
            except ImportError:
                raise ImportError("处理图像需要PIL库，请安装pillow")

            img = Image.open(input_file)
            img_array = np.array(img)

            # 生成随机的AES密钥（这里用随机字节模拟）
            aes_key = os.urandom(32)

            # 使用RSA加密AES密钥
            if self.key_type == 'public':
                encrypted_key = self.rsa_selector.encrypt(aes_key, self.key_data)
            else:
                encrypted_key = self.rsa_selector.encrypt(aes_key)

            # 简单的"加密"：这里只是示例，实际应该使用AES加密图像数据
            # 为了简化，我们只对图像进行简单的异或操作
            encrypted_array = img_array ^ 0x55  # 简单的异或加密

            # 保存加密后的图像
            encrypted_img = Image.fromarray(encrypted_array)
            encrypted_img.save(output_file)

            # 保存加密的密钥到单独文件（文本格式）
            key_file = output_file + '.key'
            with open(key_file, 'w', encoding='utf-8') as f:
                # 使用Base64编码使密钥文件可读
                encrypted_key_b64 = base64.b64encode(encrypted_key).decode('utf-8')
                f.write(encrypted_key_b64)

            return f"图像加密完成: {output_file} (密钥文件: {key_file})"

        else:  # decrypt
            # 读取加密的密钥
            key_file = input_file + '.key'
            if not os.path.exists(key_file):
                raise ValueError(f"找不到密钥文件: {key_file}")

            with open(key_file, 'r', encoding='utf-8') as f:
                encrypted_key_b64 = f.read().strip()

            # 使用RSA解密AES密钥
            encrypted_key = base64.b64decode(encrypted_key_b64.encode('utf-8'))
            if self.key_type == 'private':
                aes_key = self.rsa_selector.decrypt(encrypted_key, self.key_data)
            else:
                aes_key = self.rsa_selector.decrypt(encrypted_key)

            # 读取并解密图像
            try:
                from PIL import Image
                import numpy as np
            except ImportError:
                raise ImportError("处理图像需要PIL库，请安装pillow")

            encrypted_img = Image.open(input_file)
            encrypted_array = np.array(encrypted_img)

            # 解密图像（与加密操作相反）
            decrypted_array = encrypted_array ^ 0x55  # 异或解密

            # 保存解密后的图像
            decrypted_img = Image.fromarray(decrypted_array)
            decrypted_img.save(output_file)

            return f"图像解密完成: {output_file}"


# 环形进度条
class CircularProgressBar(QWidget):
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


class RSACipherTab(QWidget):
    def __init__(self):
        super().__init__()
        self.encryption_thread = None
        self.use_custom_rsa = True  # 默认使用自定义RSA
        self.rsa_selector = RSAAlgorithmSelector(use_custom=True)
        self.initUI()

    def initUI(self):
        layout = QVBoxLayout()
        layout.setSpacing(10)  # 减少组件间距
        layout.setContentsMargins(10, 10, 10, 10)  # 减少边距

        # 算法选择部分
        algorithm_group = QGroupBox("算法选择")
        algorithm_layout = QHBoxLayout()

        algorithm_layout.addWidget(QLabel("RSA算法实现:"))

        self.algorithm_combo = QComboBox()
        self.algorithm_combo.addItems(["自定义RSA算法", "Crypto库RSA算法"])
        if not CRYPTO_AVAILABLE:
            self.algorithm_combo.setItemText(1, "Crypto库RSA算法 (不可用)")
            self.algorithm_combo.model().item(1).setEnabled(False)
        self.algorithm_combo.currentIndexChanged.connect(self.on_algorithm_changed)
        algorithm_layout.addWidget(self.algorithm_combo)

        self.algorithm_status_label = QLabel("状态: 使用自定义RSA算法")
        algorithm_layout.addWidget(self.algorithm_status_label)

        algorithm_layout.addStretch()
        algorithm_group.setLayout(algorithm_layout)

        # 密钥生成部分
        key_group = QGroupBox("密钥管理")
        key_layout = QGridLayout()

        key_layout.addWidget(QLabel("密钥长度:"), 0, 0)
        self.key_size_combo = QComboBox()
        self.key_size_combo.addItems(["1024", "2048", "4096"])
        key_layout.addWidget(self.key_size_combo, 0, 1)

        self.generate_keys_btn = QPushButton("生成密钥对")
        self.generate_keys_btn.clicked.connect(self.generate_keys)
        key_layout.addWidget(self.generate_keys_btn, 0, 2)

        key_layout.addWidget(QLabel("公钥:"), 1, 0)
        self.public_key_input = QTextEdit()
        self.public_key_input.setMaximumHeight(50)  # 减小高度
        self.public_key_input.setPlaceholderText("公钥将显示在这里...")
        key_layout.addWidget(self.public_key_input, 1, 1, 1, 2)

        key_layout.addWidget(QLabel("私钥:"), 2, 0)
        self.private_key_input = QTextEdit()
        self.private_key_input.setMaximumHeight(50)  # 减小高度
        self.private_key_input.setPlaceholderText("私钥将显示在这里...")
        key_layout.addWidget(self.private_key_input, 2, 1, 1, 2)

        key_group.setLayout(key_layout)

        # 文本加解密部分
        text_group = QGroupBox("文本加解密")
        text_layout = QGridLayout()

        self.text_plaintext = QTextEdit()
        self.text_plaintext.setPlaceholderText("请输入明文...")
        self.text_plaintext.setMaximumHeight(70)  # 减小高度
        self.text_ciphertext = QTextEdit()
        self.text_ciphertext.setPlaceholderText("密文将显示在这里...")
        self.text_ciphertext.setMaximumHeight(70)  # 减小高度

        text_layout.addWidget(QLabel("明文:"), 0, 0)
        text_layout.addWidget(self.text_plaintext, 0, 1)
        text_layout.addWidget(QLabel("密文:"), 0, 2)
        text_layout.addWidget(self.text_ciphertext, 0, 3)

        text_btn_layout = QHBoxLayout()
        self.text_encrypt_btn = QPushButton("公钥加密")
        self.text_decrypt_btn = QPushButton("私钥解密")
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
        file_group = QGroupBox("文件加解密")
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
        self.file_encrypt_btn = QPushButton("公钥加密文件")
        self.file_decrypt_btn = QPushButton("私钥解密文件")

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

        # 图像加解密部分（混合加密）
        image_group = QGroupBox("图像混合加解密（选做）")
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
        self.image_encrypt_btn = QPushButton("混合加密图像")
        self.image_decrypt_btn = QPushButton("混合解密图像")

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

        # 进度显示部分
        progress_group = QGroupBox("执行状态")
        progress_layout = QHBoxLayout()

        self.progress_bar = CircularProgressBar()
        progress_layout.addWidget(self.progress_bar)

        self.time_label = QLabel("执行时间: --")
        time_font = QFont()
        time_font.setPointSize(10)  # 减小字体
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
        layout.addWidget(progress_group)
        layout.addStretch()

        self.setLayout(layout)

    def on_algorithm_changed(self, index):
        """算法选择改变"""
        if index == 0:  # 自定义RSA算法
            self.use_custom_rsa = True
            self.algorithm_status_label.setText("状态: 使用自定义RSA算法")
            self.rsa_selector = RSAAlgorithmSelector(use_custom=True)
        else:  # Crypto库RSA算法
            if not CRYPTO_AVAILABLE:
                QMessageBox.warning(self, "警告", "Crypto库不可用，请安装pycryptodome库")
                self.algorithm_combo.setCurrentIndex(0)
                return
            self.use_custom_rsa = False
            self.algorithm_status_label.setText("状态: 使用Crypto库RSA算法")
            self.rsa_selector = RSAAlgorithmSelector(use_custom=False)

    def generate_keys(self):
        """生成RSA密钥对"""
        try:
            key_size = int(self.key_size_combo.currentText())
            self.status_label.setText("状态: 生成密钥中...")
            self.progress_bar.setValue(50)

            # 生成密钥对
            public_key, private_key = self.rsa_selector.generate_keys(key_size)

            # 直接设置文本
            self.public_key_input.setText(public_key)
            self.private_key_input.setText(private_key)

            self.progress_bar.setValue(100)
            self.status_label.setText("状态: 密钥生成完成")
            QMessageBox.information(self, "完成", "RSA密钥对生成成功！")

            # 重置进度条
            QTimer.singleShot(2000, lambda: self.progress_bar.setValue(0))

        except Exception as e:
            QMessageBox.critical(self, "错误", f"密钥生成失败: {str(e)}")
            self.progress_bar.setValue(0)
            self.status_label.setText("状态: 错误")

    def encrypt_decrypt_text(self, operation):
        """文本加密解密"""
        if operation == 'encrypt':
            key_data = self.public_key_input.toPlainText()
            key_type = 'public'
            if not key_data:
                QMessageBox.warning(self, "警告", "请先生成或导入公钥！")
                return
            data = self.text_plaintext.toPlainText()
            if not data:
                QMessageBox.warning(self, "警告", "请输入明文！")
                return
        else:  # decrypt
            key_data = self.private_key_input.toPlainText()
            key_type = 'private'
            if not key_data:
                QMessageBox.warning(self, "警告", "请先生成或导入私钥！")
                return
            data = self.text_ciphertext.toPlainText()
            if not data:
                QMessageBox.warning(self, "警告", "请输入密文！")
                return

        self.status_label.setText("状态: 处理中...")
        self.progress_bar.setValue(50)

        self.encryption_thread = RSAEncryptionThread(operation, data, key_type, key_data,
                                                     'text', self.use_custom_rsa)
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
            file_path, _ = QFileDialog.getSaveFileName(self, "选择输出文件")
            if file_path:
                self.file_output.setText(file_path)

    def encrypt_decrypt_file(self, operation):
        """文件加密解密"""
        if operation == 'encrypt':
            key_data = self.public_key_input.toPlainText()
            key_type = 'public'
            if not key_data:
                QMessageBox.warning(self, "警告", "请先生成或导入公钥！")
                return
        else:  # decrypt
            key_data = self.private_key_input.toPlainText()
            key_type = 'private'
            if not key_data:
                QMessageBox.warning(self, "警告", "请先生成或导入私钥！")
                return

        input_file = self.file_input.text()
        output_file = self.file_output.text()

        if not input_file or not output_file:
            QMessageBox.warning(self, "警告", "请选择输入和输出文件！")
            return

        self.status_label.setText("状态: 处理中...")
        self.progress_bar.setValue(0)

        self.encryption_thread = RSAEncryptionThread(operation, (input_file, output_file), key_type, key_data,
                                                     'file', self.use_custom_rsa)
        self.encryption_thread.progress_updated.connect(self.progress_bar.setValue)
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
                                                       "图像文件 (*.png *.jpg *.jpeg *.bmp)")
            if file_path:
                self.image_input.setText(file_path)
        else:
            file_path, _ = QFileDialog.getSaveFileName(self, "选择输出图像", "",
                                                       "图像文件 (*.png *.jpg *.jpeg *.bmp)")
            if file_path:
                self.image_output.setText(file_path)

    def encrypt_decrypt_image(self, operation):
        """图像混合加密解密"""
        if operation == 'encrypt':
            key_data = self.public_key_input.toPlainText()
            key_type = 'public'
            if not key_data:
                QMessageBox.warning(self, "警告", "请先生成或导入公钥！")
                return
        else:  # decrypt
            key_data = self.private_key_input.toPlainText()
            key_type = 'private'
            if not key_data:
                QMessageBox.warning(self, "警告", "请先生成或导入私钥！")
                return

        input_file = self.image_input.text()
        output_file = self.image_output.text()

        if not input_file or not output_file:
            QMessageBox.warning(self, "警告", "请选择输入和输出图像！")
            return

        self.status_label.setText("状态: 处理中...")
        self.progress_bar.setValue(50)

        self.encryption_thread = RSAEncryptionThread(operation, (input_file, output_file), key_type, key_data,
                                                     'image', self.use_custom_rsa)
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

    def on_operation_error(self, error_msg):
        """操作错误处理"""
        QMessageBox.critical(self, "错误", f"操作失败: {error_msg}")
        self.progress_bar.setValue(0)
        self.time_label.setText("执行时间: --")
        self.status_label.setText("状态: 错误")

