# classical_cipher_tab.py
import random
import string
from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                             QLabel, QLineEdit, QTextEdit, QPushButton,
                             QComboBox, QGridLayout, QMessageBox)
from PyQt5.QtCore import Qt


class ClassicalCipherTab(QWidget):
    def __init__(self):
        super().__init__()
        self.initUI()

    def initUI(self):
        layout = QVBoxLayout()

        # 替代密码部分
        substitution_group = QGroupBox("替代密码算法")
        substitution_layout = QGridLayout()

        self.sub_plaintext = QTextEdit()
        self.sub_plaintext.setPlaceholderText("请输入明文...")
        self.sub_plaintext.setMaximumHeight(100)
        self.sub_ciphertext = QTextEdit()
        self.sub_ciphertext.setPlaceholderText("密文将显示在这里...")
        self.sub_ciphertext.setMaximumHeight(100)
        self.sub_key = QLineEdit()
        self.sub_key.setPlaceholderText("请输入密钥（26个不重复字母，如：zyxwvutsrqponmlkjihgfedcba）")

        substitution_layout.addWidget(QLabel("明文:"), 0, 0)
        substitution_layout.addWidget(self.sub_plaintext, 0, 1)
        substitution_layout.addWidget(QLabel("密文:"), 0, 2)
        substitution_layout.addWidget(self.sub_ciphertext, 0, 3)
        substitution_layout.addWidget(QLabel("密钥:"), 1, 0)
        substitution_layout.addWidget(self.sub_key, 1, 1, 1, 3)

        sub_btn_layout = QHBoxLayout()
        self.sub_encrypt_btn = QPushButton("加密")
        self.sub_decrypt_btn = QPushButton("解密")
        self.sub_generate_key_btn = QPushButton("生成随机密钥")

        self.sub_encrypt_btn.clicked.connect(self.substitution_encrypt)
        self.sub_decrypt_btn.clicked.connect(self.substitution_decrypt)
        self.sub_generate_key_btn.clicked.connect(self.generate_substitution_key)

        sub_btn_layout.addWidget(self.sub_encrypt_btn)
        sub_btn_layout.addWidget(self.sub_decrypt_btn)
        sub_btn_layout.addWidget(self.sub_generate_key_btn)
        sub_btn_layout.addStretch()

        substitution_layout.addLayout(sub_btn_layout, 2, 0, 1, 4)
        substitution_group.setLayout(substitution_layout)

        # 置换密码部分
        permutation_group = QGroupBox("置换密码算法（列置换）")
        permutation_layout = QGridLayout()

        self.per_plaintext = QTextEdit()
        self.per_plaintext.setPlaceholderText("请输入明文...")
        self.per_plaintext.setMaximumHeight(100)
        self.per_ciphertext = QTextEdit()
        self.per_ciphertext.setPlaceholderText("密文将显示在这里...")
        self.per_ciphertext.setMaximumHeight(100)
        self.per_key = QLineEdit()
        self.per_key.setPlaceholderText("请输入密钥（数字序列，如：3 1 4 2）")

        permutation_layout.addWidget(QLabel("明文:"), 0, 0)
        permutation_layout.addWidget(self.per_plaintext, 0, 1)
        permutation_layout.addWidget(QLabel("密文:"), 0, 2)
        permutation_layout.addWidget(self.per_ciphertext, 0, 3)
        permutation_layout.addWidget(QLabel("密钥:"), 1, 0)
        permutation_layout.addWidget(self.per_key, 1, 1, 1, 3)

        per_btn_layout = QHBoxLayout()
        self.per_encrypt_btn = QPushButton("加密")
        self.per_decrypt_btn = QPushButton("解密")
        self.per_generate_key_btn = QPushButton("生成随机密钥")

        self.per_encrypt_btn.clicked.connect(self.permutation_encrypt)
        self.per_decrypt_btn.clicked.connect(self.permutation_decrypt)
        self.per_generate_key_btn.clicked.connect(self.generate_permutation_key)

        per_btn_layout.addWidget(self.per_encrypt_btn)
        per_btn_layout.addWidget(self.per_decrypt_btn)
        per_btn_layout.addWidget(self.per_generate_key_btn)
        per_btn_layout.addStretch()

        permutation_layout.addLayout(per_btn_layout, 2, 0, 1, 4)
        permutation_group.setLayout(permutation_layout)

        layout.addWidget(substitution_group)
        layout.addWidget(permutation_group)
        layout.addStretch()
        self.setLayout(layout)

    def generate_substitution_key(self):
        """生成随机替代密码密钥"""
        alphabet = list(string.ascii_lowercase)
        shuffled = alphabet.copy()
        random.shuffle(shuffled)
        key = ''.join(shuffled)
        self.sub_key.setText(key)

    def substitution_encrypt(self):
        """替代密码加密"""
        plaintext = self.sub_plaintext.toPlainText().lower()
        key = self.sub_key.text().lower()

        if not plaintext:
            QMessageBox.warning(self, "警告", "请输入明文！")
            return

        if len(key) != 26 or len(set(key)) != 26 or not all(c in string.ascii_lowercase for c in key):
            QMessageBox.warning(self, "警告", "密钥必须是26个不重复的字母！")
            return

        ciphertext = ""
        for char in plaintext:
            if char in string.ascii_lowercase:
                idx = ord(char) - ord('a')
                ciphertext += key[idx]
            else:
                ciphertext += char

        self.sub_ciphertext.setText(ciphertext)

    def substitution_decrypt(self):
        """替代密码解密"""
        ciphertext = self.sub_ciphertext.toPlainText().lower()
        key = self.sub_key.text().lower()

        if not ciphertext:
            QMessageBox.warning(self, "警告", "请输入密文！")
            return

        if len(key) != 26 or len(set(key)) != 26 or not all(c in string.ascii_lowercase for c in key):
            QMessageBox.warning(self, "警告", "密钥必须是26个不重复的字母！")
            return

        plaintext = ""
        for char in ciphertext:
            if char in string.ascii_lowercase:
                try:
                    idx = key.index(char)
                    plaintext += chr(ord('a') + idx)
                except ValueError:
                    plaintext += char
            else:
                plaintext += char

        self.sub_plaintext.setText(plaintext)

    def generate_permutation_key(self):
        """生成随机置换密码密钥"""
        length = random.randint(4, 8)
        key = list(range(1, length + 1))
        random.shuffle(key)
        self.per_key.setText(' '.join(map(str, key)))

    def permutation_encrypt(self):
        """置换密码加密 - 列置换法"""
        plaintext = self.per_plaintext.toPlainText().replace(' ', '').lower()
        key_text = self.per_key.text()

        if not plaintext:
            QMessageBox.warning(self, "警告", "请输入明文！")
            return

        try:
            key = list(map(int, key_text.split()))
        except:
            QMessageBox.warning(self, "警告", "密钥格式错误！请输入数字序列，如：3 1 4 2")
            return

        # 检查密钥有效性
        if sorted(key) != list(range(1, len(key) + 1)):
            QMessageBox.warning(self, "警告", "密钥必须是1到n的排列！")
            return

        block_size = len(key)

        # 填充明文
        padding_len = (block_size - len(plaintext) % block_size) % block_size
        plaintext += 'x' * padding_len

        ciphertext = ""

        # 按块处理
        for i in range(0, len(plaintext), block_size):
            block = plaintext[i:i + block_size]
            # 按密钥顺序读取字符
            for k in key:
                ciphertext += block[k - 1]

        self.per_ciphertext.setText(ciphertext)

    def permutation_decrypt(self):
        """置换密码解密"""
        ciphertext = self.per_ciphertext.toPlainText().replace(' ', '').lower()
        key_text = self.per_key.text()

        if not ciphertext:
            QMessageBox.warning(self, "警告", "请输入密文！")
            return

        try:
            key = list(map(int, key_text.split()))
        except:
            QMessageBox.warning(self, "警告", "密钥格式错误！请输入数字序列，如：3 1 4 2")
            return

        # 检查密钥有效性
        if sorted(key) != list(range(1, len(key) + 1)):
            QMessageBox.warning(self, "警告", "密钥必须是1到n的排列！")
            return

        block_size = len(key)

        # 检查密文长度
        if len(ciphertext) % block_size != 0:
            QMessageBox.warning(self, "警告", "密文长度不是密钥长度的倍数！")
            return

        plaintext = ""

        # 生成逆置换
        inverse_key = [0] * block_size
        for i, k in enumerate(key):
            inverse_key[k - 1] = i

        # 按块解密
        for i in range(0, len(ciphertext), block_size):
            block = ciphertext[i:i + block_size]
            decrypted_block = [''] * block_size
            # 根据逆置换恢复原文
            for j in range(block_size):
                decrypted_block[j] = block[inverse_key[j]]
            plaintext += ''.join(decrypted_block)

        # 去除填充
        plaintext = plaintext.rstrip('x')
        self.per_plaintext.setText(plaintext)