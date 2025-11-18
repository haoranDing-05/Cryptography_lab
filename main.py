# main.py
import sys
from PyQt5.QtWidgets import QApplication, QMainWindow, QTabWidget
from PyQt5.QtGui import QFont
from classical_cipher_tab import ClassicalCipherTab
from des_cipher_tab import DESCipherTab
from rsa_cipher_tab import RSACipherTab


class CryptographyLab(QMainWindow):
    def __init__(self):
        super().__init__()
        self.initUI()

    def initUI(self):
        self.setWindowTitle('密码学实验平台 - Cryptography Lab')
        self.setGeometry(100, 100, 1000, 750)

        # 设置字体
        font = QFont()
        font.setPointSize(10)
        self.setFont(font)

        # 创建标签页控件
        self.tabs = QTabWidget()
        self.tabs.setTabPosition(QTabWidget.North)

        # 创建三个实验的标签页
        self.classical_tab = ClassicalCipherTab()
        self.des_tab = DESCipherTab()
        self.rsa_tab = RSACipherTab()

        # 添加标签页
        self.tabs.addTab(self.classical_tab, "实验一：古典密码")
        self.tabs.addTab(self.des_tab, "实验二：DES算法")
        self.tabs.addTab(self.rsa_tab, "实验三：RSA算法")

        self.setCentralWidget(self.tabs)

        # 显示窗口
        self.show()


def main():
    app = QApplication(sys.argv)

    # 设置应用程序样式
    app.setStyle('Fusion')

    # 创建主窗口
    ex = CryptographyLab()

    sys.exit(app.exec_())


if __name__ == '__main__':
    main()