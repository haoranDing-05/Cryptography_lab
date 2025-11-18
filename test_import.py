# deep_diagnose.py
import sys
import os
import subprocess


def check_module(module_name):
    """检查模块是否存在"""
    try:
        __import__(module_name)
        module = sys.modules[module_name]
        print(f"✓ {module_name}: {getattr(module, '__file__', '内置模块')}")
        return True
    except ImportError as e:
        print(f"✗ {module_name}: {e}")
        return False


print("=== 深度诊断 ===")
print("Python路径:", sys.executable)
print("Python版本:", sys.version)

print("\n=== 检查关键模块 ===")
check_module('Crypto')
check_module('Cryptodome')
check_module('crypto')

print("\n=== sys.path ===")
for i, path in enumerate(sys.path):
    print(f"{i}: {path}")

print("\n=== 尝试直接导入 ===")
try:
    import importlib.util

    # 尝试直接查找Crypto模块
    spec = importlib.util.find_spec('Crypto')
    if spec:
        print(f"找到Crypto模块: {spec.origin}")
        print(f"加载器: {spec.loader}")
    else:
        print("未找到Crypto模块")

    # 尝试查找Cryptodome
    spec = importlib.util.find_spec('Cryptodome')
    if spec:
        print(f"找到Cryptodome模块: {spec.origin}")
except Exception as e:
    print(f"查找模块时出错: {e}")

print("\n=== 检查site-packages ===")
import site

for path in site.getsitepackages():
    crypto_path = os.path.join(path, 'Crypto')
    cryptodome_path = os.path.join(path, 'Cryptodome')
    if os.path.exists(crypto_path):
        print(f"Crypto目录存在: {crypto_path}")
    if os.path.exists(cryptodome_path):
        print(f"Cryptodome目录存在: {cryptodome_path}")