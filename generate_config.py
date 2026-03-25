import os
import secrets
import string

def generate_shared_config():
    pub_key_path = "public_key.pem"
    output_path = "shared_config.py"

    # 1. 檢查公鑰是否存在
    if not os.path.exists(pub_key_path):
        print(f"[Error] 找不到 {pub_key_path}，請先執行 licensing_tool.py 產生金鑰對。")
        return

    with open(pub_key_path, "rb") as f:
        public_key_content = f.read()

    # 2. 產生隨機金鑰參數
    # 產生 16 bytes 的隨機 KDF Salt
    random_kdf_salt = os.urandom(16)
    
    # 產生 16 字元的隨機 Static Salt
    alphabet = string.ascii_letters + string.digits
    random_static_salt = ''.join(secrets.choice(alphabet) for _ in range(16))
    
    # 將 Static Salt 切成四段用以混淆
    s_parts = [random_static_salt[i:i+4] for i in range(0, 16, 4)]

    # 3. 建立檔案內容模版
    config_content = f'''# --- 自動產生的配置檔案 (請勿加入 Git) ---
from cryptography.hazmat.primitives import serialization

# --- 1. 金鑰衍生相關 ---
def get_kd_salt():
    # 隨機產生的二進位 Salt
    return {repr(random_kdf_salt)}


def get_static_salt():
    # 分段拼接混淆
    return "".join({repr(s_parts)})


def get_kd_iterations():
    return 100000

# --- 2. 內嵌公鑰載入器 ---
def load_public_key():
    return serialization.load_pem_public_key({repr(public_key_content)})

# --- 3. 檔案名稱配置 ---
def get_filenames():
    return {{
        "lc": "client_lc.bin",
        "fp": "client_fp.bin"
    }}
'''

    # 4. 寫入檔案
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(config_content)
    
    print(f"[Success] {output_path} 已產生。")
    print(f"  - KDF Salt: {random_kdf_salt.hex()}")
    print(f"  - Static Salt: {random_static_salt}")

if __name__ == "__main__":
    generate_shared_config()