import os
import sys
import json
import traceback
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from client_extract import get_hardware_fingerprint


def security_check():
    """讀取 /proc/self/status 檢查 TracerPid，確認是否被debugger調測中。未來需加入對expire date的檢查"""
    print("[Diag] 正在執行被動式安全檢查 (TracerPid)...")
    try:
        # 在 Linux 中，如果 TracerPid 不為 0，代表正在被偵錯
        with open("/proc/self/status", "r") as f:
            for line in f:
                if line.startswith("TracerPid:"):
                    tracer_pid = int(line.split(":")[1].strip())
                    if tracer_pid != 0:
                        print(f"[Security] 偵測到正在被偵錯 (TracerPid: {tracer_pid})，程式終止。")
                        sys.exit(1)
        print("[Diag] 安全檢查通過。")
    except Exception as e:
        print(f"[Diag] 安全檢查跳過 (非 Linux 環境或無權限): {e}")


def verify_license():
    from shared_config import get_kd_salt, get_static_salt, get_kd_iterations, load_public_key, get_filenames

    lc_path = get_filenames()['lc']

    security_check()

    expire_env = os.getenv("EXPIRE_DATE")
    print(f"[Diag] 讀取到的 EXPIRE_DATE: {expire_env}")
    if not expire_env:
        sys.exit("[Error] 遺失環境變數 EXPIRE_DATE")

    if not os.path.exists(lc_path):
        sys.exit(f"[Error] 找不到授權檔: {lc_path}")

    print(f"[Diag] 正在讀取授權檔: {lc_path}...")
    with open(lc_path, "rb") as f:
        data = f.read()

    # 解析檔案：IV(12) + Cipher(變動) + Tag(16) + Signature(256)
    iv = data[:12]
    signature = data[-256:]
    tag = data[-272:-256] # Tag 在簽章前，長度 16
    ciphertext = data[12:-272]

    print(f"[Diag] 檔案解析成功: IV={iv.hex()[:10]}..., Tag={tag.hex()}")

    print("[Diag] 正在載入公鑰...")
    try:
        public_key = load_public_key()
    except Exception as e:
        print(f"[Error] 無法解析內嵌公鑰: {e}")
        sys.exit(1)

    print("[Diag] 正在驗證數位簽章...")
    try:
        public_key.verify(
            signature, ciphertext,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("[Diag] 簽章驗證通過。")
    except Exception as e:
        print(f"[Error] 簽章驗證失敗: {e}")
        sys.exit(1)

    print("[Diag] 正在重新計算硬體指紋與金鑰...")
    current_hash = get_hardware_fingerprint()
    print(f"[Diag] 當前本機指紋: {current_hash}")

    # 這裡就是您設計的 PBKDF2 密鑰衍生公式
    # $$Key = \text{PBKDF2}(H_{local}, Salt_{decoy} + Salt_{static})$$
    combined_data = f"{current_hash}{expire_env}{get_static_salt()}".encode()
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=get_kd_salt(), iterations=get_kd_iterations())
    key = kdf.derive(combined_data)

    print("[Diag] 正在嘗試解密授權內容...")
    try:
        aesgcm = AESGCM(key)
        # AES-GCM 解密需要傳入 ciphertext + tag
        decrypted_json = aesgcm.decrypt(iv, ciphertext + tag, None)
        print("[Diag] 授權解密成功。")
        return json.loads(decrypted_json.decode())
    except Exception as e:
        print(f"[Error] 解密失敗：硬體指紋不符或環境變數錯誤。({e})")
        sys.exit(1)


if __name__ == "__main__":
    print("--- System Starting ---")

    try:
        license_info = verify_license()
        print(f"[Success] 解密結果: {license_info}")
        print("--- Application Loaded ---")
    except Exception as e:
        print(f"\n[Fatal] 程式異常終止: {e}")
        traceback.print_exc()
