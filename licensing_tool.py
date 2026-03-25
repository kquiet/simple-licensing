import os
import json
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC




# --- 1. 產生 RSA 金鑰對檔案 (PEM 格式) ---
def generate_rsa_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # 儲存私鑰 (PEM)
    with open("private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # 儲存公鑰 (PEM)
    with open("public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print("[Success] RSA Private/Public keys generated in PEM format.")


# --- 2. 解密客戶寄回的指紋檔案 ---
def decrypt_client_fingerprint():
    from shared_config import get_filenames

    with open("private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    if not os.path.exists(get_filenames()['fp']):
        print("[Info] Please run 'client_extract.py' first.")
        return

    with open(get_filenames()['fp'], "rb") as f:
        encrypted_data = f.read()

    hw_hash = private_key.decrypt(
        encrypted_data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return hw_hash.decode()


# --- 3. 簽發授權檔 ---
def issue_license(hw_hash, expire_date, json_obj):
    from shared_config import get_kd_salt, get_static_salt, get_kd_iterations, get_filenames

    combined_data = f"{hw_hash}{expire_date}{get_static_salt()}".encode()
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=get_kd_salt(), iterations=get_kd_iterations())
    key = kdf.derive(combined_data)

    content = json.dumps(json_obj).encode()

    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(iv, content, None)
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]

    # 讀取 PEM 私鑰進行簽署
    with open("private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    signature = private_key.sign(
        ciphertext,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

    with open(get_filenames()['lc'], "wb") as f:
        f.write(iv + ciphertext + tag + signature)
    print(f"[Success] License file '{get_filenames()['lc']}' generated.")


if __name__ == "__main__":
    if not os.path.exists("private_key.pem"):
        generate_rsa_keys()
    else:
        client_hash = decrypt_client_fingerprint()
        if client_hash:
            expire_date = "2099-12-31 23:59:59"
            json_obj = {"custom_name": "nobody", "expire_date": expire_date, "deploy_cnt": "99", "db_url": "postgresql://acc:passwd@localhost/db"}
            issue_license(client_hash, expire_date, json_obj)
