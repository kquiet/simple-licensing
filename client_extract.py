import hashlib
import subprocess
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def get_hardware_fingerprint():
    print("\n[Debug] --- 原始硬體資訊擷取檢查 ---")

    # 1. MAC Addresses
    macs_raw = subprocess.getoutput("ls -d /sys/class/net/*/device | cut -d/ -f5 | xargs -i cat /sys/class/net/{}/address | uniq | sort").split('\n')
    macs_clean = sorted([m.strip().lower() for m in macs_raw if m.strip()])
    mac_str = "|".join(macs_clean)
    print(f"  > 排序後的 MAC 串接: '{mac_str}'")

    # 2. 硬碟序號
    disk_raw = subprocess.getoutput("lsblk -dpno SERIAL $(lsblk -pno PKNAME $(lsblk -pno PKNAME $(findmnt -no SOURCE /)) | grep . | uniq) | grep . | uniq").strip()
    print(f"  > 硬碟序號原始輸出: '{disk_raw}'")

    # 3. 主機板序號
    mb_raw = subprocess.getoutput("sudo cat /sys/class/dmi/id/board_serial").strip()
    print(f"  > 主機板序號原始輸出(需sudo): '{mb_raw}'")
    if "Permission denied" in mb_raw or not mb_raw:
        print("    [!] 警告: 無法讀取主機板序號 (權限不足或檔案不存在)")

    # 4. Machine id
    machineid_raw = subprocess.getoutput("cat /etc/machine-id").strip()
    print(f"  > Machine id原始輸出: '{machineid_raw}'")

    # 標準化與串接
    disk = disk_raw.lower().replace(" ", "").replace("none", "")
    mb = mb_raw.lower().replace(" ", "").replace("none", "")
    machineid = machineid_raw.lower().replace(" ", "").replace("none", "")

    # 排除掉錯誤訊息字串，避免將 "permissiondenied" 當成硬體序號
    if "permissiondenied" in mb: mb = ""
    if "permissiondenied" in disk: disk = ""

    raw_info = f"{mac_str}{disk}{mb}{machineid}"
    print(f"  > 最終送入雜湊的字串: '{raw_info}'")

    hw_hash = hashlib.sha256(raw_info.encode()).hexdigest()
    print(f"  > 最終產出的雜湊值 $H$: {hw_hash}")
    print("[Debug] -------------------------------\n")
    return hw_hash

def encrypt_and_save_fingerprint():
    from shared_config import get_filenames, load_public_key

    hw_hash = get_hardware_fingerprint()

    public_key = load_public_key()

    encrypted_hash = public_key.encrypt(
        hw_hash.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    with open(get_filenames()['fp'], "wb") as f:
        f.write(encrypted_hash)
    print(f"[Success] Encrypted fingerprint '{get_filenames()['fp']}' generated. Local Hash: {hw_hash}")


if __name__ == "__main__":
    encrypt_and_save_fingerprint()
