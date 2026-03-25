## 前言
本專案作法相較一般「以明文顯示硬體資訊」的方式，增加了一些防護:
- 從「邏輯檢查」轉向「數據綁定 (Data Binding)」：傳統做法是 if authorized: run()，容易被逆向工程修改跳轉指令。以下作法會把硬體指紋作為AES解密金鑰的核心要素。若硬體環境不符，解密出的資料庫連線字串(Database URL)將會是無意義的亂碼，導致程式無法運作，而非僅是邏輯判斷。
- 多重雜湊指紋與私密傳輸：整合mac address、硬碟序號、主機板序號及Machine ID，產出不可逆的硬體指紋(hash)。在傳輸過程中，利用RSA非對稱加密保護，確保客戶端無法得知開發端實際鎖定的硬體參數。
- 誘餌與陷阱(Decoy Salt)：在客戶端將「EXPIRE_DATE」這類敏感資訊放在環境變數，但實際卻是PBKDF2密鑰衍生的salt。當破解者嘗試修改環境變數以延長使用期限時，會導致解密金鑰同步失效，進而觸發AES-GCM的認證失敗，讓攻擊者落入「改越多、錯越多」的陷阱。
- 執行環境加固：結合Linux底層的Anti-Debugger檢查，提升反編譯與動態追蹤的門檻。

## 一、 硬體指紋萃取工具
目標： 在客戶端機器執行工具(可執行檔), 用以收集具唯一性的識別資訊，並進行加密產出檔案，確保傳輸過程的私密性。
1. 萃取可供識別的資訊(linux only)
    - MAC address `cat /sys/class/net/$(ip route | grep '^default' | awk '{print $5}')/address` or `ls -d /sys/class/net/*/device | cut -d/ -f5 | xargs -i cat /sys/class/net/{}/address | uniq | sort`
    - 硬碟序號 `lsblk -dpno SERIAL $(lsblk -pno PKNAME $(lsblk -pno PKNAME $(findmnt -no SOURCE /)) | grep . | uniq) | grep . | uniq`
    - 主機板序號(需要sudo權限) `cat /sys/class/dmi/id/board_serial`
    - 機器id(安裝os時自動產生) `cat /etc/machine-id`
2. 標準化
    - 移除空格、換行，並統一轉為小寫字母。
    - 排除無效值（例如："none"）。
3. Hash
    - 將收集的資訊按`固定順序`串接。
    - 執行SHA-256雜湊運算，生成Hash `$H$`。
4. 加密
    - 使用RSA公鑰(Public Key)對Hash `$H$`進行加密。
    - 產出加密檔案提供給技術團隊。

## 二、 授權檔產生工具
目標： 授權管理者根據客戶硬體指紋加密檔產出授權檔案。
1. 取得硬體指紋
    - 使用RSA 私鑰解密，取得硬體指紋 `$H$`。
2. 使用Decoy Salt、Static Salt
    - Decoy Salt可取自EXPIRE_DATE環境變數值（例如：2026-12-31）。此值將作為密鑰生成的一部分。
    - Static Salt為授權管理者設定，可採固定值/變動值，但需避免洩漏給客戶端。
3. 建構對稱加密金鑰
    - 將以下三個元素組合：硬體指紋 `$H$` + `EXPIRE_DATE` (Decoy Salt) + Static Salt。
    - 通過PBKDF2演算法衍生出長度為 256-bit 的 AES 密鑰 `$K$`。
4. License加密
    - 隨機取得12bytes作為IV (initial vector)
    - 將License內容(json格式，包含客戶名、到期日、最大部署數量、資料庫url), 使用密鑰`$K$`及IV進行AES-GCM加密。
    - AES-GCM會產生：license密文(Ciphertext)與認證標籤(Auth Tag)
5. 數位簽章
    - 使用RSA私鑰對license密文進行簽名，生成簽章。
6. 交付License檔
    - license檔由IV(12 bytes),license密文(變動長度),認證標籤(16 bytes),數位簽章(256 bytes)組成
    - 提供二進制license檔給客戶。

## 三、 應用程式驗證授權檔
目標： 在主程式啟動前檢查授權檔(啟動後也要定時檢查)，此檢查邏輯需使用extension module的方式運行、增加逆向工程難度。
1. 簽章驗證
    - 使用RSA公鑰檢查license檔簽章。
    - 失敗：說明授權檔曾被篡改，拒絕啟動並關閉程式。
2. 重建密鑰
    - 重新掃描並取得當前機器的硬體識別資訊
    - 生成硬體指紋 `$H2$`。
    - 從環境變數讀取EXPIRE_DATE (Decoy Salt)。
    - 從程式變數讀取Static Salt。
    - 使用與"授權檔產生工具"相同的PBKDF2演算法計算，產出解密金鑰 `$K2$`。
3. 解密嘗試
    - 使用 `$K2$`嘗試解密授權檔。
    - 原理：若機器硬體指紋不符或環境變數EXPIRE_DATE被修改，產生的`$K2$`將與原始 `$K$`不同。
    - 失敗：AES-GCM會檢測到Tag錯誤並拋出異常，判定授權無效、關閉程式。
4. 最終邏輯驗證
    - 加入anti-debugger代碼，在偵測到debugger時中斷程式。(linux only)
    - 解密成功後，獲取license明文的到期日，與當前系統時間對比。
    - 通過後，主程式正式載入，並使用license內容裏的資料庫url連線。

## 四、部署安全規範
1. 原始碼保護
    - 嚴禁將`.py`原始碼直接交付給客戶。
    - 所有包含`Static Salt`與`解密邏輯`的python檔案，必須使用`nuitka`編譯為`.so`(Linux)或`.pyd`(Windows)擴展模組。
2. Static Salt管理
    - Static Salt需hardcode於編譯前的`.py`模組中。
    - 建議base64處理並採用字串拼接，避免Salt以完整字串形式出現在二進位檔的`RODATA`段中。
3. 環境變數與金鑰隔離
    - `EXPIRE_DATE`(Decoy Salt)存放於客戶端app的環境變數。
    - `Static Salt`存放於編譯後的二進位檔內。
    - 駭客必須同時「破解二進位檔取出Static Salt」、「偽造硬體Hash」，才有可能還原金鑰。
    - 針對不同的客戶可以使用不同的配置(shared_config.py)

## 五、 密鑰與參數管理總結
| 參數 | 來源 | 存放位置 | 是否保密 | 作用 |
| :--- | :--- | :--- | :--- | :--- |
| **硬體指紋** | IPC 硬體萃取 | 客戶端即時計算 | 是 | 作為 PBKDF2 的主要輸入。 |
| **Decoy Salt** | `EXPIRE_DATE` 環境變數 | 客戶端系統環境變數 | 否 (誘餌) | 誤導破解者，同時作為金鑰衍生的一環。 |
| **Static Salt** | 程式內建 | nuitka 編譯的擴展模組 | 是 | 確保金鑰具備開發者專屬的唯一性。 |
| **IV (Nonce)** | 隨機產生 | 授權檔標頭 (前 12 bytes) | 否 | 確保每份授權檔加密結果唯一，防止重用攻擊。 |
| **Auth Tag** | AES-GCM 運算產出 | 授權檔結尾 (後 16 bytes) | 否 | 驗證資料完整性與金鑰正確性。 |


## 六、 本地測試方式
1. 開發環境安裝
```bash
python -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt

pip install -e .
```

2. 產生RSA private/public key (尚未產生RSA金鑰時須執行此步)
```bash
# 若private_key.pem不存在，則產出private_key.pem, public_key.pem
python licensing_tool.py
```

3. 產生隨機設定shared_config (會將public_key.pem及其它加密參數寫入此檔)
```bash
python generate_config.py
```

4. 模擬「於客戶端萃取硬體指紋」
```bash
# 產出client_fp.bin
python client_extract.py
```

5. 模擬「授權管理者產出license檔」
```bash
# 產出client_lc.bin
python licensing_tool.py
```

6. 模擬「於客戶端驗證license」
```bash
# 到期日，作為誘餌讓使用者誤以為可以更改此值延長使用期限，但實際上卻是加密金鑰的一部份，一旦更改就會出錯
export EXPIRE_DATE='2099-12-31 23:59:59'
python client_app.py
```

## 七、工具、模組編譯及打包
1. 硬體指紋萃取工具
```bash
# 產出執行檔
nuitka --mode=onefile --python-flag=no_docstrings --remove-output --output-filename=client_extract client_extract.py
```
2. shared config模組
```bash
# 產出.so檔
nuitka --mode=module --python-flag=no_docstrings --remove-output --no-pyi-file shared_config.py
```