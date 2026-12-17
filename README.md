# sslscan 截圖與檢測報告貼圖工具

本工具將 `sslscan` 的掃描結果轉為 TLS 協定、憑證與加密套件三類 PNG 截圖，可產出 Excel 稽核報表，也可將截圖貼入支援的 MAS／OWASP Word 檢測報告。

OWASP Mobile Top 10 的 M5（Insecure Communication）支援四項檢測紀錄共用一格的範本。工具依序更新 TLS、伺服器憑證及加密套件截圖，保留第 4 項憑證綁定圖片與原有 Pass／Fail 判定。執行 `python update_sslscan_report.py` 預覽，確認網域後加上 `--apply` 另存副本。

## 安裝

1. 準備 Python 3.10 以上版本。
2. 若要執行掃描，請另外安裝 `sslscan`，並在終端機執行 `sslscan --version` 確認可以呼叫。
3. 在專案資料夾依照 `requirements.txt` 安裝 Python 套件。

```powershell
python -m pip install -r requirements.txt
```

`openpyxl` 用於 Excel 報表。若已有 PNG，只需執行 Word 貼圖腳本，該步驟可直接使用現有圖片。

## 1. 執行掃描並產生截圖

將要掃描的網域寫入 UTF-8 格式的 `domains.txt`，每行一個網域。空白行與以 `#` 開頭的行會略過。

```text
example.com
api.example.com
```

在專案資料夾執行以下指令。

```powershell
python sslscan_screenshot.py
```

也可以直接指定網域，或改用另一份網域清單及 Excel 範本。

```powershell
python sslscan_screenshot.py example.com api.example.com
python sslscan_screenshot.py project-domains.txt --excel "稽核範本.xlsx"
```

未指定 `--excel` 時，程式會搜尋執行指令所在資料夾的 `.xlsx` 和 `.xlsm`，略過 `~$` 暫存檔。只有一份可用範本時會自動使用，多份檔案從編號 4 開始列出供選擇。

沒有檔案、指定路徑無效或範本無法使用時，輸入 1 開啟選檔視窗、2 輸入路徑、3 建立新報表或 0 退出。取消選檔會回到選單。範本至少要有一格文字為「TLS」、「加密器」或「憑證」，缺少的類別會略過。輸出一律為 `.xlsx`，不保留巨集。

| 輸出位置 | 內容 |
| --- | --- |
| `output/TLS/` | `01-網域_TLS.png` |
| `output/Certificate/` | `01-網域_Certificate.png` |
| `output/Cipher/` | `01-網域_Cipher.png` |
| `output/*_已完成貼圖.xlsx` | Excel 稽核報表 |
| `output/failed_audit_report.txt` | 有未通過項目或掃描異常時產出的摘要 |

每次貼圖前，請確認本次掃描成功並核對 `output/` 裡的 PNG。掃描失敗時，腳本會略過該網域的截圖產生，先前留下的同名 PNG 仍可能存在。

## 2. 將截圖貼入 Word 報告

先預覽預計移除與重貼的圖片，再加上 `--apply` 另存結果。

```powershell
python update_sslscan_report.py "行動應用程式檢測報告.docx"
python update_sslscan_report.py "行動應用程式檢測報告.docx" --apply
```

程式依 Word 正文的章節、檢測說明及段落順序辨識圖區。Pass、Fail 都可比對，並會統一全半形、空白及英文大小寫。`depiction_database.xlsx` 僅供開發時參考，執行時不需要此檔或額外的對應表。

| 報告 | 辨識範圍與貼圖方式 |
|---|---|
| MAS 4.0 | 4.1.2.4.1 依 TLS、RSA／橢圓曲線、AES／ChaCha20 說明分別貼 TLS、Certificate、Cipher。4.1.4.2.2 和 4.1.4.2.3 的憑證有效性及簽發機構說明貼 Certificate。 |
| OWASP | 在 MASVS-NETWORK-1／2 的網路加密、終端識別、TLS 設定、自定義憑證測試中，按「檢測說明」內的實際子項貼圖。只有 TLS 描述時不額外貼 Cipher。 |
| Mobile Top 10 | M5 的 TLS 版本、第三方伺服器憑證及不安全加密器分別對應三類圖。M10 的 RSA／ECC 金鑰長度項目貼 Certificate，保留 HTTPS 流量截圖。 |
| 保險業 | 「憑證驗證機制」只更新憑證註銷與有效期間子項。 |
| 防護有效性 | 沒有對應的 sslscan 檢測項目，略過。 |

MAS 3.2 已棄用。檔名或正文前 20 段標示 MAS 3.2 時會略過。沒有版本標示且沿用相同章節的舊報告無法可靠區分。

同一項目有多個候選位置或圖區含其他類別的程式標記時，會提示並略過該項。套用時另存為 `_已更新sslscan.docx`，同名時自動加上序號。

### 舊圖清理與圖說排版

程式通常依段落位置移除對應圖區的舊圖。部分 OWASP 範本會把第（1）點的截圖放在第（2）點說明之後，程式會在同一儲存格內額外檢查下列位置。

| 檢測項目 | 第（2）點之後的舊圖處理方式 |
| --- | --- |
| 測試網路通訊時資料加密情況 | 在 ZAP 說明後，只移除與「測試 TLS 設定」引用同一張 Word 內嵌圖片的截圖。 |
| 測試終端識別驗證、測試自定義憑證存儲和憑證固定 | 從憑證綁定（Certificate Pinning）說明後的第一張圖開始，依橫向版面、黑底青色標題及下方綠色日期辨識舊憑證截圖。遇到第一張不符合特徵的圖片就停止，保留該圖及後續的 ZAP、手機畫面等佐證。 |

若舊圖曾重新匯入、配色不同，或與其他佐證交錯排列，可能無法完整辨識。請先預覽各項目的移除與重貼數量，套用後再核對副本中的截圖及佐證。

新圖說使用一般字重，例如 `example.com (Protocols)`。程式會移除檢測說明與首張圖說之間的多餘空行，並設定 Word 讓檢測說明與第一組圖文同頁、每張圖說與對應截圖同頁。實際分頁仍取決於圖片大小與頁面可用空間。

### Word 貼圖選項

| 選項 | 說明 |
| --- | --- |
| 報告路徑 | 可指定多份 `.docx`。省略時搜尋目前資料夾，略過 Word 暫存檔及已產生的貼圖副本。 |
| `--image-dir 路徑` | 指定含 `TLS`、`Certificate`、`Cipher` 子資料夾的圖片目錄，預設為 `output`。 |
| `--domain 網域` | 篩選要貼入的輸出圖，可重複指定。重貼仍會先清空對應貼圖區的舊圖。省略時使用圖片目錄中的所有網域。 |
| `--apply` | 實際寫入報告副本。省略時只預覽。 |

```powershell
python update_sslscan_report.py "報告.docx" --image-dir "output" --domain example.com --domain api.example.com --apply
```

序號依掃描輸入順序從 01 開始，預設使用 domains.txt，忽略空行與註解。Word 依 output/scan_images.txt 讀取本次圖片，重新排序後請重新掃描。所有協議均為 disabled 時會列入無法連線，並保留原始輸出截圖。
