# sslscan 截圖與檢測報告貼圖工具

本工具將 `sslscan` 的掃描結果轉為 TLS 協定、憑證與加密套件三類 PNG 截圖，可產出 Excel 稽核報表，也可將截圖貼入支援的 MAS／OWASP Word 檢測報告。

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

| 輸出位置 | 內容 |
| --- | --- |
| `output/TLS/` | `<網域>_TLS.png` |
| `output/Certificate/` | `<網域>_Certificate.png` |
| `output/Cipher/` | `<網域>_Cipher.png` |
| `output/*_已完成貼圖.xlsx` | Excel 稽核報表 |
| `output/failed_audit_report.txt` | 有未通過項目或掃描異常時產出的摘要 |

每次貼圖前，請確認本次掃描成功並核對 `output/` 裡的 PNG。掃描失敗時，腳本會略過該網域的截圖產生，先前留下的同名 PNG 仍可能存在。

## 2. 將截圖貼入 Word 報告

先預覽預計移除與重貼的圖片，再加上 `--apply` 另存結果。

```powershell
python update_sslscan_report.py "行動應用程式檢測報告.docx"
python update_sslscan_report.py "行動應用程式檢測報告.docx" --apply
```

腳本依章節編號和檢測說明中的特徵字串定位。每個要重貼的圖區會清除舊圖及殘留標題，再貼上目前的輸出圖。MAS 的檢測敘述和第一張圖的標題之間會保留一個空白行。報告副本會存到原檔旁，檔名加上 `_已更新sslscan`，同名時自動加上序號。

| MAS 項目 | 檢測說明的特徵 | 貼入圖片 |
| --- | --- | --- |
| 4.1.2.4.1 基準 (1) | 僅採用 TLS | TLS 協定 |
| 4.1.2.4.1 基準 (2) | 行動應用程式的 RSA 金鑰長度說明 | 憑證 |
| 4.1.2.4.1 基準 (3) | 行動應用程式的 AES 或 ChaCha20 說明 | 加密套件 |
| 4.1.4.2.2 基準 (1) | 憑證未被註銷且於有效期間內 | 憑證 |
| 4.1.4.2.3 | 系統使用之憑證 | 憑證 |

也支援部分 `MASVS-NETWORK-1` 與 `MASVS-NETWORK-2` 表格，圖片會貼入對應測試的「檢測說明」儲存格。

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
