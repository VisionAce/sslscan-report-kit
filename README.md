# sslscan 截圖與 Word、Excel 報告工具

`sslscan_screenshot.py` 依網域清單產生 TLS、憑證和加密套件三類 PNG，可在同一次執行中更新 Word 和 Excel。`update_sslscan_report.py` 可直接使用已有的圖片，預覽或重貼 Word 報告。

| 我要做什麼 | 操作方式 |
| --- | --- |
| 同時更新 MAS、OWASP MASVS 和 Mobile Top 10 | 把三份原始 `.docx` 與 `domains.txt` 放在工作資料夾，執行主程式 |
| 從其他資料夾選 Word，跳過 Excel | 在互動選單按 **4**，選取一份或多份報告後直接開始 |
| 只產生截圖和 Excel | 工作資料夾不要放原始 Word 報告，使用 Excel 範本或選 **3** |
| 已有截圖，只想重貼 Word | 執行 `python update_sslscan_report.py` 預覽，確認後加上 `--apply` |

## 安裝與第一次執行

準備 Python 3.10 以上版本。在專案資料夾開啟 PowerShell，安裝相依套件。要產生新截圖，還需另外安裝可從命令列呼叫的 `sslscan`。只用現有圖片重貼 Word 時可略過這項安裝。

```powershell
python -m pip install -r requirements.txt
sslscan --version
```

1. 在執行指令的資料夾建立 UTF-8 編碼的 `domains.txt`，每行填入一個已獲授權的網域。程式會忽略空白行和以 `#` 開頭的註解，依清單順序編號。
2. 視需求放入原始 Word 報告及 Excel 範本。建議每個專案使用獨立資料夾，避免混用報告。
3. 執行主程式。若出現選單，依下一節選擇輸出方式。

`domains.txt` 範例

```text
# 本次檢測
example.com
api.example.com
```

```powershell
python sslscan_screenshot.py
```

## 什麼時候會出現選單？

**程式會先讀取網域。** 若沒有有效網域，會提示並結束。下表假設已安裝相依套件、使用預設清單，且未指定 Excel 路徑。程式只搜尋目前資料夾，不搜尋子資料夾。

| 找到的原始 Word 報告 | Excel 範本 | 顯示選單 | 行為 |
| --- | --- | :---: | --- |
| 無 | 無 | 是 | 可匯入 Word、選 Excel 或建立新 Excel |
| 有 | 無 | 否 | 自動建立 Excel，接著處理 Word |
| 有或無 | 一份有效範本 | 否 | 自動使用範本，有 Word 時接著處理 |
| 有或無 | 多份範本 | 是 | 列出候選範本 |
| 有或無 | 唯一範本無效或指定的路徑無效 | 是 | 重新選擇 |

```text
[1] 選擇 Excel 範本
[2] 手動輸入 Excel 路徑
[3] 建立全新 Excel 報表
[4] 匯入 Word 報告並直接開始（可多選，略過 Excel）
[0] 結束程式
```

- **只要 Word 和截圖**，可把原始 Word 放在其他資料夾，讓工作資料夾中沒有原始 Word 或 Excel 範本。選 **4** 後按住 Ctrl 多選 `.docx`，確認後立即開始，不再詢問 Excel，也不產生新的 Excel。取消選檔會回到選單。手動選取的清單取代自動找到的報告，本次仍套用下方配對規則。
- **需要 Excel**，選 **1** 開啟選檔視窗、**2** 輸入路徑、**3** 建立新報表，或從 **5** 開始選取列出的範本。這些選項會保留自動找到的 Word 報告。
- 選 **0** 結束。若未安裝 `openpyxl`，程式會跳過 Excel 與互動選單。

## 主程式的其他輸入方式

```powershell
# 使用預設 domains.txt，指定 Excel 範本，仍會自動搜尋 Word
python sslscan_screenshot.py --excel "稽核範本.xlsx"

# 使用另一份清單或直接指定網域
python sslscan_screenshot.py "project-domains.txt" -e "稽核範本.xlsx"
python sslscan_screenshot.py example.com api.example.com
```

`-e` 和 `--excel` 等效，也可直接傳入 `.xlsx` 或 `.xlsm` 路徑。命令列網域優先於文字清單。更換清單或直接指定網域時不會自動搜尋 Word，仍可在選單出現時選 **4**，或稍後單獨執行 Word 貼圖程式。

## 主程式如何分配 Word 截圖？

程式依可辨識的檢測項目區分報告類型。下表同時適用於自動搜尋和選項 **4**。每份報告只會在對應的子項貼入所需圖片。

| 本次處理的報告 | 貼入的網域 |
| --- | --- |
| 單一支援的報告 | 本次所有已產生截圖的網域 |
| MAS ＋ MASVS，或 MAS ＋ Top 10，各一份 | 兩份都使用全部網域 |
| MAS ＋ MASVS ＋ Top 10，各一份 | 三份都使用全部網域，無須預先在報告填寫網域 |
| 只有 MASVS ＋ Top 10、同類型有多份，或其他未納入上述組合的報告 | 依各報告檔名或正文中的完整網域配對，無相符網域則略過 |

自動搜尋會排除 `~$` 暫存檔和以 `_已更新sslscan` 或 `_已更新sslscan_數字` 結尾的副本。原始 Word 保留，更新副本放在原報告旁，即使從其他資料夾匯入也一樣。

## 已有截圖時，預覽或重新貼入 Word

**單獨執行貼圖程式時，不會套用主程式的多份報告網域配對規則。** 預設會對每份指定的報告使用相同的圖片清單。不同客戶的報告請分開處理。

```powershell
# 預覽目前資料夾中所有原始報告，確認移除與重貼數量
python update_sslscan_report.py

# 另存所有可更新的報告
python update_sslscan_report.py --apply

# 只更新指定的兩份報告
python update_sslscan_report.py "MAS.docx" "Top10.docx" --apply

# 自訂圖片目錄與網域
python update_sslscan_report.py "報告.docx" --image-dir "output" --domain example.com --domain api.example.com --apply
```

| 參數 | 用法 |
| --- | --- |
| 報告路徑 | 可指定一份或多份 `.docx`，省略時自動搜尋目前資料夾 |
| `--apply` | 另存副本，省略時只預覽 |
| `--image-dir` | 指定含 `TLS`、`Certificate`、`Cipher` 子資料夾的目錄，預設為 `output` |
| `--domain` | 可重複指定。**會先清空對應圖區的舊圖**，只貼入所選網域，並非追加 |
| `-h`、`--help` | 顯示參數說明 |

## 支援的 Word 範本與排版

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

新圖說使用一般字重，例如 `example.com (Protocols)`。程式會移除檢測說明與首張圖說之間的多餘空行，所有報告的檢測說明與新貼圖文段落均關閉「與下段同頁」及「段落中不分頁」。實際分頁仍取決於圖片大小與頁面可用空間。

同一檢測區內保留的圖片也會整理說明與圖片之間的多餘空行。程式保留 Word 原有 Pass／Fail 文字，請依本次結果人工確認判定。

## Excel 範本及輸出位置

Excel 範本至少需有一格標示「TLS」、「加密器」或「憑證」。程式從標籤右側開始，將各網域的同類截圖排列在同一列。缺少的類別會略過。`.xlsm` 可作為輸入，輸出為 `.xlsx`，不保留巨集。

| 檔案或目錄 | 內容 |
| --- | --- |
| 原報告旁的 `報告_已更新sslscan.docx` | Word 副本，同名時依序增加 `_2`、`_3` |
| `output/TLS/01-example.com_TLS.png` | 協定截圖 |
| `output/Certificate/01-example.com_Certificate.png` | 憑證截圖 |
| `output/Cipher/01-example.com_Cipher.png` | 加密套件截圖 |
| `output/scan_images.txt` | 本次完成截圖的序號與網域，供 Word 貼圖使用 |
| `output/範本名稱_已完成貼圖.xlsx` | Excel 副本。新建時使用 `SSL_AuditReport_已完成貼圖.xlsx` |
| `output/failed_audit_report.txt` | 有未通過項目或執行異常時產生。本次全部通過時會移除舊摘要 |

**重跑前請留意**，同名 PNG 和 Excel 可能被覆寫，舊 PNG 也可能留在資料夾中。Word 優先依 `scan_images.txt` 的序號取圖。只修改 `domains.txt` 不會改變已產生截圖的順序，調整清單後需重新執行主程式。

## 稽核摘要與異常處理

以下為程式目前採用的判斷條件，僅涵蓋可從輸出辨識的欄位。

| 項目 | 列入摘要的情況 |
| --- | --- |
| 協定 | SSLv2、SSLv3、TLS 1.0 或 TLS 1.1 已啟用 |
| 金鑰 | RSA 低於 2048 位元，或可辨識的 ECC 曲線低於 224 位元。無法取得曲線位元數時，改看 ECC Key Strength 是否低於 112 |
| 加密套件 | Accepted 或 Preferred 項目低於 128 位元 |
| 無法連線 | 包含所有協定均為 disabled 的情形，會嘗試保留原始錯誤輸出截圖 |
| 逾時或例外 | 預設每個網域逾時上限為 120 秒。逾時會記錄 TCP 診斷，未完成截圖的網域不會加入本次貼圖清單 |

完成後請核對摘要、圖片清單與 Word 副本。若沒有產生副本，先確認有本次截圖、報告配對成功，並以預覽指令查看哪些檢測項目被略過。

## 執行測試

在專案資料夾執行 `python -m unittest`。測試以模擬輸出及暫存報告檢查選單、截圖排序、報告配對、貼圖與排版。
