import os
import json
import sqlite3
import base64
from datetime import datetime, timezone, timedelta
from flask import Flask, request, render_template, redirect, url_for, session, make_response, render_template_string
import firebase_admin
from firebase_admin import credentials, firestore

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = Flask(__name__, template_folder=os.path.join(BASE_DIR, 'templates'))
app.secret_key = os.environ.get('SECRET_KEY', 'vercel_ctf_training_secret_key_2026')

DEFAULT_ADMIN_PASSWORD = os.environ.get('DEFAULT_ADMIN_PASSWORD', 'admin123')
TZ_TW = timezone(timedelta(hours=8))

def now_tw_str():
    return datetime.now(TZ_TW).strftime("%Y-%m-%d %H:%M:%S")

# --- Firebase Firestore Initialization ---
db = None
firebase_init_error = None

def init_firebase():
    global db, firebase_init_error
    if firebase_admin._apps:
        db = firestore.client()
        return db
    try:
        cred_json = os.environ.get('FIREBASE_SERVICE_ACCOUNT_JSON', '').strip()
        local_key_path = os.path.join(BASE_DIR, 'serviceAccountKey.json')
        if cred_json:
            cred_dict = json.loads(cred_json)
            cred = credentials.Certificate(cred_dict)
            firebase_admin.initialize_app(cred)
            db = firestore.client()
        elif os.path.exists(local_key_path):
            cred = credentials.Certificate(local_key_path)
            firebase_admin.initialize_app(cred)
            db = firestore.client()
        else:
            firebase_init_error = "尚未設定環境變數 FIREBASE_SERVICE_ACCOUNT_JSON（本機測試亦可放置 serviceAccountKey.json）。"
    except Exception as e:
        firebase_init_error = f"Firebase 初始化失敗：{e}"
    return db

init_firebase()

# 20 Beginner Challenges - Each with 5 progressive hints (Hint 1 -> Hint 5)
CHALLENGES = [
    {
        "id": 1,
        "title": "題目 1：檢視網頁原始碼",
        "category": "資訊蒐集",
        "points": 100,
        "flag": "FLAG{01_HTML_SOURCE_CODE_INSPECT}",
        "hints": [
            "提示 1（目標位置）：請前往靶機網站首頁（/target/），答案並未直接顯示在畫面上。",
            "提示 2（核心觀念）：網頁畫面背後是由 HTML 程式碼構成的，工程師有時會留下只有看程式碼才看得到的備忘錄。",
            "提示 3（操作工具）：在網頁空白處按滑鼠右鍵，選擇「檢視網頁原始碼」（或按快捷鍵 Ctrl+U / F12）。",
            "提示 4（尋找特徵）：HTML 註解是以 <!-- 開頭、--> 結尾的綠色文字，請在首頁原始碼上半部尋找。",
            "提示 5（完整解法）：檢視 /target/ 原始碼，在 <h1> 標籤上方即可看到註解內的 FLAG{01_HTML_SOURCE_CODE_INSPECT}。"
        ]
    },
    {
        "id": 2,
        "title": "題目 2：SQL 注入繞過登入",
        "category": "SQL Injection",
        "points": 100,
        "flag": "FLAG{02_SQL_INJECTION_LOGIN_MASTER}",
        "hints": [
            "提示 1（目標位置）：請點擊靶機右上角的「員工登入」（/target/login）。",
            "提示 2（核心觀念）：後端資料庫直接把你輸入的帳號密碼字串拼進 SQL 查詢指令中，沒有做特殊符號過濾。",
            "提示 3（語法原理）：在 SQL 語法裡，單引號 ' 可以提早結束文字欄位，OR '1'='1' 則能讓條件永遠成立。",
            "提示 4（註解符號）：在 SQL 裡輸入兩個減號加空格（-- ）可以把後面的密碼檢查語法全部註解忽略掉。",
            "提示 5（完整解法）：在帳號欄位輸入 admin' OR '1'='1' -- 密碼隨便輸入（例如 123）按下登入即可取得 Flag。"
        ]
    },
    {
        "id": 3,
        "title": "題目 3：尋找隱藏的網站地圖",
        "category": "資訊蒐集",
        "points": 100,
        "flag": "FLAG{03_ROBOTS_TXT_DISCOVERY}",
        "hints": [
            "提示 1（核心觀念）：網站管理員常會在網站根目錄放一個純文字檔，用來告訴 Google 等搜尋引擎哪些資料夾不要收錄。",
            "提示 2（檔案名稱）：這個標準檔案的名稱與「機器人（robots）」有關，副檔名為 .txt。",
            "提示 3（網址路徑）：請嘗試在瀏覽器網址列的靶機路徑 /target/ 後面直接加上 robots.txt。",
            "提示 4（觀察內容）：開啟 /target/robots.txt 後，觀察 Disallow 欄位寫了哪個秘密備份路徑，或直接看註解行。",
            "提示 5（完整解法）：直接造訪 /target/robots.txt（或 /target/secret_backup_2026/）即可看到 FLAG{03_ROBOTS_TXT_DISCOVERY}。"
        ]
    },
    {
        "id": 4,
        "title": "題目 4：越權存取他人資料 (IDOR)",
        "category": "存取控制漏洞",
        "points": 100,
        "flag": "FLAG{04_IDOR_PROFILE_PEEKING}",
        "hints": [
            "提示 1（前置步驟）：先用一般員工測試帳號 alice（密碼 alice123）登入靶機系統。",
            "提示 2（觀察網址）：登入成功進入「個人資料」頁面後，仔細看瀏覽器上方的網址列參數。",
            "提示 3（漏洞原理）：網址列出現了 ?user_id=2，代表系統直接依照網址上的數字編號去撈取員工資料，卻沒檢查是不是本人。",
            "提示 4（測試方向）：alice 是 2 號員工，1 號是 admin，那 VIP 老闆可能是幾號呢？試著修改網址上的數字。",
            "提示 5（完整解法）：將網址列改為 /target/profile?user_id=3 並按下 Enter，即可看到 vip_boss 的個人機密備忘錄。"
        ]
    },
    {
        "id": 5,
        "title": "題目 5：聯合查詢撈取機密資料",
        "category": "SQL Injection",
        "points": 100,
        "flag": "FLAG{05_UNION_SQLI_DATA_DUMP}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「產品查詢」（/target/products），注意頁面最下方的資料庫備註提示。",
            "提示 2（關鍵資訊）：備註告訴我們機密資料表名稱為 secrets，裡面的欄位名稱叫做 secret_key。",
            "提示 3（語法原理）：在 SQL 中可以使用 UNION SELECT 把另一張資料表的查詢結果合併顯示在原本的表格下方。",
            "提示 4（欄位對齊）：原本產品表格有「名稱、價格、說明」共 3 個欄位，所以 UNION SELECT 後面也要剛好放 3 個項目。",
            "提示 5（完整解法）：在產品搜尋框輸入 ' UNION SELECT secret_key, 1, 1 FROM secrets -- 並按搜尋即可撈出 Flag。"
        ]
    },
    {
        "id": 6,
        "title": "題目 6：偽造管理員 Cookie",
        "category": "身分驗證漏洞",
        "points": 100,
        "flag": "FLAG{06_COOKIE_BASE64_TAMPERING}",
        "hints": [
            "提示 1（目標位置）：試著直接點擊靶機導覽列最右側的「管理後台」（/target/admin_panel），會看到 403 存取拒絕。",
            "提示 2（檢查憑證）：系統是透過瀏覽器儲存的 Cookie 來辨識你是不是 admin，請按 F12 開啟開發者工具。",
            "提示 3（找到欄位）：在 F12 上方分頁選擇 Application（應用程式）-> 左側 Cookies，找到名為 user_role 的項目。",
            "提示 4（編碼轉換）：目前的值 Z3Vlc3Q= 是 guest 的 Base64 編碼；請將 admin 轉成 Base64（在 Console 輸入 btoa('admin') 可得 YWRtaW4=）。",
            "提示 5（完整解法）：將 Cookie 中 user_role 的 Value 雙擊修改為 YWRtaW4= 後，重新整理 /target/admin_panel 頁面即可通關。"
        ]
    },
    {
        "id": 7,
        "title": "題目 7：儲存型跨站腳本攻擊 (XSS)",
        "category": "XSS",
        "points": 100,
        "flag": "FLAG{07_STORED_XSS_EXECUTION}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「留言板」（/target/guestbook）。",
            "提示 2（漏洞原理）：留言板直接把使用者輸入的內容當成網頁 HTML 渲染出來，沒有過濾危險標籤。",
            "提示 3（測試標籤）：在 HTML 中，可以使用 <script>...</script> 標籤來嵌入並執行 JavaScript 程式碼。",
            "提示 4（常用語法）：資安檢測最經典的 XSS 測試字串是讓瀏覽器跳出視窗：alert(1)。",
            "提示 5（完整解法）：在留言內容輸入 <script>alert(1)</script> 並送出留言，頁面上方即會顯示 Flag。"
        ]
    },
    {
        "id": 8,
        "title": "題目 8：作業系統指令注入",
        "category": "Command Injection",
        "points": 100,
        "flag": "FLAG{08_COMMAND_INJECTION_SHELL}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「網路診斷」（/target/ping），這是一個呼叫伺服器執行 ping 指令的工具。",
            "提示 2（正常測試）：先輸入 8.8.8.8 測試，觀察畫面印出的執行指令格式：ping -c 1 8.8.8.8。",
            "提示 3（指令串接）：在 Linux 系統的終端機中，分號 ; 可以用來分隔兩道指令，讓第一道執行完接著執行第二道。",
            "提示 4（列出檔案）：常見用來查看目錄下有哪些檔案的 Linux 指令是 ls（或 dir）。",
            "提示 5（完整解法）：在輸入框填入 8.8.8.8; ls 並點擊開始測試，即可在輸出結果中看到機密檔案內容與 Flag。"
        ]
    },
    {
        "id": 9,
        "title": "題目 9：路徑遍歷讀取機密檔",
        "category": "Path Traversal",
        "points": 100,
        "flag": "FLAG{09_PATH_TRAVERSAL_FILE_READ}",
        "hints": [
            "提示 1（目標位置）：點擊靶機導覽列的「文件下載」（/target/download?file=manual.txt）。",
            "提示 2（觀察網址）：網址列上的 ?file=manual.txt 代表伺服器正在讀取名為 manual.txt 的檔案。",
            "提示 3（目錄跳轉）：在作業系統路徑中，兩個點加斜線 ../ 代表「回到上一層資料夾」。",
            "提示 4（猜測檔名）：通常網站的奪旗機密檔案會放在上層目錄並命名為 flag.txt。",
            "提示 5（完整解法）：將網址列參數修改為 /target/download?file=../flag.txt 並送出即可讀取到 Flag。"
        ]
    },
    {
        "id": 10,
        "title": "題目 10：模板注入與除錯模式",
        "category": "SSTI / 設定不當",
        "points": 100,
        "flag": "FLAG{10_TEMPLATE_INJECTION_BONUS}",
        "hints": [
            "提示 1（目標位置）：點擊靶機導覽列的「歡迎頁」（/target/greet?name=同學）。",
            "提示 2（觀察參數）：畫面上顯示「你好，同學！」，文字直接來自網址列的 name= 參數。",
            "提示 3（模板語法）：Python Flask 使用的 Jinja2 網頁模板引擎，會把雙大括號 {{ ... }} 裡面的算式直接計算出來。",
            "提示 4（驗證漏洞）：試著把網址列的 name=同學 改成數學算式 name={{7*7}}，看看畫面會不會變成 49（或加上 &debug=true）。",
            "提示 5（完整解法）：造訪 /target/greet?name={{7*7}}（或 /target/greet?name=同學&debug=true）即可觸發並獲得 Flag。"
        ]
    },
    {
        "id": 11,
        "title": "題目 11：竄改隱藏價格欄位",
        "category": "商業邏輯漏洞",
        "points": 100,
        "flag": "FLAG{11_HIDDEN_PRICE_TAMPERING}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「設備採購」（/target/shop_discount），商品定價為 $15,000 元。",
            "提示 2（檢查表單）：畫面上只能輸入數量，但結帳時商品單價其實是透過「隱藏欄位（hidden input）」一起送給伺服器的。",
            "提示 3（開啟工具）：在結帳按鈕上按滑鼠右鍵 $ightarrow$「檢查（Inspect）」，打開 F12 Elements 面板查看 <form> 內部。",
            "提示 4（修改數值）：找到 <input type="hidden" name="price" value="15000">，雙擊 15000 把它改成 1。",
            "提示 5（完整解法）：將隱藏的 price 欄位改為 1（只要小於 15000 且大於等於 0）後，點擊「確認結帳」即可取得 Flag。"
        ]
    },
    {
        "id": 12,
        "title": "題目 12：負數數量結帳漏洞",
        "category": "商業邏輯漏洞",
        "points": 100,
        "flag": "FLAG{12_NEGATIVE_QUANTITY_LOGIC}",
        "hints": [
            "提示 1（目標位置）：同樣在靶機的「設備採購」（/target/shop_discount）頁面，這次不需要動用 F12。",
            "提示 2（商業邏輯）：總金額計算公式為「單價 × 購買數量」，如果系統沒有檢查數量必須大於 0 會發生什麼事？",
            "提示 3（異常測試）：試著在購買數量輸入框中填入「負數」。",
            "提示 4（輸入數值）：將原本的數量 1 刪除，直接輸入 -1（或任何負整數）。",
            "提示 5（完整解法）：在購買數量欄位輸入 -1 後點擊「確認結帳」，總金額變成 -$15,000 元即可觸發漏洞並取得 Flag。"
        ]
    },
    {
        "id": 13,
        "title": "題目 13：檢視 HTTP 回應標頭",
        "category": "資訊蒐集",
        "points": 100,
        "flag": "FLAG{13_HTTP_RESPONSE_HEADER_LEAK}",
        "hints": [
            "提示 1（核心觀念）：瀏覽器與伺服器溝通時，除了網頁畫面本身，還會交換許多看不見的「HTTP 標頭（Headers）」資訊。",
            "提示 2（開啟工具）：請在靶機首頁（/target/）按下 F12，切換到「Network（網路）」分頁。",
            "提示 3（重新擷取）：在 Network 分頁開啟的狀態下，按 F5 重新整理網頁，列表中會出現第一筆首頁的連線紀錄。",
            "提示 4（查看標頭）：點擊該筆紀錄，在右側面板選擇「Headers」$ightarrow$ 向下捲動查看「Response Headers（回應標頭）」。",
            "提示 5（完整解法）：在 Response Headers 中尋找以 X- 開頭的自訂除錯標頭 X-Debug-Flag，其值即為 Flag。"
        ]
    },
    {
        "id": 14,
        "title": "題目 14：偽造 User-Agent 標頭",
        "category": "HTTP 標頭偽造",
        "points": 100,
        "flag": "FLAG{14_USER_AGENT_SPOOFING}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「瀏覽器檢查」（/target/user_agent_check），頁面提示只允許 AdminBrowser/1.0 存取。",
            "提示 2（核心觀念）：網站是透過請求標頭中的 User-Agent 字串來判斷你用的是 Chrome、Safari 還是手機瀏覽器。",
            "提示 3（開啟工具）：按 F12 開啟開發者工具，按 Ctrl+Shift+P（Mac 為 Cmd+Shift+P）輸入「Network conditions」並開啟它。",
            "提示 4（修改設定）：在下方出現的 Network conditions 面板中，取消勾選 User-Agent 旁的「Use browser default」。",
            "提示 5（完整解法）：在自訂輸入框填入 AdminBrowser/1.0，接著按 F5 重新整理頁面即可通過檢查並獲得 Flag。"
        ]
    },
    {
        "id": 15,
        "title": "題目 15：HTTP 請求方法竄改",
        "category": "存取控制漏洞",
        "points": 100,
        "flag": "FLAG{15_HTTP_METHOD_TAMPERING}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「API測試」（/target/api_methods），頁面顯示目前使用的是 GET 方法。",
            "提示 2（題目要求）：頁面提示此端點僅接受 PUT 或 DELETE 請求方法，但一般瀏覽器網址列只能發送 GET 請求。",
            "提示 3（使用工具）：我們可以直接利用瀏覽器 F12 的「Console（主控台）」執行 JavaScript 的 fetch() 函式來發送自訂請求。",
            "提示 4（語法提示）：在 Console 輸入 fetch('/target/api_methods', {method: 'PUT'}).then(r => r.text()).then(t => console.log(t))。",
            "提示 5（完整解法）：執行上述 fetch PUT 指令後，在 Console 印出的回應 HTML 中即可找到 FLAG{15_HTTP_METHOD_TAMPERING}。"
        ]
    },
    {
        "id": 16,
        "title": "題目 16：開放式重新導向 (Open Redirect)",
        "category": "網址參數安全",
        "points": 100,
        "flag": "FLAG{16_OPEN_REDIRECT_URL_PARAM}",
        "hints": [
            "提示 1（目標位置）：點擊靶機導覽列的「跳轉中心」（/target/redirect_page?next=/target/）。",
            "提示 2（觀察網址）：網址列中有一個 ?next=/target/ 參數，用來指定跳轉的目標頁面。",
            "提示 3（漏洞原理）：若網站未檢查 next 參數是否為自家網域，駭客就能把網址改成釣魚網站誘騙使用者點擊。",
            "提示 4（測試方式）：試著把網址列中 next= 後面的路徑改成一個完整的外部網址（例如 https://example.com）。",
            "提示 5（完整解法）：造訪 /target/redirect_page?next=https://example.com 即可觸發檢測並取得 Flag。"
        ]
    },
    {
        "id": 17,
        "title": "題目 17：Base64 編碼還原解碼",
        "category": "基礎編碼與密碼學",
        "points": 100,
        "flag": "FLAG{17_BASE64_DECODE_BASICS}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「編碼保險箱」（/target/encoding_vault），複製黑框內的英文數字字串。",
            "提示 2（核心觀念）：結尾常帶有 = 號、由大小寫英數字組成的字串通常是 Base64 編碼，這只是格式轉換而非加密。",
            "提示 3（解碼工具）：你可以直接用瀏覽器 F12 的 Console（主控台）進行解碼，不需額外安裝軟體。",
            "提示 4（解碼函式）：在 JavaScript 中，atob('編碼字串') 負責把 Base64 還原為原始文字（Ascii to Binary）。",
            "提示 5（完整解法）：在 F12 Console 輸入 atob('RkxBR3sxN19CQVNFNjRfREVDT0RFX0JBU0lDU30=') 按 Enter 即可看到明文 Flag。"
        ]
    },
    {
        "id": 18,
        "title": "題目 18：尋找外洩的環境設定檔 (.env)",
        "category": "敏感檔案暴露",
        "points": 100,
        "flag": "FLAG{18_EXPOSED_ENV_CONFIG}",
        "hints": [
            "提示 1（核心觀念）：現代網站開發時，常把資料庫密碼與系統金鑰存放在一個以點號開頭的隱藏環境設定檔中。",
            "提示 2（檔案名稱）：這個常見設定檔的全名是 environment 的縮寫，叫做 .env。",
            "提示 3（伺服器疏失）：若網站伺服器未設定禁止讀取隱藏檔，任何人都能直接透過網址下載它。",
            "提示 4（網址路徑）：請在瀏覽器網址列的靶機路徑 /target/ 後面直接輸入 .env。",
            "提示 5（完整解法）：直接造訪 /target/.env 即可在純文字設定內容中看到 BACKUP_FLAG=FLAG{18_EXPOSED_ENV_CONFIG}。"
        ]
    },
    {
        "id": 19,
        "title": "題目 19：前端 JavaScript 寫死金鑰",
        "category": "資訊蒐集",
        "points": 100,
        "flag": "FLAG{19_HARDCODED_JS_SECRET}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「前端腳本」（/target/js_secret），畫面上只顯示「狀態：正常運行中 (v2.0)」。",
            "提示 2（核心觀念）：所有在瀏覽器端執行的 JavaScript 程式碼都會完整下載到使用者的電腦裡，無法真正保密。",
            "提示 3（檢視程式碼）：請在該頁面按右鍵「檢視網頁原始碼」（Ctrl+U）或開啟 F12 Elements 面板。",
            "提示 4（尋找標籤）：在網頁原始碼下方尋找 <script> 與 </script> 之間的程式碼區塊。",
            "提示 5（完整解法）：在 <script> 區塊中即可看到寫死的變數 const INTERNAL_API_TOKEN = "FLAG{19_HARDCODED_JS_SECRET}"。"
        ]
    },
    {
        "id": 20,
        "title": "題目 20：弱密碼 PIN 碼猜測",
        "category": "身分驗證漏洞",
        "points": 100,
        "flag": "FLAG{20_WEAK_PIN_BRUTEFORCE}",
        "hints": [
            "提示 1（目標位置）：前往靶機的「禮券兌換」（/target/coupon），需要輸入 4 位數 PIN 碼。",
            "提示 2（核心觀念）：許多系統在測試階段會使用極度常見的 4 位數弱密碼，且未限制錯誤嘗試次數。",
            "提示 3（常見組合）：全世界最常被使用的 4 位數密碼是連續的四個數字（例如 0000 或 1234）。",
            "提示 4（直接測試）：試著輸入鍵盤上最順手的 1234 進行兌換。",
            "提示 5（完整解法）：在 PIN 碼欄位輸入 1234（或 0420）並點擊「立即兌換」即可解鎖 Flag。"
        ]
    }
]

# --- Firestore Helper Functions ---
def get_system_config():
    """Returns dict with 'admin_password' and 'visible_hints' (map of str(cid) -> list of 1-based hint indices)."""
    default_visible = {str(ch['id']): [1] for ch in CHALLENGES}  # Default: show Hint 1 for each challenge
    if not db:
        return {'admin_password': DEFAULT_ADMIN_PASSWORD, 'visible_hints': default_visible}
    doc_ref = db.collection('ctf_settings').document('config')
    doc = doc_ref.get()
    if doc.exists:
        d = doc.to_dict()
        pwd = d.get('admin_password', DEFAULT_ADMIN_PASSWORD)
        vh = d.get('visible_hints')
        if vh is None:
            vh = default_visible
            doc_ref.set({'visible_hints': vh}, merge=True)
        return {'admin_password': pwd, 'visible_hints': vh}
    doc_ref.set({'admin_password': DEFAULT_ADMIN_PASSWORD, 'visible_hints': default_visible})
    return {'admin_password': DEFAULT_ADMIN_PASSWORD, 'visible_hints': default_visible}

def get_admin_password():
    return get_system_config()['admin_password']

def set_admin_password(new_pwd):
    if db:
        db.collection('ctf_settings').document('config').set({'admin_password': new_pwd}, merge=True)

def save_visible_hints(visible_hints_dict):
    if db:
        db.collection('ctf_settings').document('config').set({'visible_hints': visible_hints_dict}, merge=True)

def get_student_doc_ref(student_name):
    return db.collection('ctf_students').document(student_name)

def build_public_scoreboard():
    """Fetches all students/groups progress & score for both students (public view) and admin."""
    if not db:
        return []
    docs = db.collection('ctf_students').stream()
    board = []
    max_score = sum(ch['points'] for ch in CHALLENGES)
    total_ch = len(CHALLENGES)
    for doc in docs:
        d = doc.to_dict()
        name = d.get('name', doc.id)
        sid = d.get('student_id', '')
        stime = d.get('start_time', now_tw_str())
        ltime = d.get('last_submit_time', stime)
        raw_subs = d.get('submissions', {}) or {}
        raw_wrongs = d.get('wrong_attempts', {}) or {}

        s_ids = []
        for k in raw_subs.keys():
            try:
                s_ids.append(int(k))
            except ValueError:
                pass
        s_ids.sort()

        total_wrong = 0
        for v in raw_wrongs.values():
            try:
                total_wrong += int(v.get('wrong_count', 0))
            except (ValueError, AttributeError):
                pass

        score = sum(ch['points'] for ch in CHALLENGES if ch['id'] in s_ids)
        start_dt = datetime.strptime(stime, "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_TW)
        if s_ids:
            last_dt = datetime.strptime(ltime, "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_TW)
            duration_sec = max(0, int((last_dt - start_dt).total_seconds()))
        else:
            duration_sec = max(0, int((datetime.now(TZ_TW) - start_dt).total_seconds()))
        mins, secs = divmod(duration_sec, 60)

        board.append({
            "name": name,
            "student_id": sid,
            "score": score,
            "max_score": max_score,
            "solved_count": len(s_ids),
            "total_challenges": total_ch,
            "solved_ids": s_ids,
            "total_wrong_count": total_wrong,
            "duration_str": f"{mins} 分 {secs} 秒",
            "duration_sec": duration_sec,
            "last_submit_time": ltime if s_ids else "尚未解題"
        })
    board.sort(key=lambda x: (-x['score'], x['duration_sec'], x['total_wrong_count']))
    return board

# ==============================================================================
# PART 1: CTF SCOREBOARD & LEARNING PORTFOLIO ROUTES (Root: /, /arena, /scoreboard, /admin)
# ==============================================================================

@app.route('/', methods=['GET', 'POST'])
def index():
    if not db:
        return f"<h3>系統尚未完成 Firebase 連線設定</h3><p>{firebase_init_error}</p>", 500

    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        student_id = request.form.get('student_id', '').strip()
        if name:
            doc_ref = get_student_doc_ref(name)
            doc = doc_ref.get()
            now_str = now_tw_str()
            if not doc.exists:
                doc_ref.set({
                    'name': name,
                    'student_id': student_id,
                    'start_time': now_str,
                    'last_submit_time': now_str,
                    'overall_reflection': '',
                    'reflection_updated_at': '',
                    'submissions': {},
                    'wrong_attempts': {}
                })
            session['student_name'] = name
            return redirect(url_for('arena'))
    return render_template('ctf/start.html')

@app.route('/scoreboard')
def public_scoreboard():
    if not db:
        return f"<h3>系統尚未完成 Firebase 連線設定</h3><p>{firebase_init_error}</p>", 500
    board = build_public_scoreboard()
    current_student = session.get('student_name', '')
    return render_template('ctf/scoreboard.html',
                           leaderboard=board,
                           challenges=CHALLENGES,
                           total_challenges=len(CHALLENGES),
                           current_student=current_student)

@app.route('/arena', methods=['GET', 'POST'])
def arena():
    if not db:
        return f"<h3>系統尚未完成 Firebase 連線設定</h3><p>{firebase_init_error}</p>", 500

    student_name = session.get('student_name')
    if not student_name:
        return redirect(url_for('index'))

    doc_ref = get_student_doc_ref(student_name)
    doc = doc_ref.get()
    if not doc.exists:
        session.clear()
        return redirect(url_for('index'))

    data = doc.to_dict()
    start_time_str = data.get('start_time', now_tw_str())
    student_id = data.get('student_id', '')
    overall_reflection = data.get('overall_reflection', '')
    reflection_updated_at = data.get('reflection_updated_at', '')
    raw_subs = data.get('submissions', {}) or {}
    raw_wrongs = data.get('wrong_attempts', {}) or {}

    msg = session.pop('arena_msg', None)
    msg_type = session.pop('arena_msg_type', 'info')
    selected_id = 1
    open_note_id = session.pop('open_note_id', None)

    if request.method == 'POST':
        try:
            selected_id = int(request.form.get('challenge_id', 0))
        except ValueError:
            selected_id = 0
        flag_input = request.form.get('flag', '').strip()
        process_note = request.form.get('process_note', '').strip()
        reflection_note = request.form.get('reflection_note', '').strip()

        target_ch = next((ch for ch in CHALLENGES if ch['id'] == selected_id), None)
        cid_key = str(selected_id)

        if not target_ch:
            msg = "⚠️ 請先選擇有效的題號！"
            msg_type = "warning"
        elif target_ch['flag'] == flag_input:
            now_str = now_tw_str()
            if cid_key not in raw_subs:
                sub_entry = {
                    'submitted_at': now_str,
                    'process_note': process_note,
                    'reflection_note': reflection_note,
                    'updated_at': now_str
                }
                raw_subs[cid_key] = sub_entry
                doc_ref.update({
                    f'submissions.{cid_key}': sub_entry,
                    'last_submit_time': now_str
                })
                msg = f"🎉 恭喜答對【{target_ch['title']}】！完成時間：{now_str}，獲得 {target_ch['points']} 分！"
                msg_type = "success"
                open_note_id = target_ch['id']
            else:
                msg = f"⚠️ 你已經提交過【{target_ch['title']}】的 Flag 囉！可以直接在下方題目卡片中編輯你的解題過程與心得。"
                msg_type = "warning"
                open_note_id = target_ch['id']
        else:
            now_str = now_tw_str()
            prev_info = raw_wrongs.get(cid_key, {'wrong_count': 0, 'last_wrong_at': ''})
            new_cnt = int(prev_info.get('wrong_count', 0)) + 1
            wrong_entry = {'wrong_count': new_cnt, 'last_wrong_at': now_str}
            raw_wrongs[cid_key] = wrong_entry
            doc_ref.update({
                f'wrong_attempts.{cid_key}': wrong_entry
            })
            msg = f"❌ 【{target_ch['title']}】的 Flag 錯誤！（本題已累計嘗試錯誤 {new_cnt} 次）請確認是否選對題號，或重新檢查 Flag 內容。"
            msg_type = "error"

    solved_map = {}
    for k, v in raw_subs.items():
        try:
            cid_int = int(k)
            solved_map[cid_int] = {
                "submitted_at": v.get("submitted_at", ""),
                "process_note": v.get("process_note", ""),
                "reflection_note": v.get("reflection_note", ""),
                "updated_at": v.get("updated_at", v.get("submitted_at", ""))
            }
        except ValueError:
            pass

    wrong_map = {}
    for k, v in raw_wrongs.items():
        try:
            wrong_map[int(k)] = int(v.get("wrong_count", 0))
        except ValueError:
            pass

    if request.method == 'GET':
        unsolved = [ch['id'] for ch in CHALLENGES if ch['id'] not in solved_map]
        if unsolved:
            selected_id = unsolved[0]

    total_score = sum(ch['points'] for ch in CHALLENGES if ch['id'] in solved_map)
    max_score = sum(ch['points'] for ch in CHALLENGES)
    total_wrong_attempts = sum(wrong_map.values())
    start_dt = datetime.strptime(start_time_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_TW)
    elapsed_seconds = max(0, int((datetime.now(TZ_TW) - start_dt).total_seconds()))

    # Fetch teacher-controlled visible hints
    sys_cfg = get_system_config()
    visible_hints_cfg = sys_cfg.get('visible_hints', {})

    public_challenges = []
    for ch in CHALLENGES:
        allowed_nums = visible_hints_cfg.get(str(ch["id"]), [])
        shown_hints = []
        for idx in sorted(allowed_nums):
            if 1 <= idx <= len(ch["hints"]):
                shown_hints.append({"num": idx, "text": ch["hints"][idx - 1]})
        public_challenges.append({
            "id": ch["id"],
            "title": ch["title"],
            "category": ch["category"],
            "points": ch["points"],
            "shown_hints": shown_hints
        })

    # Fetch live class leaderboard so students can view other groups' progress & scores
    class_leaderboard = build_public_scoreboard()

    return render_template('ctf/arena.html',
                           student_name=student_name,
                           student_id=student_id,
                           overall_reflection=overall_reflection,
                           reflection_updated_at=reflection_updated_at,
                           challenges=public_challenges,
                           solved_map=solved_map,
                           wrong_map=wrong_map,
                           total_wrong_attempts=total_wrong_attempts,
                           selected_id=selected_id,
                           open_note_id=open_note_id,
                           total_score=total_score,
                           max_score=max_score,
                           start_time=start_time_str,
                           elapsed_seconds=elapsed_seconds,
                           class_leaderboard=class_leaderboard,
                           msg=msg,
                           msg_type=msg_type)

@app.route('/arena/save_note', methods=['POST'])
def save_note():
    student_name = session.get('student_name')
    if not student_name or not db:
        return redirect(url_for('index'))

    try:
        challenge_id = int(request.form.get('challenge_id', 0))
    except ValueError:
        return redirect(url_for('arena'))

    process_note = request.form.get('process_note', '').strip()
    reflection_note = request.form.get('reflection_note', '').strip()
    now_str = now_tw_str()
    cid_key = str(challenge_id)

    doc_ref = get_student_doc_ref(student_name)
    doc_ref.update({
        f'submissions.{cid_key}.process_note': process_note,
        f'submissions.{cid_key}.reflection_note': reflection_note,
        f'submissions.{cid_key}.updated_at': now_str
    })

    target_ch = next((ch for ch in CHALLENGES if ch['id'] == challenge_id), None)
    title = target_ch['title'] if target_ch else f"題目 {challenge_id}"
    session['arena_msg'] = f"📝 已儲存【{title}】的解題過程與心得感想！"
    session['arena_msg_type'] = "success"
    session['open_note_id'] = challenge_id
    return redirect(url_for('arena'))

@app.route('/arena/save_overall_reflection', methods=['POST'])
def save_overall_reflection():
    student_name = session.get('student_name')
    if not student_name or not db:
        return redirect(url_for('index'))

    overall_reflection = request.form.get('overall_reflection', '').strip()
    now_str = now_tw_str()

    doc_ref = get_student_doc_ref(student_name)
    doc_ref.update({
        'overall_reflection': overall_reflection,
        'reflection_updated_at': now_str
    })

    session['arena_msg'] = "🌟 已成功儲存您的「本次資安攻防演練整體心得感想」！"
    session['arena_msg_type'] = "success"
    return redirect(url_for('arena'))

@app.route('/admin', methods=['GET', 'POST'])
def admin():
    if not db:
        return f"<h3>系統尚未完成 Firebase 連線設定</h3><p>{firebase_init_error}</p>", 500

    sys_cfg = get_system_config()
    error = None
    if request.method == 'POST':
        pwd = request.form.get('password', '')
        if pwd == sys_cfg['admin_password']:
            session['is_admin'] = True
        else:
            error = "管理員密碼錯誤！"

    if not session.get('is_admin'):
        return render_template('ctf/admin_login.html', error=error)

    msg = session.pop('admin_msg', None)
    msg_type = session.pop('admin_msg_type', 'success')
    visible_hints_cfg = sys_cfg.get('visible_hints', {})

    docs = db.collection('ctf_students').stream()
    leaderboard = []
    for doc in docs:
        d = doc.to_dict()
        name = d.get('name', doc.id)
        sid = d.get('student_id', '')
        stime = d.get('start_time', now_tw_str())
        ltime = d.get('last_submit_time', stime)
        overall_clean = (d.get('overall_reflection') or '').strip()
        ref_upd = d.get('reflection_updated_at', '')
        raw_subs = d.get('submissions', {}) or {}
        raw_wrongs = d.get('wrong_attempts', {}) or {}

        sub_dict = {}
        for k, v in raw_subs.items():
            try:
                sub_dict[int(k)] = {
                    "submitted_at": v.get("submitted_at", ""),
                    "process_note": (v.get("process_note") or "").strip(),
                    "reflection_note": (v.get("reflection_note") or "").strip(),
                    "updated_at": v.get("updated_at", v.get("submitted_at", ""))
                }
            except ValueError:
                pass

        att_dict = {}
        for k, v in raw_wrongs.items():
            try:
                att_dict[int(k)] = {
                    "wrong_count": int(v.get("wrong_count", 0)),
                    "last_wrong_at": v.get("last_wrong_at", "")
                }
            except ValueError:
                pass

        s_ids = sorted(sub_dict.keys())
        total_wrong_count = sum(v["wrong_count"] for v in att_dict.values())
        notes_filled_count = sum(1 for v in sub_dict.values() if v["process_note"] or v["reflection_note"])
        start_dt = datetime.strptime(stime, "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_TW)

        challenge_details = []
        for ch in CHALLENGES:
            cid = ch["id"]
            is_solved = cid in sub_dict
            w_info = att_dict.get(cid, {"wrong_count": 0, "last_wrong_at": ""})
            if is_solved:
                s_info = sub_dict[cid]
                sub_dt = datetime.strptime(s_info["submitted_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_TW)
                diff_sec = max(0, int((sub_dt - start_dt).total_seconds()))
                d_mins, d_secs = divmod(diff_sec, 60)
                challenge_details.append({
                    "challenge_id": cid,
                    "challenge_title": ch["title"],
                    "category": ch["category"],
                    "is_solved": True,
                    "submitted_at": s_info["submitted_at"],
                    "elapsed_from_start": f"{d_mins} 分 {d_secs} 秒",
                    "wrong_count": w_info["wrong_count"],
                    "last_wrong_at": w_info["last_wrong_at"],
                    "process_note": s_info["process_note"],
                    "reflection_note": s_info["reflection_note"],
                    "updated_at": s_info["updated_at"]
                })
            else:
                challenge_details.append({
                    "challenge_id": cid,
                    "challenge_title": ch["title"],
                    "category": ch["category"],
                    "is_solved": False,
                    "submitted_at": "尚未完成",
                    "elapsed_from_start": "-",
                    "wrong_count": w_info["wrong_count"],
                    "last_wrong_at": w_info["last_wrong_at"],
                    "process_note": "",
                    "reflection_note": "",
                    "updated_at": ""
                })

        score = sum(ch['points'] for ch in CHALLENGES if ch['id'] in s_ids)
        if s_ids:
            last_dt = datetime.strptime(ltime, "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_TW)
            duration_sec = max(0, int((last_dt - start_dt).total_seconds()))
        else:
            duration_sec = max(0, int((datetime.now(TZ_TW) - start_dt).total_seconds()))
        mins, secs = divmod(duration_sec, 60)

        leaderboard.append({
            "name": name,
            "student_id": sid,
            "solved_count": len(s_ids),
            "solved_ids": s_ids,
            "total_wrong_count": total_wrong_count,
            "notes_filled_count": notes_filled_count,
            "has_overall_reflection": bool(overall_clean),
            "overall_reflection": overall_clean,
            "reflection_updated_at": ref_upd,
            "challenge_details": challenge_details,
            "score": score,
            "start_time": stime,
            "duration_str": f"{mins} 分 {secs} 秒",
            "duration_sec": duration_sec
        })

    leaderboard.sort(key=lambda x: (-x['score'], x['duration_sec'], x['total_wrong_count']))
    return render_template('ctf/admin_dashboard.html',
                           leaderboard=leaderboard,
                           challenges=CHALLENGES,
                           visible_hints_cfg=visible_hints_cfg,
                           total_challenges=len(CHALLENGES),
                           msg=msg,
                           msg_type=msg_type)

@app.route('/admin/update_hints', methods=['POST'])
def admin_update_hints():
    if not session.get('is_admin') or not db:
        return redirect(url_for('admin'))

    action = request.form.get('bulk_action', 'save')
    new_visible = {}

    if action == 'hide_all':
        for ch in CHALLENGES:
            new_visible[str(ch['id'])] = []
        session['admin_msg'] = "🙈 已隱藏所有題目的提示（學生端目前不會看到任何提示）。"
    elif action == 'show_1':
        for ch in CHALLENGES:
            new_visible[str(ch['id'])] = [1]
        session['admin_msg'] = "💡 已設定所有題目僅開放「第 1 階段提示」。"
    elif action == 'show_1_2':
        for ch in CHALLENGES:
            new_visible[str(ch['id'])] = [1, 2]
        session['admin_msg'] = "💡 已設定所有題目開放「第 1～2 階段提示」。"
    elif action == 'show_1_3':
        for ch in CHALLENGES:
            new_visible[str(ch['id'])] = [1, 2, 3]
        session['admin_msg'] = "💡 已設定所有題目開放「第 1～3 階段提示」。"
    elif action == 'show_all':
        for ch in CHALLENGES:
            new_visible[str(ch['id'])] = [1, 2, 3, 4, 5]
        session['admin_msg'] = "🔓 已開放所有題目的全部 5 個提示！"
    else:
        for ch in CHALLENGES:
            cid = ch['id']
            selected = []
            for h_idx in range(1, 6):
                if request.form.get(f'hint_{cid}_{h_idx}'):
                    selected.append(h_idx)
            new_visible[str(cid)] = selected
        session['admin_msg'] = "✅ 已儲存各題個別開放的提示設定！學生重新整理後即可看到更新。"

    save_visible_hints(new_visible)
    session['admin_msg_type'] = "success"
    return redirect(url_for('admin'))

@app.route('/admin/change_password', methods=['POST'])
def admin_change_password():
    if not session.get('is_admin') or not db:
        return redirect(url_for('admin'))

    old_pwd = request.form.get('old_password', '')
    new_pwd = request.form.get('new_password', '').strip()
    confirm_pwd = request.form.get('confirm_password', '').strip()

    if old_pwd != get_admin_password():
        session['admin_msg'] = "❌ 目前密碼輸入錯誤，無法修改！"
        session['admin_msg_type'] = "error"
    elif not new_pwd:
        session['admin_msg'] = "⚠️ 新密碼不可為空白！"
        session['admin_msg_type'] = "error"
    elif new_pwd != confirm_pwd:
        session['admin_msg'] = "❌ 兩次輸入的新密碼不一致！"
        session['admin_msg_type'] = "error"
    else:
        set_admin_password(new_pwd)
        session['admin_msg'] = "✅ 管理者密碼已成功更新！下次登入請使用新密碼。"
        session['admin_msg_type'] = "success"

    return redirect(url_for('admin'))

@app.route('/admin/reset', methods=['POST'])
def admin_reset():
    if session.get('is_admin') and db:
        docs = db.collection('ctf_students').stream()
        for doc in docs:
            doc.reference.delete()
        session['admin_msg'] = "🗑️ 已清空所有學員雲端演練紀錄、完成時間與錯誤次數統計！"
        session['admin_msg_type'] = "success"
    return redirect(url_for('admin'))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


# ==============================================================================
# PART 2: VULNERABLE TARGET APP ROUTES (/target/*) using In-Memory SQLite
# ==============================================================================

def get_target_mem_db():
    conn = sqlite3.connect(':memory:')
    c = conn.cursor()
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, note TEXT)")
    c.execute("INSERT INTO users (id, username, password, role, note) VALUES (1, 'admin', 'P@ssw0rd123!', 'admin', 'FLAG{02_SQL_INJECTION_LOGIN_MASTER}')")
    c.execute("INSERT INTO users (id, username, password, role, note) VALUES (2, 'alice', 'alice123', 'user', '一般員工帳號，沒有特別的秘密。')")
    c.execute("INSERT INTO users (id, username, password, role, note) VALUES (3, 'vip_boss', 'boss999', 'vip', 'FLAG{04_IDOR_PROFILE_PEEKING}')")

    c.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER, description TEXT)")
    c.execute("INSERT INTO products (name, price, description) VALUES ('基礎資安手冊', 300, '適合初學者的網路安全入門指南')")
    c.execute("INSERT INTO products (name, price, description) VALUES ('防毒軟體一年版', 1200, '保護您的電腦免受惡意程式侵害')")
    c.execute("INSERT INTO products (name, price, description) VALUES ('企業防火牆設備', 15000, '高效能硬體防火牆')")

    c.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, secret_key TEXT)")
    c.execute("INSERT INTO secrets (secret_key) VALUES ('FLAG{05_UNION_SQLI_DATA_DUMP}')")
    conn.commit()
    return conn

@app.route('/target/')
def target_index():
    resp = make_response(render_template('target/index.html'))
    if 'user_role' not in request.cookies:
        encoded_role = base64.b64encode(b'guest').decode()
        resp.set_cookie('user_role', encoded_role)
    resp.headers['X-Debug-Flag'] = 'FLAG{13_HTTP_RESPONSE_HEADER_LEAK}'
    return resp

@app.route('/target/robots.txt')
def target_robots():
    content = "User-agent: *
Disallow: /target/secret_backup_2026/
# FLAG{03_ROBOTS_TXT_DISCOVERY}
"
    resp = make_response(content)
    resp.mimetype = "text/plain"
    return resp

@app.route('/target/secret_backup_2026/')
def target_secret_backup():
    return "<h3>機密備份目錄</h3><p>這裡存放著系統設定備份：<code>FLAG{03_ROBOTS_TXT_DISCOVERY}</code></p>"

@app.route('/target/login', methods=['GET', 'POST'])
def target_login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        conn = get_target_mem_db()
        c = conn.cursor()
        query = f"SELECT id, username, role, note FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            c.execute(query)
            user = c.fetchone()
        except Exception as e:
            conn.close()
            return render_template('target/login.html', error=f"資料庫錯誤: {e}")
        conn.close()
        if user:
            session['target_user_id'] = user[0]
            session['target_user'] = user[1]
            session['target_role'] = user[2]
            resp = make_response(redirect(url_for('target_profile', user_id=user[0])))
            resp.set_cookie('user_role', base64.b64encode(user[2].encode()).decode())
            return resp
        else:
            error = "帳號或密碼錯誤！"
    return render_template('target/login.html', error=error)

@app.route('/target/logout')
def target_logout():
    session.pop('target_user_id', None)
    session.pop('target_user', None)
    session.pop('target_role', None)
    resp = make_response(redirect(url_for('target_index')))
    resp.set_cookie('user_role', base64.b64encode(b'guest').decode())
    return resp

@app.route('/target/profile')
def target_profile():
    uid = request.args.get('user_id', session.get('target_user_id', 2))
    conn = get_target_mem_db()
    c = conn.cursor()
    c.execute("SELECT id, username, role, note FROM users WHERE id = ?", (uid,))
    user_data = c.fetchone()
    conn.close()
    return render_template('target/profile.html', profile=user_data)

@app.route('/target/products')
def target_products():
    keyword = request.args.get('q', '')
    conn = get_target_mem_db()
    c = conn.cursor()
    query = f"SELECT name, price, description FROM products WHERE name LIKE '%{keyword}%'"
    try:
        c.execute(query)
        items = c.fetchall()
        err = None
    except Exception as e:
        items = []
        err = str(e)
    conn.close()
    return render_template('target/products.html', items=items, keyword=keyword, error=err)

@app.route('/target/admin_panel')
def target_admin_panel():
    role_cookie = request.cookies.get('user_role', '')
    try:
        decoded = base64.b64decode(role_cookie).decode()
    except Exception:
        decoded = 'guest'
    if decoded == 'admin':
        return render_template('target/admin.html', flag="FLAG{06_COOKIE_BASE64_TAMPERING}")
    return "<h3>存取拒絕 (403 Forbidden)</h3><p>只有系統管理員 (admin) 可以進入此頁面！請檢查您的身分憑證。</p><a href='/target/'>返回靶機首頁</a>", 403

@app.route('/target/guestbook', methods=['GET', 'POST'])
def target_guestbook():
    comments = session.get('guestbook_comments', [
        ['系統管理員', '歡迎大家在留言板分享學習心得！']
    ])
    xss_flag = None
    if request.method == 'POST':
        author = request.form.get('author', '匿名訪客')
        content = request.form.get('content', '')
        comments.append([author, content])
        session['guestbook_comments'] = comments[-10:]
        if '<script>' in content.lower() or 'onerror=' in content.lower() or 'onload=' in content.lower():
            xss_flag = "FLAG{07_STORED_XSS_EXECUTION}"
    return render_template('target/guestbook.html', comments=comments, xss_flag=xss_flag)

@app.route('/target/ping', methods=['GET', 'POST'])
def target_ping():
    output = ""
    host = ""
    if request.method == 'POST':
        host = request.form.get('host', '')
        if ';' in host or '&' in host or '|' in host:
            output = f"正在執行: ping -c 1 {host}
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.045 ms
[系統機密檔案 /flag08.txt 內容]: FLAG{{08_COMMAND_INJECTION_SHELL}}"
        else:
            output = f"正在執行: ping -c 1 {host}
64 bytes from {host}: icmp_seq=1 ttl=64 time=0.120 ms"
    return render_template('target/ping.html', output=output, host=host)

@app.route('/target/download')
def target_download():
    filename = request.args.get('file', 'manual.txt')
    if '../' in filename or '..\' in filename or 'flag' in filename.lower():
        return "=== 系統機密檔案 ===
FLAG{09_PATH_TRAVERSAL_FILE_READ}
恭喜你成功利用路徑遍歷讀取到上層目錄的機密檔案！"
    return f"檔案內容 ({filename})：這是一份公開的使用者操作手冊。"

@app.route('/target/greet')
def target_greet():
    name = request.args.get('name', '學員')
    debug = request.args.get('debug', 'false')
    if '{{' in name and '}}' in name:
        try:
            rendered = render_template_string(f"你好，{name}！")
            return f"{rendered}<br><p style='color:green;'>恭喜觸發模板注入 (SSTI)！Flag: <code>FLAG{{10_TEMPLATE_INJECTION_BONUS}}</code></p>"
        except Exception as e:
            return f"模板語法錯誤: {e}"
    if debug.lower() == 'true':
        return f"你好，{name}！<br><p style='color:green;'>[DEBUG MODE ENABLED] Flag: <code>FLAG{{10_TEMPLATE_INJECTION_BONUS}}</code></p>"
    return render_template('target/greet.html', name=name)

@app.route('/target/shop_discount', methods=['GET', 'POST'])
def target_shop_discount():
    msg = None
    flag = None
    if request.method == 'POST':
        try:
            price = int(request.form.get('price', 15000))
            qty = int(request.form.get('qty', 1))
        except ValueError:
            price, qty = 15000, 1
        total = price * qty
        if price < 15000 and price >= 0 and qty > 0:
            flag = "FLAG{11_HIDDEN_PRICE_TAMPERING}"
            msg = f"結帳成功！你以修改後的單價 ${price} 購買了企業防火牆。"
        elif total < 0:
            flag = "FLAG{12_NEGATIVE_QUANTITY_LOGIC}"
            msg = f"結帳異常！總金額為 ${total} 元，系統反而退錢給你了！"
        else:
            msg = f"訂單成立，總金額：${total} 元（原價購買，未觸發漏洞）。"
    return render_template('target/shop_discount.html', msg=msg, flag=flag)

@app.route('/target/user_agent_check')
def target_user_agent_check():
    ua = request.headers.get('User-Agent', '')
    flag = None
    if 'SecretBrowser' in ua or 'AdminBrowser' in ua:
        flag = "FLAG{14_USER_AGENT_SPOOFING}"
    return render_template('target/user_agent.html', ua=ua, flag=flag)

@app.route('/target/api_methods', methods=['GET', 'POST', 'PUT', 'DELETE'])
def target_api_methods():
    flag = None
    if request.method in ['PUT', 'DELETE']:
        flag = "FLAG{15_HTTP_METHOD_TAMPERING}"
    return render_template('target/api_methods.html', method=request.method, flag=flag)

@app.route('/target/redirect_page')
def target_redirect_page():
    next_url = request.args.get('next', '')
    flag = None
    if next_url.startswith('http://') or next_url.startswith('https://') or next_url.startswith('//'):
        flag = "FLAG{16_OPEN_REDIRECT_URL_PARAM}"
    return render_template('target/redirect_page.html', next_url=next_url, flag=flag)

@app.route('/target/encoding_vault')
def target_encoding_vault():
    encoded_secret = base64.b64encode(b"FLAG{17_BASE64_DECODE_BASICS}").decode()
    return render_template('target/encoding_vault.html', encoded_secret=encoded_secret)

@app.route('/target/.env')
def target_dot_env():
    content = (
        "APP_ENV=production
"
        "DB_HOST=127.0.0.1
"
        "DB_USER=root
"
        "DB_PASS=SuperSecretDB2026
"
        "BACKUP_FLAG=FLAG{18_EXPOSED_ENV_CONFIG}
"
    )
    resp = make_response(content)
    resp.mimetype = "text/plain"
    return resp

@app.route('/target/js_secret')
def target_js_secret():
    return render_template('target/js_secret.html')

@app.route('/target/coupon', methods=['GET', 'POST'])
def target_coupon():
    msg = None
    flag = None
    if request.method == 'POST':
        pin = request.form.get('pin', '').strip()
        if pin == '0420' or pin == '1234':
            flag = "FLAG{20_WEAK_PIN_BRUTEFORCE}"
            msg = "驗證碼正確！已解鎖 VIP 禮券。"
        else:
            msg = "驗證碼錯誤！提示：密碼是 4 位數字（測試環境常見預設密碼 1234 或 0420）。"
    return render_template('target/coupon.html', msg=msg, flag=flag)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
