import os
import json
import sqlite3
import base64
from datetime import datetime, timezone, timedelta
from flask import Flask, request, render_template, redirect, url_for, session, make_response, render_template_string
import firebase_admin
from firebase_admin import credentials, firestore

# Set template_folder explicitly for Vercel serverless execution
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

# 20 Beginner Challenges
CHALLENGES = [
    {"id": 1, "title": "題目 1：檢視網頁原始碼", "category": "資訊蒐集", "points": 100, "flag": "FLAG{01_HTML_SOURCE_CODE_INSPECT}", "hint": "在靶機首頁 (/target/) 按下右鍵「檢視網頁原始碼」或 F12 尋找 HTML 註解。"},
    {"id": 2, "title": "題目 2：SQL 注入繞過登入", "category": "SQL Injection", "points": 100, "flag": "FLAG{02_SQL_INJECTION_LOGIN_MASTER}", "hint": "在靶機登入頁面 (/target/login) 的帳號輸入 admin' OR '1'='1' -- 密碼隨便填。"},
    {"id": 3, "title": "題目 3：尋找隱藏的網站地圖", "category": "資訊蒐集", "points": 100, "flag": "FLAG{03_ROBOTS_TXT_DISCOVERY}", "hint": "造訪靶機路徑下的 /target/robots.txt 檔案。"},
    {"id": 4, "title": "題目 4：越權存取他人資料 (IDOR)", "category": "存取控制漏洞", "points": 100, "flag": "FLAG{04_IDOR_PROFILE_PEEKING}", "hint": "登入後觀察個人資料頁面的網址 /target/profile?user_id=2，試著改成 3。"},
    {"id": 5, "title": "題目 5：聯合查詢撈取機密資料", "category": "SQL Injection", "points": 100, "flag": "FLAG{05_UNION_SQLI_DATA_DUMP}", "hint": "在產品搜尋框輸入 ' UNION SELECT secret_key, 1, 1 FROM secrets --"},
    {"id": 6, "title": "題目 6：偽造管理員 Cookie", "category": "身分驗證漏洞", "points": 100, "flag": "FLAG{06_COOKIE_BASE64_TAMPERING}", "hint": "打開 F12 開發者工具 -> Application -> Cookies，將 user_role 改成 admin 的 Base64 編碼 (YWRtaW4=)。"},
    {"id": 7, "title": "題目 7：儲存型跨站腳本攻擊 (XSS)", "category": "XSS", "points": 100, "flag": "FLAG{07_STORED_XSS_EXECUTION}", "hint": "在員工留言板輸入 <script>alert(1)</script> 並送出。"},
    {"id": 8, "title": "題目 8：作業系統指令注入", "category": "Command Injection", "points": 100, "flag": "FLAG{08_COMMAND_INJECTION_SHELL}", "hint": "在網路診斷工具輸入 8.8.8.8; ls 即可執行額外指令。"},
    {"id": 9, "title": "題目 9：路徑遍歷讀取機密檔", "category": "Path Traversal", "points": 100, "flag": "FLAG{09_PATH_TRAVERSAL_FILE_READ}", "hint": "修改文件下載網址的 file 參數為 ../flag.txt。"},
    {"id": 10, "title": "題目 10：模板注入與除錯模式", "category": "SSTI / 設定不當", "points": 100, "flag": "FLAG{10_TEMPLATE_INJECTION_BONUS}", "hint": "在歡迎頁網址加上 &debug=true 或在 name 參數輸入 {{7*7}}。"},
    {"id": 11, "title": "題目 11：竄改隱藏價格欄位", "category": "商業邏輯漏洞", "points": 100, "flag": "FLAG{11_HIDDEN_PRICE_TAMPERING}", "hint": "在「設備採購」頁面按 F12 檢查表單，將 <input type='hidden' name='price' value='15000'> 的 value 改成 1 後送出。"},
    {"id": 12, "title": "題目 12：負數數量結帳漏洞", "category": "商業邏輯漏洞", "points": 100, "flag": "FLAG{12_NEGATIVE_QUANTITY_LOGIC}", "hint": "在「設備採購」頁面將購買數量輸入負數（例如 -1）再按確認結帳。"},
    {"id": 13, "title": "題目 13：檢視 HTTP 回應標頭", "category": "資訊蒐集", "points": 100, "flag": "FLAG{13_HTTP_RESPONSE_HEADER_LEAK}", "hint": "打開 F12 -> Network 分頁，重新整理靶機首頁並點擊第一筆請求，查看 Response Headers 中的 X-Debug-Flag。"},
    {"id": 14, "title": "題目 14：偽造 User-Agent 標頭", "category": "HTTP 標頭偽造", "points": 100, "flag": "FLAG{14_USER_AGENT_SPOOFING}", "hint": "在 F12 -> Network conditions 取消勾選 Use browser default，將 User-Agent 改為 AdminBrowser/1.0 後重整頁面。"},
    {"id": 15, "title": "題目 15：HTTP 請求方法竄改", "category": "存取控制漏洞", "points": 100, "flag": "FLAG{15_HTTP_METHOD_TAMPERING}", "hint": "在「API測試」頁面按 F12 開啟 Console，輸入 fetch('/target/api_methods', {method:'PUT'}).then(r=>r.text()).then(h=>document.body.innerHTML=h)"},
    {"id": 16, "title": "題目 16：開放式重新導向 (Open Redirect)", "category": "網址參數安全", "points": 100, "flag": "FLAG{16_OPEN_REDIRECT_URL_PARAM}", "hint": "在「跳轉中心」頁面將網址列的 ?next=/target/ 修改為 ?next=https://example.com。"},
    {"id": 17, "title": "題目 17：Base64 編碼還原解碼", "category": "基礎編碼與密碼學", "points": 100, "flag": "FLAG{17_BASE64_DECODE_BASICS}", "hint": "複製「編碼保險箱」中的 Base64 字串，在 F12 Console 輸入 atob('字串') 還原。"},
    {"id": 18, "title": "題目 18：尋找外洩的環境設定檔 (.env)", "category": "敏感檔案暴露", "points": 100, "flag": "FLAG{18_EXPOSED_ENV_CONFIG}", "hint": "在網址列直接造訪靶機路徑下的 /target/.env 檔案。"},
    {"id": 19, "title": "題目 19：前端 JavaScript 寫死金鑰", "category": "資訊蒐集", "points": 100, "flag": "FLAG{19_HARDCODED_JS_SECRET}", "hint": "在「前端腳本」頁面按 F12 檢視原始碼中的 <script> 區塊，即可看到寫死的 INTERNAL_API_TOKEN。"},
    {"id": 20, "title": "題目 20：弱密碼 PIN 碼猜測", "category": "身分驗證漏洞", "points": 100, "flag": "FLAG{20_WEAK_PIN_BRUTEFORCE}", "hint": "在「禮券兌換」頁面輸入常見弱密碼 1234 即可通過驗證。"}
]

# --- Firestore Helper Functions ---
def get_admin_password():
    if not db:
        return DEFAULT_ADMIN_PASSWORD
    doc_ref = db.collection('ctf_settings').document('config')
    doc = doc_ref.get()
    if doc.exists:
        return doc.to_dict().get('admin_password', DEFAULT_ADMIN_PASSWORD)
    doc_ref.set({'admin_password': DEFAULT_ADMIN_PASSWORD})
    return DEFAULT_ADMIN_PASSWORD

def set_admin_password(new_pwd):
    if db:
        db.collection('ctf_settings').document('config').set({'admin_password': new_pwd}, merge=True)

def get_student_doc_ref(student_name):
    return db.collection('ctf_students').document(student_name)

# ==============================================================================
# PART 1: CTF SCOREBOARD & LEARNING PORTFOLIO ROUTES (Root: /, /arena, /admin)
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

    public_challenges = [
        {"id": ch["id"], "title": ch["title"], "category": ch["category"], "points": ch["points"]}
        for ch in CHALLENGES
    ]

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

    error = None
    if request.method == 'POST':
        pwd = request.form.get('password', '')
        if pwd == get_admin_password():
            session['is_admin'] = True
        else:
            error = "管理員密碼錯誤！"

    if not session.get('is_admin'):
        return render_template('ctf/admin_login.html', error=error)

    msg = session.pop('admin_msg', None)
    msg_type = session.pop('admin_msg_type', 'success')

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
                           total_challenges=len(CHALLENGES),
                           msg=msg,
                           msg_type=msg_type)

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
    """Creates an in-memory SQLite database per request (Vercel read-only filesystem safe)."""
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
    content = "User-agent: *\nDisallow: /target/secret_backup_2026/\n# FLAG{03_ROBOTS_TXT_DISCOVERY}\n"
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
    # Serverless-safe in-session + current render XSS demo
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
            output = f"正在執行: ping -c 1 {host}\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.045 ms\n[系統機密檔案 /flag08.txt 內容]: FLAG{{08_COMMAND_INJECTION_SHELL}}"
        else:
            output = f"正在執行: ping -c 1 {host}\n64 bytes from {host}: icmp_seq=1 ttl=64 time=0.120 ms"
    return render_template('target/ping.html', output=output, host=host)

@app.route('/target/download')
def target_download():
    filename = request.args.get('file', 'manual.txt')
    if '../' in filename or '..\\' in filename or 'flag' in filename.lower():
        return "=== 系統機密檔案 ===\nFLAG{09_PATH_TRAVERSAL_FILE_READ}\n恭喜你成功利用路徑遍歷讀取到上層目錄的機密檔案！"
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
        "APP_ENV=production\n"
        "DB_HOST=127.0.0.1\n"
        "DB_USER=root\n"
        "DB_PASS=SuperSecretDB2026\n"
        "BACKUP_FLAG=FLAG{18_EXPOSED_ENV_CONFIG}\n"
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
