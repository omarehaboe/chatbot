"""
Activity Monitor - Database Only
- Logs login/shutdown time, clicks, network devices
- Stores ONLY in SQLite database
- Auto-start with Windows Task Scheduler

pip install psutil pywin32 pynput
pyinstaller --onefile --noconsole index.py
"""

import os, sys, time, socket, subprocess, datetime, threading, atexit, sqlite3
from pynput import mouse as pmouse
import winreg

# ── config ────────────────────────────────────────────────────────────────────
BASE_DIR    = r"D:\hi"
DB_PATH     = os.path.join(BASE_DIR, "activity.db")
PC_NAME     = socket.gethostname()
LOGIN_TIME  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
EXE_PATH    = os.path.abspath(sys.argv[0])
running     = True
click_count = 0

# ── click tracker ─────────────────────────────────────────────────────────────
def on_click(x, y, button, pressed):
    global click_count
    if pressed:
        click_count += 1

def start_click_tracker():
    with pmouse.Listener(on_click=on_click) as listener:
        while running:
            time.sleep(0.5)

# ── Task Scheduler ────────────────────────────────────────────────────────────
def register_tasks():
    exe = EXE_PATH
    tasks = {
        "ActivityMonitor_Login": (exe, "--login",
            "<LogonTrigger><Enabled>true</Enabled></LogonTrigger>",
            "PT0S"),
        "ActivityMonitor_Shutdown": (exe, "--shutdown",
            """<EventTrigger><Enabled>true</Enabled>
            <Subscription>&lt;QueryList&gt;&lt;Query Id="0"&gt;
            &lt;Select Path="System"&gt;*[System[EventID=1074 or EventID=6006]]
            &lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
            </EventTrigger>""", "PT1M"),
    }
    for name, (e, arg, trigger, limit) in tasks.items():
        xml = f"""<?xml version="1.0" ?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>{trigger}</Triggers>
  <Actions><Exec><Command>{e}</Command><Arguments>{arg}</Arguments></Exec></Actions>
  <Settings><ExecutionTimeLimit>{limit}</ExecutionTimeLimit>
  <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy></Settings>
</Task>"""
        p = os.path.join(BASE_DIR, f"{name}.xml")
        with open(p, "w") as f: f.write(xml)
        subprocess.run(f'schtasks /Create /TN "{name}" /XML "{p}" /F',
                       shell=True, capture_output=True)
        os.remove(p)

def unregister_tasks():
    for n in ["ActivityMonitor_Login", "ActivityMonitor_Shutdown"]:
        subprocess.run(f'schtasks /Delete /TN "{n}" /F',
                       shell=True, capture_output=True)

# ── database ──────────────────────────────────────────────────────────────────
def get_db():
    os.makedirs(BASE_DIR, exist_ok=True)
    return sqlite3.connect(DB_PATH)

def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            pc_name       TEXT,
            login_time    TEXT,
            shutdown_time TEXT DEFAULT 'Running...',
            duration      TEXT DEFAULT 'Running...',
            total_clicks  INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS network_devices (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time   TEXT,
            pc_name     TEXT,
            ip          TEXT,
            mac         TEXT,
            device_name TEXT
        )
    """)
    conn.commit()
    conn.close()

def db_login():
    conn = get_db()
    conn.execute(
        "INSERT INTO sessions (pc_name, login_time) VALUES (?, ?)",
        (PC_NAME, LOGIN_TIME)
    )
    conn.commit()
    sid = conn.execute(
        "SELECT id FROM sessions WHERE login_time=? AND pc_name=?",
        (LOGIN_TIME, PC_NAME)
    ).fetchone()[0]
    conn.close()
    return sid

def db_shutdown(session_id):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        fmt = "%Y-%m-%d %H:%M:%S"
        d   = datetime.datetime.strptime(now, fmt) - \
              datetime.datetime.strptime(LOGIN_TIME, fmt)
        h, r = divmod(int(d.total_seconds()), 3600)
        m, s = divmod(r, 60)
        dur  = f"{h}h {m}m {s}s"
    except:
        dur = "N/A"
    conn = get_db()
    conn.execute(
        "UPDATE sessions SET shutdown_time=?, duration=?, total_clicks=? WHERE id=?",
        (now, dur, click_count, session_id)
    )
    conn.commit()
    conn.close()

def db_update_clicks(session_id):
    conn = get_db()
    conn.execute("UPDATE sessions SET total_clicks=? WHERE id=?",
                 (click_count, session_id))
    conn.commit()
    conn.close()

def db_save_devices(devices):
    now  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    for ip, mac, name in devices:
        exists = conn.execute(
            "SELECT 1 FROM network_devices WHERE ip=? AND scan_time LIKE ?",
            (ip, now[:16] + "%")
        ).fetchone()
        if not exists:
            conn.execute(
                "INSERT INTO network_devices (scan_time,pc_name,ip,mac,device_name) VALUES (?,?,?,?,?)",
                (now, PC_NAME, ip, mac, name)
            )
    conn.commit()
    conn.close()

def handle_shutdown():
    init_db()
    now  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    rows = conn.execute(
        "SELECT id, login_time FROM sessions WHERE shutdown_time='Running...' ORDER BY id DESC"
    ).fetchall()
    conn.close()
    for sid, lt in rows:
        try:
            fmt = "%Y-%m-%d %H:%M:%S"
            d   = datetime.datetime.strptime(now, fmt) - \
                  datetime.datetime.strptime(lt, fmt)
            h, r = divmod(int(d.total_seconds()), 3600)
            m, s = divmod(r, 60)
            dur  = f"{h}h {m}m {s}s"
        except:
            dur = "N/A"
        conn = get_db()
        conn.execute(
            "UPDATE sessions SET shutdown_time=?, duration=? WHERE id=?",
            (now, dur, sid)
        )
        conn.commit()
        conn.close()

# ── network scanner ───────────────────────────────────────────────────────────
JUNK_MACS = {"ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"}

def is_real_device(ip, mac):
    if ip.startswith(("224.", "239.", "127.")): return False
    if ip == "255.255.255.255":                 return False
    if mac in JUNK_MACS:                        return False
    if mac.startswith("01-00-5e"):              return False
    return True

def scan_network():
    devices = []
    try:
        out = subprocess.check_output(
            "arp -a", shell=True, stderr=subprocess.DEVNULL
        ).decode()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0][0].isdigit():
                ip, mac = parts[0], parts[1]
                if not is_real_device(ip, mac): continue
                try:    name = socket.gethostbyaddr(ip)[0]
                except: name = ip
                devices.append((ip, mac, name))
    except: pass
    return devices

def network_loop():
    while running:
        devices = scan_network()
        if devices:
            db_save_devices(devices)
        time.sleep(60)

# ── print DB contents ─────────────────────────────────────────────────────────
def print_db():
    conn = get_db()
    print("\n===== SESSIONS =====")
    print(f"{'ID':<5} {'PC NAME':<20} {'LOGIN':<22} {'SHUTDOWN':<22} {'DURATION':<15} {'CLICKS'}")
    print("-" * 95)
    for r in conn.execute("SELECT * FROM sessions ORDER BY id DESC"):
        print(f"{r[0]:<5} {r[1]:<20} {r[2]:<22} {r[3]:<22} {r[4]:<15} {r[5]}")

    print("\n===== NETWORK DEVICES =====")
    print(f"{'ID':<5} {'SCAN TIME':<22} {'PC NAME':<20} {'IP':<18} {'MAC':<20} {'DEVICE NAME'}")
    print("-" * 100)
    for r in conn.execute("SELECT * FROM network_devices ORDER BY id DESC"):
        print(f"{r[0]:<5} {r[1]:<22} {r[2]:<20} {r[3]:<18} {r[4]:<20} {r[5]}")
    conn.close()

# ── main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    os.makedirs(BASE_DIR, exist_ok=True)
    init_db()

    if "--uninstall" in sys.argv:
        unregister_tasks()
        print("✅ Removed from Task Scheduler.")
        sys.exit()

    if "--shutdown" in sys.argv:
        handle_shutdown()
        sys.exit()

    if "--show" in sys.argv:
        print_db()
        sys.exit()

    # --login or normal run
    register_tasks()
    session_id = db_login()

    def on_exit():
        global running
        running = False
        db_shutdown(session_id)
    atexit.register(on_exit)

    threading.Thread(target=start_click_tracker, daemon=True).start()
    threading.Thread(target=network_loop,         daemon=True).start()

    def clicks_loop():
        while running:
            time.sleep(30)
            db_update_clicks(session_id)
    threading.Thread(target=clicks_loop, daemon=True).start()

    print(f"✅ Running | PC: {PC_NAME} | Login: {LOGIN_TIME}")
    print(f"📁 DB: {DB_PATH}")
    print("Press Ctrl+C to stop...\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
