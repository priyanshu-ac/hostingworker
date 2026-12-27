# worker.py  -  Godfather Worker (runs on every Render server)
# Needs env vars:  WORKER_SECRET  (same password you add in the master's admin panel)
# pip install flask psutil
import os, re, sys, json, time, shutil, subprocess, threading, zipfile, io, hmac
from flask import Flask, request, jsonify
import psutil

SECRET = os.environ.get("WORKER_SECRET", "")
PORT = int(os.environ.get("PORT", 8080))
MAX_BOTS = int(os.environ.get("MAX_BOTS", 3))          # how many user bots this server may run
BASE = os.path.abspath(os.path.dirname(__file__))
USERS_DIR = os.path.join(BASE, "user_bots")
os.makedirs(USERS_DIR, exist_ok=True)

app = Flask(__name__)
procs = {}                 # key "uid_file" -> {"p": Popen, "log": file, "started": ts}
lock = threading.Lock()
BOOT = time.time()

def auth():
    sent = request.headers.get("X-Secret", "")
    return SECRET and hmac.compare_digest(sent, SECRET)

@app.before_request
def guard():
    if request.path in ("/", "/health"):
        return None
    if not auth():
        return jsonify(ok=False, error="unauthorized"), 401

def key(uid, name): return f"{uid}_{name}"
def folder(uid):
    p = os.path.join(USERS_DIR, str(int(uid))); os.makedirs(p, exist_ok=True); return p
def safe_name(name):
    name = os.path.basename(name or "")
    if not name or name.startswith("."): raise ValueError("bad file name")
    return name
def logpath(uid, name): return os.path.join(folder(uid), os.path.splitext(name)[0] + ".log")

def is_running(k):
    d = procs.get(k)
    if not d: return False
    try:
        pr = psutil.Process(d["p"].pid)
        ok = pr.is_running() and pr.status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        ok = False
    if not ok:
        try: d["log"].close()
        except Exception: pass
        procs.pop(k, None)
    return ok

def running_count():
    return sum(1 for k in list(procs) if is_running(k))

def kill(k):
    d = procs.pop(k, None)
    if not d: return
    try: d["log"].close()
    except Exception: pass
    try:
        parent = psutil.Process(d["p"].pid)
        for c in parent.children(recursive=True):
            try: c.kill()
            except Exception: pass
        parent.kill()
    except Exception:
        pass

@app.route("/")
def home(): return "Godfather worker OK"

@app.route("/health")
def health(): return "OK", 200

@app.route("/status")
def status():
    vm = psutil.virtual_memory()
    return jsonify(ok=True, boot=BOOT, ram_total_mb=round(vm.total/1048576), ram_used_mb=round(vm.used/1048576),
                   ram_percent=vm.percent, cpu_percent=psutil.cpu_percent(interval=0.3),
                   running=running_count(), max_bots=MAX_BOTS,
                   free_slots=max(0, MAX_BOTS - running_count()))

@app.route("/upload", methods=["POST"])
def upload():
    uid = request.form.get("uid"); name = safe_name(request.form.get("name"))
    f = request.files.get("file")
    if not f: return jsonify(ok=False, error="no file"), 400
    f.save(os.path.join(folder(uid), name))
    return jsonify(ok=True)

@app.route("/unzip", methods=["POST"])
def unzip():
    uid = request.form.get("uid"); f = request.files.get("file")
    if not f: return jsonify(ok=False, error="no file"), 400
    root = os.path.realpath(folder(uid))
    with zipfile.ZipFile(io.BytesIO(f.read())) as z:
        for m in z.namelist():
            dest = os.path.realpath(os.path.join(root, m))
            if not dest.startswith(root + os.sep) and dest != root:
                return jsonify(ok=False, error="unsafe zip path"), 400
        z.extractall(root)
    return jsonify(ok=True, files=os.listdir(root))

def pkg_install(uid, kind, pkg):
    cmd = [sys.executable, "-m", "pip", "install", "-q", pkg] if kind == "py" else ["npm", "install", pkg]
    return subprocess.run(cmd, cwd=folder(uid), timeout=900).returncode == 0

NAMES = {"telebot": "pyTelegramBotAPI", "telegram": "python-telegram-bot", "dotenv": "python-dotenv",
         "PIL": "Pillow", "cv2": "opencv-python-headless", "bs4": "beautifulsoup4", "sklearn": "scikit-learn"}

def pip_install(uid, script):
    req = os.path.join(folder(uid), "requirements.txt")
    if os.path.exists(req):
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", req],
                       cwd=folder(uid), timeout=900)

@app.route("/start", methods=["POST"])
def start():
    d = request.get_json(force=True)
    uid, name = int(d["uid"]), safe_name(d["name"]); kind = d.get("kind", "py")
    k = key(uid, name)
    with lock:
        if is_running(k): return jsonify(ok=True, already=True)
        if running_count() >= MAX_BOTS: return jsonify(ok=False, error="server_full"), 409
        path = os.path.join(folder(uid), name)
        if not os.path.exists(path): return jsonify(ok=False, error="file_missing"), 404
        try: pip_install(uid, name)
        except Exception: pass
        cmd = [sys.executable, "-u", path] if kind == "py" else ["node", path]
        env = {k_: v for k_, v in os.environ.items() if k_ != "WORKER_SECRET"}
        tried = set()
        for _ in range(6):
            open(logpath(uid, name), "w").close()
            lg = open(logpath(uid, name), "a", encoding="utf-8", errors="ignore")
            p = subprocess.Popen(cmd, cwd=folder(uid), stdout=lg, stderr=lg, stdin=subprocess.PIPE, env=env)
            try: psutil.Process(p.pid).nice(10)
            except Exception: pass
            procs[k] = {"p": p, "log": lg, "started": time.time()}
            try: p.wait(timeout=8)
            except subprocess.TimeoutExpired: return jsonify(ok=True, pid=p.pid)
            kill(k)
            tail = open(logpath(uid, name), errors="ignore").read()[-2000:]
            m = re.search(r"No module named '([\w\-]+)|Cannot find module '([@\w\-/]+)'", tail)
            mod = m and (m.group(1) or m.group(2))
            if not mod or mod in tried: break
            tried.add(mod); pkg = NAMES.get(mod, mod)
            if not d.get("allow_heavy") and pkg.lower() in d.get("heavy", []):
                return jsonify(ok=False, error=pkg + " sirf premium ke liye hai")
            if not pkg_install(uid, kind, pkg): break
    return jsonify(ok=False, exit_code=p.returncode)

@app.route("/stop", methods=["POST"])
def stop():
    d = request.get_json(force=True); kill(key(int(d["uid"]), safe_name(d["name"])))
    return jsonify(ok=True)

@app.route("/restart", methods=["POST"])
def restart():
    d = request.get_json(force=True); kill(key(int(d["uid"]), safe_name(d["name"])))
    time.sleep(1)
    return start()

@app.route("/delete", methods=["POST"])
def delete():
    d = request.get_json(force=True); uid, name = int(d["uid"]), safe_name(d["name"])
    kill(key(uid, name))
    for p in (os.path.join(folder(uid), name), logpath(uid, name)):
        try: os.remove(p)
        except OSError: pass
    return jsonify(ok=True)

@app.route("/delete_user", methods=["POST"])
def delete_user():
    d = request.get_json(force=True); uid = int(d["uid"])
    for k in [k for k in procs if k.startswith(f"{uid}_")]: kill(k)
    shutil.rmtree(folder(uid), ignore_errors=True)
    return jsonify(ok=True)

@app.route("/logs", methods=["POST"])
def logs():
    d = request.get_json(force=True); lp = logpath(int(d["uid"]), safe_name(d["name"]))
    if not os.path.exists(lp): return jsonify(ok=False, error="no_log"), 404
    with open(lp, "rb") as f:
        f.seek(0, os.SEEK_END); size = f.tell(); f.seek(max(0, size - 100*1024))
        return jsonify(ok=True, log=f.read().decode("utf-8", "ignore"))

@app.route("/is_running", methods=["POST"])
def isrun():
    d = request.get_json(force=True)
    return jsonify(ok=True, running=is_running(key(int(d["uid"]), safe_name(d["name"]))))

@app.route("/list_running")
def list_running():
    return jsonify(ok=True, running=[k for k in list(procs) if is_running(k)])

if __name__ == "__main__":
    if not SECRET: sys.exit("Set WORKER_SECRET env var first.")
    app.run(host="0.0.0.0", port=PORT, threaded=True)
