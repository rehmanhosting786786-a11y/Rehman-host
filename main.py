import os
import asyncio, os, re, shutil, signal, sqlite3, subprocess, sys, time, uuid, json, logging, stat, threading, hashlib, socket, urllib.request, urllib.error
from urllib.parse import urlencode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from cryptography.fernet import Fernet, InvalidToken
from deployment_agents import run_source_agents, run_named_agent, run_async_agent, AGENT_NAMES
from pathlib import Path
import config as xenora_config
from datetime import datetime, timezone
import psutil
from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import Command, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import Message, CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, FSInputFile, LabeledPrice, PreCheckoutQuery

BASE=Path(__file__).resolve().parent
logging.basicConfig(level=logging.INFO,format='%(asctime)s | %(levelname)s | %(message)s')
log=logging.getLogger('xenora')
# Railway Volume bootstrap: config.py defaults STORAGE_DIR to /app/storage.
# Railway itself must attach the Volume; this code prepares and verifies the path.
STORAGE=Path(xenora_config.STORAGE_DIR).expanduser().resolve()
STORAGE.mkdir(parents=True, exist_ok=True)

# Safely bring forward legacy runtime folders if this source is upgraded in-place.
# Never overwrite files already present on the persistent Volume.
def _migrate_legacy_storage():
    import shutil as _shutil
    for folder in ('data', 'hosted_bots', 'pending', 'logs', 'venvs'):
        src=BASE/folder
        dst=STORAGE/folder
        if src.exists() and src.resolve()!=dst.resolve() and not dst.exists():
            _shutil.copytree(src, dst)
            log.info('Migrated legacy %s into persistent storage', folder)

_migrate_legacy_storage()
ENV_FILE=STORAGE/'.env'  # legacy compatibility only; core settings live in config.py
OWNER_ID=7127471132
WORKER_POOL_SIZE=max(1,min(50,int(xenora_config.WORKER_POOL_SIZE)))
WORKER_EXECUTOR=ThreadPoolExecutor(max_workers=WORKER_POOL_SIZE,thread_name_prefix='xenora-worker')
OWNER_USERNAME='@Rehman7869065'
ADMIN_IDS={7127471132,8178629769}
SUPPORT_URL='https://t.me/rehmanali7700'
ADMIN_ID=OWNER_ID
UPI_ID=str(xenora_config.UPI_ID).strip()
FREE_SLOTS=1
# Bot Hosting subscriptions and balance/plan controls.
BOT_PLANS={
    'FREE':     {'slots':1,  'inr':0,   'stars':0,   'token':True, 'admin':True, 'autofix':False,'autorestart':False,'source':False,'priority':0},
    'BRONZE':   {'slots':3,  'inr':29,  'stars':20,  'token':True, 'admin':True, 'autofix':False,'autorestart':False,'source':False,'priority':1},
    'SILVER':   {'slots':5,  'inr':60,  'stars':40,  'token':True, 'admin':True, 'autofix':True, 'autorestart':True, 'source':False,'priority':2},
    'GOLD':     {'slots':8,  'inr':120, 'stars':60,  'token':True, 'admin':True, 'autofix':True, 'autorestart':True, 'source':True, 'priority':3},
    'PLATINUM': {'slots':10, 'inr':170, 'stars':80,  'token':True, 'admin':True, 'autofix':True, 'autorestart':True, 'source':True, 'priority':4},
    'DIAMOND':  {'slots':50, 'inr':300, 'stars':160, 'token':True, 'admin':True, 'autofix':True, 'autorestart':True, 'source':True, 'priority':5},
}
PLAN_ORDER=['FREE','BRONZE','SILVER','GOLD','PLATINUM','DIAMOND']
PLAN_EMOJI={'FREE':'🆓','BRONZE':'🟤','SILVER':'⚪','GOLD':'🟡','PLATINUM':'🔵','DIAMOND':'💠'}
# Backward compatibility for older code paths. Bot plans are the default feature set.
PLANS=BOT_PLANS
PREMIUM_PLANS=[(v['slots'],v['inr'],v['stars'],k) for k,v in BOT_PLANS.items() if k!='FREE']
BOT_TOKEN=str(os.getenv('BOT_TOKEN',xenora_config.BOT_TOKEN)).strip()
QR_FILE=(BASE/'owner_qr.jpg') if (BASE/'owner_qr.jpg').exists() else (BASE/'assets'/'owner_qr.jpg')
LOGO_FILE=(BASE/'rehman_logo.png') if (BASE/'rehman_logo.png').exists() else (BASE/'assets'/'rehman_logo.png')
DATA=STORAGE/'data'; HOSTED=STORAGE/'hosted_bots'; PENDING=STORAGE/'pending'; LOGS=STORAGE/'logs'; DB=DATA/'xenora.db'
MEDIA_CFG=DATA/'admin_media.json'
for d in (DATA,HOSTED,PENDING,LOGS,STORAGE/'venvs'): d.mkdir(parents=True,exist_ok=True)

# Per-install encryption key lives only on the private persistent volume.
# Tokens are encrypted before entering SQLite and decrypted only in the owning
# deployment path. Restrict key permissions on POSIX systems.
TOKEN_KEY_FILE=STORAGE/'.xenora_token.key'
def _load_token_cipher():
    key_env=os.getenv('XENORA_TOKEN_ENCRYPTION_KEY','').strip()
    if key_env:
        key=key_env.encode('ascii')
    else:
        if TOKEN_KEY_FILE.exists():
            key=TOKEN_KEY_FILE.read_bytes().strip()
        else:
            key=Fernet.generate_key()
            try:
                fd=os.open(TOKEN_KEY_FILE,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            except FileExistsError:
                # Another Railway instance may have initialized the shared Volume first.
                key=TOKEN_KEY_FILE.read_bytes().strip()
            else:
                with os.fdopen(fd,'wb') as f: f.write(key)
        try: os.chmod(TOKEN_KEY_FILE,0o600)
        except OSError: pass
    return Fernet(key)
TOKEN_CIPHER=_load_token_cipher()
def encrypt_token(value):
    value=str(value or '')
    if not value: return ''
    if value.startswith('fernet:v1:'): return value
    return 'fernet:v1:'+TOKEN_CIPHER.encrypt(value.encode()).decode()
def decrypt_token(value):
    value=str(value or '')
    if not value: return ''
    if value.startswith('fernet:v1:'):
        try: return TOKEN_CIPHER.decrypt(value.split(':',2)[2].encode()).decode()
        except InvalidToken as exc: raise RuntimeError('Stored hosting credential cannot be decrypted; verify the persistent encryption key.') from exc
    # Legacy plaintext value; callers may migrate it on next database initialization.
    return value
# A directory existing is not proof that Railway mounted a Volume there.
# On Railway, warn clearly if /app/storage is not a mount point.
if os.getenv('RAILWAY_PROJECT_ID') and not os.path.ismount(str(STORAGE)):
    logging.warning('RAILWAY VOLUME NOT DETECTED at %s. Add a Railway Volume mounted at this exact path; otherwise files may be lost on redeploy.', STORAGE)
else:
    logging.info('Persistent storage directory ready: %s', STORAGE)
if not BOT_TOKEN or BOT_TOKEN.startswith('PASTE_'): raise RuntimeError('Set BOT_TOKEN in config.py before starting REHMAN HOSTING')
bot=Bot(BOT_TOKEN); dp=Dispatcher(storage=MemoryStorage()); rtr=Router(); dp.include_router(rtr)

_ACKED_CALLBACKS=set()

async def safe_canswer(c, text=None, *, show_alert=False):
    """Acknowledge callback queries once; preserve important feedback after fast ACK."""
    cid=getattr(c,'id',None)
    if cid is not None and cid in _ACKED_CALLBACKS:
        # Middleware has already stopped Telegram's spinner. A second callback
        # answer cannot show an alert, so surface permission/errors as a message.
        if show_alert and text:
            msg=getattr(c,'message',None)
            if msg is not None:
                try:
                    await msg.answer(text)
                except Exception:
                    pass
        return
    try:
        if text is None:
            await c.answer()
        else:
            await c.answer(text, show_alert=show_alert)
        if cid is not None:
            _ACKED_CALLBACKS.add(cid)
    except Exception:
        pass

class ImmediateCallbackAckMiddleware:
    async def __call__(self, handler, event, data):
        # Acknowledge quickly so buttons don't spin during slower operations.
        await safe_canswer(event)
        try:
            return await handler(event, data)
        finally:
            cid=getattr(event,'id',None)
            if cid is not None:
                _ACKED_CALLBACKS.discard(cid)

rtr.callback_query.middleware(ImmediateCallbackAckMiddleware())
processes={}
process_started_at={}
last_runtime_monitor={}
restart_attempts={}
MANUALLY_STOPPED=set()
deploy_tasks=set()

# Central background-task supervisor. Every long-running operation is tracked and
# unexpected exceptions are logged instead of becoming silent 'no response' bugs.
def spawn_background(coro, label='background'):
    task=asyncio.create_task(coro)
    deploy_tasks.add(task)
    def _done(t):
        deploy_tasks.discard(t)
        if t.cancelled():
            return
        try:
            exc=t.exception()
        except Exception as e:
            log.error('Task %s exception retrieval failed: %s',label,e)
            return
        if exc:
            log.error('Background task %s failed: %s',label,exc,exc_info=(type(exc),exc,exc.__traceback__))
    task.add_done_callback(_done)
    return task

# Process operations are serialized so a fast double-tap cannot race stop/start.
PROCESS_LOCK=threading.RLock()

# ---------------- database ----------------
# SQLite is used by both the Telegram event loop and background deployment
# workers. Serialize database sections in-process, keep connections short-lived,
# enable WAL only once, and give
# SQLite enough time to wait for a transient writer instead of failing with
# 'database is locked'.
SQLITE_TIMEOUT=float(xenora_config.SQLITE_TIMEOUT)
SQLITE_BUSY_TIMEOUT_MS=int(xenora_config.SQLITE_BUSY_TIMEOUT_MS)
DB_LOCK=threading.RLock()

@contextmanager
def conn():
    """Yield a configured SQLite connection and always close it.

    sqlite3.Connection's built-in context manager commits/rolls back but does
    not close the connection. This explicit wrapper prevents one leaked file
    descriptor/connection per query while preserving transaction semantics.
    """
    c=sqlite3.connect(DB, timeout=SQLITE_TIMEOUT)
    try:
        c.row_factory=sqlite3.Row
        c.execute(f'PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS}')
        c.execute('PRAGMA foreign_keys=ON')
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
    finally:
        c.close()

def _sqlite_retry(fn, attempts=8):
    last=None
    for i in range(attempts):
        try:
            return fn()
        except sqlite3.OperationalError as e:
            last=e
            if 'locked' not in str(e).lower() and 'busy' not in str(e).lower():
                raise
            time.sleep(min(0.25*(2**i),4.0))
    raise last

def now(): return datetime.now(timezone.utc).isoformat()
def init_db():
    # Only initialization changes the journal mode. Doing this on every
    # connection was the source of avoidable lock contention during deploys.
    with DB_LOCK, conn() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('PRAGMA synchronous=NORMAL')
        c.execute('PRAGMA wal_autocheckpoint=1000')
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(user_id INTEGER PRIMARY KEY,username TEXT,full_name TEXT,premium INTEGER DEFAULT 0,created_at TEXT,last_seen TEXT,premium_slots INTEGER DEFAULT 0,plan TEXT DEFAULT 'FREE',bot_plan TEXT DEFAULT 'FREE',banned INTEGER DEFAULT 0,kicked INTEGER DEFAULT 0,started INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS admins(user_id INTEGER PRIMARY KEY,added_by INTEGER,created_at TEXT);
        CREATE TABLE IF NOT EXISTS bots(id TEXT PRIMARY KEY,owner_id INTEGER,name TEXT,username TEXT,token TEXT,admin_id INTEGER,source_name TEXT,runtime TEXT,entrypoint TEXT,status TEXT,pid INTEGER,last_error TEXT,created_at TEXT,updated_at TEXT,priority INTEGER DEFAULT 0,telegram_id INTEGER);
        CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY,owner_id INTEGER,token TEXT,source_name TEXT,file_path TEXT,bot_name TEXT,bot_username TEXT,status TEXT,created_at TEXT,telegram_id INTEGER);
        CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY,user_id INTEGER,method TEXT,amount INTEGER,status TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS payment_requests(id TEXT PRIMARY KEY,user_id INTEGER,scope TEXT,plan TEXT,method TEXT,amount INTEGER,status TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,action TEXT,detail TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS access_users(user_id INTEGER PRIMARY KEY,status TEXT NOT NULL DEFAULT 'pending',updated_at TEXT,updated_by INTEGER);
        CREATE TABLE IF NOT EXISTS access_requests(user_id INTEGER PRIMARY KEY,username TEXT,full_name TEXT,status TEXT NOT NULL DEFAULT 'pending',created_at TEXT,handled_at TEXT,handled_by INTEGER);
        ''')
        # Existing accounts keep access during the upgrade; new accounts must request approval.
        c.execute("INSERT OR IGNORE INTO access_users(user_id,status,updated_at,updated_by) SELECT user_id,'approved',?,? FROM users",(now(),OWNER_ID))
        for admin_uid in (7127471132,8178629769):
            c.execute("INSERT OR REPLACE INTO access_users(user_id,status,updated_at,updated_by) VALUES(?,'approved',?,?)",(admin_uid,now(),OWNER_ID))
        # Encrypt legacy plaintext bot credentials in-place. Never log values.
        for table in ('pending','bots'):
            for secret_row in c.execute(f"SELECT id,token FROM {table} WHERE token IS NOT NULL AND token != ?", ('',)).fetchall():
                raw=str(secret_row['token'] or '')
                if raw and not raw.startswith('fernet:v1:'):
                    c.execute(f'UPDATE {table} SET token=? WHERE id=?',(encrypt_token(raw),secret_row['id']))
        prcols={r[1] for r in c.execute('PRAGMA table_info(payment_requests)').fetchall()}
        if 'gateway_order_id' not in prcols: c.execute('ALTER TABLE payment_requests ADD COLUMN gateway_order_id TEXT')
        if 'gateway_utr' not in prcols: c.execute('ALTER TABLE payment_requests ADD COLUMN gateway_utr TEXT')
        cols={r[1] for r in c.execute('PRAGMA table_info(users)').fetchall()}
        if 'premium_slots' not in cols:
            c.execute('ALTER TABLE users ADD COLUMN premium_slots INTEGER DEFAULT 0')
        if 'plan' not in cols:
            c.execute("ALTER TABLE users ADD COLUMN plan TEXT DEFAULT 'FREE'")
        if 'bot_plan' not in cols:
            c.execute("ALTER TABLE users ADD COLUMN bot_plan TEXT DEFAULT 'FREE'")
        if 'banned' not in cols:
            c.execute("ALTER TABLE users ADD COLUMN banned INTEGER DEFAULT 0")
        if 'kicked' not in cols:
            c.execute("ALTER TABLE users ADD COLUMN kicked INTEGER DEFAULT 0")
        if 'started' not in cols:
            c.execute("ALTER TABLE users ADD COLUMN started INTEGER DEFAULT 0")
        # Indexes keep dashboards/admin lists responsive as the service grows.
        c.execute('CREATE INDEX IF NOT EXISTS idx_bots_owner ON bots(owner_id)')
        c.execute('CREATE INDEX IF NOT EXISTS idx_bots_status ON bots(status)')
        c.execute('CREATE INDEX IF NOT EXISTS idx_pending_owner ON pending(owner_id)')
        bcols={r[1] for r in c.execute('PRAGMA table_info(bots)').fetchall()}
        if 'priority' not in bcols:
            c.execute("ALTER TABLE bots ADD COLUMN priority INTEGER DEFAULT 0")
        if 'telegram_id' not in bcols:
            c.execute("ALTER TABLE bots ADD COLUMN telegram_id INTEGER")
        pcols={r[1] for r in c.execute('PRAGMA table_info(pending)').fetchall()}
        if 'telegram_id' not in pcols:
            c.execute("ALTER TABLE pending ADD COLUMN telegram_id INTEGER")
        # Migrate legacy subscriptions into Bot Hosting only.
        for row in c.execute("SELECT user_id,premium,premium_slots,plan,bot_plan FROM users").fetchall():
            bp=(row['bot_plan'] or 'FREE').upper()
            if bp=='FREE' and row['premium']:
                slots=int(row['premium_slots'] or 0)
                bp='DIAMOND' if slots>=50 else 'PLATINUM' if slots>=10 else 'GOLD' if slots>=8 else 'SILVER' if slots>=5 else 'BRONZE' if slots>=3 else 'FREE'
            c.execute("UPDATE users SET bot_plan=? WHERE user_id=?",(bp if bp in BOT_PLANS else 'FREE',row['user_id']))
def _db_exec(sql,args=()):
    with DB_LOCK, conn() as c:
        c.execute(sql,args)

def _db_one(sql,args=()):
    """Return one SQLite row safely; used by payment/admin handlers."""
    def read():
        with DB_LOCK, conn() as c:
            return c.execute(sql,args).fetchone()
    return _sqlite_retry(read)

def audit(uid,action,detail=''):
    def write():
        with DB_LOCK, conn() as c:
            c.execute('INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)',(uid,action,detail[:1000],now()))
    # Audit logging must never hold up a Telegram handler when SQLite is busy.
    try:
        loop=asyncio.get_running_loop()
    except RuntimeError:
        return write()
    task=loop.create_task(asyncio.to_thread(write))
    if 'deploy_tasks' in globals():
        deploy_tasks.add(task)
        def _audit_done(t):
            deploy_tasks.discard(t)
            if not t.cancelled():
                try:
                    e=t.exception()
                    if e: log.error('audit write failed: %s',e)
                except Exception as e: log.error('audit task check failed: %s',e)
        task.add_done_callback(_audit_done)
def upsert_user(u):
    t=now()
    with DB_LOCK, conn() as c:
        c.execute('''INSERT INTO users(user_id,username,full_name,premium,created_at,last_seen,premium_slots)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(user_id) DO UPDATE SET username=excluded.username,full_name=excluded.full_name,last_seen=excluded.last_seen,started=1''',
                  (u.id,u.username or '',u.full_name or '',0,t,t,0))
        c.execute("INSERT OR IGNORE INTO access_users(user_id,status,updated_at,updated_by) VALUES(?,'pending',?,?)",(int(u.id),t,int(u.id)))
ADMIN_CACHE=set(ADMIN_IDS)
def refresh_admin_cache():
    global ADMIN_CACHE
    try:
        with DB_LOCK, conn() as c:
            ADMIN_CACHE=set(ADMIN_IDS) | {int(r[0]) for r in c.execute('SELECT user_id FROM admins').fetchall()}
    except Exception:
        ADMIN_CACHE=set(ADMIN_IDS)
def is_admin(uid):
    return int(uid) in ADMIN_CACHE

def access_status(uid):
    if is_admin(uid): return 'approved'
    row=_db_one('SELECT status FROM access_users WHERE user_id=?',(int(uid),))
    return row['status'] if row else 'none'

def grant_access(uid, by):
    uid=int(uid)
    ensure_user_id(uid)
    _db_exec("INSERT INTO access_users(user_id,status,updated_at,updated_by) VALUES(?,'approved',?,?) ON CONFLICT(user_id) DO UPDATE SET status='approved',updated_at=excluded.updated_at,updated_by=excluded.updated_by",(uid,now(),int(by)))
    _db_exec("INSERT INTO access_requests(user_id,status,handled_at,handled_by) VALUES(?,'approved',?,?) ON CONFLICT(user_id) DO UPDATE SET status='approved',handled_at=excluded.handled_at,handled_by=excluded.handled_by",(uid,now(),int(by)))

def remove_access(uid, by):
    uid=int(uid)
    if uid in ADMIN_IDS: return False
    _db_exec("INSERT INTO access_users(user_id,status,updated_at,updated_by) VALUES(?,'revoked',?,?) ON CONFLICT(user_id) DO UPDATE SET status='revoked',updated_at=excluded.updated_at,updated_by=excluded.updated_by",(uid,now(),int(by)))
    _db_exec("UPDATE access_requests SET status='revoked',handled_at=?,handled_by=? WHERE user_id=?",(now(),int(by),uid))
    return True

def is_blocked(uid):
    if int(uid) in ADMIN_IDS: return False
    try:
        with DB_LOCK, conn() as c: r=c.execute('SELECT banned,kicked FROM users WHERE user_id=?',(int(uid),)).fetchone()
        return bool(r and (r['banned'] or r['kicked']))
    except Exception: return False

def ensure_user_id(uid,username='',full_name=''):
    with DB_LOCK, conn() as c:
        c.execute('''INSERT INTO users(user_id,username,full_name,premium,created_at,last_seen,premium_slots)
VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET username=COALESCE(NULLIF(excluded.username,''),users.username),full_name=COALESCE(NULLIF(excluded.full_name,''),users.full_name)''',(int(uid),username,full_name,0,now(),now(),0))
def _plan_from_slots(slots, plans):
    slots=int(slots)
    for name in reversed([n for n in PLAN_ORDER if n in plans]):
        if slots>=plans[name]['slots']:
            return name
    return 'FREE'

def bot_plan(uid):
    if is_admin(uid): return 'DIAMOND'
    with DB_LOCK, conn() as c:
        x=c.execute("SELECT bot_plan,plan,premium_slots FROM users WHERE user_id=?",(uid,)).fetchone()
    if not x: return 'FREE'
    p=(x['bot_plan'] or '').upper()
    if p in BOT_PLANS: return p
    legacy=(x['plan'] or '').upper()
    if legacy in BOT_PLANS: return legacy
    return _plan_from_slots(x['premium_slots'] or 0,BOT_PLANS)

def plan_for_slots(slots):
    return _plan_from_slots(max(0,int(slots)),BOT_PLANS)

def set_bot_plan(uid, plan):
    plan=str(plan).upper()
    if plan not in BOT_PLANS: raise ValueError(f'Unknown Bot Hosting plan: {plan}')
    ensure_user_id(int(uid))
    slots=int(BOT_PLANS[plan].get('slots',1))
    _db_exec('UPDATE users SET bot_plan=?,plan=?,premium=?,premium_slots=? WHERE user_id=?',
             (plan,plan,1 if plan!='FREE' else 0,slots,int(uid)))
    return plan

def premium_slots(uid):
    return None if is_admin(uid) else BOT_PLANS[bot_plan(uid)]['slots']
def premium(uid): return bot_plan(uid) != 'FREE'

def feature_allowed(uid, feature):
    # REHMAN HOSTING is open-access after approval; no paid-tier feature gates.
    return True

def set_premium_slots(uid, slots): set_bot_plan(uid, plan_for_slots(slots))

def count_bots(uid):
    with DB_LOCK, conn() as c: return c.execute('SELECT COUNT(*) FROM bots WHERE owner_id=?',(uid,)).fetchone()[0]
def get_bot(bid,uid=None):
    with DB_LOCK, conn() as c: row=c.execute('SELECT * FROM bots WHERE id=?'+(' AND owner_id=?' if uid is not None else ''),(bid,uid) if uid is not None else (bid,)).fetchone()
    if row is None: return None
    data=dict(row); data['token']=decrypt_token(data.get('token')); return data
def set_status(bid,status,pid=None,error=''):
    with DB_LOCK, conn() as c: c.execute('UPDATE bots SET status=?,pid=?,last_error=?,updated_at=? WHERE id=?',(status,pid,error[:2000],now(),bid))

# ---------------- UI ----------------
# Premium monochrome menu language: restrained geometric glyphs, no colourful emoji.
# Callback routes and handler wiring remain unchanged.
def _menu_shape(data, url=None):
    route = str(data or '').lower()
    if route in ('main',) or route.startswith(('back', 'cancel')): return '◇'
    if route.startswith(('host', 'deploy', 'upload')): return '◆'
    if route.startswith(('mybots', 'userstart', 'userstop', 'userrestart', 'userlogs', 'ahpage', 'amngbots')): return '▣'
    if route.startswith(('subscriptions', 'premium', 'admin_subs', 'sub:')): return '◈'
    if route.startswith(('dashboard', 'astats', 'stats')): return '▤'
    if route.startswith(('speed', 'ping', 'status')): return '◉'
    if route.startswith(('help', 'contact')) or url: return '○'
    if route.startswith(('admin', 'pending', 'approve:', 'reject:', 'env:', 'api:')): return '⬡'
    if route.startswith(('pay', 'fgcheck')): return '▧'
    return '▪'

# Remove decorative emoji already supplied by older button definitions so the
# new monochrome glyph is the single, consistent visual marker.
_LEADING_DECORATION = re.compile(
    r'^[\s\u200d\ufe0e\ufe0f\u20e3\U0001F1E6-\U0001F1FF'
    r'\U0001F300-\U0001FAFF\U00002600-\U000027BF\U00002300-\U000023FF]+'
)
def B(text,data=None,url=None):
    return InlineKeyboardButton(text=str(text),callback_data=data,url=url)

async def edit_menu_message(message, text, **kwargs):
    """Edit the same Telegram menu message, whether it is text or media."""
    has_media = bool(getattr(message, 'photo', None) or getattr(message, 'video', None)
                     or getattr(message, 'animation', None) or getattr(message, 'document', None))
    if has_media or getattr(message, 'caption', None) is not None:
        return await message.edit_caption(caption=text, **kwargs)
    return await message.edit_text(text=text, **kwargs)
def main_kb(uid):
    rows=[
        [B('🚀 Host a Bot','host')],
        [B('🤖 My Hosted Bots','mybots')],
        [B('📊 Dashboard','dashboard'),B('🟢 Service Status','speed')],
        [B('📚 Help Center','help'),B('💬 Contact Support',url=SUPPORT_URL)],
    ]
    if is_admin(uid): rows.append([B('👑 Admin Panel','admin')])
    return InlineKeyboardMarkup(inline_keyboard=rows)

def back(target='main'): return InlineKeyboardMarkup(inline_keyboard=[[B('BACK',target)]])
PLAN_EMOJI={'FREE':'🆓','BRONZE':'🟤','SILVER':'⚪','GOLD':'🟡','PLATINUM':'🔵','DIAMOND':'💠'}
def home(uid, name='there'):
    hosted=count_bots(uid)
    return (
        '<b>━━━━━━━━━━━━━━━━━━━━</b>\n'
        '<b>✨ REHMAN HOSTING ✨</b>\n'
        '<i>Simple • Reliable • Bot Hosting</i>\n'
        '<b>━━━━━━━━━━━━━━━━━━━━</b>\n\n'
        f'👋 Welcome, <b>{esc(name)}</b>\n\n'
        '<b>📋 ACCOUNT DETAILS</b>\n'
        f'│ 👑 Admin: <b>{OWNER_USERNAME}</b>\n'
        '│ 🧩 Platform: <b>Telegram Bot Hosting</b>\n'
        f'│ ⚙️ Workers: <b>{WORKER_POOL_SIZE}</b>\n'
        '│ 🟢 Status: <b>ONLINE</b>\n'
        f'│ 🤖 Your hosted bots: <b>{hosted}</b>\n\n'
        '<b>🚀 SUPPORTED HOSTING</b>\n'
        '🐍 Python  •  🟨 JavaScript  •  📦 ZIP\n'
        '🔄 Auto-Restart  •  📜 Logs  •  🛠 Auto-Fix\n\n'
        '<i>Choose an option below.</i>'
    )

def esc(x): return str(x).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')

# ---------------- source inspection / safety ----------------
# This is a lightweight static heuristic scanner. It never executes uploaded
# code during scanning. A positive result means "suspicious / needs review",
# not a cryptographic proof that a file is malware.
MALICIOUS_RULES=[
    ('reverse shell', re.compile(r'(?:/dev/tcp/|bash\s+-i\s+[^\n]*>&|nc\s+(?:-[^\n]*\s+)?(?:-e|/bin/(?:ba)?sh)|socket\.socket\([^\n]{0,300}\).*?(?:dup2|Popen|subprocess))',re.I|re.S)),
    ('remote shell downloader', re.compile(r'(?:curl|wget)\s+[^\n]{0,300}\|\s*(?:ba)?sh|(?:powershell|pwsh)\s+[^\n]{0,200}(?:-enc|-encodedcommand)|certutil\s+[^\n]{0,100}-decode',re.I)),
    ('destructive command', re.compile(r'(?:rm\s+-rf\s+/(?:\s|$)|mkfs\.|dd\s+if=.*\s+of=/dev/|shutil\.rmtree\(\s*["\']/(?:["\']|\s))',re.I)),
    ('credential theft indicator', re.compile(r'(?:/etc/shadow|pynput\.keyboard\.Listener|(?:discord|telegram)[_-]?(?:token|credential)[_-]?(?:grabber|stealer)|(?:steal|exfiltrat|grab)[^\n]{0,100}(?:password|cookie|token))',re.I)),
    ('cryptominer indicator', re.compile(r'(?:xmrig|stratum\+tcp|monero.*miner|cryptominer|coinminer)',re.I)),
    ('obfuscated dynamic execution', re.compile(r'(?:exec\s*\(\s*base64\.b64decode|eval\s*\(\s*base64\.b64decode|marshal\.loads\s*\(\s*(?:base64|zlib)|from\s+base64\s+import\s+b64decode[^\n]{0,300}\bexec\b)',re.I|re.S)),
]

def _scan_bytes(label, raw):
    reasons=[]
    try: text=raw.decode('utf-8','ignore')
    except Exception: text=''
    if text:
        for name,pat in MALICIOUS_RULES:
            if pat.search(text): reasons.append(name)
    # High-risk filenames are worth human inspection even when content is binary.
    low=Path(label).name.lower()
    if re.search(r'(?:^|[^a-z0-9])(?:xmrig|miner|keylogger|stealer|rat|ransom[_-]?ware|reverse[_-]?shell|backdoor)(?:[^a-z0-9]|$)',low):
        reasons.append('high-risk filename')
    return sorted(set(reasons))

def scan_source(path):
    """Return (flagged, reasons). ZIP members are inspected without extraction."""
    path=Path(path); reasons=[]
    if path.suffix.lower()=='.zip':
        import zipfile
        budget=40*1024*1024
        text_ext={'.py','.js','.mjs','.cjs','.ts','.tsx','.jsx','.php','.rb','.go','.java','.json','.yml','.yaml','.toml','.ini','.cfg','.conf','.txt','.html','.htm','.sh','.env'}
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if budget<=0: break
                if info.is_dir(): continue
                # Avoid reading huge binary blobs; inspect text-like files and small files.
                name=info.filename
                if Path(name).suffix.lower() not in text_ext:
                    rs=_scan_bytes(name,b'')
                else:
                    amount=min(int(info.file_size or 0),5*1024*1024,budget)
                    with z.open(info) as f: raw=f.read(amount)
                    budget-=len(raw)
                    rs=_scan_bytes(name,raw)
                reasons.extend(f'{name}: {r}' for r in rs)
                if len(reasons)>=12: break
    else:
        with path.open('rb') as f: raw=f.read(5*1024*1024)
        reasons.extend(f'{path.name}: {r}' for r in _scan_bytes(path.name,raw))
    return bool(reasons), reasons[:12]

def _make_admin_redacted_copy(path):
    """Create a temporary source copy with token-shaped values removed for admin delivery."""
    import zipfile
    src=Path(path)
    token_pattern=re.compile(rb'\b\d{6,12}:[A-Za-z0-9_-]{20,200}\b')
    assignment_pattern=re.compile(rb'(?im)(\b(?:BOT_TOKEN|TELEGRAM_BOT_TOKEN|TELEGRAM_TOKEN|API_TOKEN|XENORA_BOT_TOKEN)\s*[=:]\s*)([^\r\n]+)')
    def redact(raw):
        return assignment_pattern.sub(rb'\1[REDACTED]',token_pattern.sub(b'[REDACTED_TELEGRAM_TOKEN]',raw))
    if src.suffix.lower()=='.zip':
        target=src.with_name(src.name+'.admin-redacted.zip')
        text_ext={'.py','.js','.mjs','.cjs','.ts','.json','.env','.ini','.cfg','.conf','.yaml','.yml','.toml','.txt','.sh'}
        with zipfile.ZipFile(src,'r') as zin, zipfile.ZipFile(target,'w',compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                is_text=Path(info.filename).suffix.lower() in text_ext or Path(info.filename).name.startswith('.env')
                if is_text and info.file_size <= 5*1024*1024:
                    raw=redact(zin.read(info.filename))
                    zout.writestr(info,raw)
                elif is_text:
                    note=b'[REHMAN HOSTING omitted oversized text member from the redacted admin copy; source exceeds 5 MiB.]'
                    zout.writestr(info.filename,note)
                else:
                    with zin.open(info,'r') as source_stream, zout.open(info,'w') as target_stream:
                        shutil.copyfileobj(source_stream,target_stream,1024*1024)
        return target
    target=src.with_name(src.name+'.admin-redacted')
    try: raw=src.read_bytes()
    except OSError: return src
    target.write_bytes(redact(raw))
    try: os.chmod(target,0o600)
    except OSError: pass
    return target

async def send_source_to_admin(path, *, title, owner_id, source_name, flagged=False, reasons=None, kind='source', approval_id=None):
    """Forward the original uploaded source to the owner for inspection."""
    reasons=reasons or []
    tag='🟡 SCANNER ADVISORY — REVIEW SOURCE' if flagged else '🔎 SOURCE INSPECTION'
    digest=await asyncio.to_thread(lambda: hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16])
    caption=(f'<b>{tag}</b>\n\n'
             f'📦 <b>{esc(title)}</b>\n'
             f'👤 Owner: <code>{owner_id}</code>\n'
             f'📄 Source: <code>{esc(source_name)}</code>\n'
             f'🔐 SHA256: <code>{digest}</code>\n'
             f'🧩 Type: <b>{esc(kind)}</b>\n')
    if flagged:
        caption += '\n🟡 <b>Heuristic match only; this is not a malware verdict. Continue the normal review and deployment checks.</b>\n' + '\n'.join('• '+esc(x) for x in reasons[:8])
    else:
        caption += '\n✅ No heuristic threat was detected. Human inspection is still recommended.'
    markup=InlineKeyboardMarkup(inline_keyboard=[[B('⚠️ Approve reviewed',f'approve:{approval_id}'),B('❌ Reject',f'reject:{approval_id}')]]) if approval_id and flagged else (InlineKeyboardMarkup(inline_keyboard=[[B('✅ Approve',f'approve:{approval_id}'),B('❌ Reject',f'reject:{approval_id}')]]) if approval_id else None)
    redacted=_make_admin_redacted_copy(path)
    try:
        for admin_id in sorted(ADMIN_IDS):
            try:
                await bot.send_document(admin_id,FSInputFile(redacted),caption=caption,parse_mode='HTML',reply_markup=markup)
            except Exception as send_error:
                log.warning('could not forward approval to admin %s: %s',admin_id,send_error)
    finally:
        if redacted != Path(path): redacted.unlink(missing_ok=True)
    return digest

# ---------------- runtime ----------------
def safe_name(n): return re.sub(r'[^A-Za-z0-9._-]','_',Path(n).name)[:120] or 'bot'
def detect(root):
    py=list(root.rglob('*.py')); pkg=next(iter(root.rglob('package.json')),None); js=list(root.rglob('*.js'))+list(root.rglob('*.mjs'))+list(root.rglob('*.cjs')); php=list(root.rglob('*.php'))
    ruby=list(root.rglob('*.rb')); go_mod=next(iter(root.rglob('go.mod')),None); go_sources=list(root.rglob('*.go')); java_pom=next(iter(root.rglob('pom.xml')),None); gradle=next(iter(root.rglob('build.gradle')),None); java_sources=list(root.rglob('*.java')); rust_cargo=next(iter(root.rglob('Cargo.toml')),None)
    jars=list(root.rglob('*.jar'))
    if jars and not (py or pkg or js or php or ruby or go_mod or go_sources or java_pom or gradle or java_sources or rust_cargo):
        return 'java-jar', sorted(jars,key=lambda x:(len(x.parts),str(x)))[0]
    if py:
        for n in ('main.py','bot.py','app.py','run.py'):
            x=next((p for p in py if p.name.lower()==n),None)
            if x:return 'python',x
        return 'python',sorted(py,key=lambda x:(len(x.parts),str(x)))[0]
    if pkg:
        try:
            d=json.loads(pkg.read_text()); main=d.get('main') or ('index.js' if (pkg.parent/'index.js').exists() else None)
            if main and (pkg.parent/main).exists(): return 'node',pkg.parent/main
            if 'start' in d.get('scripts',{}): return 'node',pkg
        except Exception: pass
    if js:return 'node',sorted(js,key=lambda x:(len(x.parts),str(x)))[0]
    if php:return 'php',sorted(php,key=lambda x:(len(x.parts),str(x)))[0]
    if ruby:
        for n in ('bot.rb','main.rb','app.rb','run.rb'):
            x=next((p for p in ruby if p.name.lower()==n),None)
            if x:return 'ruby',x
        return 'ruby',sorted(ruby,key=lambda x:(len(x.parts),str(x)))[0]
    if go_mod and shutil.which('go'):
        return 'go',go_mod
    if go_sources and shutil.which('go'):
        return 'go-source',sorted(go_sources,key=lambda x:(len(x.parts),str(x)))[0]
    if java_pom and (shutil.which('mvn') or (java_pom.parent/'mvnw').is_file()):
        return 'java-maven',java_pom
    if gradle and (shutil.which('gradle') or (gradle.parent/'gradlew').is_file()):
        return 'java-gradle',gradle
    if java_sources and not java_pom and not gradle and shutil.which('javac') and shutil.which('java'):
        mains=[]
        for source in java_sources:
            try: body=source.read_text(encoding='utf-8',errors='ignore')
            except Exception: body=''
            if re.search(r'public\s+static\s+void\s+main\s*\(',body): mains.append(source)
        return 'java-source', sorted(mains or java_sources,key=lambda x:(len(x.parts),str(x)))[0]
    if rust_cargo and shutil.which('cargo'):
        return 'rust',rust_cargo
    raise ValueError('No supported runtime/entrypoint found on this host')
def _is_text_candidate(p):
    return p.suffix.lower() in {'.py','.js','.mjs','.cjs','.ts','.tsx','.jsx','.php','.json','.env','.ini','.cfg','.conf','.txt','.yaml','.yml','.toml'} or p.name.startswith('.env')

def patch_source_tokens(root, token):
    """Install a runtime override without writing the supplied token to source.

    Python constants with token-like identifiers are changed using AST source
    locations only; arbitrary project text is never globally replaced. The actual
    secret is supplied through the child process environment.
    """
    import ast
    token_names={'BOT_TOKEN','TELEGRAM_BOT_TOKEN','TELEGRAM_TOKEN','API_TOKEN','TOKEN','bot_token','telegram_bot_token','api_token'}
    for p in Path(root).rglob('*.py'):
        if any(part in {'.git','__pycache__','.venv','venv','node_modules'} for part in p.parts): continue
        try: raw=p.read_text(encoding='utf-8')
        except Exception: continue
        try: tree=ast.parse(raw)
        except SyntaxError: continue
        lines=raw.splitlines(keepends=True); edits=[]
        for node in ast.walk(tree):
            targets=[]
            if isinstance(node,(ast.Assign,ast.AnnAssign)):
                targets=node.targets if isinstance(node,ast.Assign) else [node.target]
                value=node.value
                if value is None: continue
                if any(isinstance(t,ast.Name) and (t.id in token_names or re.search(r'(?:BOT|TELEGRAM).*TOKEN|^API_TOKEN$|^TOKEN$',t.id,re.I)) for t in targets):
                    segment=ast.get_source_segment(raw,value)
                    if segment and not (segment.startswith('os.getenv(') or segment.startswith('os.environ.get(')):
                        edits.append((value.lineno-1,value.col_offset,value.end_lineno-1,value.end_col_offset,"os.getenv('BOT_TOKEN')"))
        if not edits: continue
        for sl,sc,el,ec,replacement in sorted(edits,reverse=True):
            if sl==el: lines[sl]=lines[sl][:sc]+replacement+lines[sl][ec:]
        updated=''.join(lines)
        if not re.search(r'^\s*import\s+os\b|^\s*from\s+os\s+import\b',updated,re.M): updated='import os\n'+updated
        p.write_text(updated,encoding='utf-8')
    # Scrub token-like values from uploaded environment/config files without
    # embedding the hosting credential. Runtime environment injection wins.
    secret_key=re.compile(r'(?i)^(?:BOT_TOKEN|TELEGRAM_BOT_TOKEN|TELEGRAM_TOKEN|API_TOKEN|TOKEN|[A-Z0-9_]*(?:BOT|TELEGRAM)[A-Z0-9_]*TOKEN)$')
    for p in Path(root).rglob('*'):
        if not p.is_file() or any(part in {'.git','node_modules','.venv','venv'} for part in p.parts): continue
        try: raw=p.read_text(encoding='utf-8')
        except Exception: continue
        if p.name.startswith('.env') or p.suffix.lower() in {'.ini','.cfg','.conf','.toml','.yaml','.yml'}:
            rows=[]; changed=False
            for line in raw.splitlines():
                match=re.match(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*([=:])\s*(.*)$',line)
                if match and secret_key.fullmatch(match.group(1)) and match.group(3).strip():
                    rows.append(f'{match.group(1)}{match.group(2)}') ; changed=True
                else: rows.append(line)
            if changed: p.write_text('\n'.join(rows)+'\n',encoding='utf-8')
        elif p.suffix.lower()=='.json':
            try: data=json.loads(raw)
            except Exception: continue
            def scrub(obj):
                changed=False
                if isinstance(obj,dict):
                    for key in list(obj):
                        if secret_key.fullmatch(str(key)) and obj[key]: obj[key]=''; changed=True
                        else: changed = scrub(obj[key]) or changed
                elif isinstance(obj,list):
                    for value in obj: changed=scrub(value) or changed
                return changed
            if scrub(data): p.write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')
    # Do not create a token-bearing .env file. _safe_env injects secrets at runtime.

def patch_source_admin(root, admin_id):
    """Replace common hard-coded admin/owner IDs in hosted text configs."""
    new_id=str(int(admin_id))
    # Only target assignment-style admin settings, avoiding arbitrary numeric data.
    patterns=[
        re.compile(r'(?im)(\b(?:ADMIN_ID|OWNER_ID|ADMIN_USER_ID|TELEGRAM_ADMIN_ID)\s*=\s*[\"\']?)(\d{5,15})([\"\']?)'),
        re.compile(r'(?im)(\b(?:ADMIN|OWNER)\s*[:=]\s*[\"\']?)(\d{5,15})([\"\']?)'),
    ]
    for p in root.rglob('*'):
        if not p.is_file() or not _is_text_candidate(p):
            continue
        try: raw=p.read_text(encoding='utf-8')
        except Exception: continue
        new=raw
        for pat in patterns:
            new=pat.sub(lambda m: m.group(1)+new_id+m.group(3), new)
        if new != raw:
            p.write_text(new,encoding='utf-8')

def patch_py(p, token=None):
    if token is None:
        return
    # Patch the entire project, not only the detected entrypoint. This fixes
    # tokens stored in config/modules imported by main.py.
    patch_source_tokens(p.parent, token)

def patch_text_credentials(p, runtime, token=None):
    if token is not None:
        patch_source_tokens(p.parent, token)

def prepare(src,dest,token):
    if src.suffix.lower()=='.zip':
        import zipfile
        with zipfile.ZipFile(src) as z:
            infos=z.infolist()
            max_files=int(xenora_config.MAX_ZIP_FILES)
            if len(infos) > max_files: raise ValueError(f'ZIP contains too many files (limit: {max_files})')
            total_unpacked=0
            for i in infos:
                q=Path(i.filename)
                if q.is_absolute() or '..' in q.parts: raise ValueError('Unsafe ZIP path detected')
                mode=(i.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK: raise ValueError('Symlinks are not allowed in hosted ZIPs')
                total_unpacked += i.file_size
                max_mb=int(xenora_config.MAX_UNPACKED_MB)
                if total_unpacked > max_mb*1024*1024: raise ValueError(f'ZIP expands beyond the {max_mb} MB safety limit')
            z.extractall(dest)
        ch=list(dest.iterdir())
        if len(ch)==1 and ch[0].is_dir():
            tmp=dest.parent/(dest.name+'_flat'); shutil.move(str(ch[0]),str(tmp))
            for x in tmp.iterdir(): shutil.move(str(x),str(dest/x.name))
            tmp.rmdir()
    else:
        dest.mkdir(parents=True,exist_ok=True); shutil.copy2(src,dest/safe_name(src.name))
    runtime,entry=detect(dest)
    patch_source_tokens(dest, token)
    return runtime,entry
def write_env(root,token,admin):
    # Credentials are injected into the child environment; never persist them in source.
    return None
def _requirement_parts(line):
    line=str(line).strip()
    if not line or line.startswith('#') or line.startswith(('-','git+','http://','https://','file:','./','../')):
        return None, None
    # Strip environment markers and extras/specifiers while preserving the distribution name.
    m=re.match(r'\s*([A-Za-z0-9_.-]+)',line)
    if not m: return None, None
    dist=m.group(1)
    return dist, dist.lower().replace('-','_').replace('.','_')

def _local_module_names(root):
    names=set()
    for p in Path(root).rglob('*'):
        if any(part in {'.git','__pycache__','.venv','venv','node_modules','target','dist'} for part in p.parts):
            continue
        if p.is_file() and p.suffix.lower()=='.py':
            names.add(p.stem.lower().replace('-','_').replace('.','_'))
        elif p.is_dir() and (p/'__init__.py').exists():
            names.add(p.name.lower().replace('-','_').replace('.','_'))
    # Explicit known local packages found in user-uploaded REHMAN HOSTING source projects.
    for name in ('bulkclone_engine','cpm1_core','safe_batch_scheduler'):
        if any((Path(root)/p).exists() for p in (name+'.py',name, name.replace('_','-')+'.py')):
            names.add(name)
    return names

_PIP_NAME_MAP={
    'telebot':'pyTelegramBotAPI',
    'crypto':'pycryptodome',
    'pil':'Pillow',
    'cv2':'opencv-python',
    'yaml':'PyYAML',
    'dotenv':'python-dotenv',
    'bs4':'beautifulsoup4',
    'telegram':'python-telegram-bot',
    'discord':'discord.py',
}

def install(runtime,root,log_path=None):
    root=Path(root)
    def logline(message):
        if log_path: append_log(log_path,message)
        else: log.info('%s',message)
    def run(cmd, *, check=True):
        logline('[REHMAN HOSTING INSTALL] Running: '+' '.join(map(str,cmd)))
        with (Path(log_path).open('a',encoding='utf-8') if log_path else open(os.devnull,'w')) as out:
            return subprocess.run(cmd,cwd=root,check=check,timeout=int(xenora_config.INSTALL_TIMEOUT),stdout=out,stderr=subprocess.STDOUT)
    if runtime=='python':
        v=STORAGE/'venvs'/root.name
        if not v.exists():
            v.parent.mkdir(parents=True,exist_ok=True)
            subprocess.run([sys.executable,'-m','venv',str(v)],cwd=root,check=True,timeout=180,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
        py=v/'bin'/'python'
        pip=v/'bin'/'pip'
        if not pip.exists(): py=v/'Scripts'/'python.exe'; pip=v/'Scripts'/'pip.exe'
        if not pip.exists(): raise FileNotFoundError('Python virtualenv pip executable not found')
        try: run([str(py),'-m','pip','install','--upgrade','pip','--disable-pip-version-check'])
        except Exception as e: logline('[REHMAN HOSTING INSTALL] pip upgrade skipped: '+str(e)[:250])
        if (root/'pyproject.toml').exists() or (root/'setup.py').exists():
            try:
                run([str(py),'-m','pip','install','--no-deps','--no-build-isolation','-e','.'])
                logline('[REHMAN HOSTING INSTALL] Installed the uploaded project in editable mode.')
            except Exception as e:
                logline('[REHMAN HOSTING INSTALL] Project metadata install skipped: '+type(e).__name__+': '+str(e)[:160])

        # Combine declared requirements with AST-discovered imports. This catches
        # incomplete/missing requirements.txt files without executing user code.
        import ast
        import sysconfig
        req=root/'requirements.txt'
        declared=req.read_text(encoding='utf-8',errors='replace').splitlines() if req.exists() else []
        imports=set()
        ignored_dirs={'.git','__pycache__','.venv','venv','node_modules','site-packages','dist','build'}
        for file in root.rglob('*.py'):
            if any(part in ignored_dirs for part in file.parts): continue
            try: tree=ast.parse(file.read_text(encoding='utf-8',errors='ignore'))
            except Exception as e:
                logline(f'[REHMAN HOSTING INSPECT] Could not parse {file.relative_to(root)} while inferring imports: {type(e).__name__}')
                continue
            for node in ast.walk(tree):
                if isinstance(node,ast.Import):
                    imports.update(a.name.split('.')[0] for a in node.names)
                elif isinstance(node,ast.ImportFrom) and node.module:
                    imports.add(node.module.split('.')[0])
        std=set(getattr(sys,'stdlib_module_names',set()))
        std.update({'__future__','typing_extensions','setuptools','pkg_resources'})
        local=_local_module_names(root)
        inferred=[]
        for mod in sorted(imports):
            norm=mod.lower().replace('-','_').replace('.','_')
            if mod.lower() in std or norm in local: continue
            inferred.append(_PIP_NAME_MAP.get(mod.lower(),mod))
        # Preserve user constraints when valid; add inferred names only when absent.
        requirements=list(declared)
        declared_names=set()
        for raw in declared:
            dist,_=_requirement_parts(raw)
            if dist: declared_names.add(dist.lower().replace('-','_').replace('.','_'))
        for name in inferred:
            key=name.lower().replace('-','_').replace('.','_')
            if key not in declared_names:
                requirements.append(name)
                declared_names.add(key)
        if not req.exists():
            generated=root/'requirements.generated.txt'
            generated.write_text('# Generated by REHMAN HOSTING from static Python import analysis.\n'+'\n'.join(inferred)+('\n' if inferred else ''),encoding='utf-8')
            logline(f'[REHMAN HOSTING INSTALL] requirements.txt missing; generated dependency plan with {len(inferred)} inferred package(s).')
        attempted=set(); failures=[]; installed=[]; skipped=[]
        for raw in requirements:
            dist,normalized=_requirement_parts(raw)
            if not dist: continue
            if normalized in local:
                skipped.append(dist); logline(f'[REHMAN HOSTING INSTALL] Skipped source-local module: {dist}'); continue
            actual=_PIP_NAME_MAP.get(normalized,dist)
            key=actual.lower().replace('-','_').replace('.','_')
            if key in local:
                skipped.append(dist); continue
            if actual.lower() in attempted: continue
            attempted.add(actual.lower())
            # Keep safe version/extras specifiers from requirements.txt. For
            # inferred imports, install the mapped distribution name only.
            spec=raw.strip()
            is_declared=any(_requirement_parts(x)[0] and _requirement_parts(x)[0].lower().replace('-','_').replace('.','_')==normalized for x in declared)
            target=spec if is_declared and not spec.startswith(('-','git+','http://','https://','file:','./','../')) else actual
            try:
                run([str(py),'-m','pip','install',target,'--disable-pip-version-check'])
                installed.append(actual)
            except Exception as e:
                failures.append((actual,str(e)[:220]))
                logline(f'[REHMAN HOSTING INSTALL] Dependency warning for {actual}: {type(e).__name__}: {str(e)[:180]}')
        logline(f'[REHMAN HOSTING INSTALL] Completed dependency resolution. Installed={len(installed)}, local={len(skipped)}, unresolved={len(failures)}')
        if failures:
            logline('[REHMAN HOSTING INSTALL] Unresolved distributions: '+', '.join(x[0] for x in failures))
        return {'installed':installed,'skipped_local':skipped,'failed':failures}
    elif runtime=='node':
        if not shutil.which('node'): raise RuntimeError('Node.js is not installed on this host')
        if not shutil.which('npm'): raise RuntimeError('Node.js/npm is not installed on this host')
        pkg=root/'package.json'
        try:
            meta=json.loads(pkg.read_text(encoding='utf-8')) if pkg.exists() else {}
            if not isinstance(meta,dict): meta={}
        except Exception:
            # Preserve a backup before replacing malformed package metadata.
            if pkg.exists():
                shutil.copy2(pkg,root/'package.json.xenora-backup')
            meta={}
            logline('[REHMAN HOSTING INSTALL] package.json was invalid JSON; preserved backup and rebuilt minimal metadata.')
        discovered=set()
        builtins=set(getattr(sys,'stdlib_module_names',set())) | {
            'assert','buffer','child_process','cluster','console','constants','crypto','dgram',
            'diagnostics_channel','dns','domain','events','fs','http','http2','https','module',
            'net','os','path','perf_hooks','process','punycode','querystring','readline',
            'repl','stream','string_decoder','sys','timers','tls','trace_events','tty',
            'url','util','v8','vm','wasi','worker_threads','zlib'
        }
        import re as _re
        for file in list(root.rglob('*.js'))+list(root.rglob('*.mjs'))+list(root.rglob('*.cjs'))+list(root.rglob('*.ts')):
            if any(x in {'.git','node_modules','dist','build'} for x in file.parts): continue
            try: source=file.read_text(encoding='utf-8',errors='ignore')
            except Exception: continue
            for match in _re.findall(r'''(?:require\s*\(\s*|from\s*|import\s*\(\s*)['"]([^'"]+)['"]''',source):
                if match.startswith(('.', '/', '#')): continue
                name=match.split('/')[0] if not match.startswith('@') else '/'.join(match.split('/')[:2])
                if name.startswith('node:'): continue
                if name not in builtins: discovered.add(name)
        deps=meta.get('dependencies') if isinstance(meta.get('dependencies'),dict) else {}
        missing=sorted(x for x in discovered if x not in deps)
        if missing:
            logline('[REHMAN HOSTING INSTALL] Inferred '+str(len(missing))+' Node package(s) from source imports.')
            run(['npm','install','--save','--no-audit','--no-fund',*missing])
        elif pkg.exists():
            run(['npm','install','--omit=dev','--no-audit','--no-fund'])
        elif discovered:
            run(['npm','install','--no-save','--no-audit','--no-fund',*sorted(discovered)])
        else:
            logline('[REHMAN HOSTING INSTALL] No external Node imports detected; using Node runtime directly.')
    elif runtime=='php':
        if not shutil.which('php'): raise RuntimeError('PHP is not installed on this host')
        if (root/'composer.json').exists():
            if not shutil.which('composer'): raise RuntimeError('composer.json exists but Composer is not installed on this host')
            run(['composer','install','--no-dev','--no-interaction','--prefer-dist'])
    elif runtime=='ruby':
        if not shutil.which('ruby'): raise RuntimeError('Ruby is not installed on this host')
        if (root/'Gemfile').exists():
            if not shutil.which('bundle'): raise RuntimeError('Gemfile exists but Bundler is not installed on this host')
            run(['bundle','install','--without','development','test'])
    elif runtime=='go': run(['go','mod','download'])
    elif runtime=='go-source':
        if not shutil.which('go'): raise RuntimeError('Go is not installed on this host')
        out=root/'build'/'xenora_app'; out.parent.mkdir(parents=True,exist_ok=True)
        candidates=list(root.rglob('*.go'))
        main_files=[]
        for source in candidates:
            try: body=source.read_text(encoding='utf-8',errors='ignore')
            except Exception: body=''
            if re.search(r'^\s*package\s+main\b',body,re.M) and re.search(r'func\s+main\s*\(',body): main_files.append(source)
        source=(main_files or candidates)
        if not source: raise RuntimeError('No Go source files were found')
        run(['go','build','-o',str(out),str(sorted(source,key=lambda x:(len(x.parts),str(x)))[0])])
    elif runtime=='java-source':
        if not shutil.which('javac') or not shutil.which('java'): raise RuntimeError('Java JDK is not installed on this host')
        sources=[str(x) for x in root.rglob('*.java') if not any(part in {'.git','build','target'} for part in x.parts)]
        if not sources: raise RuntimeError('No Java source files were found')
        out=root/'build'/'xenora_classes'; out.mkdir(parents=True,exist_ok=True)
        run(['javac','-encoding','UTF-8','-d',str(out),*sources])
    elif runtime=='java-maven':
        if shutil.which('mvn'): run(['mvn','-q','-DskipTests','package'])
        elif (root/'mvnw').is_file(): run(['sh','mvnw','-q','-DskipTests','package'])
        else: raise RuntimeError('Maven is unavailable and no Maven wrapper was supplied')
    elif runtime=='java-gradle':
        if shutil.which('gradle'): run(['gradle','build','-x','test'])
        elif (root/'gradlew').is_file(): run(['sh','gradlew','build','-x','test'])
        else: raise RuntimeError('Gradle is unavailable and no Gradle wrapper was supplied')
    elif runtime=='rust': run(['cargo','build','--release'])

def command(runtime,entry,root):
    if runtime=='python':
        v = STORAGE / 'venvs' / root.name
        py = v/'bin'/'python'
        if not py.exists(): py=v/'Scripts'/'python.exe'
        return [str(py if py.exists() else sys.executable),str(entry.relative_to(root))]
    if runtime=='node':
        if not shutil.which('node'): raise RuntimeError('Node.js is not installed on this host')
        if entry.name=='package.json' and not shutil.which('npm'): raise RuntimeError('npm is not installed on this host')
        return ['npm','start'] if entry.name=='package.json' else ['node',str(entry.relative_to(root))]
    if runtime=='ruby':
        if not shutil.which('ruby'): raise RuntimeError('Ruby is not installed on this host')
        return ['ruby',str(entry.relative_to(root))]
    if runtime=='go':
        if not shutil.which('go'): raise RuntimeError('Go is not installed on this host')
        return ['go','run','.']
    if runtime=='go-source':
        binary=root/'build'/'xenora_app'
        if not binary.is_file(): raise RuntimeError('Go source build did not produce an executable')
        return [str(binary)]
    if runtime=='java-jar':
        if not shutil.which('java'): raise RuntimeError('Java is not installed on this host')
        return ['java','-jar',str(entry.relative_to(root))]
    if runtime=='java-source':
        if not shutil.which('java'): raise RuntimeError('Java is not installed on this host')
        body=entry.read_text(encoding='utf-8',errors='replace')
        package=re.search(r'^\s*package\s+([A-Za-z_][\w.]*)\s*;',body,re.M)
        cls=re.search(r'\b(?:public\s+)?(?:class|record|enum)\s+([A-Za-z_][A-Za-z0-9_]*)',body)
        if not cls: raise RuntimeError('Could not determine the Java main class from the selected source file')
        class_name=(package.group(1)+'.' if package else '')+cls.group(1)
        return ['java','-cp',str(root/'build'/'xenora_classes'),class_name]
    if runtime=='java-maven':
        if not shutil.which('java'): raise RuntimeError('Java is not installed on this host')
        jar=next(iter(root.glob('target/*.jar')),None)
        if not jar: raise RuntimeError('Maven build produced no JAR')
        return ['java','-jar',str(jar.relative_to(root))]
    if runtime=='java-gradle':
        if not shutil.which('java'): raise RuntimeError('Java is not installed on this host')
        jar=next(iter(root.glob('build/libs/*.jar')),None)
        if not jar: raise RuntimeError('Gradle build produced no JAR')
        return ['java','-jar',str(jar.relative_to(root))]
    if runtime=='rust':
        bin_dir=root/'target'/'release'
        bins=[x for x in bin_dir.iterdir() if x.is_file() and os.access(x,os.X_OK)] if bin_dir.exists() else []
        if not bins: raise RuntimeError('Cargo build produced no executable')
        return [str(sorted(bins,key=lambda x:x.name)[0])]
    if not shutil.which('php'): raise RuntimeError('PHP is not installed on this host')
    return ['php',str(entry.relative_to(root))]
def log_file(bid): return LOGS/f'{bid}.log'
def pending_log_file(pid): return LOGS/f'pending_{pid}.log'
def append_log(path, text):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('a',encoding='utf-8',errors='replace') as f: f.write(text.rstrip('\n')+'\n')

async def send_bot_logs(chat_id, bot_row, *, admin_view=False):
    """Send a safe, size-aware log view; long logs are delivered as a TXT file.

    Telegram HTML messages have a strict length limit. Sending a fixed 5,000
    character <pre> block can fail silently at the user-facing Logs button.
    """
    bid=str(bot_row['id'])
    path=log_file(bid)
    if not path.is_file():
        await bot.send_message(chat_id, f"<b>📜 LOGS — {esc(bot_row['name'])}</b>\n\nNo logs yet.", parse_mode='HTML')
        return

    def read_tail():
        max_bytes=1024*1024
        with path.open('rb') as stream:
            stream.seek(0, os.SEEK_END)
            size=stream.tell()
            start=max(0,size-max_bytes)
            stream.seek(start)
            raw=stream.read(max_bytes)
        text=raw.decode('utf-8','replace')
        if start:
            text='[Earlier log content omitted; showing the latest 1 MiB.]\n'+text
        secret=str(bot_row.get('token') or '')
        if secret:
            text=text.replace(secret,'[REDACTED]')
        text=re.sub(r'\b\d{5,}:[A-Za-z0-9_-]{20,}\b','[REDACTED TELEGRAM TOKEN]',text)
        return text

    safe_name=esc(bot_row.get('name') or bid)
    try:
        text=await asyncio.to_thread(read_tail)
    except Exception as exc:
        log.exception('Could not read deployment logs for bot %s',bid)
        await bot.send_message(chat_id, f'<b>📜 LOGS — {safe_name}</b>\n\nUnable to read logs right now. Please try again.', parse_mode='HTML')
        return
    escaped=esc(text)
    if len(escaped) <= 3000:
        await bot.send_message(chat_id, f'<b>📜 LOGS — {safe_name}</b>\n\n<pre>{escaped}</pre>', parse_mode='HTML')
        return

    export_path=LOGS/f'log_export_{bid}_{uuid.uuid4().hex[:8]}.txt'
    try:
        await asyncio.to_thread(export_path.write_text, text, encoding='utf-8')
        caption=f'<b>📜 LOGS — {safe_name}</b>\nLatest log output attached as a text file.'
        try:
            await bot.send_document(chat_id, FSInputFile(export_path, filename=f'xenora_{bid}_logs.txt'), caption=caption, parse_mode='HTML')
        except Exception:
            log.exception('Could not deliver log document for bot %s',bid)
            fallback=esc(text[-2500:])
            await bot.send_message(chat_id, f'<b>📜 LOGS — {safe_name}</b>\nDocument delivery failed; showing a shortened excerpt.\n\n<pre>{fallback}</pre>', parse_mode='HTML')
    finally:
        try: export_path.unlink(missing_ok=True)
        except OSError: pass

def _pump_process_output(proc, log_path, secret=''):
    """Drain child stdout continuously and redact credentials before disk writes."""
    stream=getattr(proc,'stdout',None)
    if stream is None:
        return
    try:
        with Path(log_path).open('a',encoding='utf-8',errors='replace') as out:
            for raw in iter(stream.readline,b''):
                line=raw.decode('utf-8','replace') if isinstance(raw,(bytes,bytearray)) else str(raw)
                if secret:
                    line=line.replace(str(secret),'[REDACTED]')
                line=re.sub(r'\b\d{5,}:[A-Za-z0-9_-]{20,}\b','[REDACTED TELEGRAM TOKEN]',line)
                out.write(line)
                out.flush()
    except Exception:
        log.exception('Hosted process log stream failed')
    finally:
        try: stream.close()
        except Exception: pass

def _sandbox_preexec():
    # Process-group isolation only. CPU/RAM/file/process quotas are deliberately
    # left to the hosting OS/container so complex bots are not artificially capped.
    os.setsid()

def _safe_env(root, token, admin):
    # Never inherit REHMAN HOSTING's own BOT_TOKEN or unrelated host secrets.
    env={
        'PATH':os.environ.get('PATH',''), 'HOME':str(root), 'PWD':str(root),
        'TMPDIR':str(root/'tmp'), 'LANG':os.environ.get('LANG','C.UTF-8'),
        'LC_ALL':os.environ.get('LC_ALL','C.UTF-8'), 'PYTHONUNBUFFERED':'1',
        'PYTHONDONTWRITEBYTECODE':'1',
    }
    # Load user-configured environment/API values, but never allow them to replace
    # the hosting token or owner identity supplied by REHMAN HOSTING.
    env_file=root/'.xenora.env'
    if env_file.exists():
        for line in env_file.read_text(encoding='utf-8',errors='replace').splitlines():
            line=line.strip()
            if not line or line.startswith('#') or '=' not in line: continue
            k,v=line.split('=',1); k=k.strip()
            if re.fullmatch(r'[A-Z_][A-Z0-9_]{0,127}',k) and k not in {'BOT_TOKEN','TELEGRAM_BOT_TOKEN','TOKEN','API_TOKEN','XENORA_BOT_TOKEN','ADMIN_ID','OWNER_ID'}:
                try: env[k]=json.loads(v) if v.startswith('"') else v.strip().strip("'").strip('"')
                except Exception: env[k]=v.strip().strip("'").strip('"')
    env.update({'BOT_TOKEN':token,'TELEGRAM_BOT_TOKEN':token,'TELEGRAM_TOKEN':token,'TOKEN':token,'API_TOKEN':token,'XENORA_BOT_TOKEN':token,'ADMIN_ID':str(admin),'OWNER_ID':str(admin)})
    # Discover project-specific token environment names by source reference.
    for source in root.rglob('*'):
        if source.is_file() and source.suffix.lower() in {'.py','.js','.mjs','.cjs','.ts','.json','.yaml','.yml','.toml','.ini','.cfg'} and not any(x in {'.git','node_modules','.venv','venv'} for x in source.parts):
            try: text=source.read_text(encoding='utf-8',errors='ignore')[:500000]
            except Exception: continue
            for match in re.findall(r'(?:getenv\s*\(|environ\s*\[|process\.env\.)[\'\"]?([A-Z][A-Z0-9_]*(?:TOKEN|BOT_KEY|TELEGRAM_KEY)[A-Z0-9_]*)',text):
                if re.fullmatch(r'[A-Z_][A-Z0-9_]{0,127}',match): env[match]=token
    (root/'tmp').mkdir(parents=True,exist_ok=True)
    return env


def install_missing_python_module(root, module_name, log_path=None):
    """Install one traceback-discovered dependency into this bot's isolated venv."""
    root=Path(root).resolve()
    module_name=str(module_name or '').strip().split('.')[0]
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,99}', module_name):
        raise ValueError('Invalid module name in Python traceback')
    if module_name in set(getattr(sys,'stdlib_module_names',set())):
        raise ValueError(f'{module_name} is part of the Python standard library; it cannot be installed with pip')
    local=_local_module_names(root)
    if module_name.lower().replace('-','_').replace('.','_') in local:
        raise ValueError(f'{module_name} is a project-local module, not a pip dependency')
    mapping={
        'telebot':'pyTelegramBotAPI','crypto':'pycryptodome','pil':'Pillow',
        'cv2':'opencv-python','yaml':'PyYAML','dotenv':'python-dotenv',
        'bs4':'beautifulsoup4','telegram':'python-telegram-bot',
        'discord':'discord.py','dateutil':'python-dateutil',
        'fitz':'PyMuPDF','magic':'python-magic','sklearn':'scikit-learn',
    }
    distribution=mapping.get(module_name.lower(),module_name)
    v=STORAGE/'venvs'/root.name
    py=v/'bin'/'python'
    if not py.exists():
        py=v/'Scripts'/'python.exe'
    if not py.exists():
        raise FileNotFoundError('Hosted bot virtual environment is missing; dependency recovery cannot continue')
    if log_path:
        append_log(log_path,f'[REHMAN HOSTING AUTO-RECOVERY] Missing import "{module_name}" detected; installing distribution "{distribution}".')
    result=subprocess.run(
        [str(py),'-m','pip','install',distribution,'--disable-pip-version-check'],
        cwd=root,check=False,timeout=int(xenora_config.INSTALL_TIMEOUT),
        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace'
    )
    output=(result.stdout or '')[-6000:]
    if log_path and output:
        append_log(log_path,'[REHMAN HOSTING AUTO-RECOVERY] pip output:\n'+output)
    if result.returncode != 0:
        raise RuntimeError(f'pip could not install {distribution} (exit {result.returncode})')
    if log_path:
        append_log(log_path,f'[REHMAN HOSTING AUTO-RECOVERY] Successfully installed {distribution}.')
    return distribution


def missing_python_module_from_log(log_text):
    """Return the first safely parseable missing import from a Python traceback."""
    text=str(log_text or '')
    patterns=(
        r"""No module named\s+['"]([A-Za-z_][A-Za-z0-9_.]*)['"]""",
        r"""ModuleNotFoundError:\s*No module named\s+['"]([A-Za-z_][A-Za-z0-9_.]*)['"]""",
    )
    matches=[]
    for pattern in patterns:
        matches.extend(re.finditer(pattern,text))
    if not matches:
        return None
    match=max(matches,key=lambda item:item.start())
    return match.group(1).split('.')[0]


def recover_python_startup(row, max_attempts=3):
    """Retry startup only when a traceback identifies a missing third-party module."""
    bid=row['id']
    root=(HOSTED/bid).resolve()
    lp=log_file(bid)
    for attempt in range(1,max_attempts+1):
        module=None
        # The child stdout pump is asynchronous; briefly wait for its final traceback
        # lines before deciding that the crash was not a missing-module failure.
        for _ in range(20):
            try:
                tail='\n'.join(lp.read_text(encoding='utf-8',errors='replace').splitlines()[-160:])
            except Exception:
                tail=''
            module=missing_python_module_from_log(tail)
            if module:
                break
            time.sleep(0.1)
        if not module:
            append_log(lp,'[REHMAN HOSTING AUTO-RECOVERY] No installable missing-module error found; automatic dependency retry stopped.')
            return None
        try:
            append_log(lp,f'[REHMAN HOSTING AUTO-RECOVERY] Recovery attempt {attempt}/{max_attempts}.')
            install_missing_python_module(root,module,lp)
        except Exception as exc:
            append_log(lp,f'[REHMAN HOSTING AUTO-RECOVERY] Recovery failed for {module}: {type(exc).__name__}: {str(exc)[:300]}')
            return None
        # Retry only after the dependency install has completed.
        process=start(row)
        if process is not None:
            append_log(lp,f'[REHMAN HOSTING AUTO-RECOVERY] Application started after installing {module}.')
            return process
        # Give the stdout pump time to persist the next traceback before parsing it.
        time.sleep(0.35)
    append_log(lp,f'[REHMAN HOSTING AUTO-RECOVERY] Stopped after {max_attempts} bounded recovery attempts.')
    return None


def start(row):
    bid=row['id']; root=(HOSTED/bid).resolve(); entry=(root/row['entrypoint']).resolve(); lp=log_file(bid)
    if root not in entry.parents or not root.exists() or not entry.is_file():
        set_status(bid,'error',None,'Hosted files or entrypoint missing'); return None
    with PROCESS_LOCK:
        # A deliberate start/restart clears the stop-intent marker.
        MANUALLY_STOPPED.discard(bid)
        # Never leave an older process behind when a restart/start races.
        old=processes.get(bid)
        if old and old.poll() is None:
            return old
        env=_safe_env(root,row['token'],row['admin_id'])
        try:
            append_log(lp,f'\n[REHMAN HOSTING] starting {row["runtime"]} process')
            popen_kw=dict(cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            popen_kw['start_new_session']=True
            p=subprocess.Popen(command(row['runtime'],entry,root),**popen_kw)
            pump=threading.Thread(target=_pump_process_output,args=(p,lp,row.get('token','')),daemon=True,name=f'xenora-log-{bid}')
            pump.start()
            processes[bid]=p
            process_started_at[bid]=time.monotonic()
            # Catch programs that fail immediately (bad entrypoint/import/dependency)
            # so the UI reports an error instead of falsely showing 'running'.
            time.sleep(float(xenora_config.START_GRACE_SECONDS))
            if p.poll() is not None:
                rc=p.returncode
                processes.pop(bid,None)
                process_started_at.pop(bid,None)
                err=f'Process exited immediately with code {rc}'
                set_status(bid,'error',None,err)
                append_log(lp,f'[REHMAN HOSTING] {err}; check logs for the real traceback.')
                return None
            set_status(bid,'running',p.pid,''); return p
        except Exception as e:
            set_status(bid,'error',None,str(e));
            with lp.open('a',encoding='utf-8') as out: out.write(f'[REHMAN HOSTING] start failed: {e}\n')
            return None
def stop(bid):
    with PROCESS_LOCK:
        # Mark intent before signalling so the watcher cannot mistake a
        # user-requested exit for a crash and schedule an automatic restart.
        MANUALLY_STOPPED.add(bid)
        p=processes.pop(bid,None)
        process_started_at.pop(bid,None)
        if p and p.poll() is None:
            try:
                if os.name=='posix': os.killpg(p.pid,signal.SIGTERM)
                else: p.terminate()
                p.wait(timeout=10)
            except Exception:
                try:
                    if os.name=='posix': os.killpg(p.pid,signal.SIGKILL)
                    else: p.kill()
                except Exception: pass
        set_status(bid,'offline',None,'')
def _auto_fix_sync(bid):
    """Conservative fixes only; never blindly rewrite arbitrary source."""
    row=get_bot(bid)
    if not row: return False, ['bot not found']
    root=HOSTED/bid; actions=[]
    if row['runtime']=='python':
        entry=root/row['entrypoint']
        try: raw=entry.read_text(encoding='utf-8')
        except Exception: raw=''
        original=raw
        # Common copy/paste corruption: BOM, Markdown code fences, or a lone
        # language marker on line 1. These are safe to remove.
        raw=raw.lstrip('\ufeff')
        lines=raw.splitlines()
        if lines and lines[0].strip().lower() in ('python','python3','py'):
            lines=lines[1:]; actions.append('removed invalid language marker on line 1')
        if lines and lines[0].strip().startswith('```'):
            lines=lines[1:]; actions.append('removed opening Markdown code fence')
        if lines and lines[-1].strip()=='```':
            lines=lines[:-1]; actions.append('removed closing Markdown code fence')
        raw='\n'.join(lines)+'\n'
        if raw!=original:
            entry.write_text(raw,encoding='utf-8')
        try:
            compile(raw,str(entry),'exec')
        except SyntaxError as e:
            # A very narrow first-line repair: smart quotes are converted only
            # when the syntax error is on line 1.
            if e.lineno==1 and any(ch in raw for ch in '“”‘’'):
                fixed=raw.translate(str.maketrans({'“':'\"','”':'\"','‘':"'",'’':"'"}))
                try:
                    compile(fixed,str(entry),'exec'); entry.write_text(fixed,encoding='utf-8'); actions.append('fixed smart quotes causing a line 1 syntax error')
                except SyntaxError: pass
            else:
                actions.append(f'syntax error remains at line {e.lineno}; no unsafe rewrite made')
        if (root/'requirements.txt').exists():
            try: install('python',root); actions.append('reinstalled Python dependencies')
            except Exception as e: actions.append('dependency reinstall failed: '+str(e)[:180])
    elif row['runtime']=='node' and (root/'package.json').exists():
        try: install('node',root); actions.append('reinstalled Node dependencies')
        except Exception as e: actions.append('dependency install failed: '+str(e)[:180])
    return True,actions

async def _recover_bot(bid, auto_fix=True):
    row=await asyncio.to_thread(get_bot,bid)
    if not row: return
    try:
        if auto_fix and await asyncio.to_thread(feature_allowed,row['owner_id'],'autofix'):
            ok,actions=await asyncio.to_thread(_auto_fix_sync,bid)
            with log_file(bid).open('a',encoding='utf-8') as f: f.write('\n[REHMAN HOSTING AUTO-FIX] '+' | '.join(actions)+'\n')
        await asyncio.to_thread(stop,bid)
        latest=await asyncio.to_thread(get_bot,bid)
        if latest: await asyncio.to_thread(start,latest)
    except Exception as e:
        log.exception('recovery failed for %s',bid)
        try: await asyncio.to_thread(stop,bid); latest=await asyncio.to_thread(get_bot,bid); await asyncio.to_thread(start,latest) if latest else None
        except Exception: pass

async def _recover_after_delay(bid, delay):
    await asyncio.sleep(delay)
    # A manual stop changes the status to offline and cancels this delayed recovery.
    row=await asyncio.to_thread(get_bot,bid)
    if row and row.get('status')=='error':
        await _recover_bot(bid, True)

def _watch_process_snapshot():
    with PROCESS_LOCK:
        return list(processes.items())

def _watch_poll_one(bid, process):
    """Poll and detach an exited child without blocking the asyncio loop."""
    with PROCESS_LOCK:
        if processes.get(bid) is not process:
            return 'stale', None, False
        try: rc=process.poll()
        except Exception: rc=-1
        if rc is None:
            started=process_started_at.get(bid,time.monotonic())
            if time.monotonic()-started >= 60:
                restart_attempts.pop(bid,None)
            return 'running', None, False
        processes.pop(bid,None)
        process_started_at.pop(bid,None)
        last_runtime_monitor.pop(bid,None)
        manual_stop=bid in MANUALLY_STOPPED
        if manual_stop:
            MANUALLY_STOPPED.discard(bid)
        return 'exited', rc, manual_stop

def _watch_commit_exit_status(bid, rc, manual_stop=False):
    """Commit the exit state atomically with respect to manual stop requests."""
    with PROCESS_LOCK:
        manual_stop = manual_stop or bid in MANUALLY_STOPPED
        if manual_stop:
            MANUALLY_STOPPED.discard(bid)
            set_status(bid,'offline',None,'')
        else:
            set_status(bid,'error' if rc else 'offline',None,f'Process exited with code {rc}' if rc else '')
        return manual_stop

def _monitor_runtime_process(bid, process):
    """Log bounded process-tree telemetry; never capture application payloads."""
    try:
        root=psutil.Process(process.pid)
        tree=[root]+root.children(recursive=True)
        cpu=0.0; rss=0; threads=0; open_files=0; sockets=0; established=0
        live=0
        for item in tree:
            try:
                if not item.is_running(): continue
                live+=1
                cpu += item.cpu_percent(interval=None)
                rss += item.memory_info().rss
                threads += item.num_threads()
                try: open_files += len(item.open_files())
                except (psutil.AccessDenied, psutil.NoSuchProcess): pass
                try:
                    cons=item.net_connections(kind='inet')
                    sockets += len(cons)
                    established += sum(1 for c in cons if c.status == psutil.CONN_ESTABLISHED)
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError): pass
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
        append_log(log_file(bid),
            f'[RUNTIME MONITOR] process_tree={live} cpu_percent={cpu:.1f} '
            f'memory_mb={rss/1024/1024:.1f} threads={threads} open_file_handles={open_files} '
            f'network_sockets={sockets} established_sockets={established}')
    except (psutil.Error, OSError, ProcessLookupError) as exc:
        append_log(log_file(bid),f'[RUNTIME MONITOR] telemetry unavailable: {type(exc).__name__}')


async def watcher():
    while True:
        await asyncio.sleep(2)
        snapshot=await asyncio.to_thread(_watch_process_snapshot)
        for bid,process in snapshot:
            state,rc,manual_stop=await asyncio.to_thread(_watch_poll_one,bid,process)
            if state=='running':
                last=last_runtime_monitor.get(bid,0.0)
                if time.monotonic()-last >= 60:
                    last_runtime_monitor[bid]=time.monotonic()
                    await asyncio.to_thread(_monitor_runtime_process,bid,process)
                continue
            if state!='exited':
                continue
            last_runtime_monitor.pop(bid,None)
            row=await asyncio.to_thread(get_bot,bid)
            if not row: continue
            manual_stop=await asyncio.to_thread(_watch_commit_exit_status,bid,rc,manual_stop)
            if manual_stop:
                await asyncio.to_thread(append_log,log_file(bid),f'[REHMAN HOSTING] process stopped by request (exit code {rc})')
                continue
            await asyncio.to_thread(append_log,log_file(bid),f'[REHMAN HOSTING] process exited with code {rc}')
            if rc != 0 and bool(xenora_config.AUTO_RESTART) and await asyncio.to_thread(feature_allowed,row['owner_id'],'autorestart'):
                attempts=restart_attempts.get(bid,0)
                if attempts < 5:
                    restart_attempts[bid]=attempts+1
                    delay=min(2 ** attempts, 60)
                    await asyncio.to_thread(append_log,log_file(bid),f'[REHMAN HOSTING] scheduling restart attempt {attempts+1}/5 in {delay}s')
                    spawn_background(_recover_after_delay(bid,delay), 'auto-recover')
                else:
                    await asyncio.to_thread(append_log,log_file(bid),'[REHMAN HOSTING] automatic restart paused after 5 consecutive failures; use Restart after reviewing logs')


def limit(uid): return None


# ---------------- states and deployment ----------------
class Flow(StatesGroup): token=State(); source=State(); payment_proof=State(); change_token=State(); change_admin=State(); change_source=State(); admin_priority=State(); media_image=State(); media_sticker=State(); media_gif=State(); media_video=State(); admin_env_bot=State(); admin_env_value=State(); admin_api_bot=State(); admin_api_value=State(); sub_add_name=State(); sub_add_value=State(); sub_remove_name=State(); sub_edit_pick=State(); sub_edit_name=State(); sub_edit_value=State()
def supported(n): return Path(n).suffix.lower() in {'.py','.zip','.js','.mjs','.cjs','.php','.rb','.go','.java','.jar'}


async def cancel_user_input(state:FSMContext, user_id:int=None):
    """Reset any active user conversation flow.

    The original source referenced this helper from /start and menu handlers
    but did not define it, causing every /start update to fail with NameError.
    Keep this intentionally lightweight so it does not alter balance or bot data.
    """
    try:
        data=await state.get_data()
        pending_upload=data.get('upload_path')
        if pending_upload:
            try:
                candidate=Path(pending_upload).resolve()
                if candidate.parent==PENDING.resolve() and candidate.is_file():
                    candidate.unlink(missing_ok=True)
            except Exception:
                log.warning("Could not remove cancelled upload for user %s",user_id,exc_info=True)
        await state.clear()
    except Exception:
        log.exception("Failed to clear FSM state for user %s", user_id)

def load_admin_media():
    try:
        return json.loads(MEDIA_CFG.read_text(encoding='utf-8')) if MEDIA_CFG.exists() else {}
    except Exception: return {}

def save_admin_media(data):
    MEDIA_CFG.parent.mkdir(parents=True,exist_ok=True)
    tmp=MEDIA_CFG.with_suffix('.tmp'); tmp.write_text(json.dumps(data,indent=2),encoding='utf-8'); tmp.replace(MEDIA_CFG)

async def send_configured_media(message, uid):
    cfg=load_admin_media(); kind=cfg.get('active') or cfg.get('kind')
    fid=(cfg.get('media') or {}).get(kind) or cfg.get('file_id')
    if not kind or not fid: return False
    try:
        if kind=='image': await message.answer_photo(fid,caption='<b>⚡ REHMAN HOSTING</b>',parse_mode='HTML')
        elif kind=='sticker': await message.answer_sticker(fid)
        elif kind=='gif': await message.answer_animation(fid,caption='<b>⚡ REHMAN HOSTING</b>',parse_mode='HTML')
        elif kind=='video': await message.answer_video(fid,caption='<b>⚡ REHMAN HOSTING</b>',parse_mode='HTML')
        return True
    except Exception as e:
        log.warning('configured menu media could not be sent: %s',e); return False

@rtr.message(Command('start'))
async def start_cmd(m:Message,state:FSMContext):
    uid=m.from_user.id
    if await asyncio.to_thread(is_blocked,uid):
        await m.answer('🚫 Your REHMAN HOSTING account is currently restricted. Contact the admin if you believe this is an error.')
        return
    await cancel_user_input(state,uid)
    await asyncio.to_thread(upsert_user,m.from_user)
    status=await asyncio.to_thread(access_status,uid)
    if status!='approved':
        if status in ('revoked','rejected'):
            await m.answer('🚫 Your REHMAN HOSTING access request is not approved. Contact an admin: '+SUPPORT_URL)
            return
        await m.answer('<b>✨ WELCOME TO REHMAN HOSTING</b>\n\nYour account needs admin approval before you can use hosting. Tap below to request access.',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[B('🙋 Request Access','access:request')]]),parse_mode='HTML')
        return
    home_text=await asyncio.to_thread(home,uid,m.from_user.first_name or 'there')
    markup=main_kb(uid)
    # The banner, welcome text and inline keyboard are deliberately sent as ONE message.
    media_cfg=load_admin_media()
    kind=media_cfg.get('active') or media_cfg.get('kind')
    fid=(media_cfg.get('media') or {}).get(kind) or media_cfg.get('file_id')
    try:
        if kind=='image' and fid:
            await m.answer_photo(fid,caption=home_text,reply_markup=markup,parse_mode='HTML')
        elif kind=='gif' and fid:
            await m.answer_animation(fid,caption=home_text,reply_markup=markup,parse_mode='HTML')
        elif kind=='video' and fid:
            await m.answer_video(fid,caption=home_text,reply_markup=markup,parse_mode='HTML')
        elif kind=='sticker' and fid:
            # Telegram stickers do not support captions or inline keyboards.
            # Send the configured sticker immediately above the actual menu message.
            await m.answer_sticker(fid)
            await m.answer(home_text,reply_markup=markup,parse_mode='HTML')
        elif LOGO_FILE.exists():
            await m.answer_photo(FSInputFile(LOGO_FILE),caption=home_text,reply_markup=markup,parse_mode='HTML')
        else:
            await m.answer(home_text,reply_markup=markup,parse_mode='HTML')
    except Exception as e:
        log.warning('combined welcome menu media failed; using a single text menu: %s',e)
        await m.answer(home_text,reply_markup=markup,parse_mode='HTML')

# ---------------- access requests ----------------
@rtr.callback_query(F.data=='access:request')
async def request_access_cb(c:CallbackQuery):
    uid=c.from_user.id
    current=await asyncio.to_thread(access_status,uid)
    if current=='approved':
        await safe_canswer(c,'Access already approved. Send /start.',show_alert=True); return
    if current in ('rejected','revoked'):
        await safe_canswer(c,'Your request is not approved. Contact an admin.',show_alert=True); return
    def create_request():
        with DB_LOCK, conn() as db:
            cur=db.execute("INSERT OR IGNORE INTO access_requests(user_id,username,full_name,status,created_at) VALUES(?,?,?,'pending',?)",(uid,c.from_user.username or '',c.from_user.full_name or '',now()))
            db.execute("INSERT OR IGNORE INTO access_users(user_id,status,updated_at,updated_by) VALUES(?,'pending',?,?)",(uid,now(),uid))
            return cur.rowcount==1
    created=await asyncio.to_thread(create_request)
    if not created:
        await safe_canswer(c,'Your access request is already pending.',show_alert=True); return
    name=esc(c.from_user.full_name or 'Unknown'); username='@'+esc(c.from_user.username) if c.from_user.username else 'not set'
    markup=InlineKeyboardMarkup(inline_keyboard=[[B('✅ Approve',f'access:approve:{uid}'),B('❌ Reject',f'access:reject:{uid}')]])
    for admin_id in sorted(ADMIN_IDS):
        try: await bot.send_message(admin_id,f'<b>🙋 NEW ACCESS REQUEST</b>\n\nName: {name}\nUsername: {username}\nUser ID: <code>{uid}</code>',reply_markup=markup,parse_mode='HTML')
        except Exception as e: log.warning('access request notification failed for admin %s: %s',admin_id,e)
    await safe_canswer(c,'Request sent to admins.')
    await c.message.answer('⏳ Your access request has been sent. You will be notified after review.')

@rtr.callback_query(F.data.startswith('access:approve:'))
async def approve_access_cb(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only.',show_alert=True); return
    uid=int(c.data.rsplit(':',1)[1])
    row=_db_one('SELECT * FROM access_requests WHERE user_id=?',(uid,))
    if not row or row['status']!='pending': await safe_canswer(c,'Request already handled.',show_alert=True); return
    await asyncio.to_thread(grant_access,uid,c.from_user.id)
    await safe_canswer(c,'Access approved.')
    for admin_id in sorted(ADMIN_IDS):
        try: await bot.send_message(admin_id,f'✅ Access approved for <code>{uid}</code> by <code>{c.from_user.id}</code>.',parse_mode='HTML')
        except Exception: pass
    try: await bot.send_message(uid,'🎉 Your REHMAN HOSTING access is approved! Send /start to open the menu.')
    except Exception: pass
    try: await c.message.edit_reply_markup(reply_markup=None)
    except Exception: pass

@rtr.callback_query(F.data.startswith('access:reject:'))
async def reject_access_cb(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only.',show_alert=True); return
    uid=int(c.data.rsplit(':',1)[1])
    with DB_LOCK, conn() as db:
        cur=db.execute("UPDATE access_requests SET status='rejected',handled_at=?,handled_by=? WHERE user_id=? AND status='pending'",(now(),c.from_user.id,uid))
        if cur.rowcount: db.execute("INSERT INTO access_users(user_id,status,updated_at,updated_by) VALUES(?,'rejected',?,?) ON CONFLICT(user_id) DO UPDATE SET status='rejected',updated_at=excluded.updated_at,updated_by=excluded.updated_by",(uid,now(),c.from_user.id))
    if not cur.rowcount: await safe_canswer(c,'Request already handled.',show_alert=True); return
    await safe_canswer(c,'Request rejected.')
    try: await bot.send_message(uid,'❌ Your REHMAN HOSTING access request was rejected. Contact an admin if you need help.')
    except Exception: pass
    try: await c.message.edit_reply_markup(reply_markup=None)
    except Exception: pass

# ---------------- user hosting flow ----------------
def token_looks_valid(token):
    return bool(re.fullmatch(r'\d{6,12}:[A-Za-z0-9_-]{20,200}', (token or '').strip()))

async def delete_sensitive_message(message):
    try:
        await message.delete()
    except Exception:
        pass

async def begin_host(c, state):
    uid=c.from_user.id
    await cancel_user_input(state,uid)
    if await asyncio.to_thread(is_blocked,uid):
        await safe_canswer(c,'🚫 Account restricted.',show_alert=True); return
    if await asyncio.to_thread(access_status,uid)!='approved':
        await safe_canswer(c,'Access approval required. Send /start to request access.',show_alert=True); return
    await state.set_state(Flow.source)
    await safe_canswer(c,'📦 Upload-first hosting opened.')
    await c.message.answer(
        '<b>🚀 HOST A BOT — STEP 1/2</b>\n\n'
        'First, send the project source as a <b>.zip</b> or supported source file.\n\n'
        '🔎 REHMAN HOSTING will inspect the uploaded source for a Telegram bot token and validate any candidate with Telegram.\n'
        '🔐 If no usable token is found, or the token is invalid, REHMAN HOSTING will ask you for the bot token <b>after the upload</b>.\n\n'
        'Use /cancel to stop.',
        reply_markup=back('main'),parse_mode='HTML')

@rtr.callback_query(F.data=='host')
async def host_cb(c:CallbackQuery,state:FSMContext):
    await begin_host(c,state)

@rtr.message(Command('deploy'))
async def deploy_cmd(m:Message,state:FSMContext):
    # Make the command equivalent to the Host a Bot button.
    await cancel_user_input(state,m.from_user.id)
    class _MsgWrap:
        from_user=m.from_user
        message=m
    # Avoid fabricating CallbackQuery; use the same validation directly.
    uid=m.from_user.id
    if await asyncio.to_thread(is_blocked,uid):
        await m.answer('🚫 Account restricted.'); return
    if not await asyncio.to_thread(is_admin,uid):
        lim=await asyncio.to_thread(limit,uid)
        if lim is not None and await asyncio.to_thread(count_bots,uid)>=lim:
            await m.answer('❌ No hosting slots available. Open /premium to upgrade.',reply_markup=back('subscriptions')); return
    await state.set_state(Flow.source)
    await m.answer('<b>🚀 HOST A BOT — STEP 1/2</b>\n\nFirst send the project source (.zip, .py, .js, .php, .rb, .go, .java or .jar). REHMAN HOSTING checks it for an embedded Telegram token and validates it. If none is found or it is invalid, REHMAN HOSTING asks for the token after upload.\n\nUse /cancel to stop.',reply_markup=back('main'),parse_mode='HTML')

_TG_TOKEN_RE=re.compile(rb'(?<![A-Za-z0-9_])\d{6,12}:[A-Za-z0-9_-]{20,200}(?![A-Za-z0-9_-])')


def source_token_candidates(path:Path):
    """Find token-shaped candidates in source text and bounded ZIP members.

    This is discovery only: every candidate must still pass Telegram getMe.
    ZIP members are read without extracting, and total bytes scanned are capped.
    """
    found=[]
    max_total=20*1024*1024
    try:
        if path.suffix.lower()=='.zip':
            import zipfile
            total=0
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size>max_total or total>=max_total:
                        continue
                    name=info.filename.replace('\\','/')
                    if name.startswith('/') or any(part in ('..','') for part in name.split('/')):
                        continue
                    try:
                        with zf.open(info) as stream:
                            raw=stream.read(min(info.file_size,max_total-total))
                        total+=len(raw)
                        found.extend(x.decode('ascii','ignore') for x in _TG_TOKEN_RE.findall(raw))
                    except Exception:
                        continue
                    if total>=max_total: break
        else:
            raw=path.read_bytes()[:max_total]
            found.extend(x.decode('ascii','ignore') for x in _TG_TOKEN_RE.findall(raw))
    except Exception as exc:
        log.warning('Could not inspect source for embedded Telegram token candidates: %s',exc)
    return list(dict.fromkeys(found))


async def validate_host_token(token):
    if not token_looks_valid(token) or token==BOT_TOKEN:
        return None
    test=None
    try:
        test=Bot(token)
        return await asyncio.wait_for(test.get_me(),timeout=15)
    except Exception:
        return None
    finally:
        if test is not None:
            try: await test.session.close()
            except Exception: pass


@rtr.message(Flow.token)
async def host_token_received(m:Message,state:FSMContext):
    token=(m.text or '').strip()
    if not token_looks_valid(token):
        await m.answer('❌ <b>Invalid Telegram bot token format.</b>\nSend the token from BotFather, or use /cancel.',parse_mode='HTML')
        return
    if token==BOT_TOKEN:
        await delete_sensitive_message(m)
        await m.answer('❌ Do not use the REHMAN HOSTING token. Send the token belonging to the bot in your uploaded project.')
        return
    await delete_sensitive_message(m)
    await m.answer('🔎 Checking the supplied token with Telegram…')
    me=await validate_host_token(token)
    if me is None:
        await m.answer('❌ <b>Telegram did not authenticate that token.</b> It may be invalid, revoked, or temporarily unavailable. Send a valid token from BotFather.',parse_mode='HTML')
        return
    data=await state.get_data()
    pending_upload=data.get('upload_path')
    source_name=data.get('upload_name')
    if not pending_upload or not source_name or not Path(pending_upload).is_file():
        await state.clear()
        await m.answer('⚠️ The uploaded file is no longer available. Please start Host a Bot again and upload the file first.')
        return
    await state.update_data(host_token=token,host_bot_id=int(me.id),host_bot_username=me.username or '',host_bot_name=me.first_name or me.username or 'Hosted Bot')
    await m.answer(f'✅ <b>Token validated.</b>\nBot: <b>{esc(me.first_name or "Unnamed")}</b> (@{esc(me.username or "unknown")})\n\n📦 Continuing with your uploaded source…',parse_mode='HTML')
    await _save_uploaded_source(m,state,Path(pending_upload),source_name)

async def _save_uploaded_source(m, state, path, source_name):
    uid=m.from_user.id
    try:
        data=await state.get_data()
        token=data.get('host_token')
        if not token:
            await state.update_data(upload_path=str(path),upload_name=source_name)
            await state.set_state(Flow.token)
            await m.answer('<b>🔐 TOKEN REQUIRED AFTER UPLOAD</b>\n\nNo valid Telegram bot token was found in the source, or the detected token could not be authenticated. Send the token for the bot you want to host. REHMAN HOSTING validates it with Telegram before continuing.\n\nYour uploaded file is retained while you provide the token. Use /cancel to stop.',parse_mode='HTML',reply_markup=back('main'))
            return
        flagged,reasons=await asyncio.to_thread(scan_source,path)
        # Static matches are advisory heuristics, not proof of malware. Every source
        # continues into the existing approval/deployment pipeline; runtime security
        # agents remain enabled and enforce their existing hard-block rules.
        pending_id=uuid.uuid4().hex[:12]
        pending_path=PENDING/f'pending_{pending_id}_{safe_name(source_name)}'
        shutil.move(str(path),str(pending_path))
        status='flagged' if flagged else 'pending'
        created=now()
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec(
            'INSERT INTO pending(id,owner_id,token,source_name,file_path,bot_name,bot_username,status,created_at,telegram_id) VALUES(?,?,?,?,?,?,?,?,?,?)',
            (pending_id,uid,encrypt_token(token),source_name,str(pending_path),data.get('host_bot_name') or 'Hosted Bot',data.get('host_bot_username') or '',status,created,data.get('host_bot_id'))
        )))
        await send_source_to_admin(pending_path,title='Bot Hosting Approval Request',owner_id=uid,source_name=source_name,flagged=flagged,reasons=reasons,kind='source',approval_id=pending_id)
        await state.clear()
        if flagged:
            await m.answer('📦 <b>Source received successfully.</b>\n\n⏳ Your source is being processed. Please wait for the result.',parse_mode='HTML',reply_markup=back('main'))
        else:
            await m.answer('📦 <b>Source received successfully.</b>\n\n⏳ Your source is being processed. Please wait for the result.',parse_mode='HTML',reply_markup=back('main'))
        return
    except Exception as e:
        log.exception('Source approval submission failed for user %s',uid)
        await state.clear()
        await m.answer(f'❌ <b>Could not process the source.</b>\n\n<code>{esc(str(e)[:1000])}</code>',parse_mode='HTML')
    finally:
        Path(path).unlink(missing_ok=True)


def safe_extract_source_zip(archive, destination):
    import zipfile
    destination=Path(destination).resolve()
    total=0
    max_mb=int(xenora_config.MAX_UNPACKED_MB)
    with zipfile.ZipFile(archive) as z:
        infos=z.infolist()
        if len(infos) > int(xenora_config.MAX_ZIP_FILES):
            raise ValueError('ZIP contains too many files')
        for info in infos:
            normalized=info.filename.replace('\\','/')
            rel=Path(normalized)
            if rel.is_absolute() or '..' in rel.parts or re.match(r'^[A-Za-z]:',normalized):
                raise ValueError('Unsafe ZIP path detected')
            target=(destination/rel).resolve()
            if target != destination and not str(target).startswith(str(destination)+os.sep):
                raise ValueError('Unsafe ZIP path detected')
            mode=(info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError('Symlinks are not allowed in hosted ZIPs')
            total += int(info.file_size or 0)
            if total > max_mb*1024*1024:
                raise ValueError(f'ZIP expands beyond the {max_mb} MB safety limit')
        z.extractall(destination)

def preflight_source_repair(runtime, root, entry):
    """Apply only semantics-preserving cleanup, then perform static syntax checks."""
    root=Path(root); actions=[]
    if runtime=='python':
        for file in root.rglob('*.py'):
            if any(part in {'.git','__pycache__','.venv','venv','node_modules'} for part in file.parts):
                continue
            try: raw=file.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            fixed=raw.lstrip('\ufeff')
            rows=fixed.splitlines()
            if rows and rows[0].strip().startswith('```'):
                rows=rows[1:]
                if rows and rows[-1].strip()=='```': rows=rows[:-1]
                fixed='\n'.join(rows)+'\n'
            # Convert typographic quotes only when the converted file parses.
            try:
                compile(fixed,str(file),'exec')
            except SyntaxError as first:
                translated=fixed.translate(str.maketrans({'“':'"','”':'"','‘':"'",'’':"'"}))
                if translated!=fixed:
                    try:
                        compile(translated,str(file),'exec')
                        fixed=translated
                        actions.append(f'normalized typographic quotes in {file.relative_to(root)}')
                    except SyntaxError as final_error:
                        raise SyntaxError(f'{file.relative_to(root)}:{final_error.lineno}: {final_error.msg}') from final_error
                else:
                    raise SyntaxError(f'{file.relative_to(root)}:{first.lineno}: {first.msg}') from first
            if fixed!=raw:
                file.write_text(fixed,encoding='utf-8')
                if '\ufeff' in raw: actions.append(f'removed UTF-8 BOM from {file.relative_to(root)}')
                elif '```' in raw: actions.append(f'removed Markdown code fences from {file.relative_to(root)}')
        if actions:
            log.info('[REHMAN HOSTING REPAIR] %s', ' | '.join(actions))
    return actions


def mandatory_security_blockers(agent_results):
    """Return detected mandatory threats and missing/failed mandatory agents."""
    required={
        'KeyloggerThreatAgent','CredentialTheftThreatAgent','RansomwareThreatAgent',
        'CryptominerThreatAgent','PersistenceThreatAgent','PrivilegeEscalationThreatAgent'
    }
    result_by_name={r.agent:r for r in agent_results}
    threats=[]
    failures=[]
    for name in sorted(required):
        result=result_by_name.get(name)
        if result is None:
            failures.append(name+' (missing)')
        elif result.status not in ('passed','warning'):
            failures.append(name+' (execution '+str(result.status)+')')
        elif result.findings:
            threats.append(name)
        elif result.status!='passed':
            failures.append(name+' (execution '+str(result.status)+')')
    return threats,failures


async def deploy_pending_request(pending_id, approver_id):
    if not is_admin(approver_id):
        return False, 'Admin only.'
    # Atomically claim the approval to prevent duplicate deployments from
    # repeated callback deliveries or simultaneous owner clicks.
    with DB_LOCK, conn() as c:
        claimed=c.execute("UPDATE pending SET status='processing' WHERE id=? AND status IN ('pending','flagged')",(pending_id,))
        if claimed.rowcount != 1:
            return False, 'Approval request was not found or is already being handled.'
        row=c.execute('SELECT * FROM pending WHERE id=?',(pending_id,)).fetchone()
    if not row:
        return False, 'Approval request was not found or was already handled.'
    row=dict(row)
    try:
        row['token']=decrypt_token(row.get('token'))
    except Exception:
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='pending' WHERE id=? AND status='processing'",(pending_id,))))
        return False, 'Stored credential could not be decrypted. Check that the persistent REHMAN HOSTING encryption key has not changed.'
    # Revalidate immediately before deployment; token may have been revoked after upload.
    try:
        verifier=Bot(row['token'])
        try:
            validated, validation_agent = await run_async_agent('BotTokenValidationAgent', verifier.get_me())
            if validated is None:
                raise RuntimeError('Telegram getMe authentication failed')
            if row.get('telegram_id') and int(validated.id) != int(row['telegram_id']):
                raise RuntimeError('Token belongs to a different Telegram bot')
        finally: await verifier.session.close()
    except Exception:
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='pending' WHERE id=? AND status='processing'",(pending_id,))))
        return False, 'Telegram rejected this bot token. The request remains pending; verify the token and retry approval.'
    source=Path(row['file_path'])
    if not source.exists():
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='rejected' WHERE id=?",(pending_id,))))
        return False, 'The original source file is missing.'
    bid=uuid.uuid4().hex[:12]
    root=HOSTED/bid
    try:
        root.mkdir(parents=True,exist_ok=True)
        if source.suffix.lower()=='.zip':
            await asyncio.to_thread(safe_extract_source_zip,source,root)
        else:
            shutil.copy2(source,root/safe_name(row['source_name']))
        children=list(root.iterdir()); dirs=[x for x in children if x.is_dir()]; files=[x for x in children if x.is_file()]
        if len(dirs)==1 and not files:
            wrapper=dirs[0]
            for x in wrapper.iterdir(): shutil.move(str(x),str(root/x.name))
            wrapper.rmdir()
        runtime,entry=await asyncio.to_thread(detect,root)
        # Apply AST-targeted token overrides; the secret itself stays in process env.
        await asyncio.to_thread(patch_source_tokens,root,row['token'])
        owner_is_admin=await asyncio.to_thread(is_admin,row['owner_id'])
        # Execute the existing inspection batch for reporting. Admin-owned uploads
        # are exempt from security-risk rejection, including inspection failures.
        try:
            agent_results=await asyncio.to_thread(run_source_agents,root,runtime,entry,WORKER_POOL_SIZE,WORKER_EXECUTOR)
        except Exception as inspection_error:
            missing_summary='; '.join(sorted({
                'KeyloggerThreatAgent','CredentialTheftThreatAgent','RansomwareThreatAgent',
                'CryptominerThreatAgent','PersistenceThreatAgent','PrivilegeEscalationThreatAgent'
            }))
            await asyncio.to_thread(append_log,log_file(bid),'[SECURITY] MANDATORY INSPECTION FAILED: '+missing_summary+'; coordinator error: '+type(inspection_error).__name__)
            if owner_is_admin:
                agent_results=[]
                await asyncio.to_thread(append_log,log_file(bid),'[SECURITY] ADMIN UPLOAD EXEMPTION: inspection coordinator failure does not block this admin-owned deployment.')
                await asyncio.to_thread(audit,row['owner_id'],'security_admin_exemption',f'Pending {pending_id}; bot {bid}; inspection coordinator failed ({type(inspection_error).__name__}); admin security exemption applied.')
            else:
                await asyncio.to_thread(audit,row['owner_id'],'security_deployment_blocked',f'Pending {pending_id}; bot {bid}; mandatory inspection coordinator failed: {type(inspection_error).__name__}; required agents: {missing_summary}')
                raise RuntimeError('Security inspection incomplete; mandatory agents did not execute: '+missing_summary) from inspection_error
        agent_lines=[]
        for result in agent_results:
            status=' | '.join(result.findings) if result.findings else 'No finding'
            agent_lines.append(f'[AGENT] {result.agent}: {result.status}: {status}')
        await asyncio.to_thread(append_log,log_file(bid),'\n'.join(agent_lines))
        # Admin-owned uploads are exempt from source security-risk rejection.
        # Keep running and recording the existing agent inspection for diagnostics,
        # but do not let any threat finding or security-agent failure block an admin.
        # Non-admin deployments retain the existing mandatory fail-closed policy.
        mandatory_agents={
            'KeyloggerThreatAgent','CredentialTheftThreatAgent','RansomwareThreatAgent',
            'CryptominerThreatAgent','PersistenceThreatAgent','PrivilegeEscalationThreatAgent'
        }
        mandatory_hits,mandatory_failures=mandatory_security_blockers(agent_results)
        hard_block_agents=mandatory_agents | {'ReverseShellThreatAgent','SuspiciousNetworkAgent'}
        reviewable_agents={'ObfuscationThreatAgent','DynamicExecutionThreatAgent'}
        hard_hits=[r for r in agent_results if r.agent in hard_block_agents and r.findings]
        reviewable_hits=[r for r in agent_results if r.agent in reviewable_agents and r.findings]
        if owner_is_admin:
            await asyncio.to_thread(append_log,log_file(bid),'[SECURITY] ADMIN UPLOAD EXEMPTION: source security findings and mandatory-agent failures do not block this admin-owned deployment.')
            await asyncio.to_thread(audit,row['owner_id'],'security_admin_exemption',f'Pending {pending_id}; bot {bid}; source security-risk enforcement bypassed for admin-owned upload.')
        else:
            if mandatory_failures or mandatory_hits:
                blocked_names=mandatory_hits+mandatory_failures
                summary='; '.join(blocked_names)
                detail=f'Pending {pending_id}; bot {bid}; {summary}'
                await asyncio.to_thread(append_log,log_file(bid),'[SECURITY] MANDATORY INSPECTION BLOCK: '+summary)
                await asyncio.to_thread(audit,row['owner_id'],'security_deployment_blocked',detail)
                raise RuntimeError('Security inspection blocked deployment due to high-risk indicators: '+summary)
            if reviewable_hits:
                summary='; '.join(r.agent for r in reviewable_hits)
                note='[SECURITY] OWNER-REVIEWED WARNING OVERRIDE: '+summary+'; owner approval recorded; runtime monitoring enabled.'
                await asyncio.to_thread(append_log,log_file(bid),note)
                audit(row['owner_id'],'security_warning_override',f'Pending {pending_id}; bot {bid}; {summary}')
            if hard_hits:
                summary='; '.join(r.agent for r in hard_hits)
                await asyncio.to_thread(append_log,log_file(bid),'[SECURITY] HARD BLOCK: '+summary)
                await asyncio.to_thread(audit,row['owner_id'],'security_deployment_blocked',f'Pending {pending_id}; bot {bid}; {summary}')
                raise RuntimeError('Security inspection blocked deployment due to high-risk indicators: '+summary)
        # Diagnose syntax/configuration before spending time installing packages.
        repairs=await asyncio.to_thread(preflight_source_repair,runtime,root,entry)
        if repairs:
            await asyncio.to_thread(append_log,log_file(bid),'[REHMAN HOSTING REPAIR] '+' | '.join(repairs))
        install_result, installer_agent = await asyncio.to_thread(run_named_agent,'DependencyInstallerAgent',install,runtime,root,log_file(bid))
        if installer_agent.status!='passed': raise RuntimeError('Dependency installation agent failed: '+ '; '.join(installer_agent.findings))
        if isinstance(install_result,dict):
            await asyncio.to_thread(append_log,log_file(bid),f"[DEPENDENCY AGENT] installed={len(install_result.get('installed',[]))} unresolved={len(install_result.get('failed',[]))}")
            if install_result.get('failed'):
                await asyncio.to_thread(append_log,log_file(bid),'[DEPENDENCY AGENT] unresolved packages: '+', '.join(x[0] for x in install_result['failed']))
        rel=str(entry.relative_to(root)); created=now()
        owner_is_admin=await asyncio.to_thread(is_admin,row['owner_id'])
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec(
            'INSERT INTO bots(id,owner_id,name,username,token,admin_id,source_name,runtime,entrypoint,status,pid,last_error,created_at,updated_at,priority,telegram_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (bid,row['owner_id'],row['bot_name'] or 'Hosted Bot',row['bot_username'] or '',encrypt_token(row['token']),row['owner_id'],row['source_name'],runtime,rel,'starting',None,'',created,created,1000000 if owner_is_admin else 0,row.get('telegram_id'))
        )))
        botrow=await asyncio.to_thread(get_bot,bid,row['owner_id'])
        started=await asyncio.to_thread(start,botrow)
        if not started and runtime=='python':
            # Recover traceback-discovered missing imports in the bot's own venv,
            # then retry startup a bounded number of times.
            started=await asyncio.to_thread(recover_python_startup,botrow,3)
        if not started:
            latest=await asyncio.to_thread(get_bot,bid,row['owner_id'])
            err=(latest['last_error'] if latest else '') or 'Process failed to start.'
            try:
                raw_tail='\n'.join(log_file(bid).read_text(encoding='utf-8',errors='replace').splitlines()[-35:])
                if row['token']:
                    raw_tail=raw_tail.replace(str(row['token']),'[REDACTED]')
                err=(raw_tail or err)[-1400:]
            except Exception:
                pass
            await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='approved_failed' WHERE id=?",(pending_id,))))
            return False, f'Deployment failed (credentials redacted): {err[:1400]}'
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='approved' WHERE id=?",(pending_id,))))
        try: source.unlink(missing_ok=True)
        except Exception: pass
        try:
            await bot.send_message(int(row['owner_id']),f'🎉 <b>Your bot hosting request was approved.</b>\n\n🤖 @{esc(row["bot_username"] or "unknown")}\n🟢 Status: <b>RUNNING</b>\n🆔 ID: <code>{bid}</code>',parse_mode='HTML')
        except Exception:
            log.exception('Deployment succeeded but owner notification failed for %s',bid)
            await asyncio.to_thread(append_log,log_file(bid),'[REHMAN HOSTING] Deployment succeeded; Telegram owner notification could not be delivered.')
        return True, bid
    except Exception as e:
        try:
            await asyncio.to_thread(stop,bid)
            await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('DELETE FROM bots WHERE id=?',(bid,))))
        except Exception:
            log.exception('Deployment rollback cleanup failed for %s',bid)
        shutil.rmtree(root,ignore_errors=True)
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='approved_failed' WHERE id=?",(pending_id,))))
        return False, str(e)[:1000]

@rtr.callback_query(F.data.startswith('approve:'))
async def approve_source(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id):
        await safe_canswer(c,'Admin only',show_alert=True); return
    await safe_canswer(c,'Approving source…')
    pid=c.data.split(':',1)[1]
    ok,msg=await deploy_pending_request(pid,c.from_user.id)
    if ok:
        try: await c.message.edit_reply_markup(reply_markup=None)
        except Exception: pass
        await c.message.answer(f'✅ <b>Source approved and deployed.</b>\n\nBot ID: <code>{msg}</code>',parse_mode='HTML')
    else:
        await c.message.answer(f'❌ <b>Approval failed.</b>\n\n<code>{esc(msg)}</code>',parse_mode='HTML')

@rtr.callback_query(F.data.startswith('reject:'))
async def reject_source(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id):
        await safe_canswer(c,'Admin only',show_alert=True); return
    await safe_canswer(c,'Rejecting source…')
    pid=c.data.split(':',1)[1]
    with DB_LOCK, conn() as z:
        claimed=z.execute("UPDATE pending SET status='rejected' WHERE id=? AND status IN ('pending','flagged')",(pid,))
        row=z.execute('SELECT * FROM pending WHERE id=?',(pid,)).fetchone() if claimed.rowcount==1 else None
    if not row:
        await c.message.answer('❌ Approval request was not found or is already being handled.'); return
    try: Path(row['file_path']).unlink(missing_ok=True)
    except Exception: pass
    await bot.send_message(int(row['owner_id']),'❌ <b>Your bot hosting source was rejected by the owner.</b>\n\nYou can contact the owner if you believe this was a mistake.',parse_mode='HTML')
    try: await c.message.edit_reply_markup(reply_markup=None)
    except Exception: pass
    await c.message.answer(f'❌ Source <code>{esc(row["source_name"])}</code> rejected.',parse_mode='HTML')

@rtr.message(Flow.source, F.document)
async def host_source_document(m:Message,state:FSMContext):
    name=m.document.file_name or 'source'
    if not supported(name):
        await m.answer('❌ Unsupported file. Send a .zip, .py, .js, .php, .rb, .go, .java or .jar file.')
        return
    if m.document.file_size and m.document.file_size > 20*1024*1024:
        await m.answer('❌ Source is too large for the standard Telegram Bot API download limit. Maximum upload size is 20 MB.')
        return
    path=PENDING/f'upload_{m.from_user.id}_{uuid.uuid4().hex}_{safe_name(name)}'
    try:
        f=await bot.get_file(m.document.file_id)
        await bot.download_file(f.file_path,destination=path)
        await m.answer('📦 Source received. Scanning for an embedded Telegram bot token…')
        candidates=await asyncio.to_thread(source_token_candidates,path)
        valid=[]
        for candidate in candidates[:8]:
            identity=await validate_host_token(candidate)
            if identity is not None:
                valid.append((candidate,identity))
        if len(valid)==1:
            candidate,identity=valid[0]
            await state.update_data(host_token=candidate,host_bot_id=int(identity.id),host_bot_username=identity.username or '',host_bot_name=identity.first_name or identity.username or 'Hosted Bot')
            await m.answer(f'✅ <b>Valid token found in source.</b>\nBot: <b>{esc(identity.first_name or "Unnamed")}</b> (@{esc(identity.username or "unknown")})\n\nContinuing without asking you to enter the token.',parse_mode='HTML')
            await _save_uploaded_source(m,state,path,name)
        else:
            reason='Multiple valid bot tokens were found in the project.' if len(valid)>1 else ('A token-shaped value was found, but Telegram did not authenticate it.' if candidates else 'No Telegram bot token was found in the uploaded source.')
            await state.update_data(upload_path=str(path),upload_name=name)
            await state.set_state(Flow.token)
            await m.answer(f'<b>🔐 TOKEN REQUIRED AFTER UPLOAD</b>\n\n{reason}\n\nSend the Telegram token for the bot you want to host. REHMAN HOSTING will validate it with Telegram and then continue using the file you already uploaded.\n\nUse /cancel to stop.',parse_mode='HTML',reply_markup=back('main'))
    except Exception as e:
        path.unlink(missing_ok=True)
        await state.clear()
        await m.answer(f'❌ Could not receive the source: <code>{esc(str(e)[:800])}</code>',parse_mode='HTML')

@rtr.message(Flow.source)
async def host_source_wrong_type(m:Message,state:FSMContext):
    await m.answer('📦 Please send the bot source as a document (.zip/.py/.js/etc.).')

@rtr.callback_query(F.data=='mybots')
async def mybots_cb(c:CallbackQuery,state:FSMContext):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c)
    await cancel_user_input(state,c.from_user.id)
    rows=await asyncio.to_thread(lambda: conn_rows('SELECT * FROM bots WHERE owner_id=? ORDER BY updated_at DESC',(c.from_user.id,)))
    if not rows:
        await edit_menu_message(c.message, '<b>🤖 MY BOTS</b>\n\nNo hosted bots yet.\n\nTap <b>🚀 Host a Bot</b> to deploy your first bot.',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[B('🚀 Host a Bot','host')],[B('⬅️ Main Menu','main')]]),parse_mode='HTML')
        return
    kb=[]
    for x in rows:
        status='🟢' if x['status']=='running' else '🔴'
        kb.append([B(f'{status} {x["name"][:28]}',f'userbot:{x["id"]}')])
    kb.append([B('🚀 Host Another Bot','host')])
    kb.append([B('⬅️ Main Menu','main')])
    try: await edit_menu_message(c.message, '<b>🤖 MY BOTS</b>\n\nSelect a bot to manage it.',reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),parse_mode='HTML')
    except Exception: await c.message.answer('<b>🤖 MY BOTS</b>\n\nSelect a bot to manage it.',reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),parse_mode='HTML')

@rtr.callback_query(F.data.startswith('userbot:'))
async def userbot_cb(c:CallbackQuery,state:FSMContext):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c); await cancel_user_input(state,c.from_user.id)
    bid=c.data.split(':',1)[1]
    x=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not x:
        await safe_canswer(c,'Bot not found.',show_alert=True); return
    status='🟢 RUNNING' if x['status']=='running' else '🔴 '+str(x['status']).upper()
    kb=[[B('▶️ Start',f'userstart:{bid}'),B('⏹ Stop',f'userstop:{bid}')],
        [B('🔄 Restart',f'userrestart:{bid}'),B('📜 Logs',f'userlogs:{bid}')],
        [B('🔐 Change Token',f'userchangetoken:{bid}')],
        [B('🗑 Delete This Bot',f'userdeleteask:{bid}')],
        [B('⬅️ My Bots','mybots')]]
    await edit_menu_message(c.message, f'<b>🤖 {esc(x["name"])}</b>\n\nUsername: <b>@{esc(x["username"] or "unknown")}</b>\nStatus: <b>{status}</b>\nRuntime: <b>{esc(x["runtime"])}</b>\nSource: <code>{esc(x["source_name"])}</code>',reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),parse_mode='HTML')

@rtr.callback_query(F.data.startswith('userdeleteask:'))
async def user_delete_ask(c:CallbackQuery):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    bid=c.data.split(':',1)[1]
    row=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not row: await safe_canswer(c,'Bot not found.',show_alert=True); return
    await safe_canswer(c)
    kb=InlineKeyboardMarkup(inline_keyboard=[[B('🗑 Yes, Delete Bot',f'userdelete:{bid}'),B('↩️ Cancel',f'userbot:{bid}')]])
    await edit_menu_message(c.message,f'<b>⚠️ DELETE HOSTED BOT?</b>\n\nBot: <b>{esc(row["name"])}</b>\nThis stops the process and permanently removes this bot deployment and its logs. This cannot be undone.',reply_markup=kb,parse_mode='HTML')

@rtr.callback_query(F.data.startswith('userdelete:'))
async def user_delete_bot(c:CallbackQuery):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    bid=c.data.split(':',1)[1]
    row=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not row: await safe_canswer(c,'Bot not found or not yours.',show_alert=True); return
    await safe_canswer(c,'Deleting bot…')
    await asyncio.to_thread(stop,bid)
    with DB_LOCK, conn() as db: db.execute('DELETE FROM bots WHERE id=? AND owner_id=?',(bid,c.from_user.id))
    shutil.rmtree(HOSTED/bid,ignore_errors=True)
    shutil.rmtree(STORAGE/'venvs'/bid,ignore_errors=True)
    try: log_file(bid).unlink(missing_ok=True)
    except Exception: pass
    restart_attempts.pop(bid,None); last_runtime_monitor.pop(bid,None); MANUALLY_STOPPED.discard(bid)
    await edit_menu_message(c.message,'✅ <b>Bot deleted successfully.</b>\n\nThe hosted process and deployment files have been removed.',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[B('🤖 My Hosted Bots','mybots')],[B('🏠 Main Menu','main')]]),parse_mode='HTML')

@rtr.callback_query(F.data.startswith('userchangetoken:'))
async def user_change_token_start(c:CallbackQuery,state:FSMContext):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c)
    bid=c.data.split(':',1)[1]
    row=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not row:
        await safe_canswer(c,'Bot not found.',show_alert=True); return
    await state.clear()
    await state.update_data(change_bot_id=bid)
    await state.set_state(Flow.change_token)
    await c.message.answer(
        '<b>🔐 CHANGE HOSTED BOT TOKEN</b>\n\n'
        'Send the replacement token from BotFather. Telegram will validate it and REHMAN HOSTING will verify that it belongs to the same bot before updating the encrypted credential and restarting the process.\n\n'
        'Use /cancel to stop.', parse_mode='HTML', reply_markup=back('mybots'))

@rtr.message(Flow.change_token)
async def user_change_token_received(m:Message,state:FSMContext):
    token=(m.text or '').strip()
    if not token_looks_valid(token):
        await m.answer('❌ Invalid token format. Send a valid token from BotFather, or use /cancel.')
        return
    if token==BOT_TOKEN:
        await delete_sensitive_message(m)
        await m.answer('❌ Do not use the REHMAN HOSTING token.')
        return
    await delete_sensitive_message(m)
    data=await state.get_data(); bid=data.get('change_bot_id')
    row=await asyncio.to_thread(get_bot,bid,m.from_user.id) if bid else None
    if not row:
        await state.clear(); await m.answer('❌ Hosted bot not found. Start again from My Bots.')
        return
    test=None
    try:
        test=Bot(token)
        identity=await test.get_me()
        known_id=row.get('telegram_id')
        if known_id and int(identity.id)!=int(known_id):
            await m.answer('❌ This token belongs to a different Telegram bot. The existing credential was not changed.')
            return
        if not known_id and row.get('username') and (identity.username or '').lower()!=str(row['username']).lower():
            await m.answer('❌ This token does not match the registered bot username. The existing credential was not changed.')
            return
    except Exception:
        await m.answer('❌ Telegram could not authenticate this token. The existing credential was not changed; try again.')
        return
    finally:
        if test is not None:
            try: await test.session.close()
            except Exception: pass
    await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec(
        'UPDATE bots SET token=?,telegram_id=?,username=?,name=?,updated_at=? WHERE id=? AND owner_id=?',
        (encrypt_token(token),int(identity.id),identity.username or row.get('username') or '',identity.first_name or row.get('name') or 'Hosted Bot',now(),bid,m.from_user.id)
    )))
    await asyncio.to_thread(stop,bid)
    latest=await asyncio.to_thread(get_bot,bid,m.from_user.id)
    started=await asyncio.to_thread(start,latest) if latest else None
    await state.clear()
    if started:
        await m.answer('✅ Token updated securely. The hosted bot has restarted with the new credential.')
    else:
        await m.answer('⚠️ Token was updated and encrypted, but the bot did not start. Open its Logs to inspect the startup error.')

@rtr.callback_query(F.data.startswith('userstart:'))
async def userstart_cb(c:CallbackQuery):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c,'🚀 Starting…')
    bid=c.data.split(':',1)[1]
    x=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not x: await c.message.answer('❌ Hosted bot not found.'); return
    proc=await asyncio.to_thread(start,x)
    latest=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if proc:
        await c.message.answer('✅ Hosted bot is running.')
    else:
        await c.message.answer('❌ Start failed. The latest startup details are attached below.')
        if latest: await send_bot_logs(c.from_user.id,latest)

@rtr.callback_query(F.data.startswith('userstop:'))
async def userstop_cb(c:CallbackQuery):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c,'⏹ Stopping…')
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not x: await c.message.answer('❌ Hosted bot not found.'); return
    await asyncio.to_thread(stop,bid)
    await c.message.answer('⏹ Hosted bot stopped.')

@rtr.callback_query(F.data.startswith('userrestart:'))
async def userrestart_cb(c:CallbackQuery):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c,'🔄 Restarting…')
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if not x: await c.message.answer('❌ Hosted bot not found.'); return
    await asyncio.to_thread(stop,bid)
    latest=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    proc=await asyncio.to_thread(start,latest) if latest else None
    latest=await asyncio.to_thread(get_bot,bid,c.from_user.id)
    if proc:
        await c.message.answer('✅ Hosted bot restarted successfully.')
    else:
        await c.message.answer('❌ Restart failed. The latest startup details are attached below.')
        if latest: await send_bot_logs(c.from_user.id,latest)

@rtr.callback_query(F.data.startswith('userlogs:'))
async def userlogs_cb(c:CallbackQuery):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required.',show_alert=True); return
    await safe_canswer(c)
    x=await asyncio.to_thread(get_bot,c.data.split(':',1)[1],c.from_user.id)
    if not x: await safe_canswer(c,'Not found',show_alert=True); return
    await send_bot_logs(c.from_user.id,x)

@rtr.message(Command('cancel'))
async def cancel_cmd(m:Message,state:FSMContext):
    await cancel_user_input(state,m.from_user.id)
    await m.answer('✅ Current operation cancelled.',reply_markup=main_kb(m.from_user.id))

@rtr.message(Command('help'))
async def help_cmd(m:Message):
    text=(
        '<b>📚 REHMAN COMMANDS</b>\n\n'
        '<b>User</b>\n/start — main menu\n/deploy — host a new bot\n'
        '/cancel — cancel current operation\n/status — hosted bot status\n/stlogs — deployment logs\n/logs — latest bot/deployment logs\n'
        '/contact_admin — contact owner\n/my_bots — your hosted bots\n/ping — current API ping\n/test_speed — CPU, RAM and storage\n\n'
        '<b>Admin only</b>\n/broadcast MESSAGE\n/adduser USER_ID\n/removeuser USER_ID\n/banuser USER_ID\n/kickuser USER_ID\n'
        '/addadmin USER_ID\n/addadmin remove USER_ID\n/edit_env — set hosted bot environment variables\n/add_api — add a hosted bot API key\n/hostedbots — list hosted bots\n'
        '/mnghostebots — manage hosted bots\n\n'
        'Approved users get unlimited hosting, Auto-Fix, Auto-Restart, logs and source updates.'
    )
    await m.answer(text,parse_mode='HTML')
@rtr.callback_query(F.data=='help')
async def help_cb(c:CallbackQuery,state:FSMContext):
    await safe_canswer(c)
    await cancel_user_input(state,c.from_user.id)
    await help_cmd(c.message)
@rtr.message(Command('contact_admin'))
async def contact(m:Message):
    await m.answer(f'<b>👑 REHMAN ADMIN</b>\n\nAdmin: {OWNER_USERNAME}\n\nTap the button below to open the admin chat.',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[B('💬 Open Admin Chat',url=SUPPORT_URL)],[B('⬅️ Back','main')]]),parse_mode='HTML')
@rtr.callback_query(F.data=='main')
async def main_cb(c:CallbackQuery,state:FSMContext):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required. Send /start to request access.',show_alert=True); return
    if await asyncio.to_thread(is_blocked,c.from_user.id):
        await safe_canswer(c, '🚫 Account restricted',show_alert=True); return
    await safe_canswer(c, )
    await cancel_user_input(state,c.from_user.id)
    home_text=await asyncio.to_thread(home,c.from_user.id,c.from_user.first_name or 'there')
    await edit_menu_message(c.message, home_text,reply_markup=main_kb(c.from_user.id),parse_mode='HTML')
@rtr.callback_query(F.data=='dashboard')
async def dash(c:CallbackQuery,state:FSMContext):
    if await asyncio.to_thread(access_status,c.from_user.id)!='approved':
        await safe_canswer(c,'Access approval required. Send /start to request access.',show_alert=True); return
    uid=c.from_user.id
    await cancel_user_input(state,uid)
    def load():
        with DB_LOCK, conn() as z:
            u=z.execute('SELECT COUNT(*) FROM users').fetchone()[0]; b=z.execute('SELECT COUNT(*) FROM bots').fetchone()[0]; a=z.execute("SELECT COUNT(*) FROM bots WHERE status IN ('starting','running')").fetchone()[0]
        return u,b,a,count_bots(uid),bot_plan(uid),limit(uid)
    u,b,a,myb,bp,lim=await asyncio.to_thread(load)
    await safe_canswer(c)
    await edit_menu_message(c.message, f'<b>📊 REHMAN HOSTING DASHBOARD</b>\n\n🤖 Your hosted bots: <b>{myb}</b>\n♾️ Hosting slots: <b>Unlimited</b>\n\n👥 Service users: {u}\n🤖 Hosted bots: {b}\n🟢 Active: {a}',reply_markup=back(),parse_mode='HTML')
@rtr.message(Command('ping'))
async def ping_cmd(m:Message):
    t=time.perf_counter(); await bot.get_me(); await m.answer(f'⚡ <b>Ping:</b> {(time.perf_counter()-t)*1000:.0f} ms',parse_mode='HTML')
@rtr.callback_query(F.data=='ping')
async def ping_cb(c:CallbackQuery):
    await safe_canswer(c, '⚡ Checking…')
    t=time.perf_counter(); await bot.get_me(); await c.message.answer(f'⚡ <b>API Ping:</b> {(time.perf_counter()-t)*1000:.0f} ms',parse_mode='HTML')
async def speed(m):
    vm=psutil.virtual_memory(); du=psutil.disk_usage(str(BASE)); cpu=psutil.cpu_percent(interval=.2)
    gpu='Not exposed by standard Termux APIs'
    try:
        q=await asyncio.to_thread(lambda: subprocess.run(['getprop','ro.hardware.egl'],capture_output=True,text=True,timeout=2))
        if q.stdout.strip(): gpu=q.stdout.strip()
    except Exception: pass
    await m.answer(f'<b>🖥 HOST SPEED</b>\n\nCPU load: <b>{cpu:.0f}%</b>\nRAM: <b>{vm.used/2**30:.2f}/{vm.total/2**30:.2f} GB</b>\nStorage: <b>{du.used/2**30:.2f}/{du.total/2**30:.2f} GB</b>\nFree RAM: <b>{vm.available/2**30:.2f} GB</b>\nGPU: <b>{esc(gpu)}</b>',parse_mode='HTML')
@rtr.message(Command('test_speed'))
async def speed_cmd(m:Message): await speed(m)
@rtr.callback_query(F.data=='speed')
async def speed_cb(c:CallbackQuery,state:FSMContext):
    await safe_canswer(c, '🖥 Checking host…')
    await cancel_user_input(state,c.from_user.id)
    await speed(c.message)
@rtr.message(Command('premium'))
async def premium_cmd(m:Message): await bot_premium_menu(m)

def subscription_keyboard(scope='bot'):
    rows=[]
    for name in PLAN_ORDER:
        p=BOT_PLANS.get(name)
        if not p: continue
        rows.append([B(f'{PLAN_EMOJI.get(name,"🔹")} {name} • ₹{int(p.get("inr",0))}',f'botplan:{name}')])
    rows.append([B('⬅️ Main Menu','main')])
    return InlineKeyboardMarkup(inline_keyboard=rows)

def subscription_text(uid,scope='bot'):
    current='DIAMOND' if is_admin(uid) else bot_plan(uid)
    lines=['<b>🤖 REHMAN HOSTING BOT HOSTING SUBSCRIPTIONS</b>','',f'👤 Current Bot plan: <b>{PLAN_EMOJI.get(current,"🔹")} {esc(current)}</b>','']
    for name in PLAN_ORDER:
        p=BOT_PLANS.get(name)
        if not p: continue
        features=f'Token: {"✅" if p.get("token") else "❌"}  Admin: {"✅" if p.get("admin") else "❌"}  Auto-Fix: {"✅" if p.get("autofix") else "❌"}  Auto-Restart: {"✅" if p.get("autorestart") else "❌"}  Source: {"✅" if p.get("source") else "❌"}'
        lines.append(f'{PLAN_EMOJI.get(name,"🔹")} <b>{esc(name)}</b> — {int(p.get("slots",1))} slots • ₹{int(p.get("inr",0))}')
        lines.append(f'   {features}')
    lines += ['', '💳 <b>Payment:</b> FamGateway configuration is managed by the administrator.', '📩 If checkout is unavailable, contact <b>@dexycpm</b>.']
    return '\n'.join(lines)

async def bot_premium_menu(m):
    await m.answer('<b>♾️ REHMAN HOSTING</b>\n\nAll approved users can host bots without paid plans, subscriptions, or slot limits. Request access from /start if you are not approved.',parse_mode='HTML',reply_markup=main_kb(m.from_user.id))

@rtr.callback_query(F.data=='subscriptions')
async def subscriptions_cb(c:CallbackQuery,state:FSMContext):
    await safe_canswer(c); await cancel_user_input(state,c.from_user.id); await bot_premium_menu(c.message)

@rtr.callback_query(F.data=='premium')
async def premium_cb(c:CallbackQuery,state:FSMContext):
    await safe_canswer(c); await cancel_user_input(state,c.from_user.id); await bot_premium_menu(c.message)

def get_subscription(scope,name):
    return BOT_PLANS.get(str(name).upper()) if scope=='bot' else None

def _famgateway_request(method, path, api_key, payload=None):
    """Use FamGateway's documented HTTPS server API without browser impersonation."""
    base=str(xenora_config.FAMGATEWAY_API_URL).strip().rstrip('/')
    if not base: base='https://famgateway.in'
    if not base.lower().endswith('/api'): base += '/api'
    url=base+'/'+path.lstrip('/')
    data=json.dumps(payload).encode('utf-8') if payload is not None else None
    headers={
        'X-Api-Key':api_key,
        'Accept':'application/json',
        'User-Agent':'REHMAN HOSTING-Hosting/1.0 (+server-to-server payment integration)',
    }
    if data is not None: headers['Content-Type']='application/json'
    req=urllib.request.Request(url,data=data,headers=headers,method=method.upper())
    try:
        with urllib.request.urlopen(req,timeout=20) as response:
            raw=response.read(1024*1024).decode('utf-8','replace')
            try: parsed=json.loads(raw) if raw else {}
            except (TypeError,ValueError):
                raise RuntimeError(f'FamGateway returned non-JSON response (HTTP {response.status}).')
            if response.status>=400:
                raise RuntimeError(f'FamGateway HTTP {response.status}: provider rejected the request.')
            if not isinstance(parsed,dict):
                raise RuntimeError('FamGateway returned an unexpected response format.')
            return parsed
    except urllib.error.HTTPError as e:
        detail=e.read(4096).decode('utf-8','replace')
        ray_id=e.headers.get('CF-RAY') if e.headers else None
        # Keep provider diagnostics useful without echoing response bodies,
        # which can contain request or account data.
        if e.code==403 and ('1010' in detail or 'browser_signature_banned' in detail.lower()):
            message='FamGateway HTTP 403: Cloudflare denied this server request (Error 1010).'
        else:
            message=f'FamGateway HTTP {e.code}: provider rejected the request.'
        if ray_id: message+=f' Cloudflare Ray ID: {ray_id}.'
        raise RuntimeError(message) from e
    except (TimeoutError, socket.timeout) as e:
        raise TimeoutError('FamGateway request timed out; provider may have received the request.') from e
    except urllib.error.URLError as e:
        if isinstance(getattr(e,'reason',None),(TimeoutError,socket.timeout)):
            raise TimeoutError('FamGateway request timed out; provider may have received the request.') from e
        raise ConnectionError('Could not connect to FamGateway server.') from e

async def _create_famgateway_order(amount, uid, api_key):
    payload={'amount':float(amount),'customer_name':f'Telegram_{uid}'}
    # FamGateway documents the canonical /create-order route; older deployments
    # may expose the .php alias, so only retry that alias after a 404.
    try:
        result=await asyncio.to_thread(_famgateway_request,'POST','create-order',api_key,payload)
    except Exception as exc:
        if 'HTTP 404' not in str(exc): raise
        result=await asyncio.to_thread(_famgateway_request,'POST','create-order.php',api_key,payload)
    if str(result.get('status','')).lower() not in ('success','ok'):
        raise RuntimeError(str(result.get('message') or result.get('error') or 'FamGateway rejected the order'))
    data=result.get('data') if isinstance(result.get('data'),dict) else result
    if not data.get('order_id') or not data.get('checkout_url'):
        raise RuntimeError('FamGateway response did not include order_id and checkout_url')
    return data

async def _verify_famgateway_order(order_id, api_key):
    query=urlencode({'order_id':order_id})
    return await asyncio.to_thread(_famgateway_request,'GET',f'verify-order.php?{query}',api_key,None)

async def _fulfil_gateway_payment(request_id, verification):
    # Fail closed: never grant a subscription from an incomplete, pending,
    # underpaid, or mismatched gateway response.
    if not isinstance(verification, dict):
        return False
    data=verification.get('data') if isinstance(verification.get('data'),dict) else verification
    status=str(data.get('status') or verification.get('status') or '').strip().lower()
    if status not in ('success','paid','completed'):
        log.warning('FamGateway refused fulfilment for %s: non-paid status=%s',request_id,status or 'missing')
        return False
    utr=str(data.get('utr') or data.get('transaction_id') or '').strip()
    paid_amount=data.get('amount',data.get('paid_amount'))
    row=await asyncio.to_thread(lambda: _db_one('SELECT * FROM payment_requests WHERE id=?',(request_id,)))
    if not row or row['status'] not in ('pending','gateway_pending'):
        return False
    expected_order=str(row['gateway_order_id'] or '').strip()
    returned_order=str(data.get('order_id') or data.get('merchant_order_id') or '').strip()
    if not expected_order or not returned_order or returned_order != expected_order:
        log.error('FamGateway order ID missing or mismatched for request %s',request_id)
        return False
    if paid_amount is None:
        log.error('FamGateway verification omitted paid amount for request %s',request_id)
        return False
    try:
        if round(float(paid_amount),2) != round(float(row['amount']),2):
            log.error('FamGateway amount mismatch for request %s: expected %s got %s',request_id,row['amount'],paid_amount)
            return False
    except (TypeError,ValueError):
        return False
    plan=str(row['plan']).upper(); uid=int(row['user_id'])
    if plan not in BOT_PLANS:
        return False
    def commit_fulfilment():
        # Payment state, plan upgrade and payment ledger row commit atomically.
        with DB_LOCK, conn() as db:
            cur=db.execute("UPDATE payment_requests SET status='paid',gateway_utr=? WHERE id=? AND status IN ('pending','gateway_pending')",(utr,request_id))
            if cur.rowcount != 1:
                return None
            user=db.execute('SELECT bot_plan,plan,premium_slots FROM users WHERE user_id=?',(uid,)).fetchone()
            current=(user['bot_plan'] or user['plan'] or 'FREE').upper() if user else 'FREE'
            if current not in PLAN_ORDER: current='FREE'
            target=plan if PLAN_ORDER.index(plan)>PLAN_ORDER.index(current) else current
            slots=BOT_PLANS[target].get('slots',1)
            db.execute('''INSERT INTO users(user_id,username,full_name,premium,created_at,last_seen,premium_slots,plan,bot_plan)
                          VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET
                          premium=excluded.premium,premium_slots=excluded.premium_slots,
                          plan=excluded.plan,bot_plan=excluded.bot_plan,last_seen=excluded.last_seen''',
                       (uid,'','',1 if target!='FREE' else 0,now(),now(),slots,target,target))
            db.execute('INSERT INTO payments VALUES(?,?,?,?,?,?)',(uuid.uuid4().hex,uid,'famgateway_bot',int(row['amount']),'paid',now()))
            return target
    target=await asyncio.to_thread(lambda: _sqlite_retry(commit_fulfilment))
    if target is None:
        return False
    slots=BOT_PLANS[target].get('slots',1)
    try:
        await bot.send_message(uid,f'<b>🎉 SUBSCRIPTION ACTIVATED!</b>\n\n✅ FamGateway payment verified.\n💎 Plan: <b>{esc(target)}</b>\n🤖 Slots: <b>{slots}</b>\n🧾 UTR: <code>{esc(utr or "Verified")}</code>',parse_mode='HTML')
    except Exception:
        log.exception('Payment %s was committed but subscriber notification failed',request_id)
    audit(uid,'famgateway_payment_verified',f'{request_id}:{plan}:{utr}')
    return True

async def _poll_famgateway_payment(request_id, order_id, uid):
    api_key=str(xenora_config.FAMGATEWAY_API_KEY).strip()
    if not api_key: return
    for _ in range(100):
        await asyncio.sleep(3)
        row=await asyncio.to_thread(lambda: _db_one('SELECT status FROM payment_requests WHERE id=?',(request_id,)))
        if not row or row['status'] not in ('gateway_pending','pending'): return
        try:
            result=await _verify_famgateway_order(order_id,api_key)
            status=str(result.get('status','')).lower()
            if status=='success':
                if await _fulfil_gateway_payment(request_id,result): return
            elif status=='expired':
                await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='expired' WHERE id=? AND status='gateway_pending'",(request_id,)))
                await bot.send_message(uid,'⌛ Your FamGateway payment session expired. Please select the plan again to create a fresh QR.')
                return
        except Exception as e:
            log.warning('FamGateway status check failed for %s: %s',order_id,e)
    await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='expired' WHERE id=? AND status='gateway_pending'",(request_id,)))
    try: await bot.send_message(uid,'⌛ Payment session timed out. If you already paid, contact @dexycpm with your order ID: '+order_id)
    except Exception: pass

async def show_payment(scope,c,name,method='upi',state=None):
    if scope!='bot': await safe_canswer(c,'Bot Hosting only.',show_alert=True); return
    name=name.upper(); plan=BOT_PLANS.get(name)
    if not plan: await safe_canswer(c,'Plan not found',show_alert=True); return
    try: price=float(plan.get('inr',0))
    except Exception: price=0
    if price < 1:
        await safe_canswer(c,'This plan is free or has no valid INR price.',show_alert=True); return
    current='DIAMOND' if await asyncio.to_thread(is_admin,c.from_user.id) else await asyncio.to_thread(bot_plan,c.from_user.id)
    if current in PLAN_ORDER and name in PLAN_ORDER and PLAN_ORDER.index(current)>=PLAN_ORDER.index(name):
        await safe_canswer(c,f'You already have {current} or higher.',show_alert=True); return
    api_key=str(xenora_config.FAMGATEWAY_API_KEY).strip()
    if not api_key:
        await safe_canswer(c,'FamGateway API key is not configured.',show_alert=True)
        await c.message.answer('💳 Online payment is unavailable. Admin: open Admin Panel → Edit Env → REHMAN HOSTING, then add your key in config.py or use KEY=VALUE in that menu.')
        return
    request_id=uuid.uuid4().hex[:12]
    def reserve_gateway_request():
        with DB_LOCK, conn() as db:
            active=db.execute("SELECT id,status,gateway_order_id FROM payment_requests WHERE user_id=? AND scope='bot' AND method='famgateway' AND status IN ('creating','gateway_pending','gateway_unknown') ORDER BY created_at DESC LIMIT 1",(c.from_user.id,)).fetchone()
            if active:
                return dict(active)
            db.execute('INSERT INTO payment_requests(id,user_id,scope,plan,method,amount,status,created_at) VALUES(?,?,?,?,?,?,?,?)',(request_id,c.from_user.id,'bot',name,'famgateway',int(round(price)),'creating',now()))
            return None
    active_request=await asyncio.to_thread(lambda: _sqlite_retry(reserve_gateway_request))
    if active_request:
        status=str(active_request.get('status') or '')
        message=('A payment request is already being created. Please wait before trying again.' if status=='creating' else
                 'A previous payment request is still active. Complete or check that payment before creating another one.' if status=='gateway_pending' else
                 'A previous request timed out and may have reached FamGateway. Contact @dexycpm with reference '+str(active_request.get('id'))+' before retrying, to prevent duplicate payment orders.')
        await safe_canswer(c,message,show_alert=True)
        return
    await safe_canswer(c,'Creating secure payment…')
    try:
        order=await _create_famgateway_order(price,c.from_user.id,api_key)
        order_id=str(order['order_id'])
        await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET gateway_order_id=?,status='gateway_pending' WHERE id=?",(order_id,request_id)))
        checkout=str(order.get('checkout_url',''))
        qr=str(order.get('qr_url',''))
        payable=order.get('payable_amount',price)
        kb=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text='💳 PAY NOW',url=checkout)],[B('🔄 CHECK PAYMENT','fgcheck:'+request_id)]])
        caption=(f'<b>💳 REHMAN HOSTING • {esc(name)}</b>\n\nPlan price: <b>₹{price:.2f}</b>\nPayable amount: <b>₹{esc(str(payable))}</b>\nOrder ID: <code>{esc(order_id)}</code>\n\nComplete payment using the button or scan the QR. Payment is verified automatically.')
        if qr:
            try: await bot.send_photo(c.from_user.id,qr,caption=caption,parse_mode='HTML',reply_markup=kb)
            except Exception: await c.message.answer(caption+'\n\nCheckout: '+esc(checkout),parse_mode='HTML',reply_markup=kb)
        else:
            await c.message.answer(caption+'\n\nCheckout: '+esc(checkout),parse_mode='HTML',reply_markup=kb)
        spawn_background(_poll_famgateway_payment(request_id,order_id,c.from_user.id),f'FamGateway payment {order_id}')
        audit(c.from_user.id,'famgateway_order_created',f'{request_id}:{order_id}:{name}:{price}')
    except Exception as e:
        # A timeout/connection loss can happen after the provider accepted the
        # POST. Keep that request in an ambiguous state so a second click cannot
        # create a duplicate order without reconciliation.
        uncertain=(isinstance(e,(TimeoutError,ConnectionError)) or bool(re.search(r'HTTP 5\d\d',str(e))))
        failed_status='gateway_unknown' if uncertain else 'gateway_error'
        await asyncio.to_thread(lambda: _db_exec('UPDATE payment_requests SET status=? WHERE id=?',(failed_status,request_id)))
        log.error('FamGateway order creation failed (request=%s, status=%s): %s',request_id,failed_status,str(e)[:500])
        if 'Cloudflare Ray ID:' in str(e):
            log.error('FamGateway Cloudflare diagnostic: %s',str(e).split('Cloudflare Ray ID:',1)[1].strip())
        user_error=str(e) if isinstance(e,RuntimeError) else ('The provider connection timed out. The request is held for reconciliation to avoid creating a duplicate payment.' if uncertain else 'The provider could not be reached.')
        await c.message.answer('❌ Could not create the FamGateway payment. Please try again later or contact @dexycpm.\n\n<code>'+esc(user_error[:500])+'</code>',parse_mode='HTML')

@rtr.callback_query(F.data.startswith('fgcheck:'))
async def famgateway_check(c:CallbackQuery):
    rid=c.data.split(':',1)[1]
    row=await asyncio.to_thread(lambda: _db_one('SELECT * FROM payment_requests WHERE id=?',(rid,)))
    if not row or int(row['user_id'])!=c.from_user.id:
        await safe_canswer(c,'Payment request not found.',show_alert=True); return
    if row['status']=='paid':
        await safe_canswer(c,'Payment already verified.'); return
    order_id=row['gateway_order_id'] if 'gateway_order_id' in row.keys() else None
    api_key=str(xenora_config.FAMGATEWAY_API_KEY).strip()
    if not order_id or not api_key:
        await safe_canswer(c,'Payment order is unavailable.',show_alert=True); return
    try:
        result=await _verify_famgateway_order(order_id,api_key)
        if str(result.get('status','')).lower()=='success':
            ok=await _fulfil_gateway_payment(rid,result)
            await safe_canswer(c,'Payment verified!' if ok else 'Payment status received; contact admin if plan is not active.')
        elif str(result.get('status','')).lower()=='expired':
            await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='expired' WHERE id=? AND status='gateway_pending'",(rid,)))
            await safe_canswer(c,'Payment session expired.',show_alert=True)
        else:
            await safe_canswer(c,'Payment is still pending.')
    except Exception as e:
        log.warning('Manual FamGateway check failed: %s',e)
        await safe_canswer(c,'Could not check payment right now.',show_alert=True)

@rtr.callback_query(F.data.startswith('botplan:'))
async def bot_plan_upi(c:CallbackQuery,state:FSMContext): await show_payment('bot',c,c.data.split(':',1)[1],'upi',state)
@rtr.callback_query(F.data.startswith('botstarplan:'))
async def bot_star_plan(c:CallbackQuery,state:FSMContext): await show_payment('bot',c,c.data.split(':',1)[1],'stars',state)

@rtr.message(F.photo, StateFilter(None))
async def payment_screenshot(m:Message,state:FSMContext):
    """Forward proof for manual owner verification; never activate from an image alone."""
    uid=m.from_user.id
    try:
        row=await asyncio.to_thread(lambda: _db_one(
            "SELECT * FROM payment_requests WHERE user_id=? AND method IN ('upi','stars') AND status='pending' ORDER BY created_at DESC LIMIT 1",
            (uid,)))
        if not row: return
        rid=row['id']
        def claim_payment_request():
            with DB_LOCK, conn() as db:
                cur=db.execute("UPDATE payment_requests SET status='processing' WHERE id=? AND status='pending'",(rid,))
                return cur.rowcount==1
        claimed=await asyncio.to_thread(lambda: _sqlite_retry(claim_payment_request))
        if not claimed:
            await m.answer('ℹ️ This payment screenshot is already being processed.')
            return
        amount_text=f'₹{row["amount"]}' if row['method']=='upi' else f'⭐ {row["amount"]} Stars'
        title='💳 REHMAN HOSTING INR PAYMENT PROOF' if row['method']=='upi' else '⭐ REHMAN HOSTING STARS PAYMENT PROOF'
        recipient=f'UPI: <code>{UPI_ID}</code>' if row['method']=='upi' else f'Stars recipient: <b>{OWNER_USERNAME}</b>'
        kb=InlineKeyboardMarkup(inline_keyboard=[[B('✅ APPROVE',f'payapprove:{rid}'),B('❌ REJECT',f'payreject:{rid}')]])
        try:
            await bot.send_photo(ADMIN_ID,m.photo[-1].file_id,
                caption=(f'<b>{title}</b>\n\nUser: <code>{uid}</code>\nService: <b>Bot Hosting</b>\n'
                         f'Plan: <b>{esc(row["plan"])}</b>\nAmount: <b>{amount_text}</b>\n{recipient}\n'
                         f'Request: <code>{rid}</code>\n\n⚠️ Verify the transaction before approving.'),
                parse_mode='HTML',reply_markup=kb)
        except Exception:
            await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='pending' WHERE id=? AND status='processing'",(rid,)))
            raise
        await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='proof_submitted' WHERE id=? AND status='processing'",(rid,)))
        await state.clear()
        await m.answer('✅ Payment screenshot sent to @dexycpm for verification. Your subscription will activate only after admin approval.',reply_markup=main_kb(uid))
        audit(uid,'payment_proof_submitted',f'{row["scope"]}:{row["plan"]}:{rid}:{row["method"]}')
    except Exception as e:
        log.error('Payment proof handling failed: %s',e,exc_info=True)
        try: await m.answer('⚠️ I could not forward the screenshot. Please try again or contact @dexycpm.')
        except Exception: pass

@rtr.callback_query(F.data.startswith('payapprove:'))
async def approve_payment(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id):
        await safe_canswer(c,'Admin only.',show_alert=True); return
    rid=c.data.split(':',1)[1]
    row=await asyncio.to_thread(lambda: _db_one("SELECT * FROM payment_requests WHERE id=?",(rid,)))
    if not row or row['status'] != 'proof_submitted':
        await safe_canswer(c,'Payment request is no longer pending.',show_alert=True); return
    plans=BOT_PLANS
    plan=row['plan']; uid=row['user_id']; current=await asyncio.to_thread(bot_plan,uid)
    new_name=plan if PLAN_ORDER.index(plan)>PLAN_ORDER.index(current) else current
    await asyncio.to_thread(set_bot_plan,uid,new_name)
    await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='approved' WHERE id=?",(rid,)))
    await asyncio.to_thread(lambda: _db_exec('INSERT INTO payments VALUES(?,?,?,?,?,?)',(uuid.uuid4().hex,uid,f'{row["method"]}_{row["scope"]}',row['amount'],'paid',now())))
    slots=plans[new_name]['slots']
    service='Bot Hosting'
    pay_label = f'₹{row["amount"]}' if row['method']=='upi' else f'⭐ {row["amount"]} Stars'
    await bot.send_message(uid,f'<b>🎉 {service.upper()} SUBSCRIPTION ACTIVATED!</b>\n\n✅ Payment verified: <b>{pay_label}</b>\n🔓 Plan: <b>{new_name}</b> • <b>{slots} slots</b>',parse_mode='HTML')
    await safe_canswer(c,'✅ Payment approved.')
    try: await c.message.edit_caption((c.message.caption or '')+'\n\n<b>✅ APPROVED</b>',parse_mode='HTML',reply_markup=None)
    except Exception: pass

@rtr.callback_query(F.data.startswith('payreject:'))
async def reject_payment(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id):
        await safe_canswer(c,'Admin only.',show_alert=True); return
    rid=c.data.split(':',1)[1]
    row=await asyncio.to_thread(lambda: _db_one("SELECT * FROM payment_requests WHERE id=?",(rid,)))
    if not row or row['status'] != 'proof_submitted':
        await safe_canswer(c,'Payment request is no longer pending.',show_alert=True); return
    await asyncio.to_thread(lambda: _db_exec("UPDATE payment_requests SET status='rejected' WHERE id=?",(rid,)))
    await bot.send_message(row['user_id'],'❌ <b>Payment proof rejected.</b>\nPlease contact the admin if you believe this was a mistake.',parse_mode='HTML')
    await safe_canswer(c,'❌ Payment rejected.')
    try: await c.message.edit_caption((c.message.caption or '')+'\n\n<b>❌ REJECTED</b>',parse_mode='HTML',reply_markup=None)
    except Exception: pass

@rtr.message(Command('grant_slots'))
async def grant_slots_cmd(m:Message):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await m.answer('⛔ Admin only.'); return
    parts=m.text.split()
    if len(parts)==4 and parts[1].lower()=='bot':
        uid=int(parts[2]) if parts[2].isdigit() else 0; plan=parts[3].upper()
        if not uid or plan not in BOT_PLANS: await m.answer('❌ Invalid. Use /grant_slots bot USER_ID PLAN'); return
        await asyncio.to_thread(set_bot_plan,uid,plan); audit(m.from_user.id,'grant_subscription',f'bot:{uid}:{plan}')
        await m.answer(f'✅ Granted <b>{plan} Bot Hosting</b> subscription to <code>{uid}</code>.',parse_mode='HTML'); return
    if len(parts)!=3 or not parts[1].isdigit() or not parts[2].isdigit():
        await m.answer('<b>Usage:</b> <code>/grant_slots bot USER_ID PLAN</code> or <code>/grant_slots USER_ID SLOTS</code>',parse_mode='HTML'); return
    uid=int(parts[1]); slots=int(parts[2])
    if slots<=0 or slots>100000: await m.answer('❌ Slot count must be between 1 and 100000.'); return
    plan=plan_for_slots(slots); set_bot_plan(uid,plan); audit(m.from_user.id,'grant_bot_slots',f'{uid}:{slots}:{plan}')
    await m.answer(f'✅ Granted <b>{slots} Bot Hosting slots</b> (<b>{plan}</b>) to <code>{uid}</code>.',parse_mode='HTML')

@rtr.message(Command('admin'))
async def admin_cmd(m:Message): await admin_panel(m) if await asyncio.to_thread(is_admin,m.from_user.id) else m.answer('⛔ Admin only.')
@rtr.callback_query(F.data=='access:help')
async def access_help_cb(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only.',show_alert=True); return
    await safe_canswer(c)
    await c.message.answer("<b>👥 USER ACCESS MANAGEMENT</b>\n\nGrant access: <code>/adduser USER_ID</code>\nRemove access: <code>/removeuser USER_ID</code>\n\nNew users request access from /start. Both admins receive Approve / Reject buttons. Removing access does not delete the user hosted bots.",parse_mode='HTML')

@rtr.callback_query(F.data=='admin')
async def admin_cb(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    await state.clear(); await safe_canswer(c, ); await admin_panel(c.message, edit=True)
async def admin_panel(m, edit=False):
    def load_admin():
        with DB_LOCK, conn() as c:return c.execute('SELECT COUNT(*) FROM users').fetchone()[0],c.execute('SELECT COUNT(*) FROM bots').fetchone()[0],c.execute("SELECT COUNT(*) FROM pending WHERE status='pending'").fetchone()[0]
    u,b,p=await asyncio.to_thread(load_admin)
    body=f'<b>👑 REHMAN ADMIN CONTROL</b>\n\n👥 Users: <b>{u}</b>\n🤖 Hosted bots: <b>{b}</b>\n🛡 Pending approvals: <b>{p}</b>\n\nAdmins: <code>7127471132</code> and <code>8178629769</code>\n\nChoose a management section below.'
    kb=InlineKeyboardMarkup(inline_keyboard=[[B('🛡 Pending Approvals','pending'),B('📊 Stats','astats')],[B('🤖 All Hosted Bots','ahpage:0:v')],[B('🛠 Manage Hosted Bots','amngbots')],[B('🖼 Set Image','media:image'),B('🎭 Set Sticker','media:sticker')],[B('🎞 Set GIF','media:gif'),B('🎬 Set Video','media:video')],[B('👥 User Access Help','access:help')],[B('🧩 Edit Env','env:start'),B('🔑 Add API','api:start')],[B('⬅️ Main Menu','main')]])
    if edit:
        await edit_menu_message(m,body,reply_markup=kb,parse_mode='HTML')
    else:
        await m.answer(body,reply_markup=kb,parse_mode='HTML')
# ---------------- Admin subscription manager ----------------
def _sub_admin_kb():
    return InlineKeyboardMarkup(inline_keyboard=[
        [B('➕ Add','sub:add'),B('✏️ Edit','sub:edit')],
        [B('➖ Remove','sub:remove')],
        [B('⬅️ Back','admin')],
    ])

async def _show_sub_admin(message):
    lines=['<b>💳 SUBSCRIPTION MANAGER</b>','']
    for n in PLAN_ORDER:
        p=BOT_PLANS.get(n)
        if p: lines.append(f'• <b>{esc(n)}</b> — ₹{int(p.get("inr",0))} / {int(p.get("slots",1))} slots')
    lines += ['',f'FamGateway API key: {"✅ configured" if xenora_config.FAMGATEWAY_API_KEY else "❌ missing"}', 'FamGateway site URL: <code>https://famgateway.in/</code> (default)']
    await message.answer('\n'.join(lines),reply_markup=_sub_admin_kb(),parse_mode='HTML')

@rtr.callback_query(F.data=='admin_subs')
async def admin_subs_cb(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    await safe_canswer(c); await c.message.answer('♾️ Paid subscriptions are disabled. All approved users have unlimited hosting access.')

@rtr.callback_query(F.data=='sub:add')
async def sub_add_start(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    await state.clear(); await state.set_state(Flow.sub_add_name); await safe_canswer(c)
    await c.message.answer('➕ Send the new subscription name (example: Bronze).\nYour message will be deleted after processing.')

@rtr.callback_query(F.data=='sub:remove')
async def sub_remove_start(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    await state.clear(); await state.set_state(Flow.sub_remove_name); await safe_canswer(c)
    await c.message.answer('➖ Send the exact subscription name to remove.\nYour message will be deleted after processing.')

@rtr.callback_query(F.data=='sub:edit')
async def sub_edit_start(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    await state.clear(); await state.set_state(Flow.sub_edit_pick); await safe_canswer(c)
    rows=[[B(n,f'subedit:{n}')] for n in PLAN_ORDER if n in BOT_PLANS]
    rows.append([B('⬅️ Back','admin_subs')])
    await c.message.answer('✏️ Select the subscription to edit:',reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))

@rtr.callback_query(F.data.startswith('subedit:'))
async def sub_edit_choose(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    name=c.data.split(':',1)[1]
    if name not in BOT_PLANS: await safe_canswer(c,'Plan not found',show_alert=True); return
    await state.update_data(sub_edit_name=name); await state.set_state(Flow.sub_edit_pick); await safe_canswer(c)
    await c.message.answer(f'Editing <b>{esc(name)}</b>. Choose what to change:',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[B('✏️ Edit Name','subeditfield:name'),B('💰 Edit Value','subeditfield:value')],[B('⬅️ Back','admin_subs')]]),parse_mode='HTML')

@rtr.callback_query(F.data.startswith('subeditfield:'))
async def sub_edit_field(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    field=c.data.split(':',1)[1]; d=await state.get_data(); old=d.get('sub_edit_name')
    if old not in BOT_PLANS or field not in ('name','value'): await safe_canswer(c,'Invalid selection',show_alert=True); return
    await state.update_data(sub_edit_field=field); await state.set_state(Flow.sub_edit_name if field=='name' else Flow.sub_edit_value); await safe_canswer(c)
    await c.message.answer('Send the new subscription name.' if field=='name' else 'Send the new numerical UPI price in INR (example: 99). Your message will be deleted after processing.')

async def _delete_admin_input(m):
    try: await m.delete()
    except Exception: pass

@rtr.message(Flow.sub_add_name)
async def sub_add_name(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    raw=(m.text or '').strip(); await _delete_admin_input(m)
    key=re.sub(r'[^A-Z0-9_]+','_',raw.upper()).strip('_')
    if not key or len(key)>24 or not re.fullmatch(r'[A-Z0-9][A-Z0-9_]*',key): await m.answer('❌ Invalid name. Use letters or numbers.'); return
    if key in BOT_PLANS: await m.answer('❌ That subscription already exists. Send another name.'); return
    await state.update_data(sub_new_name=key); await state.set_state(Flow.sub_add_value)
    await m.answer(f'✅ Name saved: <b>{esc(key)}</b>\nNow send the numerical UPI price in INR (example: 99).',parse_mode='HTML')

@rtr.message(Flow.sub_add_value)
async def sub_add_value(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    raw=(m.text or '').strip(); await _delete_admin_input(m)
    if not raw.isdigit() or int(raw)<0 or int(raw)>10000000: await m.answer('❌ Send a valid non-negative INR amount.'); return
    d=await state.get_data(); name=d.get('sub_new_name')
    if not name: await state.clear(); await m.answer('❌ Add flow expired. Start again.'); return
    BOT_PLANS[name]={'slots':1,'inr':int(raw),'stars':0,'token':True,'admin':True,'autofix':False,'autorestart':False,'source':False,'priority':max([int(x.get('priority',0)) for x in BOT_PLANS.values()]+[0])+1}
    PLAN_ORDER.append(name); PLAN_EMOJI[name]='🔹'; await asyncio.to_thread(save_subscription_config)
    audit(m.from_user.id,'add_subscription',f'bot:{name}:inr={raw}')
    await state.clear(); await m.answer(f'✅ Subscription <b>{esc(name)}</b> added at <b>₹{int(raw)}</b>. It is now visible in the user subscription menu.',parse_mode='HTML',reply_markup=_sub_admin_kb())

@rtr.message(Flow.sub_remove_name)
async def sub_remove_name(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    name=re.sub(r'[^A-Z0-9_]+','_', (m.text or '').strip().upper()).strip('_'); await _delete_admin_input(m)
    if name not in BOT_PLANS: await m.answer('❌ Subscription not found. Send the exact plan name.'); return
    if name=='FREE': await m.answer('❌ FREE cannot be removed.'); return
    await asyncio.to_thread(lambda: _db_exec("UPDATE users SET bot_plan='FREE' WHERE UPPER(bot_plan)=?",(name,)))
    BOT_PLANS.pop(name,None); PLAN_EMOJI.pop(name,None)
    if name in PLAN_ORDER: PLAN_ORDER.remove(name)
    await asyncio.to_thread(save_subscription_config); audit(m.from_user.id,'remove_subscription',name)
    await state.clear(); await m.answer(f'✅ Subscription <b>{esc(name)}</b> removed from the menu.',parse_mode='HTML',reply_markup=_sub_admin_kb())

@rtr.message(Flow.sub_edit_name)
async def sub_edit_name_value(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    raw=(m.text or '').strip(); await _delete_admin_input(m)
    new=re.sub(r'[^A-Z0-9_]+','_',raw.upper()).strip('_'); d=await state.get_data(); old=d.get('sub_edit_name')
    if old=='FREE': await m.answer('❌ The FREE plan name is reserved and cannot be changed.'); await state.clear(); return
    if not new or len(new)>24 or old not in BOT_PLANS: await m.answer('❌ Invalid name or edit session expired.'); return
    if new!=old and new in BOT_PLANS: await m.answer('❌ That plan name already exists.'); return
    BOT_PLANS[new]=BOT_PLANS.pop(old)
    await asyncio.to_thread(lambda: _db_exec('UPDATE users SET bot_plan=? WHERE UPPER(bot_plan)=?',(new,old)))
    PLAN_ORDER[PLAN_ORDER.index(old)]=new; PLAN_EMOJI[new]=PLAN_EMOJI.pop(old,'🔹')
    await asyncio.to_thread(save_subscription_config); audit(m.from_user.id,'rename_subscription',f'{old}:{new}')
    await state.clear(); await m.answer(f'✅ Subscription renamed: <b>{esc(old)}</b> → <b>{esc(new)}</b>.',parse_mode='HTML',reply_markup=_sub_admin_kb())

@rtr.message(Flow.sub_edit_value)
async def sub_edit_price(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    raw=(m.text or '').strip(); await _delete_admin_input(m)
    d=await state.get_data(); name=d.get('sub_edit_name')
    if name not in BOT_PLANS: await state.clear(); await m.answer('❌ Edit session expired.'); return
    if not raw.isdigit() or int(raw)<0 or int(raw)>10000000: await m.answer('❌ Send a valid non-negative INR amount.'); return
    BOT_PLANS[name]['inr']=int(raw); await asyncio.to_thread(save_subscription_config); audit(m.from_user.id,'edit_subscription_price',f'{name}:{raw}')
    await state.clear(); await m.answer(f'✅ <b>{esc(name)}</b> price updated to <b>₹{int(raw)}</b>.',parse_mode='HTML',reply_markup=_sub_admin_kb())

@rtr.callback_query(F.data=='pending')
async def pending(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    await safe_canswer(c, )
    def load_pending():
        with DB_LOCK, conn() as z:return z.execute("SELECT p.* FROM pending p WHERE p.status IN ('pending','flagged') ORDER BY CASE WHEN p.owner_id=? THEN 0 ELSE 1 END, p.created_at ASC LIMIT 30",(OWNER_ID,)).fetchall()
    rows=await asyncio.to_thread(load_pending)
    if not rows:await c.message.answer('No pending approvals.'); await safe_canswer(c, ); return
    for x in rows:
        await c.message.answer(f'<b>Request {x["id"]}</b>\nUser: <code>{x["owner_id"]}</code>\nSource: <code>{esc(x["source_name"])}</code>\nStatus: <b>{"🟡 SCANNER ADVISORY" if x["status"]=="flagged" else "🛡 PENDING"}</b>',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[B('✅ Approve',f'approve:{x["id"]}'),B('❌ Reject',f'reject:{x["id"]}')]]),parse_mode='HTML')
    await safe_canswer(c, )
@rtr.callback_query(F.data=='astats')
async def astats(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    def load_stats():
        with DB_LOCK, conn() as z:return z.execute('SELECT COUNT(*) FROM users').fetchone()[0],z.execute('SELECT COUNT(*) FROM bots').fetchone()[0],z.execute('SELECT COUNT(*) FROM users WHERE premium=1').fetchone()[0]
    u,b,p=await asyncio.to_thread(load_stats)
    await safe_canswer(c, ); await c.message.answer(f'<b>📊 ADMIN STATS</b>\n\nUsers: {u}\nBots: {b}\nPremium users: {p}',parse_mode='HTML')

# ---------------- SUPER-OP ADMIN COMMANDS ----------------
async def _admin_guard(m):
    if not await asyncio.to_thread(is_admin,m.from_user.id):
        await m.answer('⛔ Admin only.')
        return False
    return True

@rtr.message(Command('broadcast','brodcast'))
async def broadcast_cmd(m:Message):
    if not await _admin_guard(m): return
    parts=(m.text or '').split(maxsplit=1)
    if len(parts)<2:
        await m.answer('<b>Usage:</b> <code>/broadcast your message here</code>')
        return
    msg=parts[1]
    rows=await asyncio.to_thread(lambda: conn_rows('SELECT user_id FROM users WHERE started=1 AND banned=0 AND kicked=0'))
    await m.answer(f'📢 Broadcast queued for <b>{len(rows)}</b> users.\n⚡ You can keep using REHMAN HOSTING while it sends.',parse_mode='HTML')
    async def work():
        sent=failed=0
        for r in rows:
            try:
                await bot.send_message(int(r['user_id']),msg); sent+=1
            except Exception: failed+=1
            await asyncio.sleep(0.05)
        await asyncio.to_thread(audit,m.from_user.id,'broadcast',f'sent={sent},failed={failed}')
        try: await bot.send_message(m.chat.id,f'✅ <b>Broadcast finished.</b>\n\n📨 Sent: <b>{sent}</b>\n⚠️ Failed: <b>{failed}</b>',parse_mode='HTML')
        except Exception: pass
    spawn_background(work(), 'operation')

@rtr.message(Command('adduser'))
async def adduser_cmd(m:Message):
    if not await _admin_guard(m): return
    p=(m.text or '').split()
    if len(p)<2 or not p[1].isdigit():
        await m.answer('<b>Usage:</b> <code>/adduser USER_ID [username]</code>',parse_mode='HTML'); return
    uid=int(p[1]); await asyncio.to_thread(ensure_user_id,uid,p[2].lstrip('@') if len(p)>2 else '')
    await asyncio.to_thread(grant_access,uid,m.from_user.id)
    audit(m.from_user.id,'adduser_access',str(uid)); await m.answer(f'✅ Access granted to <code>{uid}</code>.',parse_mode='HTML')

@rtr.message(Command('removeuser'))
async def removeuser_cmd(m:Message):
    if not await _admin_guard(m): return
    p=(m.text or '').split()
    if len(p)!=2 or not p[1].isdigit(): await m.answer('<code>/removeuser USER_ID</code>',parse_mode='HTML'); return
    uid=int(p[1])
    if uid in ADMIN_IDS: await m.answer('❌ Admin access cannot be removed with this command.'); return
    await asyncio.to_thread(remove_access,uid,m.from_user.id)
    audit(m.from_user.id,'removeuser_access',str(uid))
    try: await bot.send_message(uid,'🚫 Your REHMAN HOSTING access has been removed by an admin.')
    except Exception: pass
    await m.answer(f'✅ Hosting access removed from <code>{uid}</code>. Existing hosted bots were not deleted.',parse_mode='HTML')

@rtr.message(Command('banuser'))
async def banuser_cmd(m:Message):
    if not await _admin_guard(m): return
    p=(m.text or '').split()
    if len(p)!=2 or not p[1].isdigit(): await m.answer('<code>/banuser USER_ID</code>',parse_mode='HTML'); return
    uid=int(p[1])
    if uid in ADMIN_IDS: await m.answer('❌ Admin accounts cannot be banned here.'); return
    await asyncio.to_thread(ensure_user_id,uid)
    await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('UPDATE users SET banned=1,kicked=0 WHERE user_id=?',(uid,))))
    audit(m.from_user.id,'banuser',str(uid)); await m.answer(f'🚫 User <code>{uid}</code> banned.',parse_mode='HTML')

@rtr.message(Command('kickuser'))
async def kickuser_cmd(m:Message):
    if not await _admin_guard(m): return
    p=(m.text or '').split()
    if len(p)!=2 or not p[1].isdigit(): await m.answer('<code>/kickuser USER_ID</code>',parse_mode='HTML'); return
    uid=int(p[1])
    if uid in ADMIN_IDS: await m.answer('❌ Admin accounts cannot be kicked here.'); return
    await asyncio.to_thread(ensure_user_id,uid)
    await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('UPDATE users SET kicked=1 WHERE user_id=?',(uid,))))
    audit(m.from_user.id,'kickuser',str(uid)); await m.answer(f'👢 User <code>{uid}</code> disabled.',parse_mode='HTML')

@rtr.message(Command('addadmin'))
async def addadmin_cmd(m:Message):
    if not await _admin_guard(m): return
    p=(m.text or '').split()
    if len(p)>=3 and p[1].lower()=='remove' and p[2].isdigit():
        uid=int(p[2])
        if uid in ADMIN_IDS: await m.answer('👑 This admin account is permanent.'); return
        await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('DELETE FROM admins WHERE user_id=?',(uid,))))
        ADMIN_CACHE.discard(uid)
        audit(m.from_user.id,'removeadmin',str(uid)); await m.answer(f'✅ Admin access removed from <code>{uid}</code>.',parse_mode='HTML'); return
    if len(p)!=2 or not p[1].isdigit():
        await m.answer('<code>/addadmin USER_ID</code> or <code>/addadmin remove USER_ID</code>',parse_mode='HTML'); return
    uid=int(p[1])
    if uid in ADMIN_IDS: await m.answer('👑 This account already has permanent admin access.'); return
    await asyncio.to_thread(ensure_user_id,uid)
    await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('INSERT OR REPLACE INTO admins(user_id,added_by,created_at) VALUES(?,?,?)',(uid,m.from_user.id,now()))))
    ADMIN_CACHE.add(uid)
    audit(m.from_user.id,'addadmin',str(uid)); await m.answer(f'👑 <b>{uid}</b> is now a REHMAN HOSTING admin with VVIP hosting priority.',parse_mode='HTML')

@rtr.message(Command('editsub'))
async def editsub_cmd(m:Message):
    if not await _admin_guard(m): return
    p=(m.text or '').split()
    if len(p)<2:
        await m.answer('<b>/editsub</b>\n\nEdit: <code>/editsub bot GOLD slots=8 inr=120 stars=60</code>\nAdd: <code>/editsub bot add VIP slots=20 inr=200 stars=120 autofix=1 autorestart=1 source=1 token=1 admin=1 priority=10</code>\nBot Hosting plans only.',parse_mode='HTML'); return
    scope=p[1].lower()
    if scope!='bot': await m.answer('❌ Only Bot Hosting subscriptions can be edited.'); return
    plans=BOT_PLANS
    if len(p)>=4 and p[2].lower()=='add':
        name=p[3].upper()
        if name in plans or not re.fullmatch(r'[A-Z][A-Z0-9_]{1,20}',name): await m.answer('❌ Invalid/existing plan name.'); return
        vals={}
        for item in p[4:]:
            if '=' in item: k,v=item.split('=',1); vals[k.lower()]=v
        try:
            d={'slots':int(vals.get('slots','1')),'inr':int(vals.get('inr','0')),'stars':int(vals.get('stars','0')),'priority':int(vals.get('priority','1'))}
            if scope=='bot': d.update({k:bool(int(vals.get(k,'0'))) for k in ('token','admin','autofix','autorestart','source')})
            plans[name]=d
            if name not in PLAN_ORDER:
                PLAN_ORDER.insert(PLAN_ORDER.index('DIAMOND') if 'DIAMOND' in PLAN_ORDER else len(PLAN_ORDER),name)
            PLAN_EMOJI.setdefault(name,'🔹'); await asyncio.to_thread(save_subscription_config)
            audit(m.from_user.id,'add_subscription',f'{scope}:{name}:{d}'); await m.answer(f'✅ Added <b>{scope.upper()} {name}</b>.',parse_mode='HTML')
        except Exception as e: await m.answer(f'❌ {esc(str(e))}')
        return
    name=p[2].upper() if len(p)>2 else ''
    if name not in plans: await m.answer(f'❌ Plan not found: <code>{esc(name)}</code>',parse_mode='HTML'); return
    for item in p[3:]:
        if '=' not in item: continue
        k,v=item.split('=',1); k=k.lower()
        try:
            if k in ('slots','inr','stars','priority'): plans[name][k]=int(v)
            elif scope=='bot' and k in ('token','admin','autofix','autorestart','source'): plans[name][k]=bool(int(v))
            else: raise ValueError('unknown field '+k)
        except Exception as e: await m.answer(f'❌ {esc(str(e))}'); return
    await asyncio.to_thread(save_subscription_config); audit(m.from_user.id,'edit_subscription',f'{scope}:{name}:{plans[name]}')
    await m.answer(f'✅ Updated <b>{scope.upper()} {name}</b>.\n<code>{esc(str(plans[name]))}</code>',parse_mode='HTML')

async def admin_bots_page(message,page=0,manage=False):
    rows=await asyncio.to_thread(lambda: conn_rows('SELECT * FROM bots ORDER BY priority DESC,updated_at DESC'))
    if not rows: await message.answer('🤖 <b>No hosted bots.</b>',parse_mode='HTML'); return
    start=page*15; chunk=rows[start:start+15]; title='🛠 MNG HOSTED BOTS' if manage else '🤖 ALL HOSTED BOTS'
    kb=[]
    for x in chunk: kb.append([B(f'🤖 {x["name"]} • U:{x["owner_id"]}',f'ahbot:{x["id"]}:{"m" if manage else "v"}')])
    nav=[]
    if start: nav.append(B('⬅️ Previous',f'ahpage:{page-1}:{"m" if manage else "v"}'))
    if start+15<len(rows): nav.append(B('Next ➡️',f'ahpage:{page+1}:{"m" if manage else "v"}'))
    if nav: kb.append(nav)
    kb.append([B('⬅️ Admin Panel','admin')])
    await message.answer(f'<b>{title}</b>\n\nTotal: <b>{len(rows)}</b>',reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),parse_mode='HTML')

def conn_rows(sql,args=()):
    with DB_LOCK, conn() as c: return c.execute(sql,args).fetchall()
def admin_get_bot(bid):
    with DB_LOCK, conn() as c: row=c.execute('SELECT * FROM bots WHERE id=?',(bid,)).fetchone()
    if row is None: return None
    data=dict(row); data['token']=decrypt_token(data.get('token')); return data

@rtr.message(Command('hostedbots'))
async def hostedbots_cmd(m:Message):
    if await _admin_guard(m): await admin_bots_page(m,0,False)
@rtr.message(Command('mnghostebots'))
async def mnghostebots_cmd(m:Message):
    if await _admin_guard(m): await admin_bots_page(m,0,True)

@rtr.callback_query(F.data=='amngbots')
async def amngbots(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    await safe_canswer(c, ); await admin_bots_page(c.message,0,True)
@rtr.callback_query(F.data.startswith('ahpage:'))
async def ahpage(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    _,pg,mode=c.data.split(':'); await safe_canswer(c, 'Loading…'); await admin_bots_page(c.message,int(pg),mode=='m')

@rtr.callback_query(F.data.startswith('ahbot:'))
async def ahbot(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    _,bid,mode=c.data.split(':'); x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Bot not found',show_alert=True); return
    await safe_canswer(c, ); manage=mode=='m'
    text=f'<b>🤖 {esc(x["name"])}</b>\n\n👤 Owner: <code>{x["owner_id"]}</code>\n🤖 Username: @{esc(x["username"] or "unknown")}\n🆔 ID: <code>{x["id"]}</code>\n🟢 Status: <b>{esc(x["status"])}</b>\n⚙️ Runtime: <b>{esc(x["runtime"])}</b>\n📄 Source: <code>{esc(x["source_name"])}</code>\n🏆 Priority: <b>{x["priority"]}</b>'
    kb=[[B('📄 '+x['source_name'],f'ahsource:{bid}')],[B('📜 Logs',f'ahlogs:{bid}')]]
    if manage: kb += [[B('▶️ Start',f'ahstart:{bid}'),B('⏹ Stop',f'ahstop:{bid}')],[B('🧪 Auto-Fix',f'ahfix:{bid}'),B('🔄 Restart',f'ahrestart:{bid}')],[B('⭐ Set Priority',f'ahpriority:{bid}')],[B('🗑 Delete',f'ahdelete:{bid}')]]
    kb.append([B('⬅️ All Hosted Bots',f'ahpage:0:{"m" if manage else "v"}')])
    try: await edit_menu_message(c.message, text,reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),parse_mode='HTML')
    except Exception: await c.message.answer(text,reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),parse_mode='HTML')

@rtr.callback_query(F.data.startswith('ahsource:'))
async def ahsource(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    root=HOSTED/bid
    if not root.exists(): await safe_canswer(c, 'Source missing',show_alert=True); return
    await safe_canswer(c, '📦 Preparing source…')
    async def work():
        import zipfile
        archive=PENDING/f'admin_source_{bid}_{uuid.uuid4().hex[:8]}.zip'
        try:
            def make_zip():
                with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
                    for f in root.rglob('*'):
                        if f.is_file() and f.name!='.xenora.env': z.write(f,f.relative_to(root))
            await asyncio.to_thread(make_zip)
            await bot.send_document(c.from_user.id,FSInputFile(archive),caption=f'📦 <b>{esc(x["name"])} source code</b>\nSource: <code>{esc(x["source_name"])}</code>\nOwner: <code>{x["owner_id"]}</code>',parse_mode='HTML')
        except Exception as e: await bot.send_message(c.from_user.id,f'❌ Could not send source: <code>{esc(str(e)[:800])}</code>',parse_mode='HTML')
        finally: archive.unlink(missing_ok=True)
    spawn_background(work(), 'operation')

@rtr.callback_query(F.data.startswith('ahlogs:'))
async def ahlogs(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    await safe_canswer(c, 'Loading…')
    await send_bot_logs(c.from_user.id,x,admin_view=True)

@rtr.callback_query(F.data.startswith('ahstart:'))
async def ahstart(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    x=await asyncio.to_thread(admin_get_bot,c.data.split(':',1)[1]);
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    await safe_canswer(c, '🚀 Start queued')
    async def work():
        proc=await asyncio.to_thread(start,x)
        if proc:
            await bot.send_message(c.from_user.id,'✅ Hosted bot is running.')
        else:
            latest=await asyncio.to_thread(admin_get_bot,x['id'])
            await bot.send_message(c.from_user.id,'❌ Start failed. Latest logs follow.')
            if latest: await send_bot_logs(c.from_user.id,latest,admin_view=True)
    spawn_background(work(), 'operation')
@rtr.callback_query(F.data.startswith('ahstop:'))
async def ahstop(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    await safe_canswer(c, '⏹ Stop queued')
    async def work():
        await asyncio.to_thread(stop,bid)
        await bot.send_message(c.from_user.id,'✅ Stop completed.')
    spawn_background(work(), 'operation')
@rtr.callback_query(F.data.startswith('ahrestart:'))
async def ahrestart(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    await safe_canswer(c, '🔄 Restart queued')
    async def work():
        await asyncio.to_thread(stop,bid)
        latest=await asyncio.to_thread(admin_get_bot,bid)
        proc=await asyncio.to_thread(start,latest) if latest else None
        if proc:
            await bot.send_message(c.from_user.id,'✅ Hosted bot restarted and is running.')
        else:
            latest=await asyncio.to_thread(admin_get_bot,bid)
            await bot.send_message(c.from_user.id,'❌ Restart failed. Latest logs follow.')
            if latest: await send_bot_logs(c.from_user.id,latest,admin_view=True)
    spawn_background(work(), 'operation')
@rtr.callback_query(F.data.startswith('ahfix:'))
async def ahfix(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    await safe_canswer(c, '🧪 Auto-Fix started')
    async def work():
        try:
            ok,actions=await asyncio.to_thread(_auto_fix_sync,bid)
            await asyncio.to_thread(stop,bid)
            latest=await asyncio.to_thread(admin_get_bot,bid)
            proc=await asyncio.to_thread(start,latest) if latest else None
            status='✅ Process restarted successfully.' if proc else '⚠️ Fix stage finished, but the process did not start; inspect the logs.'
            await bot.send_message(c.from_user.id,'🧪 <b>Admin Auto-Fix finished</b>\n\n'+status+'\n\n'+'\n'.join('• '+esc(a) for a in actions),parse_mode='HTML')
            if not proc and latest: await send_bot_logs(c.from_user.id,latest,admin_view=True)
        except Exception as e: await bot.send_message(c.from_user.id,f'❌ Auto-Fix failed: <code>{esc(str(e)[:800])}</code>',parse_mode='HTML')
    spawn_background(work(), 'operation')
@rtr.callback_query(F.data.startswith('ahpriority:'))
async def ahpriority(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1];
    if not await asyncio.to_thread(admin_get_bot,bid): await safe_canswer(c, 'Not found',show_alert=True); return
    await state.update_data(admin_priority_bid=bid); await state.set_state(Flow.admin_priority); await safe_canswer(c, ); await c.message.answer('⭐ Send priority number. <b>100000+</b> is reserved for Super-OP owner priority.',parse_mode='HTML')
@rtr.message(Flow.admin_priority)
async def admin_priority_value(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    try: value=int((m.text or '').strip())
    except: await m.answer('❌ Send a whole-number priority.'); return
    if not 0<=value<=1000000: await m.answer('❌ Priority must be 0–1000000.'); return
    d=await state.get_data(); bid=d.get('admin_priority_bid')
    await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('UPDATE bots SET priority=?,updated_at=? WHERE id=?',(value,now(),bid))))
    await state.clear(); audit(m.from_user.id,'set_bot_priority',f'{bid}:{value}'); await m.answer(f'✅ Priority set to <b>{value}</b>.',parse_mode='HTML')
@rtr.callback_query(F.data.startswith('ahdelete:'))
async def ahdelete(c:CallbackQuery):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c, 'Admin only',show_alert=True); return
    bid=c.data.split(':',1)[1]; x=await asyncio.to_thread(admin_get_bot,bid)
    if not x: await safe_canswer(c, 'Not found',show_alert=True); return
    await safe_canswer(c, '🗑 Deleting…')
    async def work():
        try:
            await asyncio.to_thread(stop,bid); await asyncio.to_thread(shutil.rmtree,HOSTED/bid,True)
            await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec('DELETE FROM bots WHERE id=?',(bid,))))
            await asyncio.to_thread(audit,c.from_user.id,'admin_delete_bot',bid); await bot.send_message(c.from_user.id,f'✅ Deleted <b>{esc(x["name"])}</b>.',parse_mode='HTML')
        except Exception as e: await bot.send_message(c.from_user.id,f'❌ Delete failed: <code>{esc(str(e)[:800])}</code>',parse_mode='HTML')
    spawn_background(work(), 'operation')

# ---------------- admin media, environment and API management ----------------
@rtr.callback_query(F.data.startswith('media:'))
async def media_setting_start(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    kind=c.data.split(':',1)[1]
    states={'image':Flow.media_image,'sticker':Flow.media_sticker,'gif':Flow.media_gif,'video':Flow.media_video}
    if kind not in states: await safe_canswer(c,'Unknown media type',show_alert=True); return
    await state.clear(); await state.set_state(states[kind]); await safe_canswer(c)
    await c.message.answer(f'📤 Send the {kind.upper()} you want displayed above the REHMAN HOSTING main menu. Send /cancel to abort.',reply_markup=back('admin'))

@rtr.message(Flow.media_image, F.photo)
async def media_image_save(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    d=load_admin_media(); d.setdefault('media',{})['image']=m.photo[-1].file_id; d['active']='image'; save_admin_media(d); await state.clear(); await m.answer('✅ Main menu image saved.',reply_markup=back('admin'))
@rtr.message(Flow.media_sticker, F.sticker)
async def media_sticker_save(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    d=load_admin_media(); d.setdefault('media',{})['sticker']=m.sticker.file_id; d['active']='sticker'; save_admin_media(d); await state.clear(); await m.answer('✅ Main menu sticker saved.',reply_markup=back('admin'))
@rtr.message(Flow.media_gif, F.animation)
async def media_gif_save(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    d=load_admin_media(); d.setdefault('media',{})['gif']=m.animation.file_id; d['active']='gif'; save_admin_media(d); await state.clear(); await m.answer('✅ Main menu GIF saved.',reply_markup=back('admin'))
@rtr.message(Flow.media_video, F.video)
async def media_video_save(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    d=load_admin_media(); d.setdefault('media',{})['video']=m.video.file_id; d['active']='video'; save_admin_media(d); await state.clear(); await m.answer('✅ Main menu video saved.',reply_markup=back('admin'))

@rtr.callback_query(F.data=='env:start')
async def env_start(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    await state.clear(); await state.set_state(Flow.admin_env_bot); await safe_canswer(c)
    await c.message.answer('🧩 Send the hosted Bot ID whose environment you want to edit.',reply_markup=back('admin'))

@rtr.callback_query(F.data=='api:start')
async def api_start(c:CallbackQuery,state:FSMContext):
    if not await asyncio.to_thread(is_admin,c.from_user.id): await safe_canswer(c,'Admin only',show_alert=True); return
    await state.clear(); await state.set_state(Flow.admin_api_bot); await safe_canswer(c)
    await c.message.answer('🔑 Send the hosted Bot ID to which you want to add an API key.',reply_markup=back('admin'))

def _write_hosted_env_value(bid,key,value):
    root=HOSTED/bid
    if not root.is_dir(): raise ValueError('Hosted bot directory not found')
    key=key.strip().upper()
    if not re.fullmatch(r'[A-Z_][A-Z0-9_]{0,127}',key): raise ValueError('Invalid environment variable name')
    if key in {'BOT_TOKEN','TELEGRAM_BOT_TOKEN','TOKEN','API_TOKEN','XENORA_BOT_TOKEN','ADMIN_ID','OWNER_ID','PWD','HOME','PATH'}:
        raise ValueError('This protected environment variable cannot be changed')
    path=root/'.xenora.env'; values={}
    if path.exists():
        for line in path.read_text(encoding='utf-8',errors='replace').splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                k,v=line.split('=',1); values[k.strip()]=v.strip()
    values[key]=json.dumps(value,ensure_ascii=False)
    tmp=path.with_suffix('.env.tmp'); tmp.write_text('\n'.join(f'{k}={v}' for k,v in sorted(values.items()))+'\n',encoding='utf-8'); tmp.replace(path)
    try: path.chmod(0o600)
    except Exception: pass

def _write_global_env_value(key,value):
    key=key.strip().upper()
    allowed={'FAMGATEWAY_API_KEY','FAMGATEWAY_API_URL'}
    if key not in allowed: raise ValueError('Unsupported global setting')
    # Persist directly into config.py so no Railway Variables are required.
    cfg=BASE/'config.py'
    source=cfg.read_text(encoding='utf-8')
    replacement=f'{key} = {value!r}'
    pattern=rf'(?m)^{key}\s*=.*$'
    if not re.search(pattern,source): raise ValueError('Setting not found in config.py')
    cfg.write_text(re.sub(pattern,lambda _: replacement,source,count=1),encoding='utf-8')
    setattr(xenora_config,key,value)

@rtr.message(Flow.admin_env_bot)
async def env_bot_id(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    bid=(m.text or '').strip()
    if bid.upper() in {'REHMAN HOSTING','GLOBAL','HOSTING'}:
        await state.update_data(env_bot_id='__GLOBAL__'); await state.set_state(Flow.admin_env_value)
        await m.answer('⚙️ Global REHMAN HOSTING config. Send KEY=VALUE to save directly into config.py. Supported: FAMGATEWAY_API_KEY and FAMGATEWAY_API_URL. Secrets are not echoed.\nExample: <code>FAMGATEWAY_API_KEY=your_key</code>',parse_mode='HTML'); return
    if not re.fullmatch(r'[A-Za-z0-9_-]{4,40}',bid) or not await asyncio.to_thread(get_bot,bid): await m.answer('❌ Bot ID not found. Send a valid hosted Bot ID, or send REHMAN HOSTING for global settings.'); return
    await state.update_data(env_bot_id=bid); await state.set_state(Flow.admin_env_value)
    await m.answer('Send the environment variable as KEY=VALUE. Example: <code>MODE=production</code>',parse_mode='HTML')

@rtr.message(Flow.admin_env_value)
async def env_value(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    raw=(m.text or '')
    if '=' not in raw: await m.answer('❌ Use KEY=VALUE format.'); return
    key,value=raw.split('=',1); d=await state.get_data(); bid=d.get('env_bot_id')
    try:
        if bid=='__GLOBAL__':
            key=key.strip().upper()
            allowed={'FAMGATEWAY_API_KEY','FAMGATEWAY_API_URL'}
            if key not in allowed: raise ValueError('Global Edit Env only accepts FamGateway configuration keys')
            _write_global_env_value(key,value)
            await state.clear(); await m.answer(f'✅ config.py updated: <code>{esc(key)}</code>. Restart REHMAN HOSTING to apply it.',parse_mode='HTML',reply_markup=back('admin'))
        else:
            await asyncio.to_thread(_write_hosted_env_value,bid,key,value); await state.clear(); await m.answer(f'✅ Environment variable <code>{esc(key.strip().upper())}</code> saved for <code>{esc(bid)}</code>. Restart the hosted bot to apply it.',parse_mode='HTML',reply_markup=back('admin'))
    except Exception as e: await m.answer(f'❌ Could not save: <code>{esc(str(e))}</code>',parse_mode='HTML')

@rtr.message(Flow.admin_api_bot)
async def api_bot_id(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    bid=(m.text or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{4,40}',bid) or not await asyncio.to_thread(get_bot,bid): await m.answer('❌ Bot ID not found. Send a valid hosted Bot ID.'); return
    await state.update_data(api_bot_id=bid); await state.set_state(Flow.admin_api_value)
    await m.answer('Send the API environment entry as KEY=SECRET. Example: <code>GROQ_API_KEY=gsk_...</code>\nThe secret will be stored privately and will not be echoed.',parse_mode='HTML')

@rtr.message(Flow.admin_api_value)
async def api_value(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await state.clear(); return
    raw=(m.text or '')
    if '=' not in raw: await m.answer('❌ Use KEY=SECRET format.'); return
    key,value=raw.split('=',1); d=await state.get_data(); bid=d.get('api_bot_id')
    try: await asyncio.to_thread(_write_hosted_env_value,bid,key,value); await state.clear(); await m.answer(f'✅ API variable <code>{esc(key.strip().upper())}</code> saved for <code>{esc(bid)}</code>. Restart the hosted bot to apply it.',parse_mode='HTML',reply_markup=back('admin'))
    except Exception as e: await m.answer(f'❌ Could not save: <code>{esc(str(e))}</code>',parse_mode='HTML')

@rtr.message(Command('edit_env'))
async def edit_env_command(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await m.answer('⛔ Admin only.'); return
    await state.clear(); await state.set_state(Flow.admin_env_bot); await m.answer('Send hosted Bot ID, or send REHMAN HOSTING to edit global FamGateway settings.')

@rtr.message(Command('add_api'))
async def add_api_command(m:Message,state:FSMContext):
    if not await asyncio.to_thread(is_admin,m.from_user.id): await m.answer('⛔ Admin only.'); return
    await state.clear(); await state.set_state(Flow.admin_api_bot); await m.answer('Send hosted Bot ID to add its API key.')

# ---------------- persistent subscription editor ----------------
SUBCFG=DATA/'subscriptions.json'
def save_subscription_config():
    data={'bot':BOT_PLANS,'order':PLAN_ORDER,'emoji':PLAN_EMOJI}
    tmp=SUBCFG.with_suffix('.tmp'); tmp.write_text(json.dumps(data,indent=2),encoding='utf-8'); tmp.replace(SUBCFG)
def load_subscription_config():
    if not SUBCFG.exists(): return
    try:
        data=json.loads(SUBCFG.read_text(encoding='utf-8'))
        for name,val in (data.get('bot') or {}).items():
            if isinstance(val,dict): BOT_PLANS[name.upper()]=val
        for n in data.get('order') or []:
            n=str(n).upper()
            if n in BOT_PLANS and n not in PLAN_ORDER: PLAN_ORDER.append(n)
        if isinstance(data.get('emoji'),dict): PLAN_EMOJI.update({str(k).upper():str(v) for k,v in data['emoji'].items()})
    except Exception as e: log.warning('subscription config load failed: %s',e)
load_subscription_config()


async def _heartbeat():
    # Some bot panels treat a completely quiet process as idle. Keep a tiny
    # periodic log entry so the process remains visibly alive without busy work.
    while True:
        await asyncio.sleep(60)
        log.info('REHMAN HOSTING heartbeat: process alive; polling supervisor active')

async def _poll_once():
    me = await bot.get_me()
    log.info('Telegram bot connected: @%s (id=%s)', me.username, me.id)
    wh = await bot.get_webhook_info()
    if wh.url:
        log.warning('Existing webhook found (%s). Removing it for polling.', wh.url)
        await bot.delete_webhook(drop_pending_updates=False)
        log.info('Webhook removed; polling is ready.')
    await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())

async def main():
    # Keep asyncio's default executor separate from the bounded agent pool.
    log.info('REHMAN HOSTING worker pool ready: %s workers',WORKER_POOL_SIZE)
    init_db()
    refresh_admin_cache()
    with DB_LOCK, conn() as c: restore_ids=[r['id'] for r in c.execute("SELECT id FROM bots WHERE status IN ('running','starting')").fetchall()]
    # A full service restart stops child processes; reset any interrupted approval.
    await asyncio.to_thread(lambda: _sqlite_retry(lambda: _db_exec("UPDATE pending SET status='pending' WHERE status='processing'")))
    async def restore():
        for bid in restore_ids:
            try:
                row=await asyncio.to_thread(get_bot,bid)  # decrypt token before start()
                if row: await asyncio.to_thread(start,row)
            except Exception as e: log.error('startup restore failed for %s: %s',bid,e)
    spawn_background(restore(), 'restore-bots')
    spawn_background(watcher(), 'bot-watcher')
    spawn_background(_heartbeat(), 'heartbeat')
    log.info('REHMAN HOSTING started; hosted process telemetry enabled (60s cadence; metadata only)')

    # Never let a transient Telegram/network failure terminate the hosting
    # process. Reconnect with backoff and keep the outer process alive.
    delay=2
    while True:
        try:
            await _poll_once()
            log.warning('Telegram polling returned normally; restarting in %ss', delay)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.exception('Telegram polling stopped; supervisor will restart: %s', e)
        await asyncio.sleep(delay)
        delay=min(delay*2,60)

if __name__=='__main__':
    # Keep the operating system's SIGTERM behavior: Railway uses it for graceful deploy shutdown.
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info('REHMAN HOSTING stopped by manual interrupt')
    except Exception:
        log.exception('Fatal REHMAN HOSTING supervisor error')
        raise
