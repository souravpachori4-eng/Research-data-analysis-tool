import os, sqlite3, secrets, logging
from pathlib import Path
from datetime import datetime, timezone
from functools import wraps
from contextlib import contextmanager
import numpy as np
import pandas as pd
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR=Path(__file__).resolve().parent
load_dotenv(BASE_DIR/'.env')
def env_path(key, default):
    p=Path(os.getenv(key,default)); return p if p.is_absolute() else BASE_DIR/p
DB_PATH=env_path('DATABASE_PATH','meddata.db'); UPLOAD_DIR=env_path('UPLOAD_DIR','private_uploads')
UPLOAD_DIR.mkdir(parents=True,exist_ok=True); DB_PATH.parent.mkdir(parents=True,exist_ok=True)
MAX_MB=max(1,int(os.getenv('MAX_UPLOAD_MB','20'))); SECRET=os.getenv('SECRET_KEY','')
if not SECRET or SECRET.startswith('replace-'):
    if os.getenv('FLASK_DEBUG','0')!='1': raise RuntimeError('Configure SECRET_KEY in .env first.')
    SECRET=secrets.token_hex(32)
app=Flask(__name__); app.secret_key=SECRET
app.config.update(MAX_CONTENT_LENGTH=MAX_MB*1024*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE','0')=='1')
logging.basicConfig(level=logging.INFO)
def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
@contextmanager
def db():
    c=sqlite3.connect(DB_PATH,timeout=30); c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA busy_timeout=30000')
    try:
        yield c; c.commit()
    except Exception:
        c.rollback(); raise
    finally:
        c.close()
def init_db():
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'user',created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,title TEXT NOT NULL,description TEXT DEFAULT '',created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS datasets(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,original_name TEXT NOT NULL,stored_name TEXT UNIQUE NOT NULL,row_count INTEGER NOT NULL,col_count INTEGER NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS analyses(id INTEGER PRIMARY KEY,dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,analysis_type TEXT NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts(email TEXT NOT NULL,attempted_at TEXT NOT NULL);''')
        email=os.getenv('ADMIN_EMAIL','').strip().lower(); password=os.getenv('ADMIN_PASSWORD','')
        if email and password:
            user=c.execute('SELECT id FROM users WHERE email=?',(email,)).fetchone()
            if user: c.execute("UPDATE users SET role='admin' WHERE email=?",(email,))
            else: c.execute('INSERT INTO users(email,password_hash,role,created_at) VALUES(?,?,?,?)',(email,generate_password_hash(password),'admin',now()))
def csrf(): session.setdefault('_csrf',secrets.token_urlsafe(32)); return session['_csrf']
app.jinja_env.globals['csrf_token']=csrf
@app.before_request
def csrf_check():
    if request.method=='POST':
        if not request.form.get('_csrf') or not secrets.compare_digest(request.form['_csrf'],session.get('_csrf','')): abort(400,'CSRF check failed. Refresh the page.')
def login_required(f):
    @wraps(f)
    def w(*a,**kw):
        if not session.get('uid'): return redirect(url_for('login'))
        return f(*a,**kw)
    return w
def admin_required(f):
    @wraps(f)
    def w(*a,**kw):
        if not session.get('uid'): return redirect(url_for('login'))
        if session.get('role')!='admin': abort(403)
        return f(*a,**kw)
    return w
def get_user():
    if not session.get('uid'): return None
    with db() as c: return c.execute('SELECT * FROM users WHERE id=?',(session['uid'],)).fetchone()
def owned_project(pid,uid):
    with db() as c: return c.execute('SELECT * FROM projects WHERE id=? AND user_id=?',(pid,uid)).fetchone()
def dataset_record(did,uid=None):
    with db() as c:
        if uid is None: return c.execute('SELECT * FROM datasets WHERE id=?',(did,)).fetchone()
        return c.execute('SELECT * FROM datasets WHERE id=? AND user_id=?',(did,uid)).fetchone()
def safe_file(rec):
    p=(UPLOAD_DIR/rec['stored_name']).resolve()
    if UPLOAD_DIR.resolve() not in p.parents: abort(404)
    return p
def read_dataset(path):
    if path.suffix.lower()=='.csv':
        try: return pd.read_csv(path,low_memory=False)
        except UnicodeDecodeError: return pd.read_csv(path,encoding='latin-1',low_memory=False)
    return pd.read_excel(path)
def analysis_data(rec):
    p=safe_file(rec)
    if not p.exists(): abort(410,'Dataset file is missing.')
    try: df=read_dataset(p)
    except Exception: abort(422,'Unable to read dataset. Upload it again.')
    num=df.select_dtypes(include='number'); stats=num.describe().round(3).to_dict() if len(num.columns) else {}
    miss=df.isna().sum().to_dict(); pct=(df.isna().mean()*100).round(2).to_dict()
    raw=df.head(12).replace({np.nan:None}).to_dict(orient='records')
    preview=[{str(k):('' if pd.isna(v) else str(v)) for k,v in row.items()} for row in raw]
    corr=num.corr().round(3) if num.shape[1]>=2 else pd.DataFrame()
    corr_vals=corr.where(pd.notna(corr),None).values.tolist() if not corr.empty else []
    return df,stats,miss,pct,preview,list(corr.columns),corr_vals
@app.route('/')
def index(): return redirect(url_for('dashboard')) if session.get('uid') else render_template('landing.html')
@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        email=request.form.get('email','').strip().lower(); pw=request.form.get('password',''); confirm=request.form.get('confirm_password','')
        if '@' not in email or len(email)>254 or len(pw)<10: flash('Use a valid email and password with at least 10 characters.','error')
        elif pw!=confirm: flash('Passwords do not match.','error')
        else:
            try:
                with db() as c: c.execute('INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)',(email,generate_password_hash(pw),now()))
                flash('Account created. Sign in.','success'); return redirect(url_for('login'))
            except sqlite3.IntegrityError: flash('Email already registered.','error')
    return render_template('auth.html',mode='register')
@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        email=request.form.get('email','').strip().lower(); pw=request.form.get('password','')
        with db() as c:
            c.execute("DELETE FROM login_attempts WHERE attempted_at < datetime('now','-15 minutes')")
            tries=c.execute("SELECT COUNT(*) n FROM login_attempts WHERE email=? AND attempted_at > datetime('now','-15 minutes')",(email,)).fetchone()['n']
            user=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
            if tries>=8: flash('Login temporarily locked. Try again after 15 minutes.','error')
            elif user and check_password_hash(user['password_hash'],pw):
                c.execute('DELETE FROM login_attempts WHERE email=?',(email,)); session.clear(); session['uid']=user['id']; session['email']=user['email']; session['role']=user['role']; session['_csrf']=secrets.token_urlsafe(32); return redirect(url_for('dashboard'))
            else: c.execute('INSERT INTO login_attempts(email,attempted_at) VALUES(?,?)',(email,datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'))); flash('Email or password is incorrect.','error')
    return render_template('auth.html',mode='login')
@app.route('/logout',methods=['POST'])
@login_required
def logout(): session.clear(); return redirect(url_for('index'))
@app.route('/dashboard')
@login_required
def dashboard():
    user=get_user()
    with db() as c:
        projects=c.execute('SELECT p.*,COUNT(d.id) dataset_count FROM projects p LEFT JOIN datasets d ON p.id=d.project_id WHERE p.user_id=? GROUP BY p.id ORDER BY p.id DESC',(user['id'],)).fetchall()
        datasets=c.execute('SELECT d.*,p.title project_title FROM datasets d JOIN projects p ON p.id=d.project_id WHERE d.user_id=? ORDER BY d.id DESC LIMIT 12',(user['id'],)).fetchall()
        total=c.execute('SELECT COUNT(*) n FROM analyses WHERE user_id=?',(user['id'],)).fetchone()['n']
    return render_template('dashboard.html',user=user,projects=projects,datasets=datasets,total_analyses=total)
@app.route('/projects/create',methods=['POST'])
@login_required
def create_project():
    title=request.form.get('title','').strip(); desc=request.form.get('description','').strip()
    if not title: flash('Project name required.','error')
    else:
        with db() as c: c.execute('INSERT INTO projects(user_id,title,description,created_at) VALUES(?,?,?,?)',(session['uid'],title[:120],desc[:1200],now()))
        flash('Project created.','success')
    return redirect(url_for('dashboard'))
@app.route('/project/<int:pid>')
@login_required
def project(pid):
    p=owned_project(pid,session['uid'])
    if not p: abort(404)
    with db() as c: ds=c.execute('SELECT * FROM datasets WHERE project_id=? AND user_id=? ORDER BY id DESC',(pid,session['uid'])).fetchall()
    return render_template('project.html',project=p,datasets=ds)
@app.route('/project/<int:pid>/upload',methods=['POST'])
@login_required
def upload(pid):
    if not owned_project(pid,session['uid']): abort(404)
    file=request.files.get('file'); allowed={'csv','xlsx','xls'}
    if not file or not file.filename or '.' not in file.filename or file.filename.rsplit('.',1)[-1].lower() not in allowed:
        flash('Choose a CSV or Excel file.','error'); return redirect(url_for('project',pid=pid))
    filename=secure_filename(file.filename)[:160] or 'dataset'; ext=filename.rsplit('.',1)[-1].lower(); stored=f'{session["uid"]}_{secrets.token_hex(16)}.{ext}'; path=UPLOAD_DIR/stored
    try:
        file.save(path); df=read_dataset(path)
        if df.empty or not len(df.columns): raise ValueError('The file is empty.')
        if len(df.columns)>2000 or len(df)>1_000_000: raise ValueError('Dataset is too large to process safely.')
        with db() as c: c.execute('INSERT INTO datasets(project_id,user_id,original_name,stored_name,row_count,col_count,created_at) VALUES(?,?,?,?,?,?,?)',(pid,session['uid'],filename,stored,len(df),len(df.columns),now()))
        with db() as c: did=c.execute('SELECT id FROM datasets WHERE stored_name=?',(stored,)).fetchone()['id']
        flash(f'Imported {len(df):,} rows successfully.','success'); return redirect(url_for('dataset',did=did))
    except Exception as e:
        path.unlink(missing_ok=True); flash(f'Import failed: {str(e)[:200]}','error'); return redirect(url_for('project',pid=pid))

@app.route('/dataset/<int:did>')
@login_required
def dataset(did):
    rec = dataset_record(did, session['uid'])
    if not rec:
        abort(404)

    df, stats, missing, pct, preview, corr_labels, corr = analysis_data(rec)

    with db() as c:
        runs = c.execute(
            'SELECT COUNT(*) n FROM analyses WHERE dataset_id=?',
            (did,)
        ).fetchone()['n']

    # Prepare chart data
    chart_df = df.head(5000).copy()

    chart_data = chart_df.to_json(
        orient='records',
        date_format='iso'
    )

    return render_template(
        'dataset.html',
        record=rec,
        shape=df.shape,
        columns=list(df.columns),
        numeric_columns=list(df.select_dtypes(include='number').columns),
        stats=stats,
        missing=missing,
        missing_pct=pct,
        preview=preview,
        corr_labels=corr_labels,
        corr_values=corr,
        run_count=runs,
        chart_data=chart_data
    )


@app.route('/dataset/<int:did>/analyze',methods=['POST'])
@login_required
def analyze(did):
    if not dataset_record(did,session['uid']): abort(404)
    with db() as c: c.execute('INSERT INTO analyses(dataset_id,user_id,analysis_type,created_at) VALUES(?,?,?,?)',(did,session['uid'],'descriptive_analysis',now()))
    flash('Analysis run saved. Summary tables are displayed below.','success'); return redirect(url_for('dataset',did=did))
@app.route('/dataset/<int:did>/download')
@login_required
def download(did):
    rec=dataset_record(did,session['uid'])
    if not rec: abort(404)
    p=safe_file(rec)
    if not p.is_file(): abort(410)
    return send_file(p,as_attachment=True,download_name=rec['original_name'])
@app.route('/dataset/<int:did>/delete',methods=['POST'])
@login_required
def delete_dataset(did):
    rec=dataset_record(did,session['uid'])
    if not rec: abort(404)
    p=safe_file(rec)
    with db() as c: c.execute('DELETE FROM datasets WHERE id=? AND user_id=?',(did,session['uid']))
    p.unlink(missing_ok=True); flash('Dataset and its analysis records deleted.','success'); return redirect(url_for('project',pid=rec['project_id']))
    
# ==========================================
# DATA CLEANING MODULE
# ==========================================

@app.route('/dataset/<int:did>/clean', methods=['POST'])
@login_required
def clean_dataset(did):

    rec = dataset_record(did, session['uid'])

    if not rec:
        abort(404)

    method = request.form.get('method', '').strip()

    allowed_methods = {
        'drop_missing',
        'fill_mean',
        'fill_median',
        'fill_mode',
        'drop_duplicates'
    }

    if method not in allowed_methods:
        flash('Invalid cleaning operation.', 'error')
        return redirect(url_for('dataset', did=did))

    source = safe_file(rec)

    if not source.is_file():
        abort(410, 'Dataset file is missing.')

    new_path = None

    try:
        df = read_dataset(source)
        original_rows = len(df)
        original_missing = int(df.isna().sum().sum())

        if method == 'drop_missing':
            df = df.dropna()

        elif method == 'fill_mean':
            numeric = df.select_dtypes(include='number').columns

            if len(numeric) == 0:
                flash('No numeric columns found for mean imputation.', 'error')
                return redirect(url_for('dataset', did=did))

            for col in numeric:
                if df[col].notna().any():
                    df[col] = df[col].fillna(df[col].mean())

        elif method == 'fill_median':
            numeric = df.select_dtypes(include='number').columns

            if len(numeric) == 0:
                flash('No numeric columns found for median imputation.', 'error')
                return redirect(url_for('dataset', did=did))

            for col in numeric:
                if df[col].notna().any():
                    df[col] = df[col].fillna(df[col].median())

        elif method == 'fill_mode':
            for col in df.columns:
                modes = df[col].mode(dropna=True)

                if not modes.empty:
                    df[col] = df[col].fillna(modes.iloc[0])

        elif method == 'drop_duplicates':
            df = df.drop_duplicates()

        if df.empty:
            flash('Cleaning would produce an empty dataset. No file was saved.', 'error')
            return redirect(url_for('dataset', did=did))

        cleaned_rows = len(df)
        cleaned_missing = int(df.isna().sum().sum())

        # Save as a separate CSV file.
        stored = f'{session["uid"]}_{secrets.token_hex(16)}.csv'
        new_path = UPLOAD_DIR / stored

        df.to_csv(new_path, index=False)

        filename = f'cleaned_{Path(rec["original_name"]).stem}.csv'

        with db() as c:
            c.execute(
                '''INSERT INTO datasets
                (project_id, user_id, original_name, stored_name,
                 row_count, col_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (
                    rec['project_id'],
                    session['uid'],
                    filename,
                    stored,
                    cleaned_rows,
                    len(df.columns),
                    now()
                )
            )

        removed_rows = original_rows - cleaned_rows

        flash(
            f'Cleaning completed! Original rows: {original_rows:,}. '
            f'New rows: {cleaned_rows:,}. '
            f'Rows removed: {removed_rows:,}. '
            f'Missing cells remaining: {cleaned_missing:,}. '
            'Original dataset was preserved.',
            'success'
        )

        with db() as c:
            new_record = c.execute(
                'SELECT id FROM datasets WHERE stored_name=?',
                (stored,)
            ).fetchone()

        return redirect(url_for('dataset', did=new_record['id']))

    except Exception:
        if new_path and new_path.exists():
            new_path.unlink(missing_ok=True)

        app.logger.exception('Dataset cleaning failed')
        flash('Unable to clean this dataset. Please check its format.', 'error')
        return redirect(url_for('dataset', did=did))

@app.route('/admin')
@admin_required
def admin():
    with db() as c:
        users=c.execute('SELECT id,email,role,created_at FROM users ORDER BY id DESC').fetchall()
        ds=c.execute('SELECT d.*,u.email,p.title project_title FROM datasets d JOIN users u ON u.id=d.user_id JOIN projects p ON p.id=d.project_id ORDER BY d.id DESC').fetchall()
        count=c.execute('SELECT COUNT(*) n FROM analyses').fetchone()['n']
    return render_template('admin.html',users=users,datasets=ds,analysis_count=count)
@app.route('/admin/dataset/<int:did>/download')
@admin_required
def admin_download(did):
    rec=dataset_record(did)
    if not rec: abort(404)
    p=safe_file(rec)
    if not p.is_file(): abort(410)
    return send_file(p,as_attachment=True,download_name=rec['original_name'])
@app.route('/health')
def health(): return {'status':'ok'}
@app.errorhandler(413)
def too_large(_): return render_template('error.html',code=413,message=f'Upload exceeds {MAX_MB} MB.'),413
@app.errorhandler(404)
def not_found(_): return render_template('error.html',code=404,message='Page not found.'),404
@app.errorhandler(403)
def forbidden(_): return render_template('error.html',code=403,message='Access denied.'),403
@app.errorhandler(500)
def server_error(_): return render_template('error.html',code=500,message='Server error. Please try again.'),500

# =====================================
# SIDEBAR NAVIGATION ROUTES
# =====================================

def get_latest_user_dataset():
    with db() as c:
        return c.execute(
            '''SELECT id FROM datasets
               WHERE user_id=?
               ORDER BY id DESC LIMIT 1''',
            (session['uid'],)
        ).fetchone()


@app.route('/analysis')
@login_required
def analysis():
    rec = get_latest_user_dataset()
    if not rec:
        flash('Upload a dataset to start analysis.', 'error')
        return redirect(url_for('dashboard'))
    return redirect(url_for('dataset', did=rec['id']))


@app.route('/cleaning')
@login_required
def cleaning():
    rec = get_latest_user_dataset()
    if not rec:
        flash('Upload a dataset to start cleaning.', 'error')
        return redirect(url_for('dashboard'))
    return redirect(url_for('dataset', did=rec['id']))


@app.route('/visualization')
@login_required
def visualization():
    rec = get_latest_user_dataset()
    if not rec:
        flash('Upload a dataset to view charts.', 'error')
        return redirect(url_for('dashboard'))
    return redirect(url_for('dataset', did=rec['id']))
# =====================================
# ROBOTS.TXT FOR SEARCH ENGINES
# =====================================

@app.route('/robots.txt')
def robots_txt():
    return """User-agent: *
Allow: /

Disallow: /dashboard
Disallow: /admin
Disallow: /project/
Disallow: /dataset/
Disallow: /analysis
Disallow: /cleaning
Disallow: /visualization
Disallow: /login
Disallow: /register
Disallow: /logout

Sitemap: https://research-data-analysis-tool-1.onrender.com/sitemap.xml
""", 200, {'Content-Type': 'text/plain'}
    
# =====================================
# SITEMAP.XML FOR GOOGLE
# =====================================

@app.route('/sitemap.xml')
def sitemap():
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url>
        <loc>https://research-data-analysis-tool-1.onrender.com/</loc>
        <lastmod>{datetime.now(timezone.utc).date().isoformat()}</lastmod>
        <changefreq>weekly</changefreq>
        <priority>1.0</priority>
    </url>
</urlset>"""

    return xml, 200, {'Content-Type': 'application/xml; charset=utf-8'}

init_db()
if __name__=='__main__': app.run(host='0.0.0.0',port=int(os.getenv('PORT','5000')),debug=os.getenv('FLASK_DEBUG','0')=='1')
