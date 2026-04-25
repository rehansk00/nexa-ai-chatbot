from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
import os
import smtplib
from datetime import datetime, timezone, timedelta
from email.mime.text import MIMEText
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'supersecretkey'

DB_PATH = 'wwedb.db'

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# Initialize or migrate DB schema
def init_db():
    conn = get_db_connection()
    cur = conn.cursor()

    # Check if users table exists
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    users_exists = cur.fetchone() is not None

    if not users_exists:
        cur.execute(
            '''CREATE TABLE users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   name TEXT NOT NULL,
                   email TEXT NOT NULL UNIQUE,
                   password_hash TEXT NOT NULL,
                   created_at TEXT NOT NULL
               )'''
        )
    else:
        # Inspect columns
        cur.execute("PRAGMA table_info(users)")
        cols = {row[1]: row for row in cur.fetchall()}
        needs_migration = (
            ('password_hash' not in cols) or ('created_at' not in cols) or ('password' in cols)
        )
        if needs_migration:
            # Create new table with desired schema
            cur.execute(
                '''CREATE TABLE IF NOT EXISTS users_new (
                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                       name TEXT NOT NULL,
                       email TEXT NOT NULL UNIQUE,
                       password_hash TEXT NOT NULL,
                       created_at TEXT NOT NULL
                   )'''
            )

            # Migrate data
            # If old table has password_hash use it, else hash the plaintext password
            has_password_hash = 'password_hash' in cols
            has_password_plain = 'password' in cols
            has_created_at = 'created_at' in cols

            cur.execute('SELECT id, name, email {} {} FROM users'.format(
                ', password_hash' if has_password_hash else (', password' if has_password_plain else ', NULL as password'),
                ', created_at' if has_created_at else ", NULL as created_at"
            ))
            rows = cur.fetchall()

            for row in rows:
                password_hash_value = row['password_hash'] if has_password_hash else (
                    generate_password_hash(row['password']) if has_password_plain else generate_password_hash('changeme')
                )
                created_at_value = row['created_at'] if has_created_at and row['created_at'] else datetime.now(timezone.utc).isoformat()
                cur.execute(
                    'INSERT OR IGNORE INTO users_new (id, name, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)',
                    (row['id'], row['name'], row['email'], password_hash_value, created_at_value)
                )

            # Replace old table
            cur.execute('DROP TABLE users')
            cur.execute('ALTER TABLE users_new RENAME TO users')

    # Create user_history table
    cur.execute(
        '''CREATE TABLE IF NOT EXISTS user_history (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_id INTEGER NOT NULL,
               login_time TEXT NOT NULL,
               logout_time TEXT,
               session_duration_seconds INTEGER,
               FOREIGN KEY(user_id) REFERENCES users(id)
           )'''
    )

    # Helpful index for lookups
    cur.execute("CREATE INDEX IF NOT EXISTS idx_user_history_user_id ON user_history(user_id)")

    conn.commit()
    conn.close()

def get_current_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

@app.route('/')
def login_page():
    if 'user_id' in session:
        return redirect(url_for('main'))
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT id, name, email, password_hash FROM users WHERE email = ?', (email,))
    user = cur.fetchone()

    if user and check_password_hash(user['password_hash'], password):
        # Store session info
        session['user_id'] = user['id']
        session['user_name'] = user['name']
        session['user_email'] = user['email']

        # Insert login history
        cur.execute(
            'INSERT INTO user_history (user_id, login_time) VALUES (?, ?)',
            (user['id'], get_current_utc_iso())
        )
        conn.commit()
        conn.close()
        return redirect(url_for('main'))

    conn.close()
    flash('Invalid credentials')
    return redirect(url_for('login_page'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')

    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    if not name or not email or not password:
        flash('All fields are required.')
        return redirect(url_for('register'))

    password_hash = generate_password_hash(password)
    created_at = get_current_utc_iso()

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            'INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
            (name, email, password_hash, created_at)
        )
        conn.commit()
        conn.close()
        flash('Registered successfully! Please login.')
        return redirect(url_for('login_page'))
    except sqlite3.IntegrityError:
        flash('Email already exists.')
        return redirect(url_for('register'))

@app.route('/main')
def main():
    if 'user_id' in session:
        return render_template('main.html', user_name=session.get('user_name'))
    return redirect(url_for('login_page'))

@app.route('/logout')
def logout():
    user_id = session.get('user_id')
    if user_id:
        conn = get_db_connection()
        cur = conn.cursor()
        # Find latest history row for this user with NULL logout_time
        cur.execute(
            'SELECT id, login_time FROM user_history WHERE user_id = ? AND logout_time IS NULL ORDER BY id DESC LIMIT 1',
            (user_id,)
        )
        history_row = cur.fetchone()
        if history_row:
            logout_time_iso = get_current_utc_iso()
            # Compute session duration seconds
            try:
                login_dt = datetime.fromisoformat(history_row['login_time'])
                logout_dt = datetime.fromisoformat(logout_time_iso)
                duration_seconds = int((logout_dt - login_dt).total_seconds())
            except Exception:
                duration_seconds = None
            cur.execute(
                'UPDATE user_history SET logout_time = ?, session_duration_seconds = ? WHERE id = ?',
                (logout_time_iso, duration_seconds, history_row['id'])
            )
            conn.commit()
        conn.close()

    session.clear()
    return redirect(url_for('login_page'))

@app.route('/admin/history')
def admin_history():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        '''SELECT uh.id as id,
                  u.name as name,
                  u.email as email,
                  uh.login_time as login_time,
                  uh.logout_time as logout_time,
                  uh.session_duration_seconds as session_duration_seconds
           FROM user_history uh
           JOIN users u ON u.id = uh.user_id
           ORDER BY COALESCE(uh.logout_time, uh.login_time) DESC, uh.id DESC'''
    )
    history = cur.fetchall()
    conn.close()
    return render_template('history.html', history=history)

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'GET':
        return render_template('forgot_password.html')

    email = request.form.get('email', '').strip().lower()
    current_password = request.form.get('current_password', '')

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT id, password_hash FROM users WHERE email = ?', (email,))
    user = cur.fetchone()
    conn.close()

    if not user or not check_password_hash(user['password_hash'], current_password):
        flash('Invalid email or password')
        return redirect(url_for('forgot_password'))

    # Set the user ID in the session for the next step
    session['reset_user_id'] = user['id']
    return redirect(url_for('verify_otp'))

@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    if 'reset_user_id' not in session:
        return redirect(url_for('forgot_password'))

    if request.method == 'GET':
        return render_template('verify_otp.html')

    otp_input = request.form.get('otp', '').strip()
    correct_otp = request.form.get('correct_otp', '').strip()

    if otp_input != correct_otp:
        flash('Invalid OTP.')
        return redirect(url_for('verify_otp'))

    # Mark OTP as verified in the session
    session['otp_verified'] = True
    return redirect(url_for('reset_password'))

@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if 'reset_user_id' not in session or not session.get('otp_verified'):
        return redirect(url_for('forgot_password'))

    if request.method == 'GET':
        return render_template('reset_password.html')

    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')
    if not new_password or new_password != confirm_password:
        flash('Passwords do not match.')
        return redirect(url_for('reset_password'))

    password_hash = generate_password_hash(new_password)
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('UPDATE users SET password_hash = ? WHERE id = ?', (password_hash, session['reset_user_id']))
    conn.commit()
    conn.close()

    # Clear reset session
    session.pop('reset_user_id', None)
    session.pop('otp_verified', None)
    flash('Password updated. Please login.')
    return redirect(url_for('login_page'))

@app.route('/admin/login-stats')
def admin_login_stats():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        '''SELECT u.id   AS user_id,
                  u.name AS name,
                  u.email AS email,
                  substr(uh.login_time, 1, 10) AS day,
                  COUNT(*) AS login_count
           FROM user_history uh
           JOIN users u ON u.id = uh.user_id
           GROUP BY u.id, day
           ORDER BY day DESC, u.id ASC'''
    )
    stats = cur.fetchall()
    conn.close()
    return render_template('login_stats.html', stats=stats)

if __name__ == '__main__':
    init_db()
    app.run(debug=True, use_reloader=False)