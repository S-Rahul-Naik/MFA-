from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import pyotp
import qrcode
import io
import base64
import sqlite3
import secrets
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['DATABASE'] = 'users.db'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)

# Database helper functions
def get_db_connection():
    conn = sqlite3.connect(app.config['DATABASE'])
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            otp_secret TEXT NOT NULL,
            mfa_enabled INTEGER DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            status TEXT NOT NULL,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to access this page', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        # Validation
        if not username or not email or not password:
            flash('All fields are required', 'danger')
            return redirect(url_for('register'))
        
        if password != confirm_password:
            flash('Passwords do not match', 'danger')
            return redirect(url_for('register'))
        
        if len(password) < 8:
            flash('Password must be at least 8 characters long', 'danger')
            return redirect(url_for('register'))
        
        # Hash password and generate OTP secret
        hashed_password = generate_password_hash(password)
        otp_secret = pyotp.random_base32()
        
        conn = None
        try:
            conn = get_db_connection()
            conn.execute('INSERT INTO users (username, email, password, otp_secret, mfa_enabled) VALUES (?, ?, ?, ?, ?)',
                        (username, email, hashed_password, otp_secret, 0))
            conn.commit()
            
            # Store username for MFA setup
            session['setup_username'] = username
            flash('Registration successful! Please setup MFA authentication.', 'success')
            return redirect(url_for('setup_mfa'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists', 'danger')
            return redirect(url_for('register'))
        finally:
            if conn:
                conn.close()
    
    return render_template('register.html')

@app.route('/setup-mfa', methods=['GET', 'POST'])
def setup_mfa():
    if 'setup_username' not in session:
        flash('Invalid access. Please register first.', 'danger')
        return redirect(url_for('register'))
    
    username = session['setup_username']
    
    conn = None
    try:
        conn = get_db_connection()
        user = conn.execute('SELECT otp_secret, email FROM users WHERE username = ?', (username,)).fetchone()
        
        if not user:
            flash('User not found!', 'danger')
            return redirect(url_for('register'))
        
        otp_secret = user['otp_secret']
        email = user['email']
        
        if request.method == 'POST':
            otp_code = request.form['otp']
            totp = pyotp.TOTP(otp_secret)
            
            if totp.verify(otp_code, valid_window=1):
                # Mark MFA as enabled
                conn.execute('UPDATE users SET mfa_enabled = 1 WHERE username = ?', (username,))
                conn.commit()
                
                session.pop('setup_username', None)
                flash('MFA setup completed successfully! You can now login.', 'success')
                return redirect(url_for('login'))
            else:
                flash('Invalid OTP code. Please try again.', 'danger')
        
        # Generate QR code as base64 image
        totp_uri = pyotp.totp.TOTP(otp_secret).provisioning_uri(name=email, issuer_name='MFA Security Platform')
        
        # Create QR code with smaller size
        qr = qrcode.QRCode(version=1, box_size=6, border=2)
        qr.add_data(totp_uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        
        # Convert to base64
        buffered = io.BytesIO()
        img.save(buffered, format="PNG")
        qr_code_base64 = base64.b64encode(buffered.getvalue()).decode()
        qr_data_uri = f"data:image/png;base64,{qr_code_base64}"
        
        return render_template('setup_mfa.html', qr_uri=qr_data_uri, otp_secret=otp_secret)
    finally:
        if conn:
            conn.close()

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        
        if user:
            # Check if MFA is not enabled yet
            if not user['mfa_enabled']:
                flash('Please complete MFA setup first!', 'warning')
                session['setup_username'] = username
                conn.close()
                return redirect(url_for('setup_mfa'))
            
            # Check if account is locked
            if user['locked_until']:
                locked_until = datetime.strptime(user['locked_until'], '%Y-%m-%d %H:%M:%S')
                if datetime.now() < locked_until:
                    remaining = (locked_until - datetime.now()).seconds // 60
                    flash(f'Account locked due to multiple failed attempts. Try again in {remaining} minutes.', 'danger')
                    conn.close()
                    return redirect(url_for('login'))
                else:
                    # Unlock account
                    conn.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', (user['id'],))
                    conn.commit()
            
            if check_password_hash(user['password'], password):
                # Reset failed attempts on successful login
                conn.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', (user['id'],))
                conn.commit()
                
                # Clear any existing session data first
                session.clear()
                
                # Set temporary session variables for MFA
                session['temp_user_id'] = user['id']
                session['temp_username'] = user['username']
                session['otp_secret'] = user['otp_secret']
                session.modified = True  # Force session to save
                
                # Log successful password verification
                conn.execute('INSERT INTO login_logs (username, status, ip_address) VALUES (?, ?, ?)',
                            (username, 'password_verified', request.remote_addr))
                conn.commit()
                conn.close()
                
                return redirect(url_for('verify_mfa'))
            else:
                # Increment failed attempts
                failed_attempts = user['failed_attempts'] + 1
                
                if failed_attempts >= 5:
                    # Lock account for 15 minutes
                    locked_until = datetime.now() + timedelta(minutes=15)
                    conn.execute('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?',
                               (failed_attempts, locked_until, user['id']))
                    conn.commit()
                    flash('Account locked for 15 minutes due to multiple failed login attempts.', 'danger')
                else:
                    conn.execute('UPDATE users SET failed_attempts = ? WHERE id = ?', (failed_attempts, user['id']))
                    conn.commit()
                    remaining_attempts = 5 - failed_attempts
                    flash(f'Invalid password. {remaining_attempts} attempts remaining before lockout.', 'warning')
                
                # Log failed login attempt
                conn.execute('INSERT INTO login_logs (username, status, ip_address) VALUES (?, ?, ?)',
                            (username, 'failed', request.remote_addr))
                conn.commit()
                conn.close()
                return redirect(url_for('login'))
        else:
            conn.close()
            flash('Invalid username or password', 'danger')
            return redirect(url_for('login'))
    
    return render_template('login.html')

@app.route('/verify-mfa', methods=['GET', 'POST'])
def verify_mfa():
    if 'temp_user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        otp_code = request.form.get('otp_code')
        otp_secret = session.get('otp_secret')
        
        totp = pyotp.TOTP(otp_secret)
        
        if totp.verify(otp_code, valid_window=1):
            # MFA successful - create actual session
            session['user_id'] = session.pop('temp_user_id')
            session['username'] = session.pop('temp_username')
            session.pop('otp_secret')
            session.permanent = True
            
            # Log successful MFA
            conn = get_db_connection()
            conn.execute('INSERT INTO login_logs (username, status, ip_address) VALUES (?, ?, ?)',
                        (session['username'], 'success', request.remote_addr))
            conn.commit()
            conn.close()
            
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid OTP code. Please try again.', 'danger')
            return redirect(url_for('verify_mfa'))
    
    # Generate QR code URI for authenticator apps
    otp_secret = session.get('otp_secret')
    username = session.get('temp_username')
    totp = pyotp.TOTP(otp_secret)
    qr_uri = totp.provisioning_uri(name=username, issuer_name='MFA Security Platform')
    
    return render_template('verify_mfa.html', qr_uri=qr_uri, otp_secret=otp_secret)

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    recent_logs = conn.execute(
        'SELECT * FROM login_logs WHERE username = ? ORDER BY timestamp DESC LIMIT 10',
        (session['username'],)
    ).fetchall()
    conn.close()
    
    return render_template('dashboard.html', user=user, logs=recent_logs)

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out successfully', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)
