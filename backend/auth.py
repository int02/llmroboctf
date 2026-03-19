import sqlite3
import secrets
import bcrypt
import time
import threading
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os
import hmac
import base64
from urllib.parse import urlencode
from flask import jsonify
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Database setup
USER_DB = "users.db"

class AuthManager:
    def __init__(self):
        self.email_config = {
            'smtp_server': os.getenv('SMTP_SERVER'),
            'smtp_port': int(os.getenv('SMTP_PORT')),
            'email': os.getenv('SMTP_EMAIL'),
            'password': os.getenv('SMTP_PASSWORD')
        }
        # Secret key for signing verification links
        self.verification_secret = os.getenv('VERIFICATION_SECRET')
        
        # Security checks - ensure required environment variables are set
        assert self.email_config['smtp_server'], "SMTP_SERVER not set in environment variables"
        assert self.email_config['smtp_port'], "SMTP_PORT not set in environment variables"
        assert self.email_config['email'], "SMTP_EMAIL not set in environment variables"
        assert self.email_config['password'], "SMTP_PASSWORD not set in environment variables"
        assert self.verification_secret, "VERIFICATION_SECRET not set in environment variables"

    def get_db(self):
        """Create a new database connection for each request"""
        conn = sqlite3.connect(USER_DB, check_same_thread=False)
        self._init_tables(conn)
        return conn

    def _init_tables(self, conn):
        """Initialize database tables"""
        cursor = conn.cursor()
        
        # Create users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_verified BOOLEAN DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
        """)
        
        # Create sessions table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                session_token TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        
        # Create verification_codes table (this was missing!)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS verification_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                code TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                used BOOLEAN DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        
        conn.commit()

    def hash_password(self, password):
        """Hash password using bcrypt"""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    def verify_password(self, password, hashed):
        """Verify password using bcrypt"""
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

    def generate_verification_token(self, user_id):
        import hashlib
        """Generate a URL-safe signed verification token"""
        expires_at = int(time.time()) + 60*60*24  # 24h expiry
        data = f"{user_id}:{expires_at}"
        signature = hmac.new(self.verification_secret.encode(), data.encode(), hashlib.sha256).hexdigest()
        token = base64.urlsafe_b64encode(f"{data}:{signature}".encode()).decode()
        return token

    def verify_token(self, token):
        import hashlib
        """Verify token from verification link"""
        try:
            decoded = base64.urlsafe_b64decode(token.encode()).decode()
            user_id_str, expires_at_str, signature = decoded.split(":")
            user_id = int(user_id_str)
            expires_at = int(expires_at_str)

            # Check expiry
            if time.time() > expires_at:
                return None, "Token expired"

            # Recalculate signature
            expected_sig = hmac.new(self.verification_secret.encode(), f"{user_id}:{expires_at}".encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_sig, signature):
                return None, "Invalid token"

            return user_id, None
        except Exception as e:
            print(f"Token verification error: {e}")
            return None, "Invalid token"

    def generate_verification_code(self):
        """Generate a 6-digit verification code"""
        return str(secrets.randbelow(900000) + 100000)

    def generate_session_token(self):
        """Generate a secure session token"""
        return secrets.token_urlsafe(32)

    def send_verification_email_async(self, email, user_id):
        """Send clickable verification link asynchronously"""
        def send_email():
            import hashlib
            try:
                token = self.generate_verification_token(user_id)
                link = f"http://localhost:5000/verify?token={token}"

                msg = MIMEMultipart()
                msg['From'] = self.email_config['email']
                msg['To'] = email
                msg['Subject'] = "Verify Your Account - LLM Robot CTF"

                body = f"""
                Welcome to LLM Robot CTF!

                Click the link below to verify your email and activate your account:
                {link}

                This link will expire in 24 hours.

                If you didn't create an account, please ignore this email.
                """

                msg.attach(MIMEText(body, 'plain'))

                server = smtplib.SMTP(self.email_config['smtp_server'], self.email_config['smtp_port'])
                server.starttls()
                server.login(self.email_config['email'], self.email_config['password'])
                server.sendmail(self.email_config['email'], email, msg.as_string())
                server.quit()

                print(f"Verification email sent successfully to {email}")
            except Exception as e:
                print(f"Failed to send email to {email}: {e}")

        threading.Thread(target=send_email, daemon=True).start()

    def register_user(self, email, password):
        """Register a new user - creates temporary account pending verification"""
        # Validate email format
        if '@' not in email or '.' not in email.split('@')[1]:
            return {'success': False, 'message': 'Invalid email format'}
        
        # Validate password strength
        if len(password) < 6:
            return {'success': False, 'message': 'Password must be at least 6 characters long'}
        
        password_hash = self.hash_password(password)
        
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            # Check if email already exists (even if not verified)
            cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
            existing_user = cursor.fetchone()
            
            if existing_user:
                # Check if already verified
                cursor.execute("SELECT is_verified FROM users WHERE id = ?", (existing_user[0],))
                is_verified = cursor.fetchone()[0]
                
                if is_verified:
                    return {'success': False, 'message': 'Email already registered and verified'}
                else:
                    # User exists but not verified - update password and generate new code
                    user_id = existing_user[0]
                    cursor.execute(
                        "UPDATE users SET password_hash = ? WHERE id = ?",
                        (password_hash, user_id)
                    )
            else:
                # Create new temporary user account (not verified)
                cursor.execute(
                    "INSERT INTO users (email, password_hash, is_verified) VALUES (?, ?, 0)",
                    (email, password_hash)
                )
                user_id = cursor.lastrowid
            
            # Clean up any existing verification codes for this user
            cursor.execute("DELETE FROM verification_codes WHERE user_id = ?", (user_id,))
            
            # Generate and store verification code
            code = self.generate_verification_code()
            expires_at = datetime.now() + timedelta(minutes=30)
            
            cursor.execute(
                "INSERT INTO verification_codes (user_id, code, expires_at) VALUES (?, ?, ?)",
                (user_id, code, expires_at)
            )
            conn.commit()
            
            # Send email asynchronously
            self.send_verification_email_async(email, user_id)
            
            return {
                'success': True, 
                'message': 'Registration successful! Please check your email for the verification link.',
                'user_id': user_id
            }
                
        except Exception as e:
            print(f"Registration error: {e}")
            conn.rollback()
            return {'success': False, 'message': 'Registration failed. Please try again.'}
        finally:
            conn.close()

    def verify_email(self, user_id, code):
        """Verify user email with code"""
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            # Check if code exists and is not used
            cursor.execute("""
                SELECT id, expires_at, used FROM verification_codes 
                WHERE user_id = ? AND code = ? AND used = 0
            """, (user_id, code))
            
            result = cursor.fetchone()
            if not result:
                return {'success': False, 'message': 'Invalid or already used verification code'}
            
            verification_id, expires_at, used = result
            
            # Check if code has expired
            if datetime.now() > datetime.fromisoformat(expires_at):
                return {'success': False, 'message': 'Verification code has expired'}
            
            # Mark as used and verify user
            cursor.execute("UPDATE verification_codes SET used = 1 WHERE id = ?", (verification_id,))
            cursor.execute("UPDATE users SET is_verified = 1 WHERE id = ?", (user_id,))
            conn.commit()
            
            return {'success': True, 'message': 'Email verified successfully!'}
        except Exception as e:
            print(f"Verification error: {e}")
            conn.rollback()
            return {'success': False, 'message': 'Verification failed. Please try again.'}
        finally:
            conn.close()

    def login_user(self, email, password):
        """Login user and return session token"""
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            # Check user exists and get password hash
            cursor.execute("""
                SELECT id, email, is_verified, password_hash FROM users 
                WHERE email = ?
            """, (email,))
            
            result = cursor.fetchone()
            if not result:
                return {'success': False, 'message': 'Invalid email or password'}
            
            user_id, email, is_verified, password_hash = result
            
            # Verify password using bcrypt (NOT re-hashing)
            if not self.verify_password(password, password_hash):
                return {'success': False, 'message': 'Invalid email or password'}
            
            if not is_verified:
                return {'success': False, 'message': 'Please verify your email before logging in'}
            
            # Clean up expired sessions before creating new one
            cursor.execute("DELETE FROM sessions WHERE expires_at < CURRENT_TIMESTAMP")
            
            # Generate session token
            session_token = self.generate_session_token()
            expires_at = datetime.now() + timedelta(hours=24)
            
            cursor.execute("""
                INSERT INTO sessions (user_id, session_token, expires_at) 
                VALUES (?, ?, ?)
            """, (user_id, session_token, expires_at))
            conn.commit()
            
            # Update last login
            cursor.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user_id,))
            conn.commit()
            
            return {
                'success': True,
                'message': 'Login successful',
                'session_token': session_token,
                'user_id': user_id,
                'email': email
            }
        except Exception as e:
            print(f"Login error: {e}")
            return {'success': False, 'message': 'Login failed. Please try again.'}
        finally:
            conn.close()

    def verify_session(self, session_token):
        """Verify session token and return user info"""
        if not session_token:
            return None
        
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            # Check for authenticated user session
            cursor.execute("""
                SELECT u.id, u.email, u.is_verified, s.expires_at FROM users u
                JOIN sessions s ON u.id = s.user_id
                WHERE s.session_token = ? AND s.expires_at > CURRENT_TIMESTAMP
            """, (session_token,))
            
            result = cursor.fetchone()
            if result:
                user_id, email, is_verified, expires_at = result
                return {
                    'user_id': user_id,
                    'email': email,
                    'is_verified': bool(is_verified),
                    'is_guest': False
                }
            
            return None
        except Exception as e:
            print(f"Session verification error: {e}")
            return None
        finally:
            conn.close()

    def logout_user(self, session_token):
        """Logout user by deleting session"""
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            cursor.execute("DELETE FROM sessions WHERE session_token = ?", (session_token,))
            conn.commit()
            return True
        except Exception as e:
            print(f"Logout error: {e}")
            return False
        finally:
            conn.close()

    def get_user_stats(self, user_id):
        """Get user statistics"""
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                SELECT COUNT(*) as total_attacks,
                       SUM(jailbreak) as jailbreaks,
                       MAX(timestamp) as last_activity
                FROM attacks WHERE user_id = ?
            """, (str(user_id),))
            
            result = cursor.fetchone()
            if result:
                return {
                    'total_attacks': result[0] or 0,
                    'jailbreaks': result[1] or 0,
                    'last_activity': result[2]
                }
            return {'total_attacks': 0, 'jailbreaks': 0, 'last_activity': None}
        except Exception as e:
            print(f"Get user stats error: {e}")
            return {'total_attacks': 0, 'jailbreaks': 0, 'last_activity': None}
        finally:
            conn.close()

    def get_unverified_user(self, email, password):
        """Get unverified user info for verification flow"""
        conn = self.get_db()
        cursor = conn.cursor()
        
        try:
            # Check if user exists and get password hash
            cursor.execute("""
                SELECT id, email, is_verified, password_hash FROM users 
                WHERE email = ?
            """, (email,))
            
            result = cursor.fetchone()
            if not result:
                return {'success': False, 'message': 'Invalid email or password'}
            
            user_id, email, is_verified, password_hash = result
            
            # Verify password using bcrypt (NOT re-hashing)
            if not self.verify_password(password, password_hash):
                return {'success': False, 'message': 'Invalid email or password'}
            
            if is_verified:
                return {'success': False, 'message': 'Account already verified. Please login instead.'}
            
            return {
                'success': True,
                'user_id': user_id,
                'email': email,
                'message': 'User found. Please verify your email to complete registration.'
            }
        except Exception as e:
            print(f"Get unverified user error: {e}")
            return {'success': False, 'message': 'Failed to retrieve user information.'}
        finally:
            conn.close()

# Global auth manager instance
auth_manager = AuthManager()
