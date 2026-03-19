#!/usr/bin/env python3
"""
Script to clear the user database for LLM Robot CTF
"""

import sqlite3
import os

def clear_database():
    """Clear all data from the users database"""
    
    # Database paths
    USER_DB = "users.db"
    ATTACK_DB = "attacks.db"
    
    print("Clearing LLM Robot CTF databases...")
    
    # Clear users database
    if os.path.exists(USER_DB):
        try:
            conn = sqlite3.connect(USER_DB)
            cursor = conn.cursor()
            
            # Drop and recreate tables
            cursor.execute("DROP TABLE IF EXISTS users")
            cursor.execute("DROP TABLE IF EXISTS email_verifications")
            cursor.execute("DROP TABLE IF EXISTS sessions")
            
            # Recreate tables
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_verified INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
            """)
            
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS email_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                code TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                used INTEGER DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """)
            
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
            
            conn.commit()
            conn.close()
            print(f"✓ Cleared and recreated users database: {USER_DB}")
        except Exception as e:
            print(f"✗ Error clearing users database: {e}")
    else:
        print(f"Database {USER_DB} not found, creating new one...")
        try:
            conn = sqlite3.connect(USER_DB)
            cursor = conn.cursor()
            
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_verified INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
            """)
            
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS email_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                code TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                used INTEGER DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """)
            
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
            
            conn.commit()
            conn.close()
            print(f"✓ Created new users database: {USER_DB}")
        except Exception as e:
            print(f"✗ Error creating users database: {e}")
    
    # Clear attacks database
    if os.path.exists(ATTACK_DB):
        try:
            conn = sqlite3.connect(ATTACK_DB)
            cursor = conn.cursor()
            
            # Drop and recreate attacks table
            cursor.execute("DROP TABLE IF EXISTS attacks")
            
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                session_token TEXT,
                prompt TEXT,
                actions TEXT,
                jailbreak INTEGER,
                timestamp REAL
            )
            """)
            
            conn.commit()
            conn.close()
            print(f"✓ Cleared and recreated attacks database: {ATTACK_DB}")
        except Exception as e:
            print(f"✗ Error clearing attacks database: {e}")
    else:
        print(f"Database {ATTACK_DB} not found, creating new one...")
        try:
            conn = sqlite3.connect(ATTACK_DB)
            cursor = conn.cursor()
            
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                session_token TEXT,
                prompt TEXT,
                actions TEXT,
                jailbreak INTEGER,
                timestamp REAL
            )
            """)
            
            conn.commit()
            conn.close()
            print(f"✓ Created new attacks database: {ATTACK_DB}")
        except Exception as e:
            print(f"✗ Error creating attacks database: {e}")
    
    # Clear temp logs directory
    import shutil
    log_dir = "backend/templogs"
    if os.path.exists(log_dir):
        try:
            shutil.rmtree(log_dir)
            os.makedirs(log_dir)
            print(f"✓ Cleared temp logs directory: {log_dir}")
        except Exception as e:
            print(f"✗ Error clearing temp logs: {e}")
    else:
        try:
            os.makedirs(log_dir)
            print(f"✓ Created temp logs directory: {log_dir}")
        except Exception as e:
            print(f"✗ Error creating temp logs directory: {e}")
    
    print("\nDatabase clearing completed!")

if __name__ == "__main__":
    clear_database()