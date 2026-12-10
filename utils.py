import secrets
import base64
import words
import character
import time
import struct
import hmac
import hashlib
import os
import sqlite3
import threading
import pyperclip
import getpass
import msvcrt
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from famous_password import common_passwords as cp
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


def salt():
    """It produces a random salt."""
    salt = secrets.token_bytes(16)
    return(salt)
    
    

def encryption_key(master_password, salt):
    """It takes the master password and the salt,
    and generates an encryption key from them."""
    kdf = Argon2id(
    salt=salt,
    length=32,
    iterations=600,
    lanes=4,
    memory_cost=131072,) 
    key_raw = kdf.derive(master_password.encode('utf-8'))
    key = base64.urlsafe_b64encode(key_raw)
    return key


def password_encryption(Key , password):
    """It takes the code and encrypts it
    using the encryption key."""
    password = password.encode("utf-8")
    f = Fernet(Key)
    encrypted_token = f.encrypt(password)
    return encrypted_token


def Decoding(Key,encrypted_token):
    """It takes the encrypted data along
    with the key and decrypts it."""
    f = Fernet(Key)
    original_password_bytes = f.decrypt(encrypted_token)
    original_password = original_password_bytes.decode('utf-8')
    return original_password


def simple_password():
    """It creates a simple password using
    an English word and a number."""
    a = secrets.choice(words.my_words)
    b = secrets.randbelow(9999)
    b = str(b)
    c = secrets.randbits(1)
    if c :
        d = a + b
    else:
        d = b + a
    return d


def hard_password(Count = 20, Mode = True):
    """Generates strong passwords with 
    custom characters and custom lengths."""
    a = secrets.randbits(1)
    c = secrets.randbits(1)
    if a:
        Count = Count - 1
    elif c:
        Count = Count
    else:
        Count = Count + 1
        
    if Mode:
        ch = character.character
    else:
        ch = character.character_full
        
    password = ''
    for i in range(Count):
        p = secrets.choice(ch)
        password +=  p
    return password


def init_password(Count = 20):
    """Generates numeric-only
    codes of a custom length."""
    password = ''
    for i in range(Count):
        p = secrets.randbelow(10)
        p = str(p)
        password +=  p
    return password


def Secret_production():
    Secret = secrets.token_bytes(10)    #Generating a shared secret
    Secret_Base32 = base64.b32encode(Secret).decode("ascii")  #Convert secret format to Base32
    return Secret_Base32
    
    
def TOTP(Secret_Base32):
    time_frame = int(time.time() // 30)     #Taking a time frame     
    time_bytes = struct.pack(">Q", time_frame)       #Convert time to bytes
    Secret = base64.b32decode(Secret_Base32)        #Convert secret to bytes
    pass_hash = hmac.new(key= Secret ,msg=time_bytes, digestmod=hashlib.sha1)       #Generate two-factor authentication as a hash
    pass_bytes = pass_hash.digest()      #Convert to two-factor authentication bytes    
    offset = pass_bytes[-1] & 0x0F       #Takes the last byte of the HMAC output and extracts a number between 0 and 15 from it.
    binary_code = pass_bytes[offset:offset + 4]     
    code_int = int.from_bytes(binary_code, "big")
    code_int = code_int & 0x7FFFFFFF
    otp = code_int % 1_000_000
    
    return otp

def Domain_Detection(Domain = str):
    
    #It checks whether the entered domain is valid or not.
    
    Point_location = Domain.find(".")
    two_Points = Domain[Point_location + 1]
    Domain_len = len(Domain)

    if "https://" in Domain :
        Domain = Domain.replace("https://", " ")
        Slash_location = Domain.find("/")
    elif "http://" in Domain:
        Domain = Domain.replace("http://", " ")
        Slash_location = Domain.find("/")
    else:
        Slash_location = Domain.find("/")
        
    Domain_Slash = len(Domain[:Slash_location])

    if Point_location == -1:
        Status = False
        
    elif 3 > Domain_len:
        Status = False
        
    elif two_Points == ".":
        Status = False
        
    elif Domain_len > 2083:
        Status = False
        
    elif Domain_Slash > 256:
        Status = False
        
    else:
        Status = True

    return Status


def Password_Strength(master_password = str):
    
    #This function checks the password strength.

    character_count = len(master_password)
    
    ch_type = []

    for item in cp:
        if item == master_password:
            Status = 1


    if character_count <= 8:
        Status = 0

    elif character_count <= 10:
        Status = 1

    elif character_count <= 12:
        Status = 2

    elif character_count <= 14:
        Status = 3

    else:
        Status = 4
    
    def chec_character(list):
        nonlocal Status
        
        for item in master_password:
            found = False
            for i in list:
                if item == i:
                    Status += 1
                    found = True
                    break
                else:
                    pass
            if found:
                break
        return found

    
    if chec_character(character.Alphabet):
        ch_type.append("Alphabet")
    if chec_character(character.number):
        ch_type.append("number")
    if chec_character(character.ASCII):
        ch_type.append("ASCII")    
    
    if Status >= 4:
        Status = 4
        Status = str(Status)
        return Status , character_count , ch_type

    else:
        Status = str(Status)  
        
        return Status , character_count , ch_type


def coppy_pass(password):
    pyperclip.copy(f"{password}")
    time.sleep(600)
    paste = str(pyperclip.paste())
    if paste == password:
        pyperclip.copy("")
    thread = threading.Thread(target=coppy_pass)
    thread.start
    

def coppy_text(text):
    pyperclip.copy(f"{text}")

def show_password(password = str):
    password = len(password)
    print(password*"*")
    
def input_password():
    password = ""
    while True:
        x = msvcrt.getch()
        if x == b'\r':
            break
        sys.stdout.write('*')
        sys.stdout.flush()
        password +=x.decode()

    return password


#Database
def create_database(db_path):
    """
    Create a new SQLite database with the required tables.
    """

    db_path = Path(db_path)

    if db_path.exists():
        raise FileExistsError("Database already exists.")

    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = None

    try:
        connection = sqlite3.connect(db_path)
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service_name BLOB NOT NULL,
                domain BLOB NOT NULL,
                username BLOB NOT NULL,
                password BLOB NOT NULL,
                created_at BLOB NOT NULL,
                updated_at BLOB NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE metadata (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt BLOB NOT NULL,
                verifier BLOB NOT NULL,
                schema_version INTEGER NOT NULL
            )
        """)

        connection.commit()

    except Exception:
        if connection is not None:
            connection.rollback()

        db_path.unlink(missing_ok=True)
        raise

    finally:
        if connection is not None:
            connection.close()

    # Set database file permissions
    try:
        if os.name == "nt":
            username = subprocess.run(
                ["whoami"],
                capture_output=True,
                text=True,
                check=True
            ).stdout.strip()

            subprocess.run(
                [
                    "icacls",
                    str(db_path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(F)"
                ],
                capture_output=True,
                text=True,
                check=True
            )

        elif os.name == "posix":
            db_path.chmod(0o600)

    except Exception:
        db_path.unlink(missing_ok=True)
        raise

    return db_path


def add_password(
    db_path,
    key,
    service_name,
    domain,
    username,
    password
):
    """
    Encrypt and insert a new password record.
    """

    cipher = Fernet(key)

    now = datetime.now(timezone.utc).isoformat()

    encrypted_data = (
        cipher.encrypt(service_name.encode("utf-8")),
        cipher.encrypt(domain.encode("utf-8")),
        cipher.encrypt(username.encode("utf-8")),
        cipher.encrypt(password.encode("utf-8")),
        cipher.encrypt(now.encode("utf-8")),
        cipher.encrypt(now.encode("utf-8"))
    )

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO passwords (
                service_name,
                domain,
                username,
                password,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, encrypted_data)

        record_id = cursor.lastrowid

        connection.commit()

        return record_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def edit_password(
    db_path,
    key,
    record_id,
    service_name=None,
    domain=None,
    username=None,
    password=None
):
    """
    Edit an existing password record.
    Only provided fields will be updated.
    """

    cipher = Fernet(key)

    fields = {
        "service_name": service_name,
        "domain": domain,
        "username": username,
        "password": password
    }

    updates = {}

    for field, value in fields.items():
        if value is not None:
            if not isinstance(value, str):
                raise TypeError(f"{field} must be a string.")

            updates[field] = cipher.encrypt(
                value.encode("utf-8")
            )

    if not updates:
        raise ValueError("No fields provided for update.")

    now = datetime.now(timezone.utc).isoformat()

    updates["updated_at"] = cipher.encrypt(
        now.encode("utf-8")
    )

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT id FROM passwords WHERE id = ?",
            (record_id,)
        )

        if cursor.fetchone() is None:
            raise KeyError(f"Record {record_id} does not exist.")

        set_clause = ", ".join(
            f"{field} = ?" for field in updates
        )

        values = list(updates.values())
        values.append(record_id)

        cursor.execute(
            f"""
            UPDATE passwords
            SET {set_clause}
            WHERE id = ?
            """,
            values
        )

        connection.commit()

        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def delete_password(db_path, record_id):
    """
    Delete a password record using its ID.
    """

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute(
            "DELETE FROM passwords WHERE id = ?",
            (record_id,)
        )

        deleted = cursor.rowcount > 0

        connection.commit()

        return deleted

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def search_passwords(db_path, key, query):
    """
    Search decrypted records by service name, domain or username.
    """

    if not isinstance(query, str):
        raise TypeError("Search query must be a string.")

    if not query.strip():
        return []

    cipher = Fernet(key)

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                service_name,
                domain,
                username,
                password,
                created_at,
                updated_at
            FROM passwords
        """)

        rows = cursor.fetchall()

    finally:
        connection.close()

    results = []
    query = query.casefold()

    for row in rows:
        record = {
            "id": row[0],
            "service_name": cipher.decrypt(row[1]).decode("utf-8"),
            "domain": cipher.decrypt(row[2]).decode("utf-8"),
            "username": cipher.decrypt(row[3]).decode("utf-8"),
            "password": cipher.decrypt(row[4]).decode("utf-8"),
            "created_at": cipher.decrypt(row[5]).decode("utf-8"),
            "updated_at": cipher.decrypt(row[6]).decode("utf-8")
        }

        searchable_fields = (
            record["service_name"],
            record["domain"],
            record["username"]
        )

        if any(
            query in field.casefold()
            for field in searchable_fields
        ):
            results.append(record)

    return results
        


