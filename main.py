import os
import re
import time
import hmac
import sqlite3
import secrets
import hashlib
import smtplib
import getpass

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)

DATABASE = "students.db"

MAX_ATTEMPTS = 3
COOLDOWN_SECONDS = 10

MAX_MARKS = 150
PASS_MARKS = 75

EMAIL_CODE_EXPIRY_MINUTES = 10
RESET_EXPIRY_MINUTES = 15

MAX_CODE_ATTEMPTS = 5
RESEND_WAIT_SECONDS = 60

ph = PasswordHasher()


def current_time():
    return datetime.now(timezone.utc)


def hash_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_database():
    with sqlite3.connect(DATABASE) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(users)"
            )
        }

        if "email" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN email TEXT"
            )

        if "email_verified" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0"
            )

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email
            ON users(email)
            WHERE email IS NOT NULL
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS email_verifications (
                user_id INTEGER PRIMARY KEY,
                code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_sent TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        verification_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(email_verifications)"
            )
        }

        if "last_sent" not in verification_columns:
            connection.execute(
                "ALTER TABLE email_verifications ADD COLUMN last_sent TEXT"
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                user_id INTEGER PRIMARY KEY,
                token_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        reset_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(password_resets)"
            )
        }

        if "attempts" not in reset_columns:
            connection.execute(
                "ALTER TABLE password_resets ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS request_limits (
                request_key TEXT PRIMARY KEY,
                last_requested TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS login_limits (
                request_key TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS student_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                student_name TEXT NOT NULL,
                age INTEGER NOT NULL,
                university TEXT NOT NULL,
                city TEXT NOT NULL,
                obtained_marks INTEGER NOT NULL,
                total_marks INTEGER NOT NULL,
                percentage REAL NOT NULL,
                grade TEXT NOT NULL,
                final_result TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS subject_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                result_id INTEGER NOT NULL,
                subject TEXT NOT NULL,
                marks INTEGER NOT NULL,
                percentage REAL NOT NULL,
                grade TEXT NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY(result_id) REFERENCES student_results(id)
            )
        """)


def send_email(recipient, subject, message):
    host = os.environ["LMS_SMTP_HOST"]
    port = int(os.environ.get("LMS_SMTP_PORT", "465"))
    username = os.environ["LMS_SMTP_USER"]
    password = os.environ["LMS_SMTP_PASSWORD"]
    sender = os.environ["LMS_FROM_EMAIL"]

    email = EmailMessage()
    email["From"] = sender
    email["To"] = recipient
    email["Subject"] = subject
    email.set_content(message)

    with smtplib.SMTP_SSL(
        host,
        port,
        timeout=15
    ) as server:
        server.login(username, password)
        server.send_message(email)


def email_error(error):
    if isinstance(error, KeyError):
        print("SMTP SETTINGS ARE MISSING!")

    elif isinstance(error, smtplib.SMTPAuthenticationError):
        print("GMAIL AUTHENTICATION FAILED!")
        print("CHECK YOUR GMAIL APP PASSWORD.")

    else:
        print("EMAIL DELIVERY FAILED!")
        print("CHECK YOUR SMTP CONNECTION AND SETTINGS.")


def check_password(password):
    if len(password) < 12:
        return "WEAK: Use at least 12 characters"

    if not any(char.isupper() for char in password):
        return "WEAK: Add an uppercase letter"

    if not any(char.islower() for char in password):
        return "WEAK: Add a lowercase letter"

    if not any(char.isdigit() for char in password):
        return "WEAK: Add a number"

    if not any(not char.isalnum() for char in password):
        return "WEAK: Add a special character"

    return "STRONG PASSWORD"


def create_password():
    while True:
        password = getpass.getpass("Create Password : ")

        result = check_password(password)
        print(result)

        if result != "STRONG PASSWORD":
            continue

        confirmation = getpass.getpass(
            "Confirm Password : "
        )

        if password == confirmation:
            return password

        print("PASSWORDS DO NOT MATCH!")


def valid_email(email):
    return re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        email
    ) is not None


def allow_request(key):
    with sqlite3.connect(DATABASE) as connection:
        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute(
            """
            SELECT last_requested
            FROM request_limits
            WHERE request_key = ?
            """,
            (key,)
        ).fetchone()

        if row:
            elapsed = (
                current_time()
                - datetime.fromisoformat(row[0])
            ).total_seconds()

            if elapsed < RESEND_WAIT_SECONDS:
                return False

        connection.execute(
            """
            INSERT OR REPLACE INTO request_limits
            (request_key, last_requested)
            VALUES (?, ?)
            """,
            (key, current_time().isoformat())
        )

    return True


def send_verification_code(user_id, email):
    key = hash_token("verify:" + str(user_id))

    if not allow_request(key):
        print("PLEASE WAIT BEFORE REQUESTING ANOTHER CODE.")
        return False

    code = f"{secrets.randbelow(1000000):06d}"

    code_hash = hash_token(code)

    expires_at = (
        current_time()
        + timedelta(minutes=EMAIL_CODE_EXPIRY_MINUTES)
    ).isoformat()

    message = (
        "Welcome to the Student LMS!\n\n"
        f"Your verification code is: {code}\n\n"
        "This code expires in 10 minutes.\n"
        "Do not share this code."
    )

    try:
        send_email(
            email,
            "Student LMS Email Verification",
            message
        )

    except (
        OSError,
        smtplib.SMTPException,
        KeyError,
        ValueError
    ) as error:
        email_error(error)
        return False

    with sqlite3.connect(DATABASE) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO email_verifications
            (user_id, code_hash, expires_at, attempts, last_sent)
            VALUES (?, ?, ?, 0, ?)
            """,
            (
                user_id,
                code_hash,
                expires_at,
                current_time().isoformat()
            )
        )

    print("VERIFICATION EMAIL SENT!")
    print("CHECK YOUR INBOX AND SPAM FOLDER.")

    return True


def verify_email(user_id):
    print("\n========== VERIFY EMAIL ==========")

    while True:
        code = getpass.getpass(
            "Enter Verification Code (or Q to quit) : "
        )

        if code.lower() == "q":
            return False

        with sqlite3.connect(DATABASE) as connection:
            connection.execute("BEGIN IMMEDIATE")

            record = connection.execute(
                """
                SELECT code_hash, expires_at, attempts
                FROM email_verifications
                WHERE user_id = ?
                """,
                (user_id,)
            ).fetchone()

            if record is None:
                print("NO ACTIVE VERIFICATION CODE!")
                return False

            stored_hash, expires_at, attempts = record

            if current_time() >= datetime.fromisoformat(expires_at):
                print("VERIFICATION CODE EXPIRED!")
                return False

            if attempts >= MAX_CODE_ATTEMPTS:
                print("TOO MANY INVALID ATTEMPTS!")
                return False

            if hmac.compare_digest(
                hash_token(code),
                stored_hash
            ):
                connection.execute(
                    """
                    UPDATE users
                    SET email_verified = 1
                    WHERE id = ?
                    """,
                    (user_id,)
                )

                connection.execute(
                    """
                    DELETE FROM email_verifications
                    WHERE user_id = ?
                    """,
                    (user_id,)
                )

                print("EMAIL VERIFIED SUCCESSFULLY!")
                return True

            connection.execute(
                """
                UPDATE email_verifications
                SET attempts = attempts + 1
                WHERE user_id = ?
                """,
                (user_id,)
            )

        print("INVALID VERIFICATION CODE!")


def sign_up():
    print("\n========== CREATE ACCOUNT ==========")

    username = input("Create Username : ").strip()

    if not username:
        print("USERNAME CANNOT BE EMPTY!")
        return

    email = input("Enter Email Address : ").strip().lower()

    if not valid_email(email):
        print("INVALID EMAIL ADDRESS!")
        return

    with sqlite3.connect(DATABASE) as connection:
        existing = connection.execute(
            """
            SELECT id FROM users
            WHERE username = ? OR email = ?
            """,
            (username, email)
        ).fetchone()

    if existing:
        print("USERNAME OR EMAIL ALREADY REGISTERED!")
        return

    password = create_password()
    password_hash = ph.hash(password)

    try:
        with sqlite3.connect(DATABASE) as connection:
            cursor = connection.execute(
                """
                INSERT INTO users
                (username, password_hash, email, email_verified)
                VALUES (?, ?, ?, 0)
                """,
                (username, password_hash, email)
            )

            user_id = cursor.lastrowid

    except sqlite3.IntegrityError:
        print("ACCOUNT ALREADY EXISTS!")
        return

    print("ACCOUNT CREATED!")
    print("EMAIL VERIFICATION REQUIRED.")

    if send_verification_code(user_id, email):
        verify_email(user_id)
    else:
        print("VERIFICATION EMAIL WAS NOT SENT.")
        print("USE RESEND VERIFICATION AFTER FIXING SMTP.")


def resend_verification():
    print("\n========== RESEND VERIFICATION ==========")

    username = input("Enter Username : ").strip()

    confirmation = (
        "If an unverified account exists, "
        "verification instructions will be sent."
    )

    with sqlite3.connect(DATABASE) as connection:
        user = connection.execute(
            """
            SELECT id, email
            FROM users
            WHERE username = ?
            AND email_verified = 0
            AND email IS NOT NULL
            """,
            (username,)
        ).fetchone()

    if user:
        send_verification_code(user[0], user[1])

    print(confirmation)


def enter_verification_code():
    username = input("Enter Username : ").strip()

    with sqlite3.connect(DATABASE) as connection:
        user = connection.execute(
            """
            SELECT id
            FROM users
            WHERE username = ?
            AND email_verified = 0
            """,
            (username,)
        ).fetchone()

    if user is None:
        print("NO PENDING VERIFICATION FOUND!")
        return

    verify_email(user[0])


def login():
    print("\n========== LOGIN ==========")

    username = input("Enter Username : ").strip()
    key = hash_token("login:" + username)

    with sqlite3.connect(DATABASE) as connection:
        limit = connection.execute(
            """
            SELECT failures, locked_until
            FROM login_limits
            WHERE request_key = ?
            """,
            (key,)
        ).fetchone()

    if limit and limit[1] is not None:
        locked_until = datetime.fromisoformat(limit[1])

        if current_time() < locked_until:
            print("LOGIN TEMPORARILY LOCKED!")
            return None

    password = getpass.getpass("Enter Password : ")

    with sqlite3.connect(DATABASE) as connection:
        user = connection.execute(
            """
            SELECT id, password_hash, email_verified
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

    authenticated = False

    if user:
        try:
            authenticated = ph.verify(user[1], password)

        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError
        ):
            authenticated = False

    if authenticated and user[2] == 1:
        if ph.check_needs_rehash(user[1]):
            new_hash = ph.hash(password)

            with sqlite3.connect(DATABASE) as connection:
                connection.execute(
                    """
                    UPDATE users
                    SET password_hash = ?
                    WHERE id = ?
                    """,
                    (new_hash, user[0])
                )

        with sqlite3.connect(DATABASE) as connection:
            connection.execute(
                "DELETE FROM login_limits WHERE request_key = ?",
                (key,)
            )

        print("ACCESS GRANTED!")
        return user[0]

    with sqlite3.connect(DATABASE) as connection:
        connection.execute("BEGIN IMMEDIATE")

        record = connection.execute(
            """
            SELECT failures
            FROM login_limits
            WHERE request_key = ?
            """,
            (key,)
        ).fetchone()

        failures = (record[0] if record else 0) + 1
        locked_until = None

        if failures >= MAX_ATTEMPTS:
            locked_until = (
                current_time()
                + timedelta(seconds=COOLDOWN_SECONDS)
            ).isoformat()

            failures = 0

        connection.execute(
            """
            INSERT OR REPLACE INTO login_limits
            (request_key, failures, locked_until)
            VALUES (?, ?, ?)
            """,
            (key, failures, locked_until)
        )

    print("INVALID LOGIN OR UNVERIFIED ACCOUNT!")

    if locked_until:
        print(f"WAIT {COOLDOWN_SECONDS} SECONDS!")
    else:
        print("REMAINING ATTEMPTS :", MAX_ATTEMPTS - failures)

    return None


def request_password_reset():
    print("\n========== FORGOT PASSWORD ==========")

    username = input("Enter Username : ").strip()

    confirmation = (
        "If the account has a verified email, "
        "reset instructions will be sent."
    )

    key = hash_token("reset:" + username)

    if not allow_request(key):
        print(confirmation)
        return

    with sqlite3.connect(DATABASE) as connection:
        user = connection.execute(
            """
            SELECT id, email
            FROM users
            WHERE username = ?
            AND email_verified = 1
            """,
            (username,)
        ).fetchone()

    if user is None:
        print(confirmation)
        return

    token = secrets.token_urlsafe(32)
    token_hash = hash_token(token)

    expires_at = (
        current_time()
        + timedelta(minutes=RESET_EXPIRY_MINUTES)
    ).isoformat()

    message = (
        "You requested a Student LMS password reset.\n\n"
        f"Reset token: {token}\n\n"
        "This token expires in 15 minutes.\n"
        "If you did not request this, ignore this email."
    )

    try:
        send_email(
            user[1],
            "Student LMS Password Reset",
            message
        )

    except (
        OSError,
        smtplib.SMTPException,
        KeyError,
        ValueError
    ):
        print(confirmation)
        return

    with sqlite3.connect(DATABASE) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO password_resets
            (user_id, token_hash, expires_at, attempts)
            VALUES (?, ?, ?, 0)
            """,
            (user[0], token_hash, expires_at)
        )

    print(confirmation)


def reset_password():
    print("\n========== RESET PASSWORD ==========")

    username = input("Enter Username : ").strip()
    token = getpass.getpass("Enter Reset Token : ")

    token_hash = hash_token(token)

    with sqlite3.connect(DATABASE) as connection:
        connection.execute("BEGIN IMMEDIATE")

        record = connection.execute(
            """
            SELECT users.id, password_resets.token_hash,
                   password_resets.expires_at,
                   password_resets.attempts
            FROM users
            JOIN password_resets
            ON users.id = password_resets.user_id
            WHERE users.username = ?
            """,
            (username,)
        ).fetchone()

        if record is None:
            print("INVALID OR EXPIRED RESET TOKEN!")
            return

        user_id, stored_hash, expires_at, attempts = record

        if current_time() >= datetime.fromisoformat(expires_at):
            print("INVALID OR EXPIRED RESET TOKEN!")
            return

        if attempts >= MAX_CODE_ATTEMPTS:
            print("TOO MANY RESET ATTEMPTS!")
            return

        if not hmac.compare_digest(token_hash, stored_hash):
            connection.execute(
                """
                UPDATE password_resets
                SET attempts = attempts + 1
                WHERE user_id = ?
                """,
                (user_id,)
            )

            print("INVALID OR EXPIRED RESET TOKEN!")
            return

    new_password = create_password()
    new_hash = ph.hash(new_password)

    with sqlite3.connect(DATABASE) as connection:
        connection.execute("BEGIN IMMEDIATE")

        valid = connection.execute(
            """
            SELECT 1
            FROM password_resets
            WHERE user_id = ?
            AND token_hash = ?
            AND expires_at > ?
            AND attempts < ?
            """,
            (
                user_id,
                token_hash,
                current_time().isoformat(),
                MAX_CODE_ATTEMPTS
            )
        ).fetchone()

        if valid is None:
            print("INVALID OR EXPIRED RESET TOKEN!")
            return

        connection.execute(
            """
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
            """,
            (new_hash, user_id)
        )

        connection.execute(
            "DELETE FROM password_resets WHERE user_id = ?",
            (user_id,)
        )

    print("PASSWORD RESET SUCCESSFULLY!")


def welcome_student(name):
    print(f"\nWELCOME {name.upper()} TO THE LMS!")


def calculate_percentage(marks, total_marks):
    return (marks / total_marks) * 100


def calculate_grade(percentage):
    if percentage >= 95:
        return "A*"
    elif percentage >= 90:
        return "A"
    elif percentage >= 80:
        return "B"
    elif percentage >= 70:
        return "C"
    elif percentage >= 60:
        return "D"
    elif percentage >= 50:
        return "E"
    else:
        return "FAIL"


def check_result(marks):
    if marks >= PASS_MARKS:
        return "PASS"

    return "FAIL"


def enter_marks(subject):
    while True:
        try:
            marks = int(input(f"Enter {subject} Marks : "))

            if 0 <= marks <= MAX_MARKS:
                return marks

            print(f"INVALID MARKS! Enter 0 to {MAX_MARKS}.")

        except ValueError:
            print("PLEASE ENTER A WHOLE NUMBER!")


def save_result(user_id, details, results, summary):
    with sqlite3.connect(DATABASE) as connection:
        cursor = connection.execute(
            """
            INSERT INTO student_results
            (
                user_id, student_name, age, university,
                city, obtained_marks, total_marks,
                percentage, grade, final_result, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                details["name"],
                details["age"],
                details["university"],
                details["city"],
                summary["obtained_marks"],
                summary["total_marks"],
                summary["percentage"],
                summary["grade"],
                summary["final_result"],
                current_time().isoformat()
            )
        )

        result_id = cursor.lastrowid

        for result in results:
            connection.execute(
                """
                INSERT INTO subject_results
                (
                    result_id, subject, marks,
                    percentage, grade, status
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result_id,
                    result["subject"],
                    result["marks"],
                    result["percentage"],
                    result["grade"],
                    result["status"]
                )
            )

    print("RESULT SAVED SUCCESSFULLY!")


def view_saved_results(user_id):
    with sqlite3.connect(DATABASE) as connection:
        saved = connection.execute(
            """
            SELECT id, student_name, percentage,
                   grade, final_result, created_at
            FROM student_results
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 10
            """,
            (user_id,)
        ).fetchall()

    if not saved:
        print("NO SAVED RESULTS FOUND!")
        return

    print("\n========== SAVED RESULTS ==========")

    for row in saved:
        print("\nResult ID :", row[0])
        print("Name :", row[1])
        print(f"Percentage : {row[2]:.2f}%")
        print("Grade :", row[3])
        print("Final Result :", row[4])
        print("Saved At :", row[5])


def student_lms(user_id):
    print("\n========== STUDENT INFORMATION ==========")

    name = input("Enter Your Name : ")

    while True:
        try:
            age = int(input("Enter Your Age : "))

            if age > 0:
                break

            print("ENTER A VALID AGE!")

        except ValueError:
            print("ENTER A WHOLE NUMBER!")

    university = input("Enter University : ")
    city = input("Enter City : ")

    welcome_student(name)

    subjects = [
        "Microeconomics",
        "Macroeconomics",
        "Networking",
        "Programming",
        "Security",
        "Professional Practice"
    ]

    results = []
    passed = 0
    failed = 0
    obtained_marks = 0

    print("\n========== ENTER SUBJECT MARKS ==========")

    for subject in subjects:
        marks = enter_marks(subject)

        percentage = calculate_percentage(
            marks,
            MAX_MARKS
        )

        grade = calculate_grade(percentage)
        status = check_result(marks)

        if status == "PASS":
            passed += 1
        else:
            failed += 1

        obtained_marks += marks

        results.append({
            "subject": subject,
            "marks": marks,
            "percentage": percentage,
            "grade": grade,
            "status": status
        })

        print("Result :", status)
        print("Grade :", grade)
        print(f"Percentage : {percentage:.2f}%")

    total_marks = len(subjects) * MAX_MARKS

    overall_percentage = calculate_percentage(
        obtained_marks,
        total_marks
    )

    overall_grade = calculate_grade(overall_percentage)

    final_result = (
        "PASS" if passed == len(subjects) else "FAIL"
    )

    print("\n========== STUDENT RESULT CARD ==========")

    print("Name :", name)
    print("Age :", age)
    print("University :", university)
    print("City :", city)

    print("\n========== SUBJECT RESULTS ==========")

    for result in results:
        print("\nSubject :", result["subject"])
        print("Marks :", result["marks"], "/", MAX_MARKS)
        print(f"Percentage : {result['percentage']:.2f}%")
        print("Grade :", result["grade"])
        print("Status :", result["status"])

    print("\n========== ACADEMIC SUMMARY ==========")

    print("Total Marks :", total_marks)
    print("Obtained Marks :", obtained_marks)
    print(f"Overall Percentage : {overall_percentage:.2f}%")
    print("Overall Grade :", overall_grade)

    print("\n========== SUBJECT SUMMARY ==========")

    print("Total Subjects :", len(subjects))
    print("Passed Subjects :", passed)
    print("Failed Subjects :", failed)

    print("\n========== FINAL RESULT ==========")

    print("FINAL RESULT :", final_result)

    details = {
        "name": name,
        "age": age,
        "university": university,
        "city": city
    }

    summary = {
        "obtained_marks": obtained_marks,
        "total_marks": total_marks,
        "percentage": overall_percentage,
        "grade": overall_grade,
        "final_result": final_result
    }

    save_result(user_id, details, results, summary)

    print("\nTHANK YOU FOR USING THE LMS!")


def account_menu():
    create_database()

    while True:
        print("\n========== LMS ACCOUNT SYSTEM ==========")
        print("1. Sign Up")
        print("2. Login")
        print("3. Resend Verification Code")
        print("4. Enter Verification Code")
        print("5. Forgot Password")
        print("6. Reset Password")
        print("7. Exit")

        choice = input("Choose an option : ")

        if choice == "1":
            sign_up()

        elif choice == "2":
            user_id = login()

            if user_id is not None:
                while True:
                    print("\n========== STUDENT MENU ==========")
                    print("1. Enter Student Results")
                    print("2. View Saved Results")
                    print("3. Logout")

                    student_choice = input(
                        "Choose an option : "
                    )

                    if student_choice == "1":
                        student_lms(user_id)

                    elif student_choice == "2":
                        view_saved_results(user_id)

                    elif student_choice == "3":
                        print("LOGGED OUT!")
                        break

                    else:
                        print("INVALID OPTION!")

        elif choice == "3":
            resend_verification()

        elif choice == "4":
            enter_verification_code()

        elif choice == "5":
            request_password_reset()

        elif choice == "6":
            reset_password()

        elif choice == "7":
            print("GOODBYE!")
            break

        else:
            print("INVALID OPTION!")


if __name__ == "__main__":
    account_menu()
     
