
import os
import json
import hmac
import hashlib
import secrets
import sqlite3
import time
import traceback
import re
import getpass
import io

from email.parser import BytesParser
from email.policy import default
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, unquote, parse_qs
from http.cookies import SimpleCookie


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "ams.db")
SECRET_PATH = os.path.join(BASE_DIR, ".session_secret")

ROLES = {
    "admin": "admin_dashboard.html",
    "teacher": "teacher_dashboard.html",
    "student": "student_dashboard.html",
    "parent": "parent_dashboard.html"
}

PUBLIC_PAGES = {
    "/templates/index.html",
    "/templates/login.html"
}


def get_secret():
    if not os.path.exists(SECRET_PATH):
        with open(SECRET_PATH, "wb") as file:
            file.write(secrets.token_bytes(32))

    with open(SECRET_PATH, "rb") as file:
        return file.read()


SECRET_KEY = get_secret()


def connect_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        300000
    )

    return salt.hex(), hashed.hex()


def verify_password(password, salt, stored_hash):
    _, entered_hash = hash_password(
        password,
        bytes.fromhex(salt)
    )
    return hmac.compare_digest(entered_hash, stored_hash)


def setup_database():
    db = connect_db()

    table_exists = db.execute("""
        SELECT name FROM sqlite_master
        WHERE type = 'table' AND name = 'users'
    """).fetchone()

    if not table_exists:
        db.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'approved',
                UNIQUE(username, role)
            )
        """)

    else:
        columns = [
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        ]

        if "status" not in columns:
            db.execute("""
                ALTER TABLE users
                ADD COLUMN status TEXT NOT NULL DEFAULT 'approved'
            """)

        unique_username_only = False

        indexes = db.execute(
            "PRAGMA index_list(users)"
        ).fetchall()

        for index in indexes:
            if index["unique"]:
                index_columns = [
                    row["name"]
                    for row in db.execute(
                        "PRAGMA index_info(" + index["name"] + ")"
                    ).fetchall()
                ]

                if index_columns == ["username"]:
                    unique_username_only = True

        if unique_username_only:
            db.execute("""
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'approved',
                    UNIQUE(username, role)
                )
            """)

            db.execute("""
                INSERT INTO users_new
                (id, username, password_salt, password_hash, role, status)
                SELECT id, username, password_salt, password_hash, role, status
                FROM users
            """)

            db.execute("DROP TABLE users")
            db.execute("ALTER TABLE users_new RENAME TO users")

    db.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            roll_number TEXT NOT NULL UNIQUE,
            email TEXT,
            phone TEXT,
            course TEXT,
            year TEXT,
            semester TEXT,
            dob TEXT,
            gender TEXT,
            admission_date TEXT,
            address TEXT,
            status TEXT NOT NULL DEFAULT 'Active',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    student_columns = {
        row["name"]
        for row in db.execute(
            "PRAGMA table_info(students)"
        ).fetchall()
    }

    if "midterm_marks" not in student_columns:
        db.execute(
            "ALTER TABLE students ADD COLUMN midterm_marks TEXT"
        )

    if "backlogs" not in student_columns:
        db.execute(
            "ALTER TABLE students ADD COLUMN backlogs TEXT"
        )

    # Attendance database table
    db.execute("""
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            attendance_date TEXT NOT NULL,
            subject TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL CHECK(status IN ('Present', 'Absent')),
            marked_by INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(student_id, attendance_date, subject),
            FOREIGN KEY(student_id) REFERENCES students(id),
            FOREIGN KEY(marked_by) REFERENCES users(id)
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_attendance_date
        ON attendance(attendance_date)
    """)

    db.commit()

    count = db.execute(
        "SELECT COUNT(*) AS total FROM users"
    ).fetchone()["total"]

    if count == 0:
        temporary_password = secrets.token_urlsafe(12)
        salt, password_hash_value = hash_password(temporary_password)

        db.execute("""
            INSERT INTO users
            (username, password_salt, password_hash, role, status)
            VALUES (?, ?, ?, ?, ?)
        """, (
            "admin",
            salt,
            password_hash_value,
            "admin",
            "approved"
        ))

        db.commit()

        print("\n================================")
        print("FIRST ADMIN ACCOUNT CREATED")
        print("Username: admin")
        print("Temporary password:", temporary_password)
        print("Save this password safely!")
        print("================================\n")

    db.close()


def reset_admin_password():
    db = connect_db()

    admin = db.execute(
        "SELECT id FROM users WHERE username = ? AND role = 'admin'",
        ("admin",)
    ).fetchone()

    if not admin:
        db.close()
        print("Admin account not found.")
        return

    print("\n--- ADMIN PASSWORD RESET ---")

    new_password = getpass.getpass("Enter new Admin password: ")
    confirm_password = getpass.getpass("Confirm new password: ")

    if len(new_password) < 8:
        print("Password must contain at least 8 characters.")
        db.close()
        return

    if new_password != confirm_password:
        print("Passwords do not match.")
        db.close()
        return

    salt, password_hash_value = hash_password(new_password)

    db.execute("""
        UPDATE users
        SET password_salt = ?, password_hash = ?, status = 'approved'
        WHERE username = ? AND role = 'admin'
    """, (salt, password_hash_value, "admin"))

    db.execute(
        "DELETE FROM sessions WHERE user_id = ?",
        (admin["id"],)
    )

    db.commit()
    db.close()

    print("\nAdmin password reset successfully!")
    print("Username: admin")
    print("Use your new password to login.\n")


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    expires_at = int(time.time()) + 8 * 60 * 60

    db = connect_db()
    db.execute(
        "INSERT INTO sessions VALUES (?, ?, ?)",
        (token, user_id, expires_at)
    )
    db.commit()
    db.close()

    signature = hmac.new(
        SECRET_KEY,
        token.encode(),
        hashlib.sha256
    ).hexdigest()

    return token + "." + signature


def get_logged_in_user(handler):
    cookie = SimpleCookie()
    cookie.load(handler.headers.get("Cookie", ""))

    if "ams_session" not in cookie:
        return None

    value = cookie["ams_session"].value

    try:
        token, signature = value.split(".", 1)
    except ValueError:
        return None

    expected = hmac.new(
        SECRET_KEY,
        token.encode(),
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(signature, expected):
        return None

    db = connect_db()

    session = db.execute("""
        SELECT users.id, users.username, users.role,
               users.status, sessions.expires_at
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.token = ?
    """, (token,)).fetchone()

    if not session:
        db.close()
        return None

    if session["expires_at"] < int(time.time()):
        db.execute(
            "DELETE FROM sessions WHERE token = ?",
            (token,)
        )
        db.commit()
        db.close()
        return None

    db.close()

    if session["status"] != "approved":
        return None

    return dict(session)


class SmartCampusServer(SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def send_json(self, status, data, cookie_value=None):
        content = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")

        if cookie_value:
            self.send_cookie(cookie_value)

        self.end_headers()
        self.wfile.write(content)

    def send_cookie(self, value):
        self.send_header(
            "Set-Cookie",
            "ams_session=" + value +
            "; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"
        )

    def redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))

        if length <= 0 or length > 1000000:
            raise ValueError("Invalid request size")

        raw_data = self.rfile.read(length)
        return json.loads(raw_data.decode("utf-8"))

    def do_GET(self):
        path = unquote(urlparse(self.path).path)
        query = parse_qs(urlparse(self.path).query)

        if path == "/":
            self.redirect("/templates/index.html")
            return

        if path == "/portal":
            user = get_logged_in_user(self)

            if not user:
                self.redirect("/templates/login.html")
                return

            self.redirect("/templates/" + ROLES[user["role"]])
            return

        if path == "/api/admin/pending-users":
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required."
                })
                return

            db = connect_db()

            pending_users = db.execute("""
                SELECT id, username, role, status
                FROM users
                WHERE status = 'pending'
                ORDER BY id DESC
            """).fetchall()

            db.close()

            self.send_json(200, {
                "users": [dict(row) for row in pending_users]
            })
            return

        if path == "/api/students":
            user = get_logged_in_user(self)

            if not user or user["role"] not in ("admin", "teacher"):
                self.send_json(403, {
                    "error": "Admin or Teacher access required."
                })
                return

            db = connect_db()

            students = db.execute("""
                SELECT id, name, roll_number, email, phone, course,
                       year, semester, dob, gender, admission_date,
                       address, status, created_at, midterm_marks, backlogs
                FROM students
                ORDER BY id DESC
            """).fetchall()

            stats = db.execute("""
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'Active' THEN 1 ELSE 0 END) AS active,
                    COUNT(DISTINCT course) AS courses
                FROM students
            """).fetchone()

            db.close()

            self.send_json(200, {
                "students": [dict(row) for row in students],
                "stats": {
                    "total": stats["total"] or 0,
                    "active": stats["active"] or 0,
                    "courses": stats["courses"] or 0
                }
            })
            return

        # Attendance student list and saved statuses
        if path == "/api/attendance/students":
            user = get_logged_in_user(self)

            if not user or user["role"] not in ("admin", "teacher"):
                self.send_json(403, {
                    "error": "Admin or Teacher access required."
                })
                return

            attendance_date = query.get("date", [""])[0]
            subject = query.get("subject", [""])[0]
            branch = query.get("branch", [""])[0]
            semester = query.get("semester", [""])[0]

            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", attendance_date):
                self.send_json(400, {
                    "error": "Select a valid attendance date."
                })
                return

            db = connect_db()

            sql = """
                SELECT
                    s.id,
                    s.name,
                    s.roll_number,
                    s.course,
                    s.year,
                    s.semester,
                    a.status AS attendance_status
                FROM students s
                LEFT JOIN attendance a
                    ON a.student_id = s.id
                    AND a.attendance_date = ?
                    AND a.subject = ?
                WHERE s.status = 'Active'
            """

            params = [attendance_date, subject]

            if branch:
                sql += " AND s.course = ?"
                params.append(branch)

            if semester:
                sql += " AND s.semester = ?"
                params.append(semester)

            sql += " ORDER BY s.roll_number ASC"

            students = db.execute(sql, params).fetchall()
            db.close()

            records = [dict(row) for row in students]

            present = sum(
                1 for row in records
                if row["attendance_status"] == "Present"
            )

            absent = sum(
                1 for row in records
                if row["attendance_status"] == "Absent"
            )

            self.send_json(200, {
                "students": records,
                "stats": {
                    "total": len(records),
                    "present": present,
                    "absent": absent,
                    "unmarked": len(records) - present - absent
                }
            })
            return
        
        # Attendance History API
        if path == "/api/attendance/history":
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required."
                })
                return

            attendance_date = query.get("date", [""])[0]
            subject = query.get("subject", [""])[0].strip()

            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", attendance_date):
                self.send_json(400, {
                    "error": "Select a valid attendance date."
                })
                return

            db = connect_db()

            sql = """
                SELECT
                    s.name,
                    s.roll_number,
                    a.subject,
                    a.status
                FROM attendance a
                JOIN students s ON s.id = a.student_id
                WHERE a.attendance_date = ?
            """

            params = [attendance_date]

            if subject:
                sql += " AND a.subject = ?"
                params.append(subject)

            sql += " ORDER BY s.roll_number ASC"

            rows = db.execute(sql, params).fetchall()
            db.close()

            records = [dict(row) for row in rows]

            present = sum(
                1 for row in records
                if row["status"] == "Present"
            )

            absent = sum(
                1 for row in records
                if row["status"] == "Absent"
            )

            self.send_json(200, {
                "records": records,
                "stats": {
                    "total": len(records),
                    "present": present,
                    "absent": absent
                }
            })
            return
        
        # Attendance History Excel and PDF Export
        if path == "/api/attendance/export":
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required."
                })
                return

            attendance_date = query.get("date", [""])[0]
            subject = query.get("subject", [""])[0].strip()
            export_format = query.get("format", [""])[0].lower()

            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", attendance_date):
                self.send_json(400, {
                    "error": "Select a valid attendance date."
                })
                return

            if export_format not in ("xlsx", "pdf"):
                self.send_json(400, {
                    "error": "Choose Excel or PDF format."
                })
                return

            db = connect_db()

            sql = """
                SELECT
                    s.name,
                    s.roll_number,
                    a.subject,
                    a.status
                FROM attendance a
                JOIN students s ON s.id = a.student_id
                WHERE a.attendance_date = ?
            """

            params = [attendance_date]

            if subject:
                sql += " AND a.subject = ?"
                params.append(subject)

            sql += " ORDER BY s.roll_number ASC"

            rows = db.execute(sql, params).fetchall()
            db.close()

            records = [dict(row) for row in rows]

            try:
                output = io.BytesIO()

                if export_format == "xlsx":
                    import openpyxl
                    from openpyxl.styles import Font, PatternFill, Alignment

                    workbook = openpyxl.Workbook()
                    sheet = workbook.active
                    sheet.title = "Attendance"

                    sheet.append(["Attendance History"])
                    sheet.append(["Date", attendance_date])
                    sheet.append(["Subject", subject or "All Subjects"])
                    sheet.append([])
                    sheet.append([
                        "S.No.",
                        "Student Name",
                        "Roll Number",
                        "Subject",
                        "Status"
                    ])

                    for index, record in enumerate(records, start=1):
                        sheet.append([
                            index,
                            record["name"],
                            record["roll_number"],
                            record["subject"],
                            record["status"]
                        ])

                    for cell in sheet[5]:
                        cell.font = Font(bold=True, color="FFFFFF")
                        cell.fill = PatternFill(
                            fill_type="solid",
                            fgColor="80652D"
                        )
                        cell.alignment = Alignment(horizontal="center")

                    sheet.column_dimensions["A"].width = 10
                    sheet.column_dimensions["B"].width = 28
                    sheet.column_dimensions["C"].width = 20
                    sheet.column_dimensions["D"].width = 22
                    sheet.column_dimensions["E"].width = 15

                    workbook.save(output)
                    content_type = (
                        "application/vnd.openxmlformats-officedocument."
                        "spreadsheetml.sheet"
                    )
                    filename = "Attendance_" + attendance_date + ".xlsx"

                else:
                    from reportlab.lib import colors
                    from reportlab.lib.pagesizes import A4, landscape
                    from reportlab.lib.styles import getSampleStyleSheet
                    from reportlab.lib.units import mm
                    from reportlab.platypus import (
                        SimpleDocTemplate,
                        Paragraph,
                        Spacer,
                        Table,
                        TableStyle
                    )

                    document = SimpleDocTemplate(
                        output,
                        pagesize=landscape(A4),
                        rightMargin=15 * mm,
                        leftMargin=15 * mm,
                        topMargin=15 * mm,
                        bottomMargin=15 * mm
                    )

                    styles = getSampleStyleSheet()
                    story = []

                    story.append(Paragraph(
                        "SmartCampus - Attendance History",
                        styles["Title"]
                    ))
                    story.append(Spacer(1, 8))
                    story.append(Paragraph(
                        "Date: " + attendance_date,
                        styles["Normal"]
                    ))
                    story.append(Paragraph(
                        "Subject: " + (subject or "All Subjects"),
                        styles["Normal"]
                    ))
                    story.append(Spacer(1, 15))

                    table_data = [[
                        "S.No.",
                        "Student Name",
                        "Roll Number",
                        "Subject",
                        "Status"
                    ]]

                    for index, record in enumerate(records, start=1):
                        table_data.append([
                            str(index),
                            str(record["name"]),
                            str(record["roll_number"]),
                            str(record["subject"]),
                            str(record["status"])
                        ])

                    report_table = Table(
                        table_data,
                        repeatRows=1,
                        colWidths=[20*mm, 65*mm, 45*mm, 55*mm, 30*mm]
                    )

                    report_table.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#80652D")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("PADDING", (0, 0), (-1, -1), 8),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                            colors.white,
                            colors.HexColor("#F2F0EA")
                        ])
                    ]))

                    story.append(report_table)
                    document.build(story)

                    content_type = "application/pdf"
                    filename = "Attendance_" + attendance_date + ".pdf"

                file_data = output.getvalue()
                output.close()

                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header(
                    "Content-Disposition",
                    'attachment; filename="' + filename + '"'
                )
                self.send_header("Content-Length", str(len(file_data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(file_data)
                return

            except ImportError:
                self.send_json(500, {
                    "error": "Required library missing. Install openpyxl and reportlab."
                })
                return

            except Exception:
                print("\nATTENDANCE EXPORT ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Attendance export failed. Check VS Code terminal."
                })
                return

        if path.startswith("/static/"):
            if ".." in path:
                self.send_error(403, "Access denied")
                return

            return super().do_GET()

        if path.startswith("/templates/"):
            if ".." in path:
                self.send_error(403, "Access denied")
                return

            if path in PUBLIC_PAGES:
                return super().do_GET()

            user = get_logged_in_user(self)

            if not user:
                self.redirect("/templates/login.html")
                return

            correct_dashboard = "/templates/" + ROLES[user["role"]]

            if path in [
                "/templates/admin_dashboard.html",
                "/templates/teacher_dashboard.html",
                "/templates/student_dashboard.html",
                "/templates/parent_dashboard.html"
            ]:
                if path != correct_dashboard:
                    self.redirect(correct_dashboard)
                    return

            return super().do_GET()

        self.send_error(404, "Page not found")

    def do_POST(self):
        path = urlparse(self.path).path

        # Save attendance
        if path == "/api/attendance/save":
            user = get_logged_in_user(self)

            if not user or user["role"] not in ("admin", "teacher"):
                self.send_json(403, {
                    "error": "Only Admin or Teacher can mark attendance."
                })
                return

            try:
                data = self.read_json()

                attendance_date = str(
                    data.get("date", "")
                ).strip()

                subject = str(
                    data.get("subject", "")
                ).strip()

                records = data.get("attendance", [])

                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", attendance_date):
                    self.send_json(400, {
                        "error": "Select a valid attendance date."
                    })
                    return

                if not subject or len(subject) > 100:
                    self.send_json(400, {
                        "error": "Enter a valid subject or class name."
                    })
                    return

                if not isinstance(records, list) or not records:
                    self.send_json(400, {
                        "error": "No attendance records received."
                    })
                    return

                if len(records) > 500:
                    self.send_json(400, {
                        "error": "Too many attendance records."
                    })
                    return

                db = connect_db()
                saved = 0

                try:
                    for record in records:
                        student_id = int(record.get("student_id", 0))
                        status = str(record.get("status", "")).strip()

                        if student_id <= 0:
                            raise ValueError("Invalid student ID.")

                        if status not in ("Present", "Absent"):
                            raise ValueError("Choose Present or Absent for every student.")

                        student = db.execute("""
                            SELECT id FROM students
                            WHERE id = ? AND status = 'Active'
                        """, (student_id,)).fetchone()

                        if not student:
                            raise ValueError("A selected student record was not found.")

                        db.execute("""
                            INSERT INTO attendance (
                                student_id,
                                attendance_date,
                                subject,
                                status,
                                marked_by
                            )
                            VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT(student_id, attendance_date, subject)
                            DO UPDATE SET
                                status = excluded.status,
                                marked_by = excluded.marked_by,
                                updated_at = CURRENT_TIMESTAMP
                        """, (
                            student_id,
                            attendance_date,
                            subject,
                            status,
                            user["id"]
                        ))

                        saved += 1

                    db.commit()

                except Exception:
                    db.rollback()
                    raise

                finally:
                    db.close()

                self.send_json(200, {
                    "success": True,
                    "message": "Attendance saved successfully.",
                    "saved": saved
                })
                return

            except (ValueError, TypeError, json.JSONDecodeError) as error:
                self.send_json(400, {
                    "error": str(error) or "Invalid attendance details."
                })
                return

            except Exception:
                print("\nATTENDANCE SAVE ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Could not save attendance. Check VS Code terminal."
                })
                return

        # Excel import
        if path == "/api/students/import":
            user = get_logged_in_user(self)

            if not user or user["role"] not in ("admin", "teacher"):
                self.send_json(403, {
                    "error": "Admin or Teacher access required to import student records."
                })
                return

            try:
                content_type = self.headers.get("Content-Type", "")

                if "multipart/form-data" not in content_type.lower():
                    self.send_json(400, {
                        "error": "Please upload an Excel file."
                    })
                    return

                length = int(self.headers.get("Content-Length", "0"))

                if length <= 0 or length > 5 * 1024 * 1024:
                    self.send_json(400, {
                        "error": "File is empty or larger than the 5 MB limit."
                    })
                    return

                body = self.rfile.read(length)

                message_bytes = (
                    ("Content-Type: " + content_type + "\r\n"
                     "MIME-Version: 1.0\r\n\r\n").encode("utf-8") + body
                )

                message = BytesParser(
                    policy=default
                ).parsebytes(message_bytes)

                uploaded_file = None
                uploaded_name = ""

                if message.is_multipart():
                    for part in message.iter_parts():
                        if part.get_content_disposition() == "form-data":
                            field_name = part.get_param(
                                "name",
                                header="content-disposition"
                            )

                            if field_name == "file":
                                uploaded_file = part.get_payload(decode=True)
                                uploaded_name = part.get_filename() or ""
                                break

                if not uploaded_file:
                    self.send_json(400, {
                        "error": "No file was selected."
                    })
                    return

                if not uploaded_name.lower().endswith(".xlsx"):
                    self.send_json(400, {
                        "error": "Please upload an .xlsx Excel file."
                    })
                    return

                try:
                    import openpyxl

                    workbook = openpyxl.load_workbook(
                        io.BytesIO(uploaded_file),
                        read_only=True,
                        data_only=True
                    )

                except ImportError:
                    self.send_json(500, {
                        "error": "Excel library missing. Run: python3 -m pip install openpyxl"
                    })
                    return

                except Exception:
                    self.send_json(400, {
                        "error": "Could not read this Excel file."
                    })
                    return

                sheet = workbook.active
                row_iterator = sheet.iter_rows(values_only=True)
                headers = next(row_iterator, None)

                if not headers:
                    workbook.close()
                    self.send_json(400, {
                        "error": "The Excel sheet is empty."
                    })
                    return

                def normalize_header(value):
                    return re.sub(
                        r"[^a-z0-9]",
                        "",
                        str(value or "").lower()
                    )

                aliases = {
                    "name": {
                        "name", "studentname", "fullname", "student"
                    },
                    "roll_number": {
                        "roll", "rollno", "rollnumber",
                        "enrollment", "enrollmentno", "enrollmentnumber"
                    },
                    "email": {"email", "emailid"},
                    "phone": {
                        "phone", "mobile", "mobileno", "phonenumber"
                    },
                    "course": {"course", "branch", "department"},
                    "year": {"year", "academicyear"},
                    "semester": {"semester", "sem"},
                    "midterm_marks": {
                        "midtermmarks", "midterm", "marks", "midsemmarks"
                    },
                    "backlogs": {
                        "backlogs", "backlog", "arrears", "numberofbacklogs"
                    }
                }

                header_map = {}

                for index, heading in enumerate(headers):
                    normalized = normalize_header(heading)

                    for field, accepted_names in aliases.items():
                        if normalized in accepted_names:
                            header_map[field] = index
                            break

                if "name" not in header_map or "roll_number" not in header_map:
                    workbook.close()
                    self.send_json(400, {
                        "error": "Excel must contain Student Name and Roll Number columns."
                    })
                    return

                def cell_text(value):
                    if value is None:
                        return ""

                    if isinstance(value, float) and value.is_integer():
                        return str(int(value))

                    return str(value).strip()

                db = connect_db()
                inserted = 0
                duplicates = 0
                invalid = 0
                errors = []
                processed = 0

                for excel_row_number, row in enumerate(row_iterator, start=2):
                    if excel_row_number > 5001:
                        errors.append(
                            "Only the first 5,000 data rows are processed."
                        )
                        break

                    if not row or not any(
                        value is not None and str(value).strip()
                        for value in row
                    ):
                        continue

                    processed += 1
                    record = {}

                    for field, column_index in header_map.items():
                        record[field] = cell_text(
                            row[column_index]
                            if column_index < len(row)
                            else None
                        )

                    if not record.get("name") or not record.get("roll_number"):
                        invalid += 1

                        if len(errors) < 20:
                            errors.append(
                                "Row " + str(excel_row_number) +
                                ": Student Name or Roll Number is missing."
                            )

                        continue

                    if (
                        len(record["name"]) > 100
                        or len(record["roll_number"]) > 40
                    ):
                        invalid += 1
                        continue

                    try:
                        db.execute("""
                            INSERT INTO students (
                                name, roll_number, email, phone, course, year,
                                semester, midterm_marks, backlogs, status
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active')
                        """, (
                            record.get("name", "")[:100],
                            record.get("roll_number", "")[:40],
                            record.get("email", "")[:120],
                            record.get("phone", "")[:25],
                            record.get("course", "")[:100],
                            record.get("year", "")[:20],
                            record.get("semester", "")[:20],
                            record.get("midterm_marks", "")[:50],
                            record.get("backlogs", "")[:50]
                        ))

                        inserted += 1

                    except sqlite3.IntegrityError:
                        duplicates += 1

                db.commit()
                db.close()
                workbook.close()

                self.send_json(200, {
                    "success": True,
                    "message": "Excel import completed.",
                    "processed_rows": processed,
                    "inserted": inserted,
                    "duplicates_skipped": duplicates,
                    "invalid_rows": invalid,
                    "details": errors
                })
                return

            except Exception:
                print("\nEXCEL IMPORT ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Excel import failed. Check the VS Code terminal."
                })
                return

        # Update student
        if path == "/api/admin/students/update":
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required to edit student records."
                })
                return

            try:
                data = self.read_json()
                student_id = int(data.get("id", 0))

                if student_id <= 0:
                    self.send_json(400, {
                        "error": "Invalid student ID."
                    })
                    return

                fields = {
                    "name": 100,
                    "roll_number": 40,
                    "email": 120,
                    "phone": 25,
                    "course": 100,
                    "year": 20,
                    "semester": 20,
                    "dob": 20,
                    "gender": 30,
                    "admission_date": 20,
                    "address": 500
                }

                cleaned = {}

                for field, max_length in fields.items():
                    value = str(
                        data.get(field, "") or ""
                    ).strip()

                    if len(value) > max_length:
                        self.send_json(400, {
                            "error": field.replace("_", " ").title()
                                     + " is too long."
                        })
                        return

                    cleaned[field] = value

                if not cleaned["name"] or not cleaned["roll_number"]:
                    self.send_json(400, {
                        "error": "Student name and roll number are required."
                    })
                    return

                db = connect_db()

                try:
                    cursor = db.execute("""
                        UPDATE students SET
                            name = ?, roll_number = ?, email = ?, phone = ?,
                            course = ?, year = ?, semester = ?, dob = ?,
                            gender = ?, admission_date = ?, address = ?
                        WHERE id = ?
                    """, (
                        cleaned["name"],
                        cleaned["roll_number"],
                        cleaned["email"],
                        cleaned["phone"],
                        cleaned["course"],
                        cleaned["year"],
                        cleaned["semester"],
                        cleaned["dob"],
                        cleaned["gender"],
                        cleaned["admission_date"],
                        cleaned["address"],
                        student_id
                    ))

                    if cursor.rowcount == 0:
                        db.close()
                        self.send_json(404, {
                            "error": "Student record not found."
                        })
                        return

                    db.commit()

                except sqlite3.IntegrityError:
                    db.close()
                    self.send_json(409, {
                        "error": "Another student already uses this roll number."
                    })
                    return

                db.close()

                self.send_json(200, {
                    "success": True,
                    "message": "Student record updated successfully."
                })
                return

            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_json(400, {
                    "error": "Invalid student details."
                })
                return

            except Exception:
                print("\nSTUDENT UPDATE ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Could not update student."
                })
                return

        # Delete student
        if path == "/api/admin/students/delete":
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required to delete student records."
                })
                return

            try:
                data = self.read_json()
                student_id = int(data.get("id", 0))

                if student_id <= 0:
                    self.send_json(400, {
                        "error": "Invalid student ID."
                    })
                    return

                db = connect_db()

                cursor = db.execute(
                    "DELETE FROM students WHERE id = ?",
                    (student_id,)
                )

                if cursor.rowcount == 0:
                    db.close()
                    self.send_json(404, {
                        "error": "Student record not found."
                    })
                    return

                db.commit()
                db.close()

                self.send_json(200, {
                    "success": True,
                    "message": "Student record deleted successfully."
                })
                return

            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_json(400, {
                    "error": "Invalid delete request."
                })
                return

            except Exception:
                print("\nSTUDENT DELETE ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Could not delete student."
                })
                return

        # Add student
        if path == "/api/admin/students":
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required to add student records."
                })
                return

            try:
                data = self.read_json()

                fields = {
                    "name": 100,
                    "roll_number": 40,
                    "email": 120,
                    "phone": 25,
                    "course": 100,
                    "year": 20,
                    "semester": 20,
                    "dob": 20,
                    "gender": 30,
                    "admission_date": 20,
                    "address": 500
                }

                cleaned = {}

                for field, max_length in fields.items():
                    value = str(
                        data.get(field, "") or ""
                    ).strip()

                    if len(value) > max_length:
                        self.send_json(400, {
                            "error": field.replace("_", " ").title()
                                     + " is too long."
                        })
                        return

                    cleaned[field] = value

                if not cleaned["name"] or not cleaned["roll_number"]:
                    self.send_json(400, {
                        "error": "Student name and roll number are required."
                    })
                    return

                db = connect_db()

                try:
                    db.execute("""
                        INSERT INTO students (
                            name, roll_number, email, phone, course,
                            year, semester, dob, gender, admission_date,
                            address, status
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active')
                    """, (
                        cleaned["name"],
                        cleaned["roll_number"],
                        cleaned["email"],
                        cleaned["phone"],
                        cleaned["course"],
                        cleaned["year"],
                        cleaned["semester"],
                        cleaned["dob"],
                        cleaned["gender"],
                        cleaned["admission_date"],
                        cleaned["address"]
                    ))

                    db.commit()

                except sqlite3.IntegrityError:
                    db.close()
                    self.send_json(409, {
                        "error": "This roll number is already registered."
                    })
                    return

                db.close()

                self.send_json(201, {
                    "success": True,
                    "message": "Student record saved successfully."
                })
                return

            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_json(400, {
                    "error": "Invalid student details."
                })
                return

            except Exception:
                print("\nSTUDENT SAVE ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Could not save student."
                })
                return

        # User registration
        if path == "/api/register":
            try:
                data = self.read_json()

                username = str(
                    data.get("username", "")
                ).strip()

                password = str(data.get("password", ""))

                role = str(
                    data.get("role", "")
                ).strip().lower()

                if not re.fullmatch(
                    r"[A-Za-z0-9_.-]{3,30}",
                    username
                ):
                    self.send_json(400, {
                        "error": "User ID must be 3-30 characters and use letters, numbers, dot, dash or underscore."
                    })
                    return

                if len(password) < 8:
                    self.send_json(400, {
                        "error": "Password must be at least 8 characters."
                    })
                    return

                if role not in ("teacher", "student", "parent"):
                    self.send_json(403, {
                        "error": "Admin accounts cannot be created through public registration."
                    })
                    return

                salt, password_hash_value = hash_password(password)
                db = connect_db()

                try:
                    db.execute("""
                        INSERT INTO users
                        (username, password_salt, password_hash, role, status)
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        username,
                        salt,
                        password_hash_value,
                        role,
                        "pending"
                    ))

                    db.commit()

                except sqlite3.IntegrityError:
                    db.close()
                    self.send_json(409, {
                        "error": "This User ID is already registered for this role."
                    })
                    return

                db.close()

                self.send_json(201, {
                    "success": True,
                    "message": "Registration submitted. Wait for Admin/HOD approval."
                })
                return

            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_json(400, {
                    "error": "Invalid registration details."
                })
                return

            except Exception:
                print("\nREGISTRATION ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Registration failed."
                })
                return

        # Approve or reject users
        if path in (
            "/api/admin/approve-user",
            "/api/admin/reject-user"
        ):
            user = get_logged_in_user(self)

            if not user or user["role"] != "admin":
                self.send_json(403, {
                    "error": "Admin access required."
                })
                return

            try:
                data = self.read_json()
                user_id = int(data.get("user_id", 0))

                if user_id <= 0:
                    self.send_json(400, {
                        "error": "Invalid user ID."
                    })
                    return

                new_status = (
                    "approved"
                    if path.endswith("approve-user")
                    else "rejected"
                )

                db = connect_db()

                target = db.execute(
                    "SELECT id, role FROM users WHERE id = ?",
                    (user_id,)
                ).fetchone()

                if not target or target["role"] == "admin":
                    db.close()
                    self.send_json(404, {
                        "error": "Account not found."
                    })
                    return

                db.execute(
                    "UPDATE users SET status = ? WHERE id = ?",
                    (new_status, user_id)
                )

                if new_status == "rejected":
                    db.execute(
                        "DELETE FROM sessions WHERE user_id = ?",
                        (user_id,)
                    )

                db.commit()
                db.close()

                self.send_json(200, {
                    "success": True,
                    "message": "Account " + new_status + " successfully."
                })
                return

            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_json(400, {
                    "error": "Invalid request."
                })
                return

            except Exception:
                print("\nAPPROVAL ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Approval action failed."
                })
                return

        # Login
        if path == "/api/login":
            try:
                data = self.read_json()

                username = str(
                    data.get("username", "")
                ).strip()

                password = str(data.get("password", ""))

                selected_role = str(
                    data.get("role", "")
                ).strip().lower()

                if (
                    not username
                    or not password
                    or selected_role not in ROLES
                ):
                    self.send_json(400, {
                        "error": "Please enter valid details."
                    })
                    return

                db = connect_db()

                user = db.execute("""
                    SELECT * FROM users
                    WHERE username = ? AND role = ?
                """, (
                    username,
                    selected_role
                )).fetchone()

                db.close()

                if not user:
                    self.send_json(401, {
                        "error": "Invalid username or password."
                    })
                    return

                if not verify_password(
                    password,
                    user["password_salt"],
                    user["password_hash"]
                ):
                    self.send_json(401, {
                        "error": "Invalid username or password."
                    })
                    return

                if user["status"] == "pending":
                    self.send_json(403, {
                        "error": "Your account is waiting for Admin/HOD approval."
                    })
                    return

                if user["status"] == "rejected":
                    self.send_json(403, {
                        "error": "Your account registration was rejected. Contact Admin/HOD."
                    })
                    return

                session_cookie = create_session(user["id"])

                self.send_json(200, {
                    "success": True,
                    "redirect": "/templates/" + ROLES[user["role"]]
                }, session_cookie)

                return

            except (ValueError, TypeError, json.JSONDecodeError):
                self.send_json(400, {
                    "error": "Invalid login details."
                })
                return

            except Exception:
                print("\nLOGIN ERROR:")
                traceback.print_exc()
                self.send_json(500, {
                    "error": "Internal server error. Check VS Code terminal."
                })
                return

        # Logout
        if path == "/api/logout":
            user = get_logged_in_user(self)

            if user:
                cookie = SimpleCookie()
                cookie.load(self.headers.get("Cookie", ""))

                if "ams_session" in cookie:
                    token = cookie[
                        "ams_session"
                    ].value.split(".", 1)[0]

                    db = connect_db()

                    db.execute(
                        "DELETE FROM sessions WHERE token = ?",
                        (token,)
                    )

                    db.commit()
                    db.close()

            self.send_response(200)

            self.send_header(
                "Set-Cookie",
                "ams_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            )

            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self.send_json(404, {
            "error": "API not found."
        })

    def log_message(self, format, *args):
        print("[SmartCampus]", format % args)


if __name__ == "__main__":
    setup_database()

    reset_choice = input(
        "Do you want to reset Admin password? (y/N): "
    ).strip().lower()

    if reset_choice == "y":
        reset_admin_password()

    server = ThreadingHTTPServer(
        ("0.0.0.0", 8000),
        SmartCampusServer
    )

    print("\nSmartCampus server is running")
    print("Open: http://localhost:8000")
    print("Press Control + C to stop the server.\n")

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        print("\nServer stopped.")

    finally:
        server.server_close()
