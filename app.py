from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_from_directory
)

import mysql.connector
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

import os
import uuid

try:
    import config
except ImportError:
    class config:
        SECRET_KEY = os.getenv("SECRET_KEY", "sri-sai-builders-production-key")
        UPLOAD_FOLDER = os.getenv("UPLOAD_FOLDER", "uploads")
        MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", str(16 * 1024 * 1024)))
        MYSQL_HOST = os.getenv("MYSQLHOST", "localhost")
        MYSQL_USER = os.getenv("MYSQLUSER", "root")
        MYSQL_PASSWORD = os.getenv("MYSQLPASSWORD", "")
        MYSQL_DATABASE = os.getenv("MYSQLDATABASE", "construction_monitoring")
import re
from datetime import datetime

try:
    from utils.notifications import generate_all_notifications
except Exception:
    generate_all_notifications = None


# ============================================================
# FLASK APPLICATION
# ============================================================

app = Flask(__name__)

app.config["SECRET_KEY"] = config.SECRET_KEY
app.config["UPLOAD_FOLDER"] = config.UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH


# ============================================================
# SITE WORK PHOTO UPLOAD SETTINGS
# ============================================================

ALLOWED_WORK_PHOTO_EXTENSIONS = {
    "jpg",
    "jpeg",
    "png",
    "webp"
}

MAX_WORK_PHOTOS_PER_PROGRESS = 5

# ============================================================
# DATE INPUT NORMALIZATION
# ============================================================
# HTML <input type="date"> normally sends YYYY-MM-DD.
# This helper also protects the application from accidental
# values such as 20226-10-15 (extra year digit).
def normalize_date_input(value):
    if value is None:
        return None

    value = str(value).strip()

    if not value:
        return None

    # Correct accidental 5-digit year values.
    # Example: 20226-10-15 -> 2026-10-15
    # The previous version kept the last four digits and turned
    # 20226 into 0226. Remove the extra digit instead.
    match = re.fullmatch(r"(\d{5})-(\d{1,2})-(\d{1,2})", value)
    if match:
        year, month, day = match.groups()

        if year.startswith("20"):
            year = year[:2] + year[3:]
        else:
            year = year[:4]

        value = f"{year}-{int(month):02d}-{int(day):02d}"

    # Validate/normalize all supported date strings.
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
        return parsed.strftime("%Y-%m-%d")
    except ValueError:
        return None



def is_allowed_work_photo(filename):
    return (
        bool(filename)
        and "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_WORK_PHOTO_EXTENSIONS
    )


def get_progress_photo_directory(progress_id, create=False):
    """Return the progress-photo directory without crashing normal page views."""
    directory = os.path.join(
        app.config["UPLOAD_FOLDER"],
        "progress",
        str(progress_id)
    )

    if not create:
        return directory if os.path.isdir(directory) else None

    try:
        os.makedirs(directory, exist_ok=True)
        return directory
    except (NotADirectoryError, FileExistsError, OSError):
        return None



# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_db_connection():
    return mysql.connector.connect(
        host=os.getenv("MYSQLHOST", config.MYSQL_HOST),
        port=int(os.getenv("MYSQLPORT", "3306")),
        user=os.getenv("MYSQLUSER", config.MYSQL_USER),
        password=os.getenv("MYSQLPASSWORD", config.MYSQL_PASSWORD),
        database=os.getenv("MYSQLDATABASE", config.MYSQL_DATABASE),
        connection_timeout=10
    )


# ============================================================
# CLIENT PROJECT ACCESS CONTROL
# ============================================================
# Returns only projects linked to the logged-in Client through
# the flats table. This prevents Clients from seeing unrelated
# projects such as CMRIT.
def client_has_project_access(cursor, client_id, project_id):
    cursor.execute(
        """
        SELECT 1
        FROM flats
        WHERE client_id = %s
          AND project_id = %s
        LIMIT 1
        """,
        (client_id, project_id)
    )
    return cursor.fetchone() is not None


# ============================================================
# HOME
# ============================================================

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ============================================================
# REGISTER
# ============================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get(
            "full_name",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        role = request.form.get(
            "role",
            ""
        )

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        allowed_roles = [
            "Admin",
            "Project Manager",
            "Site Engineer",
            "Client"
        ]

        if not full_name or not email or not password:

            flash(
                "Please fill all required fields.",
                "danger"
            )

            return redirect(url_for("register"))

        if role not in allowed_roles:

            flash(
                "Invalid role selected.",
                "danger"
            )

            return redirect(url_for("register"))

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT user_id
            FROM users
            WHERE email = %s
            """,
            (email,)
        )

        existing_user = cursor.fetchone()

        if existing_user:

            cursor.close()
            connection.close()

            flash(
                "An account with this email already exists.",
                "danger"
            )

            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        cursor.execute(
            """
            INSERT INTO users
            (
                full_name,
                email,
                password_hash,
                role,
                phone,
                status
            )
            VALUES
            (%s, %s, %s, %s, %s, 'Active')
            """,
            (
                full_name,
                email,
                password_hash,
                role,
                phone
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Registration successful. Please login.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template("register.html")


# ============================================================
# LOGIN
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        session.clear()

    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE email = %s
            AND status = 'Active'
            """,
            (email,)
        )

        user = cursor.fetchone()

        cursor.close()
        connection.close()

        if user:

            try:

                password_valid = check_password_hash(
                    user["password_hash"],
                    password
                )

            except Exception:

                password_valid = False

            if password_valid:

                session["user_id"] = user["user_id"]
                session["full_name"] = user["full_name"]
                session["email"] = user["email"]
                session["role"] = user["role"]

                flash(
                    "Login successful.",
                    "success"
                )

                return redirect(url_for("dashboard"))

        flash(
            "Invalid email or password.",
            "danger"
        )

    return render_template("login.html")


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    role = session.get("role")

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    # ========================================================
    # ADMIN DASHBOARD
    # ========================================================

    if role == "Admin":

        cursor.execute(
            """
            SELECT COUNT(*) AS total_projects
            FROM projects
            """
        )

        total_projects = cursor.fetchone()["total_projects"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total_users
            FROM users
            """
        )

        total_users = cursor.fetchone()["total_users"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total_milestones
            FROM milestones
            """
        )

        total_milestones = cursor.fetchone()["total_milestones"]

        cursor.execute(
            """
            SELECT COUNT(*) AS active_projects
            FROM projects
            WHERE status = 'ONGOING'
            """
        )

        active_projects = cursor.fetchone()["active_projects"]

        if generate_all_notifications:

            try:
                generate_all_notifications(connection)
            except Exception:
                pass

        notification_count = 0
        recent_notifications = []

        try:

            cursor.execute(
                """
                SELECT COUNT(*) AS notification_count
                FROM notifications
                WHERE user_id = %s
                AND is_read = 0
                """,
                (session["user_id"],)
            )

            notification_count = cursor.fetchone()[
                "notification_count"
            ]

            cursor.execute(
                """
                SELECT
                    n.notification_id,
                    n.title,
                    n.message,
                    n.notification_type,
                    n.is_read,
                    n.created_at,
                    p.project_name
                FROM notifications n
                LEFT JOIN projects p
                    ON n.project_id = p.project_id
                WHERE n.user_id = %s
                ORDER BY n.created_at DESC
                LIMIT 5
                """,
                (session["user_id"],)
            )

            recent_notifications = cursor.fetchall()

        except Exception:

            notification_count = 0
            recent_notifications = []

        cursor.execute(
            """
            SELECT
                COALESCE(SUM(budget), 0) AS total_budget
            FROM projects
            """
        )

        total_budget = cursor.fetchone()["total_budget"] or 0

        cursor.execute(
            """
            SELECT
                COALESCE(SUM(amount), 0) AS total_expenses
            FROM expenses
            """
        )

        total_expenses = cursor.fetchone()["total_expenses"] or 0

        remaining_budget = (
            float(total_budget)
            -
            float(total_expenses)
        )

        if float(total_budget) > 0:

            budget_utilization = round(
                (
                    float(total_expenses)
                    /
                    float(total_budget)
                ) * 100,
                1
            )

        else:

            budget_utilization = 0

        cursor.execute(
            """
            SELECT
                p.project_id,
                p.project_name,
                p.location,
                p.budget,
                p.status,
                p.start_date,
                p.end_date,
                c.full_name AS client_name,
                COALESCE(
                    (
                        SELECT AVG(m.completion_percentage)
                        FROM milestones m
                        WHERE m.project_id = p.project_id
                    ),
                    0
                ) AS progress,
                COALESCE(
                    (
                        SELECT AVG(dp.completion_percentage)
                        FROM daily_progress dp
                        WHERE dp.project_id = p.project_id
                    ),
                    0
                ) AS daily_progress
            FROM projects p
            LEFT JOIN users c
                ON p.client_id = c.user_id
            ORDER BY p.project_id DESC
            """
        )

        projects_list = cursor.fetchall()

        # Project-wise progress used by dashboard progress cards/charts.
        # Milestone completion is the primary project progress value,
        # matching the Projects page and Reports page.
        project_progress_labels = [
            row["project_name"]
            for row in projects_list
        ]

        project_progress_values = [
            round(float(row["progress"] or 0), 1)
            for row in projects_list
        ]

        cursor.execute(
            """
            SELECT
                m.milestone_id,
                m.milestone_name,
                m.completion_percentage,
                m.status,
                m.planned_end_date,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON m.project_id = p.project_id
            WHERE m.status != 'COMPLETED'
            ORDER BY m.planned_end_date
            LIMIT 5
            """
        )

        active_milestones = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                material_id,
                material_name,
                unit,
                current_quantity,
                minimum_quantity
            FROM materials
            WHERE current_quantity <= minimum_quantity
            ORDER BY material_name
            LIMIT 5
            """
        )

        low_stock_materials = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                dp.progress_id,
                dp.progress_date,
                dp.work_description,
                dp.completion_percentage,
                u.full_name AS engineer_name,
                p.project_name
            FROM daily_progress dp
            LEFT JOIN users u
                ON dp.engineer_id = u.user_id
            LEFT JOIN projects p
                ON dp.project_id = p.project_id
            ORDER BY dp.progress_date DESC
            LIMIT 5
            """
        )

        recent_progress = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                COALESCE(
                    AVG(completion_percentage),
                    0
                ) AS overall_progress
            FROM milestones
            """
        )

        overall_progress = cursor.fetchone()[
            "overall_progress"
        ] or 0

        cursor.execute(
            """
            SELECT
                status,
                COUNT(*) AS total
            FROM projects
            GROUP BY status
            ORDER BY status
            """
        )

        project_status_rows = cursor.fetchall()

        project_status_labels = [
            row["status"] or "Unknown"
            for row in project_status_rows
        ]

        project_status_data = [
            int(row["total"] or 0)
            for row in project_status_rows
        ]

        project_status_values = project_status_data

        budget_utilization_display = (
            f"{budget_utilization:.1f}%"
        )

        expense_labels = []
        expense_values = []

        try:

            cursor.execute(
                """
                SELECT
                    COALESCE(
                        bh.head_name,
                        'Other'
                    ) AS head,
                    COALESCE(
                        SUM(e.amount),
                        0
                    ) AS total
                FROM expenses e
                LEFT JOIN budget_heads bh
                    ON e.budget_head_id =
                       bh.budget_head_id
                GROUP BY bh.head_name
                ORDER BY total DESC
                """
            )

            expense_rows = cursor.fetchall()

            expense_labels = [
                row["head"] or "Other"
                for row in expense_rows
            ]

            expense_values = [
                float(row["total"] or 0)
                for row in expense_rows
            ]

        except Exception:

            expense_labels = []
            expense_values = []

        cursor.close()
        connection.close()

        return render_template(
            "dashboard/admin.html",
            total_projects=total_projects,
            total_users=total_users,
            total_milestones=total_milestones,
            active_projects=active_projects,
            notification_count=notification_count,
            recent_notifications=recent_notifications,
            total_budget=total_budget,
            total_expenses=total_expenses,
            remaining_budget=remaining_budget,
            budget_utilization=budget_utilization,
            projects=projects_list,
            active_milestones=active_milestones,
            low_stock_materials=low_stock_materials,
            recent_progress=recent_progress,
            overall_progress=overall_progress,
            project_status_labels=project_status_labels,
            project_status_data=project_status_data,
            project_status_values=project_status_values,
            budget_utilization_display=budget_utilization_display,
            expense_labels=expense_labels,
            expense_values=expense_values
        )


    # ========================================================
    # PROJECT MANAGER DASHBOARD
    # ========================================================

    if role == "Project Manager":

        if generate_all_notifications:

            try:
                generate_all_notifications(connection)
            except Exception:
                pass

        cursor.execute(
            """
            SELECT COUNT(*) AS total_projects
            FROM projects
            """
        )

        total_projects = cursor.fetchone()[
            "total_projects"
        ]

        cursor.execute(
            """
            SELECT COUNT(*) AS ongoing_projects
            FROM projects
            WHERE status = 'ONGOING'
            """
        )

        ongoing_projects = cursor.fetchone()[
            "ongoing_projects"
        ]

        # Dashboard summary counts. These are separate from the
        # limited lists used later on the dashboard, so the cards
        # always show the real totals.
        cursor.execute(
            """
            SELECT COUNT(*) AS total_milestones
            FROM milestones
            """
        )
        total_milestones = cursor.fetchone()["total_milestones"] or 0

        cursor.execute(
            """
            SELECT COUNT(*) AS total_materials
            FROM materials
            """
        )
        total_materials = cursor.fetchone()["total_materials"] or 0

        cursor.execute(
            """
            SELECT COUNT(*) AS total_workers
            FROM workers
            """
        )
        total_workers = cursor.fetchone()["total_workers"] or 0

        cursor.execute(
            """
            SELECT COUNT(*) AS labour_records
            FROM workers
            """
        )
        labour_records = cursor.fetchone()["labour_records"] or 0

        cursor.execute(
            """
            SELECT
                COALESCE(SUM(budget), 0)
                AS total_budget
            FROM projects
            """
        )

        total_budget = cursor.fetchone()[
            "total_budget"
        ] or 0

        cursor.execute(
            """
            SELECT
                COALESCE(SUM(amount), 0)
                AS total_expenses
            FROM expenses
            """
        )

        total_expenses = cursor.fetchone()[
            "total_expenses"
        ] or 0

        remaining_budget = (
            float(total_budget)
            -
            float(total_expenses)
        )

        if float(total_budget) > 0:

            budget_utilization = round(
                (
                    float(total_expenses)
                    /
                    float(total_budget)
                ) * 100,
                1
            )

        else:

            budget_utilization = 0

        cursor.execute(
            """
            SELECT
                COALESCE(
                    AVG(completion_percentage),
                    0
                ) AS overall_progress
            FROM milestones
            """
        )

        overall_progress = cursor.fetchone()[
            "overall_progress"
        ] or 0

        notification_count = 0
        recent_notifications = []

        try:

            cursor.execute(
                """
                SELECT COUNT(*) AS notification_count
                FROM notifications
                WHERE user_id = %s
                AND is_read = 0
                """,
                (session["user_id"],)
            )

            notification_count = cursor.fetchone()[
                "notification_count"
            ]

            cursor.execute(
                """
                SELECT
                    n.notification_id,
                    n.title,
                    n.message,
                    n.notification_type,
                    n.is_read,
                    n.created_at,
                    p.project_name
                FROM notifications n
                LEFT JOIN projects p
                    ON n.project_id = p.project_id
                WHERE n.user_id = %s
                ORDER BY n.created_at DESC
                LIMIT 5
                """,
                (session["user_id"],)
            )

            recent_notifications = cursor.fetchall()

        except Exception:

            notification_count = 0
            recent_notifications = []

        cursor.execute(
            """
            SELECT
                p.project_id,
                p.project_name,
                p.location,
                p.budget,
                p.status,
                p.start_date,
                p.end_date,
                c.full_name AS client_name
            FROM projects p
            LEFT JOIN users c
                ON p.client_id = c.user_id
            ORDER BY p.project_id DESC
            """
        )

        projects_list = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                m.milestone_id,
                m.milestone_name,
                m.completion_percentage,
                m.status,
                m.planned_end_date,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON m.project_id = p.project_id
            WHERE m.status != 'COMPLETED'
            ORDER BY m.planned_end_date
            LIMIT 5
            """
        )

        active_milestones = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                material_id,
                material_name,
                unit,
                current_quantity,
                minimum_quantity
            FROM materials
            WHERE current_quantity <= minimum_quantity
            ORDER BY material_name
            LIMIT 5
            """
        )

        low_stock_materials = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                dp.progress_id,
                dp.progress_date,
                dp.work_description,
                dp.completion_percentage,
                u.full_name AS engineer_name,
                p.project_name
            FROM daily_progress dp
            LEFT JOIN users u
                ON dp.engineer_id = u.user_id
            LEFT JOIN projects p
                ON dp.project_id = p.project_id
            ORDER BY dp.progress_date DESC
            LIMIT 5
            """
        )

        recent_progress = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                status,
                COUNT(*) AS total
            FROM projects
            GROUP BY status
            ORDER BY status
            """
        )

        project_status_rows = cursor.fetchall()

        project_status_labels = [
            row["status"] or "Unknown"
            for row in project_status_rows
        ]

        project_status_values = [
            int(row["total"] or 0)
            for row in project_status_rows
        ]

        project_status_data = project_status_values

        budget_utilization_display = (
            f"{budget_utilization:.1f}%"
        )

        expense_labels = []
        expense_values = []

        try:

            cursor.execute(
                """
                SELECT
                    COALESCE(
                        bh.head_name,
                        'Other'
                    ) AS head,
                    COALESCE(
                        SUM(e.amount),
                        0
                    ) AS total
                FROM expenses e
                LEFT JOIN budget_heads bh
                    ON e.budget_head_id =
                       bh.budget_head_id
                GROUP BY bh.head_name
                ORDER BY total DESC
                """
            )

            expense_rows = cursor.fetchall()

            expense_labels = [
                row["head"] or "Other"
                for row in expense_rows
            ]

            expense_values = [
                float(row["total"] or 0)
                for row in expense_rows
            ]

        except Exception:

            expense_labels = []
            expense_values = []

        # Project-wise progress for the Project Manager dashboard.
        project_progress_labels = []
        project_progress_values = []

        for project in projects_list:
            cursor.execute(
                """
                SELECT AVG(completion_percentage) AS progress
                FROM daily_progress
                WHERE project_id = %s
                """,
                (project["project_id"],)
            )
            progress_row = cursor.fetchone()
            progress_value = progress_row["progress"] if progress_row else None

            if progress_value is None:
                cursor.execute(
                    """
                    SELECT AVG(completion_percentage) AS progress
                    FROM milestones
                    WHERE project_id = %s
                    """,
                    (project["project_id"],)
                )
                progress_row = cursor.fetchone()
                progress_value = progress_row["progress"] if progress_row else 0

            project_progress_labels.append(project["project_name"])
            project_progress_values.append(round(float(progress_value or 0), 1))

        cursor.close()
        connection.close()

        return render_template(
            "dashboard/manager.html",
            total_projects=total_projects,
            ongoing_projects=ongoing_projects,
            active_projects=ongoing_projects,
            total_milestones=total_milestones,
            milestones_count=total_milestones,
            total_materials=total_materials,
            materials_count=total_materials,
            total_workers=total_workers,
            total_labour=total_workers,
            labour_count=total_workers,
            labour_records=labour_records,
            total_budget=total_budget,
            total_expenses=total_expenses,
            remaining_budget=remaining_budget,
            budget_utilization=budget_utilization,
            overall_progress=overall_progress,
            notification_count=notification_count,
            recent_notifications=recent_notifications,
            projects=projects_list,
            active_milestones=active_milestones,
            low_stock_materials=low_stock_materials,
            recent_progress=recent_progress,
            project_status_labels=project_status_labels,
            project_status_values=project_status_values,
            project_status_data=project_status_data,
            budget_utilization_display=budget_utilization_display,
            expense_labels=expense_labels,
            expense_values=expense_values,
            project_progress_labels=project_progress_labels,
            project_progress_values=project_progress_values
        )


    # ========================================================
    # SITE ENGINEER DASHBOARD
    # ========================================================

    if role == "Site Engineer":

        engineer_id = session["user_id"]

        # The current database does not have a dedicated
        # project_engineer assignment table/column. The Projects
        # page therefore treats all project records as visible to
        # the Site Engineer. Keep the dashboard consistent with
        # that behaviour instead of showing 0 projects.
        cursor.execute(
            """
            SELECT
                p.project_id,
                p.project_name,
                p.location,
                p.status,
                p.start_date,
                p.end_date,
                p.budget
            FROM projects p
            ORDER BY p.project_name
            """
        )

        assigned_projects = cursor.fetchall()

        # Dashboard summary values
        total_projects = len(assigned_projects)

        cursor.execute(
            """
            SELECT COUNT(*) AS total_progress
            FROM daily_progress
            WHERE engineer_id = %s
            """,
            (engineer_id,)
        )
        total_progress = cursor.fetchone()["total_progress"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total_materials
            FROM materials
            """
        )
        total_materials = cursor.fetchone()["total_materials"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total_labour
            FROM labour_attendance
            """
        )
        total_labour = cursor.fetchone()["total_labour"]

        # Calculate a progress percentage for every visible project.
        for project in assigned_projects:
            cursor.execute(
                """
                SELECT AVG(completion_percentage) AS progress
                FROM daily_progress
                WHERE project_id = %s
                """,
                (project["project_id"],)
            )
            progress_row = cursor.fetchone()
            project_progress = progress_row["progress"] if progress_row else None

            if project_progress is None:
                cursor.execute(
                    """
                    SELECT AVG(completion_percentage) AS progress
                    FROM milestones
                    WHERE project_id = %s
                    """,
                    (project["project_id"],)
                )
                progress_row = cursor.fetchone()
                project_progress = progress_row["progress"] if progress_row else 0

            project["progress"] = round(float(project_progress or 0), 1)

        cursor.execute(
            """
            SELECT
                dp.progress_id,
                dp.progress_date,
                dp.work_description,
                dp.completion_percentage,
                dp.remarks,
                p.project_name,
                m.milestone_name
            FROM daily_progress dp
            INNER JOIN projects p
                ON dp.project_id = p.project_id
            LEFT JOIN milestones m
                ON dp.milestone_id = m.milestone_id
            WHERE dp.engineer_id = %s
            ORDER BY dp.progress_date DESC
            LIMIT 5
            """,
            (engineer_id,)
        )

        recent_progress = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                material_id,
                material_name,
                unit,
                current_quantity,
                minimum_quantity
            FROM materials
            WHERE current_quantity <= minimum_quantity
            ORDER BY material_name
            LIMIT 5
            """
        )

        low_stock_materials = cursor.fetchall()

        notification_count = 0
        recent_notifications = []

        try:

            cursor.execute(
                """
                SELECT COUNT(*) AS notification_count
                FROM notifications
                WHERE user_id = %s
                AND is_read = 0
                """,
                (engineer_id,)
            )

            notification_count = cursor.fetchone()[
                "notification_count"
            ]

            cursor.execute(
                """
                SELECT
                    n.notification_id,
                    n.title,
                    n.message,
                    n.notification_type,
                    n.is_read,
                    n.created_at,
                    p.project_name
                FROM notifications n
                LEFT JOIN projects p
                    ON n.project_id = p.project_id
                WHERE n.user_id = %s
                ORDER BY n.created_at DESC
                LIMIT 5
                """,
                (engineer_id,)
            )

            recent_notifications = cursor.fetchall()

        except Exception:

            notification_count = 0
            recent_notifications = []

        cursor.close()
        connection.close()

        return render_template(
            "dashboard/engineer.html",
            assigned_projects=assigned_projects,
            projects=assigned_projects,
            total_projects=total_projects,
            total_progress=total_progress,
            total_materials=total_materials,
            total_labour=total_labour,
            recent_progress=recent_progress,
            low_stock_materials=low_stock_materials,
            notification_count=notification_count,
            recent_notifications=recent_notifications
        )


    # ========================================================
    # CLIENT DASHBOARD
    # ========================================================

    if role == "Client":

        client_id = session["user_id"]

        my_flat = None
        my_flat_progress = 0
        recent_progress = []
        milestones_list = []
        total_budget = 0
        total_expenses = 0
        remaining_budget = 0
        budget_utilization = 0
        notification_count = 0
        recent_notifications = []

        # ----------------------------------------------------
        # CLIENT'S OWN FLAT / PROJECT ONLY
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                f.*,
                p.project_name,
                p.location,
                p.start_date,
                p.end_date,
                p.budget,
                p.status AS project_status
            FROM flats f
            INNER JOIN projects p
                ON f.project_id = p.project_id
            WHERE f.client_id = %s
            ORDER BY f.flat_id DESC
            LIMIT 1
            """,
            (client_id,)
        )

        my_flat = cursor.fetchone()

        if my_flat:

            project_id = my_flat["project_id"]

            # ------------------------------------------------
            # PROJECT PROGRESS
            # ------------------------------------------------

            # Calculate project progress from milestones first.
            # If the project has no milestones yet, fall back to the
            # latest daily-progress records so the client still sees
            # the real construction progress.
            cursor.execute(
                """
                SELECT
                    COUNT(*) AS milestone_count,
                    COALESCE(AVG(completion_percentage), 0) AS progress
                FROM milestones
                WHERE project_id = %s
                """,
                (project_id,)
            )

            milestone_progress = cursor.fetchone()

            if milestone_progress and milestone_progress["milestone_count"] > 0:
                my_flat_progress = float(
                    milestone_progress["progress"] or 0
                )
            else:
                cursor.execute(
                    """
                    SELECT
                        COALESCE(AVG(completion_percentage), 0) AS progress
                    FROM daily_progress
                    WHERE project_id = %s
                    """,
                    (project_id,)
                )

                daily_progress_result = cursor.fetchone()
                my_flat_progress = float(
                    daily_progress_result["progress"] or 0
                )

            # ------------------------------------------------
            # CLIENT PROJECT MILESTONES
            # ------------------------------------------------

            cursor.execute(
                """
                SELECT
                    milestone_id,
                    milestone_name,
                    description,
                    planned_start_date,
                    planned_end_date,
                    actual_start_date,
                    actual_end_date,
                    completion_percentage,
                    status
                FROM milestones
                WHERE project_id = %s
                ORDER BY planned_end_date, milestone_id
                """,
                (project_id,)
            )

            milestones_list = cursor.fetchall()

            # ------------------------------------------------
            # CLIENT PROJECT EXPENSES
            # ------------------------------------------------

            cursor.execute(
                """
                SELECT
                    COALESCE(SUM(amount), 0) AS total_expenses
                FROM expenses
                WHERE project_id = %s
                """,
                (project_id,)
            )

            total_expenses = (
                cursor.fetchone()["total_expenses"] or 0
            )

            total_budget = my_flat.get("budget") or 0

            remaining_budget = (
                float(total_budget) - float(total_expenses)
            )

            if float(total_budget) > 0:
                budget_utilization = (
                    float(total_expenses)
                    / float(total_budget)
                    * 100
                )

            # ------------------------------------------------
            # RECENT PROJECT PROGRESS + SITE PHOTOS
            # ------------------------------------------------

            cursor.execute(
                """
                SELECT
                    dp.progress_id,
                    dp.progress_date,
                    dp.work_description,
                    dp.completion_percentage,
                    dp.remarks,
                    u.full_name AS engineer_name,
                    m.milestone_name
                FROM daily_progress dp
                LEFT JOIN users u
                    ON dp.engineer_id = u.user_id
                LEFT JOIN milestones m
                    ON dp.milestone_id = m.milestone_id
                WHERE dp.project_id = %s
                ORDER BY dp.progress_date DESC,
                         dp.progress_id DESC
                LIMIT 10
                """,
                (project_id,)
            )

            recent_progress = cursor.fetchall()

            for item in recent_progress:
                photo_directory = get_progress_photo_directory(
                    item["progress_id"]
                )

                try:
                    item["photo_files"] = sorted(
                        [
                            filename
                            for filename in os.listdir(photo_directory)
                            if is_allowed_work_photo(filename)
                        ]
                    )
                except OSError:
                    item["photo_files"] = []

        # ----------------------------------------------------
        # CLIENT NOTIFICATIONS ONLY
        # ----------------------------------------------------

        try:

            cursor.execute(
                """
                SELECT COUNT(*) AS notification_count
                FROM notifications
                WHERE user_id = %s
                AND is_read = 0
                """,
                (client_id,)
            )

            notification_count = cursor.fetchone()[
                "notification_count"
            ]

            cursor.execute(
                """
                SELECT
                    n.notification_id,
                    n.title,
                    n.message,
                    n.notification_type,
                    n.is_read,
                    n.created_at,
                    p.project_name
                FROM notifications n
                LEFT JOIN projects p
                    ON n.project_id = p.project_id
                WHERE n.user_id = %s
                ORDER BY n.created_at DESC
                LIMIT 5
                """,
                (client_id,)
            )

            recent_notifications = cursor.fetchall()

        except Exception:

            notification_count = 0
            recent_notifications = []

        # ----------------------------------------------------
        # IMPORTANT: ONLY THE CLIENT'S OWN PROJECT / FLAT
        # ----------------------------------------------------

        available_projects = []
        available_flats = []

        if my_flat:
            available_projects = [
                {
                    "project_id": my_flat["project_id"],
                    "project_name": my_flat["project_name"],
                    "location": my_flat["location"],
                    "budget": my_flat["budget"],
                    "status": my_flat["project_status"],
                    "start_date": my_flat["start_date"],
                    "end_date": my_flat["end_date"]
                }
            ]

            available_flats = [my_flat]

        cursor.close()
        connection.close()

        return render_template(
            "dashboard/client.html",
            my_flat=my_flat,
            my_flat_progress=my_flat_progress,
            available_projects=available_projects,
            available_flats=available_flats,
            recent_progress=recent_progress,
            milestones=milestones_list,
            total_budget=total_budget,
            total_expenses=total_expenses,
            remaining_budget=remaining_budget,
            budget_utilization=budget_utilization,
            notification_count=notification_count,
            recent_notifications=recent_notifications
        )


    cursor.close()
    connection.close()

    flash(
        "Invalid user role.",
        "danger"
    )

    return redirect(url_for("login"))


# ============================================================
# LOGOUT
# ============================================================

@app.route("/logout")
def logout():

    session.clear()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(url_for("login"))


# ============================================================
# PROFILE
# ============================================================

@app.route("/profile", methods=["GET", "POST"])
def profile():

    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        full_name = request.form.get(
            "full_name",
            ""
        ).strip()

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        if not full_name:

            flash(
                "Full name is required.",
                "danger"
            )

            cursor.close()
            connection.close()

            return redirect(url_for("profile"))

        cursor.execute(
            """
            UPDATE users
            SET
                full_name = %s,
                phone = %s
            WHERE user_id = %s
            """,
            (
                full_name,
                phone,
                user_id
            )
        )

        connection.commit()

        session["full_name"] = full_name

        flash(
            "Profile updated successfully.",
            "success"
        )

    cursor.execute(
        """
        SELECT
            user_id,
            full_name,
            email,
            role,
            phone,
            status,
            created_at
        FROM users
        WHERE user_id = %s
        """,
        (user_id,)
    )

    user = cursor.fetchone()

    cursor.close()
    connection.close()

    return render_template(
        "profile.html",
        user=user
    )


# ============================================================
# USERS
# ============================================================

@app.route("/users")
def users():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "Admin":

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("dashboard"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT
            user_id,
            full_name,
            email,
            role,
            phone,
            status,
            created_at
        FROM users
        ORDER BY user_id DESC
        """
    )

    users_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "users/users.html",
        users=users_list
    )


# ============================================================
# ADD USER
# ============================================================

@app.route("/users/add", methods=["GET", "POST"])
def add_user():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "Admin":

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("dashboard"))

    if request.method == "POST":

        full_name = request.form.get(
            "full_name",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        role = request.form.get(
            "role",
            ""
        )

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        status = request.form.get(
            "status",
            "Active"
        )

        allowed_roles = [
            "Admin",
            "Project Manager",
            "Site Engineer",
            "Client"
        ]

        if not full_name or not email or not password:

            flash(
                "Please fill all required fields.",
                "danger"
            )

            return redirect(url_for("add_user"))

        if role not in allowed_roles:

            flash(
                "Invalid role.",
                "danger"
            )

            return redirect(url_for("add_user"))

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT user_id
            FROM users
            WHERE email = %s
            """,
            (email,)
        )

        existing = cursor.fetchone()

        if existing:

            cursor.close()
            connection.close()

            flash(
                "Email already exists.",
                "danger"
            )

            return redirect(url_for("add_user"))

        password_hash = generate_password_hash(
            password
        )

        cursor.execute(
            """
            INSERT INTO users
            (
                full_name,
                email,
                password_hash,
                role,
                phone,
                status
            )
            VALUES
            (%s, %s, %s, %s, %s, %s)
            """,
            (
                full_name,
                email,
                password_hash,
                role,
                phone,
                status
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "User added successfully.",
            "success"
        )

        return redirect(url_for("users"))

    return render_template(
        "users/add_user.html"
    )


# ============================================================
# EDIT USER
# ============================================================

@app.route(
    "/users/edit/<int:user_id>",
    methods=["GET", "POST"]
)
def edit_user(user_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "Admin":

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("dashboard"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        full_name = request.form.get(
            "full_name",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        role = request.form.get(
            "role",
            ""
        )

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        status = request.form.get(
            "status",
            "Active"
        )

        cursor.execute(
            """
            UPDATE users
            SET
                full_name = %s,
                email = %s,
                role = %s,
                phone = %s,
                status = %s
            WHERE user_id = %s
            """,
            (
                full_name,
                email,
                role,
                phone,
                status,
                user_id
            )
        )

        password = request.form.get(
            "password",
            ""
        )

        if password:

            password_hash = generate_password_hash(
                password
            )

            cursor.execute(
                """
                UPDATE users
                SET password_hash = %s
                WHERE user_id = %s
                """,
                (
                    password_hash,
                    user_id
                )
            )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "User updated successfully.",
            "success"
        )

        return redirect(url_for("users"))

    cursor.execute(
        """
        SELECT *
        FROM users
        WHERE user_id = %s
        """,
        (user_id,)
    )

    user = cursor.fetchone()

    cursor.close()
    connection.close()

    if not user:

        flash(
            "User not found.",
            "danger"
        )

        return redirect(url_for("users"))

    return render_template(
        "users/edit_user.html",
        user=user
    )


# ============================================================
# DELETE USER
# ============================================================

@app.route(
    "/users/delete/<int:user_id>",
    methods=["POST", "GET"]
)
def delete_user(user_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "Admin":

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("dashboard"))

    if user_id == session["user_id"]:

        flash(
            "You cannot delete your own account.",
            "danger"
        )

        return redirect(url_for("users"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    try:

        cursor.execute(
            """
            DELETE FROM users
            WHERE user_id = %s
            """,
            (user_id,)
        )

        connection.commit()

        flash(
            "User deleted successfully.",
            "success"
        )

    except Exception as error:

        connection.rollback()

        flash(
            f"Unable to delete user: {error}",
            "danger"
        )

    cursor.close()
    connection.close()

    return redirect(url_for("users"))

# ============================================================
# TOGGLE USER STATUS
# ============================================================

@app.route(
    "/users/toggle-status/<int:user_id>",
    methods=["POST"]
)
def toggle_user_status(user_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "Admin":
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute(
        """
        SELECT full_name, status
        FROM users
        WHERE user_id = %s
        """,
        (user_id,)
    )

    user = cursor.fetchone()

    if not user:
        cursor.close()
        connection.close()
        flash("User not found.", "danger")
        return redirect(url_for("users"))

    if user["status"] == "Active":
        new_status = "Inactive"
    else:
        new_status = "Active"

    cursor.execute(
        """
        UPDATE users
        SET status = %s
        WHERE user_id = %s
        """,
        (new_status, user_id)
    )

    connection.commit()

    cursor.close()
    connection.close()

    if new_status == "Active":
        flash(
            f'{user["full_name"]} has been activated successfully.',
            "success"
        )
    else:
        flash(
            f'{user["full_name"]} has been deactivated successfully.',
            "warning"
        )

    return redirect(url_for("users"))

# ============================================================
# PROJECTS
# ============================================================

@app.route("/projects")
def projects():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if session.get("role") == "Client":
        cursor.execute(
            """
            SELECT DISTINCT
                p.*,
                c.full_name AS client_name,
                COALESCE(
                    (
                        SELECT AVG(m.completion_percentage)
                        FROM milestones m
                        WHERE m.project_id = p.project_id
                    ),
                    0
                ) AS progress
            FROM projects p
            LEFT JOIN users c
                ON p.client_id = c.user_id
            INNER JOIN flats f
                ON f.project_id = p.project_id
            WHERE f.client_id = %s
            ORDER BY p.project_id DESC
            """,
            (session["user_id"],)
        )
    else:
        # Admin, Project Manager and Site Engineer can see the
        # project directory. Client access remains restricted above.
        cursor.execute(
            """
            SELECT
                p.*,
                c.full_name AS client_name,
                COALESCE(
                    (
                        SELECT AVG(m.completion_percentage)
                        FROM milestones m
                        WHERE m.project_id = p.project_id
                    ),
                    0
                ) AS progress
            FROM projects p
            LEFT JOIN users c
                ON p.client_id = c.user_id
            ORDER BY p.project_id DESC
            """
        )

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "projects/projects.html",
        projects=projects_list
    )


# ============================================================
# ADD PROJECT
# ============================================================

@app.route(
    "/projects/add",
    methods=["GET", "POST"]
)
def add_project():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("projects"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        project_name = request.form.get(
            "project_name",
            ""
        ).strip()

        description = request.form.get(
            "description",
            ""
        ).strip()

        location = request.form.get(
            "location",
            ""
        ).strip()

        client_id = request.form.get(
            "client_id"
        )

        budget = request.form.get(
            "budget",
            0
        )

        start_date = normalize_date_input(request.form.get("start_date"))

        end_date = normalize_date_input(request.form.get("end_date"))

        status = request.form.get(
            "status",
            "PLANNED"
        )

        if not project_name:

            flash(
                "Project name is required.",
                "danger"
            )

            cursor.close()
            connection.close()

            return redirect(
                url_for("add_project")
            )

        cursor.execute(
            """
            INSERT INTO projects
            (
                project_name,
                description,
                location,
                client_id,
                budget,
                start_date,
                end_date,
                status
            )
            VALUES
            (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                project_name,
                description,
                location,
                client_id if client_id else None,
                budget,
                start_date if start_date else None,
                end_date if end_date else None,
                status
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Project added successfully.",
            "success"
        )

        return redirect(
            url_for("projects")
        )

    cursor.execute(
        """
        SELECT
            user_id,
            full_name,
            email
        FROM users
        WHERE role = 'Client'
        AND status = 'Active'
        ORDER BY full_name
        """
    )

    clients = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "projects/add_project.html",
        clients=clients
    )


# ============================================================
# EDIT PROJECT
# ============================================================

@app.route(
    "/projects/edit/<int:project_id>",
    methods=["GET", "POST"]
)
def edit_project(project_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("projects"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        project_name = request.form.get(
            "project_name",
            ""
        ).strip()

        description = request.form.get(
            "description",
            ""
        ).strip()

        location = request.form.get(
            "location",
            ""
        ).strip()

        client_id = request.form.get(
            "client_id"
        )

        budget = request.form.get(
            "budget",
            0
        )

        start_date = normalize_date_input(request.form.get("start_date"))

        end_date = normalize_date_input(request.form.get("end_date"))

        status = request.form.get(
            "status",
            "PLANNED"
        )

        cursor.execute(
            """
            UPDATE projects
            SET
                project_name = %s,
                description = %s,
                location = %s,
                client_id = %s,
                budget = %s,
                start_date = %s,
                end_date = %s,
                status = %s
            WHERE project_id = %s
            """,
            (
                project_name,
                description,
                location,
                client_id if client_id else None,
                budget,
                start_date if start_date else None,
                end_date if end_date else None,
                status,
                project_id
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Project updated successfully.",
            "success"
        )

        return redirect(
            url_for("projects")
        )

    cursor.execute(
        """
        SELECT *
        FROM projects
        WHERE project_id = %s
        """,
        (project_id,)
    )

    project = cursor.fetchone()

    cursor.execute(
        """
        SELECT
            user_id,
            full_name,
            email
        FROM users
        WHERE role = 'Client'
        AND status = 'Active'
        ORDER BY full_name
        """
    )

    clients = cursor.fetchall()

    cursor.close()
    connection.close()

    if not project:

        flash(
            "Project not found.",
            "danger"
        )

        return redirect(
            url_for("projects")
        )

    return render_template(
        "projects/edit_project.html",
        project=project,
        clients=clients
    )


# ============================================================
# DELETE PROJECT
# ============================================================

@app.route(
    "/projects/delete/<int:project_id>",
    methods=["POST", "GET"]
)
def delete_project(project_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(url_for("projects"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    try:

        cursor.execute(
            """
            DELETE FROM projects
            WHERE project_id = %s
            """,
            (project_id,)
        )

        connection.commit()

        flash(
            "Project deleted successfully.",
            "success"
        )

    except Exception as error:

        connection.rollback()

        flash(
            f"Unable to delete project: {error}",
            "danger"
        )

    cursor.close()
    connection.close()

    return redirect(
        url_for("projects")
    )


# ============================================================
# PROJECT DETAILS
# ============================================================

@app.route(
    "/projects/<int:project_id>"
)
def project_details(project_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if session.get("role") == "Client" and not client_has_project_access(
        cursor, session["user_id"], project_id
    ):
        cursor.close()
        connection.close()
        flash("You do not have access to this project.", "danger")
        return redirect(url_for("dashboard"))

    cursor.execute(
        """
        SELECT
            p.*,
            c.full_name AS client_name,
            c.email AS client_email
        FROM projects p
        LEFT JOIN users c
            ON p.client_id = c.user_id
        WHERE p.project_id = %s
        """,
        (project_id,)
    )

    project = cursor.fetchone()

    if not project:

        cursor.close()
        connection.close()

        flash(
            "Project not found.",
            "danger"
        )

        return redirect(
            url_for("projects")
        )

    cursor.execute(
        """
        SELECT *
        FROM milestones
        WHERE project_id = %s
        ORDER BY planned_start_date
        """,
        (project_id,)
    )

    milestones_list = cursor.fetchall()

    cursor.execute(
        """
        SELECT
            COALESCE(
                AVG(completion_percentage),
                0
            ) AS progress
        FROM milestones
        WHERE project_id = %s
        """,
        (project_id,)
    )

    project_progress = cursor.fetchone()[
        "progress"
    ] or 0

    cursor.execute(
        """
        SELECT
            dp.*,
            u.full_name AS engineer_name,
            m.milestone_name
        FROM daily_progress dp
        LEFT JOIN users u
            ON dp.engineer_id = u.user_id
        LEFT JOIN milestones m
            ON dp.milestone_id = m.milestone_id
        WHERE dp.project_id = %s
        ORDER BY dp.progress_date DESC
        LIMIT 10
        """,
        (project_id,)
    )

    progress_list = cursor.fetchall()

    # Attach uploaded site-work photos to each progress record.
    for item in progress_list:
        photo_directory = get_progress_photo_directory(
            item["progress_id"]
        )

        if photo_directory and os.path.isdir(photo_directory):
            try:
                item["photo_files"] = sorted(
                    [
                        filename
                        for filename in os.listdir(photo_directory)
                        if is_allowed_work_photo(filename)
                    ]
                )
            except OSError:
                item["photo_files"] = []
        else:
            item["photo_files"] = []

    cursor.close()
    connection.close()

    return render_template(
        "projects/project_details.html",
        project=project,
        milestones=milestones_list,
        project_progress=project_progress,
        progress=progress_list
    )


# ============================================================
# MILESTONES
# ============================================================

@app.route("/milestones")
def milestones():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if session.get("role") == "Client":
        cursor.execute(
            """
            SELECT
                m.*,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON m.project_id = p.project_id
            INNER JOIN flats f
                ON f.project_id = m.project_id
            WHERE f.client_id = %s
            ORDER BY m.milestone_id DESC
            """,
            (session["user_id"],)
        )
    else:
        cursor.execute(
            """
            SELECT
                m.*,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON m.project_id = p.project_id
            ORDER BY m.milestone_id DESC
            """
        )

    milestones_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "milestones/milestones.html",
        milestones=milestones_list
    )


# ============================================================
# ADD MILESTONE
# ============================================================

@app.route(
    "/milestones/add",
    methods=["GET", "POST"]
)
def add_milestone():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("milestones")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        project_id = request.form.get(
            "project_id"
        )

        milestone_name = request.form.get(
            "milestone_name",
            ""
        ).strip()

        description = request.form.get(
            "description",
            ""
        ).strip()

        planned_start_date = normalize_date_input(request.form.get("planned_start_date"))

        planned_end_date = normalize_date_input(request.form.get("planned_end_date"))

        actual_start_date = normalize_date_input(request.form.get("actual_start_date"))

        actual_end_date = normalize_date_input(request.form.get("actual_end_date"))

        completion_percentage = request.form.get(
            "completion_percentage",
            0
        )

        status = request.form.get(
            "status",
            "NOT_STARTED"
        )

        cursor.execute(
            """
            INSERT INTO milestones
            (
                project_id,
                milestone_name,
                description,
                planned_start_date,
                planned_end_date,
                actual_start_date,
                actual_end_date,
                completion_percentage,
                status
            )
            VALUES
            (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s
            )
            """,
            (
                project_id,
                milestone_name,
                description,
                planned_start_date or None,
                planned_end_date or None,
                actual_start_date or None,
                actual_end_date or None,
                completion_percentage,
                status
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Milestone added successfully.",
            "success"
        )

        return redirect(
            url_for("milestones")
        )

    cursor.execute(
        """
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
        """
    )

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "milestones/add_milestone.html",
        projects=projects_list
    )


# ============================================================
# EDIT MILESTONE
# ============================================================

@app.route(
    "/milestones/edit/<int:milestone_id>",
    methods=["GET", "POST"]
)
def edit_milestone(milestone_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("milestones")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        project_id = request.form.get(
            "project_id"
        )

        milestone_name = request.form.get(
            "milestone_name",
            ""
        ).strip()

        description = request.form.get(
            "description",
            ""
        ).strip()

        planned_start_date = normalize_date_input(request.form.get("planned_start_date"))

        planned_end_date = normalize_date_input(request.form.get("planned_end_date"))

        actual_start_date = normalize_date_input(request.form.get("actual_start_date"))

        actual_end_date = normalize_date_input(request.form.get("actual_end_date"))

        completion_percentage = request.form.get(
            "completion_percentage",
            0
        )

        status = request.form.get(
            "status",
            "NOT_STARTED"
        )

        cursor.execute(
            """
            UPDATE milestones
            SET
                project_id = %s,
                milestone_name = %s,
                description = %s,
                planned_start_date = %s,
                planned_end_date = %s,
                actual_start_date = %s,
                actual_end_date = %s,
                completion_percentage = %s,
                status = %s
            WHERE milestone_id = %s
            """,
            (
                project_id,
                milestone_name,
                description,
                planned_start_date or None,
                planned_end_date or None,
                actual_start_date or None,
                actual_end_date or None,
                completion_percentage,
                status,
                milestone_id
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Milestone updated successfully.",
            "success"
        )

        return redirect(
            url_for("milestones")
        )

    cursor.execute(
        """
        SELECT *
        FROM milestones
        WHERE milestone_id = %s
        """,
        (milestone_id,)
    )

    milestone = cursor.fetchone()

    cursor.execute(
        """
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
        """
    )

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    if not milestone:

        flash(
            "Milestone not found.",
            "danger"
        )

        return redirect(
            url_for("milestones")
        )

    return render_template(
        "milestones/edit_milestone.html",
        milestone=milestone,
        projects=projects_list
    )


# ============================================================
# DELETE MILESTONE
# ============================================================

@app.route(
    "/milestones/delete/<int:milestone_id>",
    methods=["POST", "GET"]
)
def delete_milestone(milestone_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("milestones")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    try:

        cursor.execute(
            """
            DELETE FROM milestones
            WHERE milestone_id = %s
            """,
            (milestone_id,)
        )

        connection.commit()

        flash(
            "Milestone deleted successfully.",
            "success"
        )

    except Exception as error:

        connection.rollback()

        flash(
            f"Unable to delete milestone: {error}",
            "danger"
        )

    cursor.close()
    connection.close()

    return redirect(
        url_for("milestones")
    )


# ============================================================
# DAILY PROGRESS
# ============================================================

@app.route("/progress")
def progress():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if session.get("role") == "Client":
        cursor.execute(
            """
            SELECT
                dp.progress_id,
                dp.progress_date,
                dp.work_description,
                dp.completion_percentage,
                dp.remarks,
                p.project_name,
                m.milestone_name,
                u.full_name AS engineer_name
            FROM daily_progress dp
            INNER JOIN projects p
                ON dp.project_id = p.project_id
            INNER JOIN flats f
                ON f.project_id = dp.project_id
            LEFT JOIN milestones m
                ON dp.milestone_id = m.milestone_id
            LEFT JOIN users u
                ON dp.engineer_id = u.user_id
            WHERE f.client_id = %s
            ORDER BY
                dp.progress_date DESC,
                dp.progress_id DESC
            """,
            (session["user_id"],)
        )
    else:
        cursor.execute(
            """
            SELECT
                dp.progress_id,
                dp.progress_date,
                dp.work_description,
                dp.completion_percentage,
                dp.remarks,
                p.project_name,
                m.milestone_name,
                u.full_name AS engineer_name
            FROM daily_progress dp
            INNER JOIN projects p
                ON dp.project_id = p.project_id
            LEFT JOIN milestones m
                ON dp.milestone_id = m.milestone_id
            LEFT JOIN users u
                ON dp.engineer_id = u.user_id
            ORDER BY
                dp.progress_date DESC,
                dp.progress_id DESC
            """
        )

    progress_list = cursor.fetchall()

    # Attach uploaded site-work photos to each progress record.
    for item in progress_list:
        photo_directory = get_progress_photo_directory(
            item["progress_id"]
        )

        try:
            item["photo_files"] = sorted(
                [
                    filename
                    for filename in os.listdir(photo_directory)
                    if is_allowed_work_photo(filename)
                ]
            )
        except OSError:
            item["photo_files"] = []

    cursor.close()
    connection.close()

    return render_template(
        "progress/progress.html",
        progress=progress_list
    )


# ============================================================
# VIEW SITE WORK PHOTO
# ============================================================

@app.route("/progress/photo/<int:progress_id>/<path:filename>")
def progress_photo(progress_id, filename):

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if session.get("role") == "Client":
        cursor.execute(
            """
            SELECT 1
            FROM daily_progress dp
            INNER JOIN flats f
                ON f.project_id = dp.project_id
            WHERE dp.progress_id = %s
              AND f.client_id = %s
            LIMIT 1
            """,
            (progress_id, session["user_id"])
        )
        allowed = cursor.fetchone() is not None
        if not allowed:
            cursor.close()
            connection.close()
            return "Access denied.", 403

    cursor.close()
    connection.close()

    photo_directory = get_progress_photo_directory(progress_id)

    if not photo_directory:
        return ("Photo not found.", 404)

    return send_from_directory(
        photo_directory,
        filename
    )


# ============================================================
# ADD DAILY PROGRESS
# ============================================================

@app.route(
    "/progress/add",
    methods=["GET", "POST"]
)
def add_progress():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]:

        flash(
            "You do not have permission to add daily progress.",
            "danger"
        )

        return redirect(
            url_for("dashboard")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    # --------------------------------------------------------
    # GET PROJECTS
    # --------------------------------------------------------

    cursor.execute(
        """
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
        """
    )

    projects_list = cursor.fetchall()

    # --------------------------------------------------------
    # GET MILESTONES
    # --------------------------------------------------------

    cursor.execute(
        """
        SELECT
            milestone_id,
            project_id,
            milestone_name,
            completion_percentage
        FROM milestones
        ORDER BY project_id, milestone_name
        """
    )

    milestones_list = cursor.fetchall()

    # --------------------------------------------------------
    # GET ACTIVE SITE ENGINEERS
    # --------------------------------------------------------

    cursor.execute(
        """
        SELECT
            user_id,
            full_name
        FROM users
        WHERE LOWER(TRIM(role)) = 'site engineer'
        AND LOWER(TRIM(status)) = 'active'
        ORDER BY full_name
        """
    )

    engineers_list = cursor.fetchall()

    # --------------------------------------------------------
    # SAVE DAILY PROGRESS
    # --------------------------------------------------------

    if request.method == "POST":

        project_id = request.form.get(
            "project_id"
        )

        milestone_id = (
            request.form.get(
                "milestone_id"
            )
            or None
        )

        engineer_id = request.form.get(
            "engineer_id"
        )

        # If a Site Engineer submits without the dropdown,
        # use the logged-in Site Engineer automatically.
        if not engineer_id and session.get("role") == "Site Engineer":
            engineer_id = session.get("user_id")

        progress_date = normalize_date_input(request.form.get("progress_date"))

        work_description = request.form.get(
            "work_description",
            ""
        ).strip()

        completion_percentage = request.form.get(
            "completion_percentage",
            0
        ) or 0

        remarks = request.form.get(
            "remarks",
            ""
        ).strip()

        # ----------------------------------------------------
        # VALIDATION
        # ----------------------------------------------------

        if not project_id:

            flash(
                "Please select a project.",
                "danger"
            )

            cursor.close()
            connection.close()

            return redirect(
                url_for("add_progress")
            )

        if not engineer_id:

            flash(
                "Please select a site engineer.",
                "danger"
            )

            cursor.close()
            connection.close()

            return redirect(
                url_for("add_progress")
            )

        if not progress_date:

            flash(
                "Please select the progress date.",
                "danger"
            )

            cursor.close()
            connection.close()

            return redirect(
                url_for("add_progress")
            )

        if not work_description:

            flash(
                "Work description is required.",
                "danger"
            )

            cursor.close()
            connection.close()

            return redirect(
                url_for("add_progress")
            )

        # ----------------------------------------------------
        # CHECK COMPLETION VALUE
        # ----------------------------------------------------

        try:

            completion_percentage = float(
                completion_percentage
            )

        except (ValueError, TypeError):

            completion_percentage = 0

        if completion_percentage < 0:
            completion_percentage = 0

        if completion_percentage > 100:
            completion_percentage = 100

        # ----------------------------------------------------
        # INSERT DAILY PROGRESS
        # ----------------------------------------------------

        cursor.execute(
            """
            INSERT INTO daily_progress
            (
                project_id,
                milestone_id,
                engineer_id,
                progress_date,
                work_description,
                completion_percentage,
                remarks
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                project_id,
                milestone_id,
                engineer_id,
                progress_date,
                work_description,
                completion_percentage,
                remarks
            )
        )

        progress_id = cursor.lastrowid

        # ----------------------------------------------------
        # SAVE SITE WORK PHOTOS
        # ----------------------------------------------------

        uploaded_photos = request.files.getlist("work_photos")
        valid_photos = [
            photo
            for photo in uploaded_photos
            if photo and photo.filename
        ]

        if len(valid_photos) > MAX_WORK_PHOTOS_PER_PROGRESS:
            connection.rollback()
            cursor.close()
            connection.close()
            flash(
                f"You can upload a maximum of {MAX_WORK_PHOTOS_PER_PROGRESS} photos per progress record.",
                "danger"
            )
            return redirect(url_for("add_progress"))

        photo_directory = get_progress_photo_directory(
            progress_id,
            create=True
        )

        if valid_photos and not photo_directory:
            connection.rollback()
            cursor.close()
            connection.close()
            flash(
                "Unable to create the progress photo folder. Please try again.",
                "danger"
            )
            return redirect(url_for("add_progress"))

        for photo in valid_photos:

            if not is_allowed_work_photo(photo.filename):
                connection.rollback()
                cursor.close()
                connection.close()
                flash(
                    "Only JPG, JPEG, PNG and WEBP image files are allowed.",
                    "danger"
                )
                return redirect(url_for("add_progress"))

            original_name = photo.filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            extension = original_name.rsplit(".", 1)[1].lower()
            safe_name = f"{uuid.uuid4().hex}.{extension}"

            photo.save(
                os.path.join(
                    photo_directory,
                    safe_name
                )
            )

        # ----------------------------------------------------
        # UPDATE MILESTONE PROGRESS
        # ----------------------------------------------------

        if milestone_id:

            cursor.execute(
                """
                UPDATE milestones
                SET
                    completion_percentage = %s,
                    status =
                        CASE
                            WHEN %s >= 100
                                THEN 'COMPLETED'
                            WHEN %s > 0
                                THEN 'IN_PROGRESS'
                            ELSE 'NOT_STARTED'
                        END
                WHERE milestone_id = %s
                """,
                (
                    completion_percentage,
                    completion_percentage,
                    completion_percentage,
                    milestone_id
                )
            )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Daily progress added successfully.",
            "success"
        )

        return redirect(
            url_for("progress")
        )

    # --------------------------------------------------------
    # SHOW ADD PROGRESS PAGE
    # --------------------------------------------------------

    cursor.close()
    connection.close()

    return render_template(
        "progress/add_progress.html",
        projects=projects_list,
        milestones=milestones_list,
        engineers=engineers_list
    )


# ============================================================
# DELETE DAILY PROGRESS
# ============================================================

@app.route(
    "/progress/delete/<int:progress_id>",
    methods=["POST", "GET"]
)
def delete_progress(progress_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    try:

        cursor.execute(
            """
            DELETE FROM daily_progress
            WHERE progress_id = %s
            """,
            (progress_id,)
        )

        connection.commit()

        # Remove uploaded site-work photos for the deleted record.
        photo_directory = os.path.join(
            app.config["UPLOAD_FOLDER"],
            "progress",
            str(progress_id)
        )

        if os.path.isdir(photo_directory):
            for filename in os.listdir(photo_directory):
                file_path = os.path.join(photo_directory, filename)
                if os.path.isfile(file_path):
                    try:
                        os.remove(file_path)
                    except OSError:
                        pass

            try:
                os.rmdir(photo_directory)
            except OSError:
                pass

        flash(
            "Progress record deleted successfully.",
            "success"
        )

    except Exception as error:

        connection.rollback()

        flash(
            f"Unable to delete progress: {error}",
            "danger"
        )

    cursor.close()
    connection.close()

    return redirect(
        url_for("progress")
    )


# ============================================================
# MATERIALS
# ============================================================

@app.route("/materials")
def materials():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    # ========================================================
    # GET MATERIALS
    # ========================================================

    cursor.execute(
        """
        SELECT
            m.material_id,
            m.material_name,
            m.unit,
            m.current_quantity,
            m.minimum_quantity,
            m.project_id,
            p.project_name,
            m.supplier_id,
            s.supplier_name,
            (
                SELECT COUNT(*)
                FROM material_transactions mt
                WHERE mt.material_id = m.material_id
            ) AS transaction_count
        FROM materials m
        LEFT JOIN projects p
            ON m.project_id = p.project_id
        LEFT JOIN suppliers s
            ON m.supplier_id = s.supplier_id
        ORDER BY m.material_id DESC
        """
    )

    materials_list = cursor.fetchall()

    # ========================================================
    # GET TOTAL PROJECT COUNT
    # ========================================================

    cursor.execute(
        """
        SELECT COUNT(*) AS project_count
        FROM projects
        """
    )

    project_result = cursor.fetchone()

    project_count = (
        project_result["project_count"]
        if project_result
        else 0
    )

    cursor.close()
    connection.close()

    return render_template(
        "materials/materials.html",
        materials=materials_list,
        project_count=project_count
    )

# ============================================================
# ADD MATERIAL
# ============================================================

@app.route(
    "/materials/add",
    methods=["GET", "POST"]
)
def add_material():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("dashboard")
        )

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    # Load projects for the Add Material form
    cursor.execute(
        """
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
        """
    )
    projects_list = cursor.fetchall()

    # Load suppliers for the Add Material form
    try:
        cursor.execute(
            """
            SELECT
                supplier_id,
                supplier_name
            FROM suppliers
            ORDER BY supplier_name
            """
        )
        suppliers_list = cursor.fetchall()
    except Exception:
        suppliers_list = []

    if request.method == "POST":

        project_id = request.form.get(
            "project_id",
            ""
        ).strip()

        material_name = request.form.get(
            "material_name",
            ""
        ).strip()

        unit = request.form.get(
            "unit",
            ""
        ).strip()

        current_quantity = request.form.get(
            "current_quantity",
            0
        )

        minimum_quantity = request.form.get(
            "minimum_quantity",
            0
        )

        supplier_id = request.form.get(
            "supplier_id",
            ""
        ).strip()

        if not project_id:
            cursor.close()
            connection.close()
            flash(
                "Please select a project.",
                "danger"
            )
            return redirect(
                url_for("add_material")
            )

        if not material_name or not unit:
            cursor.close()
            connection.close()
            flash(
                "Material name and unit are required.",
                "danger"
            )
            return redirect(
                url_for("add_material")
            )

        if supplier_id == "":
            supplier_id = None

        try:
            cursor.execute(
                """
                INSERT INTO materials
                (
                    project_id,
                    material_name,
                    unit,
                    current_quantity,
                    minimum_quantity,
                    supplier_id
                )
                VALUES
                (%s, %s, %s, %s, %s, %s)
                """,
                (
                    project_id,
                    material_name,
                    unit,
                    current_quantity,
                    minimum_quantity,
                    supplier_id
                )
            )

            connection.commit()

            flash(
                "Material added successfully.",
                "success"
            )

        except Exception as error:
            connection.rollback()
            flash(
                f"Error adding material: {error}",
                "danger"
            )

        finally:
            cursor.close()
            connection.close()

        return redirect(
            url_for("materials")
        )

    cursor.close()
    connection.close()

    return render_template(
        "materials/add_material.html",
        projects=projects_list,
        suppliers=suppliers_list
    )


# ============================================================
# EDIT MATERIAL
# ============================================================

@app.route(
    "/materials/edit/<int:material_id>",
    methods=["GET", "POST"]
)
def edit_material(material_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("materials")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        material_name = request.form.get(
            "material_name",
            ""
        ).strip()

        unit = request.form.get(
            "unit",
            ""
        ).strip()

        current_quantity = request.form.get(
            "current_quantity",
            0
        )

        minimum_quantity = request.form.get(
            "minimum_quantity",
            0
        )

        cursor.execute(
            """
            UPDATE materials
            SET
                material_name = %s,
                unit = %s,
                current_quantity = %s,
                minimum_quantity = %s
            WHERE material_id = %s
            """,
            (
                material_name,
                unit,
                current_quantity,
                minimum_quantity,
                material_id
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Material updated successfully.",
            "success"
        )

        return redirect(
            url_for("materials")
        )

    cursor.execute(
        """
        SELECT *
        FROM materials
        WHERE material_id = %s
        """,
        (material_id,)
    )

    material = cursor.fetchone()

    cursor.close()
    connection.close()

    if not material:

        flash(
            "Material not found.",
            "danger"
        )

        return redirect(
            url_for("materials")
        )

    return render_template(
        "materials/edit_material.html",
        material=material
    )


# ============================================================
# DELETE MATERIAL
# ============================================================

@app.route(
    "/materials/delete/<int:material_id>",
    methods=["POST", "GET"]
)
def delete_material(material_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("materials")
        )

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    try:

        cursor.execute(
            """
            SELECT
                material_id,
                material_name
            FROM materials
            WHERE material_id = %s
            """,
            (material_id,)
        )

        material = cursor.fetchone()

        if not material:

            flash(
                "Material not found.",
                "danger"
            )

            return redirect(
                url_for("materials")
            )

        cursor.execute(
            """
            SELECT COUNT(*) AS transaction_count
            FROM material_transactions
            WHERE material_id = %s
            """,
            (material_id,)
        )

        transaction_result = cursor.fetchone()

        transaction_count = (
            transaction_result["transaction_count"]
            if transaction_result
            else 0
        )

        if transaction_count > 0:

            flash(
                f'Cannot delete "{material["material_name"]}" '
                f'because it has {transaction_count} '
                f'material transaction record(s). '
                f'Please keep the material for historical records.',
                "warning"
            )

            return redirect(
                url_for("materials")
            )

        cursor.execute(
            """
            DELETE FROM materials
            WHERE material_id = %s
            """,
            (material_id,)
        )

        deleted_rows = cursor.rowcount

        connection.commit()

        if deleted_rows == 1:

            flash(
                f'Material "{material["material_name"]}" '
                f'deleted successfully.',
                "success"
            )

        else:

            flash(
                "Material could not be deleted.",
                "danger"
            )

    except Exception as error:

        connection.rollback()

        flash(
            f"Unable to delete material: {error}",
            "danger"
        )

    finally:

        cursor.close()
        connection.close()

    return redirect(
        url_for("materials")
    )


# ============================================================
# SUPPLIERS
# ============================================================

@app.route("/suppliers")
def suppliers():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute(
        """
        SELECT
            s.supplier_id,
            s.supplier_name,
            s.contact_person,
            s.phone,
            s.email,
            s.address,
            COUNT(m.material_id) AS material_count
        FROM suppliers s
        LEFT JOIN materials m
            ON s.supplier_id = m.supplier_id
        GROUP BY
            s.supplier_id,
            s.supplier_name,
            s.contact_person,
            s.phone,
            s.email,
            s.address
        ORDER BY s.supplier_id DESC
        """
    )

    suppliers_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "suppliers/suppliers.html",
        suppliers=suppliers_list
    )


# ============================================================
# ADD SUPPLIER
# ============================================================

@app.route(
    "/suppliers/add",
    methods=["GET", "POST"]
)
def add_supplier():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]:
        flash("Access denied.", "danger")
        return redirect(url_for("suppliers"))

    if request.method == "POST":
        supplier_name = request.form.get(
            "supplier_name",
            ""
        ).strip()

        contact_person = request.form.get(
            "contact_person",
            ""
        ).strip()

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        address = request.form.get(
            "address",
            ""
        ).strip()

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            INSERT INTO suppliers
            (
                supplier_name,
                contact_person,
                phone,
                email,
                address
            )
            VALUES
            (%s, %s, %s, %s, %s)
            """,
            (
                supplier_name,
                contact_person,
                phone,
                email,
                address
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Supplier added successfully.",
            "success"
        )

        return redirect(
            url_for("suppliers")
        )

    return render_template(
        "suppliers/add_supplier.html"
    )


# ============================================================
# EDIT SUPPLIER
# ============================================================

@app.route(
    "/suppliers/edit/<int:supplier_id>",
    methods=["GET", "POST"]
)
def edit_supplier(supplier_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:
        flash("Access denied.", "danger")
        return redirect(url_for("suppliers"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if request.method == "POST":

        supplier_name = request.form.get("supplier_name", "").strip()
        contact_person = request.form.get("contact_person", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        address = request.form.get("address", "").strip()

        if not supplier_name:
            cursor.close()
            connection.close()
            flash("Supplier name is required.", "danger")
            return redirect(url_for("edit_supplier", supplier_id=supplier_id))

        cursor.execute(
            """
            UPDATE suppliers
            SET
                supplier_name = %s,
                contact_person = %s,
                phone = %s,
                email = %s,
                address = %s
            WHERE supplier_id = %s
            """,
            (
                supplier_name,
                contact_person,
                phone,
                email,
                address,
                supplier_id
            )
        )

        connection.commit()
        cursor.close()
        connection.close()

        flash("Supplier updated successfully.", "success")
        return redirect(url_for("suppliers"))

    cursor.execute(
        """
        SELECT *
        FROM suppliers
        WHERE supplier_id = %s
        """,
        (supplier_id,)
    )

    supplier = cursor.fetchone()

    cursor.close()
    connection.close()

    if not supplier:
        flash("Supplier not found.", "danger")
        return redirect(url_for("suppliers"))

    return render_template(
        "suppliers/edit_supplier.html",
        supplier=supplier
    )


# ============================================================
# DELETE SUPPLIER
# ============================================================

@app.route(
    "/suppliers/delete/<int:supplier_id>",
    methods=["POST", "GET"]
)
def delete_supplier(supplier_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in [
        "Admin",
        "Project Manager"
    ]:
        flash("Access denied.", "danger")
        return redirect(url_for("suppliers"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT supplier_name
            FROM suppliers
            WHERE supplier_id = %s
            """,
            (supplier_id,)
        )
        supplier = cursor.fetchone()

        if not supplier:
            flash("Supplier not found.", "danger")
            return redirect(url_for("suppliers"))

        cursor.execute(
            """
            SELECT COUNT(*) AS material_count
            FROM materials
            WHERE supplier_id = %s
            """,
            (supplier_id,)
        )
        result = cursor.fetchone()
        material_count = result["material_count"] if result else 0

        if material_count > 0:
            flash(
                f'Cannot delete "{supplier["supplier_name"]}" because '
                f'{material_count} material(s) are linked to this supplier. '
                'Please keep the supplier for historical records.',
                "warning"
            )
            return redirect(url_for("suppliers"))

        cursor.execute(
            "DELETE FROM suppliers WHERE supplier_id = %s",
            (supplier_id,)
        )
        connection.commit()

        flash(
            f'Supplier "{supplier["supplier_name"]}" deleted successfully.',
            "success"
        )

    except Exception as error:
        connection.rollback()
        flash(f"Unable to delete supplier: {error}", "danger")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("suppliers"))


# ============================================================
# LABOUR
# ============================================================

@app.route("/labour")
def labour():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT
            w.worker_id,
            w.worker_name,
            w.worker_role,
            w.phone,
            w.daily_wage,
            w.joining_date,
            w.status,
            w.project_id,
            p.project_name
        FROM workers w
        LEFT JOIN projects p
            ON w.project_id = p.project_id
        ORDER BY w.worker_id DESC
        """
    )

    workers_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "labour/labour.html",
        workers=workers_list
    )


# ============================================================
# WORKERS
# ============================================================

@app.route("/workers")
def workers():

    return redirect(
        url_for("labour")
    )


# ============================================================
# ADD WORKER
# ============================================================

@app.route(
    "/labour/add",
    methods=["GET", "POST"]
)
def add_worker():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("labour")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        worker_name = request.form.get(
            "worker_name",
            ""
        ).strip()

        worker_role = request.form.get(
            "worker_role",
            ""
        ).strip()

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        daily_wage = request.form.get(
            "daily_wage",
            0
        )

        joining_date = normalize_date_input(request.form.get("joining_date"))

        project_id = request.form.get(
            "project_id"
        )

        cursor.execute(
            """
            INSERT INTO workers
            (
                worker_name,
                worker_role,
                phone,
                daily_wage,
                joining_date,
                status,
                project_id
            )
            VALUES
            (%s, %s, %s, %s, %s, 'ACTIVE', %s)
            """,
            (
                worker_name,
                worker_role,
                phone,
                daily_wage,
                joining_date if joining_date else None,
                project_id if project_id else None
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Worker added successfully.",
            "success"
        )

        return redirect(
            url_for("labour")
        )

    cursor.execute(
        """
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
        """
    )

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "labour/add_worker.html",
        projects=projects_list
    )


# ============================================================
# EDIT WORKER
# ============================================================

@app.route(
    "/labour/edit/<int:worker_id>",
    methods=["GET", "POST"]
)
def edit_worker(worker_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:

        flash(
            "Access denied.",
            "danger"
        )

        return redirect(
            url_for("labour")
        )

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        worker_name = request.form.get(
            "worker_name",
            ""
        ).strip()

        worker_role = request.form.get(
            "worker_role",
            ""
        ).strip()

        phone = request.form.get(
            "phone",
            ""
        ).strip()

        daily_wage = request.form.get(
            "daily_wage",
            0
        )

        joining_date = normalize_date_input(request.form.get("joining_date"))

        status = request.form.get(
            "status",
            "ACTIVE"
        )

        project_id = request.form.get(
            "project_id"
        )

        cursor.execute(
            """
            UPDATE workers
            SET
                worker_name = %s,
                worker_role = %s,
                phone = %s,
                daily_wage = %s,
                joining_date = %s,
                status = %s,
                project_id = %s
            WHERE worker_id = %s
            """,
            (
                worker_name,
                worker_role,
                phone,
                daily_wage,
                joining_date if joining_date else None,
                status,
                project_id if project_id else None,
                worker_id
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Worker updated successfully.",
            "success"
        )

        return redirect(
            url_for("labour")
        )

    cursor.execute(
        """
        SELECT *
        FROM workers
        WHERE worker_id = %s
        """,
        (worker_id,)
    )

    worker = cursor.fetchone()

    cursor.execute(
        """
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
        """
    )

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    if not worker:

        flash(
            "Worker not found.",
            "danger"
        )

        return redirect(
            url_for("labour")
        )

    return render_template(
        "labour/edit_worker.html",
        worker=worker,
        projects=projects_list
    )


# ============================================================
# DELETE WORKER
# ============================================================

@app.route(
    "/labour/delete/<int:worker_id>",
    methods=["POST", "GET"]
)
def delete_worker(worker_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in [
        "Admin",
        "Project Manager"
    ]:
        flash("Access denied.", "danger")
        return redirect(url_for("labour"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT worker_name FROM workers WHERE worker_id = %s",
            (worker_id,)
        )
        worker = cursor.fetchone()

        if not worker:
            flash("Worker not found.", "danger")
            return redirect(url_for("labour"))

        cursor.execute(
            """
            SELECT COUNT(*) AS attendance_count
            FROM labour_attendance
            WHERE worker_id = %s
            """,
            (worker_id,)
        )
        result = cursor.fetchone()
        attendance_count = result["attendance_count"] if result else 0

        if attendance_count > 0:
            flash(
                f'Cannot delete "{worker["worker_name"]}" because '
                f'it has {attendance_count} attendance record(s). '
                'Please keep the worker for historical records.',
                "warning"
            )
            return redirect(url_for("labour"))

        cursor.execute(
            "DELETE FROM workers WHERE worker_id = %s",
            (worker_id,)
        )
        connection.commit()

        flash(
            f'Worker "{worker["worker_name"]}" deleted successfully.',
            "success"
        )

    except Exception as error:
        connection.rollback()
        flash(f"Unable to delete worker: {error}", "danger")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("labour"))


# ============================================================
# ATTENDANCE
# ============================================================

@app.route("/attendance")
def attendance():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT
            a.attendance_id,
            a.attendance_date,
            a.attendance_status,
            a.wage_amount,
            a.remarks,
            w.worker_id,
            w.worker_name,
            w.worker_role
        FROM labour_attendance a
        INNER JOIN workers w
            ON a.worker_id = w.worker_id
        ORDER BY
            a.attendance_date DESC,
            a.attendance_id DESC
        """
    )

    attendance_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "labour/attendance.html",
        attendance=attendance_list
    )


# ============================================================
# ADD ATTENDANCE
# ============================================================

@app.route(
    "/attendance/add",
    methods=["GET", "POST"]
)
def add_attendance():

    if "user_id" not in session:
        return redirect(url_for("login"))

    allowed_roles = [
        "Admin",
        "Project Manager",
        "Site Engineer"
    ]

    if session.get("role") not in allowed_roles:
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    if request.method == "POST":

        worker_id = request.form.get(
            "worker_id"
        )

        attendance_date = normalize_date_input(request.form.get("attendance_date"))

        attendance_status = request.form.get(
            "attendance_status"
        )

        remarks = request.form.get(
            "remarks",
            ""
        ).strip()

        cursor.execute(
            """
            SELECT
                daily_wage
            FROM workers
            WHERE worker_id = %s
            """,
            (worker_id,)
        )

        worker = cursor.fetchone()

        if not worker:

            cursor.close()
            connection.close()

            flash(
                "Worker not found.",
                "danger"
            )

            return redirect(
                url_for("add_attendance")
            )

        cursor.execute(
            """
            SELECT attendance_id
            FROM labour_attendance
            WHERE worker_id = %s
            AND attendance_date = %s
            LIMIT 1
            """,
            (worker_id, attendance_date)
        )

        existing_attendance = cursor.fetchone()

        if existing_attendance:
            cursor.close()
            connection.close()
            flash(
                "Attendance for this worker on this date already exists.",
                "warning"
            )
            return redirect(url_for("add_attendance"))

        daily_wage = float(
            worker["daily_wage"] or 0
        )

        if attendance_status == "PRESENT":

            wage_amount = daily_wage

        elif attendance_status == "HALF_DAY":

            wage_amount = daily_wage / 2

        else:

            wage_amount = 0

        cursor.execute(
            """
            INSERT INTO labour_attendance
            (
                worker_id,
                attendance_date,
                attendance_status,
                wage_amount,
                remarks
            )
            VALUES
            (%s, %s, %s, %s, %s)
            """,
            (
                worker_id,
                attendance_date,
                attendance_status,
                wage_amount,
                remarks
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Attendance added successfully.",
            "success"
        )

        return redirect(
            url_for("attendance")
        )

    cursor.execute(
        """
        SELECT
            worker_id,
            worker_name,
            worker_role,
            daily_wage
        FROM workers
        WHERE status = 'ACTIVE'
        ORDER BY worker_name
        """
    )

    workers_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "labour/add_attendance.html",
        workers=workers_list
    )


# ============================================================
# LABOUR SUMMARY
# ============================================================

@app.route("/labour/summary")
def labour_summary():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    cursor = connection.cursor(
        dictionary=True
    )

    cursor.execute(
        """
        SELECT
            COUNT(*) AS total_workers
        FROM workers
        WHERE status = 'ACTIVE'
        """
    )

    total_workers = cursor.fetchone()[
        "total_workers"
    ]

    cursor.execute(
        """
        SELECT
            COUNT(*) AS present_workers
        FROM labour_attendance
        WHERE attendance_date = CURDATE()
        AND attendance_status = 'PRESENT'
        """
    )

    present_workers = cursor.fetchone()[
        "present_workers"
    ]

    cursor.execute(
        """
        SELECT
            COUNT(*) AS absent_workers
        FROM labour_attendance
        WHERE attendance_date = CURDATE()
        AND attendance_status = 'ABSENT'
        """
    )

    absent_workers = cursor.fetchone()[
        "absent_workers"
    ]

    cursor.execute(
        """
        SELECT
            COALESCE(
                SUM(wage_amount),
                0
            ) AS total_wages
        FROM labour_attendance
        """
    )

    total_wages = cursor.fetchone()[
        "total_wages"
    ] or 0

    cursor.close()
    connection.close()

    return render_template(
        "labour/labour.html",
        workers=[],
        total_workers=total_workers,
        present_workers=present_workers,
        absent_workers=absent_workers,
        total_wages=total_wages
    )
# ============================================================
# EXPENSES
# ============================================================

@app.route("/expenses")
def expenses():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if session.get("role") == "Client":
        cursor.execute("""
            SELECT COALESCE(SUM(p.budget), 0) AS total_budget
            FROM projects p
            INNER JOIN flats f ON f.project_id = p.project_id
            WHERE f.client_id = %s
        """, (session["user_id"],))
        total_budget = cursor.fetchone()["total_budget"] or 0

        cursor.execute("""
            SELECT
                p.project_id,
                p.project_name,
                COALESCE(p.budget, 0) AS total_budget,
                COALESCE(SUM(e.amount), 0) AS total_expenses
            FROM projects p
            INNER JOIN flats f
                ON f.project_id = p.project_id
            LEFT JOIN expenses e
                ON p.project_id = e.project_id
            WHERE f.client_id = %s
            GROUP BY p.project_id, p.project_name, p.budget
            ORDER BY p.project_name
        """, (session["user_id"],))
    else:
        cursor.execute("""
            SELECT COALESCE(SUM(budget), 0) AS total_budget
            FROM projects
        """)
        total_budget = cursor.fetchone()["total_budget"] or 0

        cursor.execute("""
            SELECT
                p.project_id,
                p.project_name,
                COALESCE(p.budget, 0) AS total_budget,
                COALESCE(SUM(e.amount), 0) AS total_expenses
            FROM projects p
            LEFT JOIN expenses e
                ON p.project_id = e.project_id
            GROUP BY p.project_id, p.project_name, p.budget
            ORDER BY p.project_name
        """)
    project_rows = cursor.fetchall()

    projects_summary = []
    for row in project_rows:
        budget_value = float(row["total_budget"] or 0)
        expense_value = float(row["total_expenses"] or 0)
        remaining_value = budget_value - expense_value
        utilization_value = (expense_value / budget_value * 100) if budget_value > 0 else 0
        row["remaining_budget"] = remaining_value
        row["utilization"] = utilization_value
        projects_summary.append(row)

    if session.get("role") == "Client":
        cursor.execute("""
            SELECT COALESCE(SUM(e.amount), 0) AS total_expenses
            FROM expenses e
            INNER JOIN flats f ON f.project_id = e.project_id
            WHERE f.client_id = %s
        """, (session["user_id"],))
    else:
        cursor.execute("""
            SELECT COALESCE(SUM(amount), 0) AS total_expenses
            FROM expenses
        """)
    total_expenses = cursor.fetchone()["total_expenses"] or 0

    remaining_budget = float(total_budget) - float(total_expenses)

    if session.get("role") == "Client":
        cursor.execute("""
            SELECT
                e.expense_id,
                e.project_id,
                p.project_name,
                e.budget_head_id,
                bh.head_name,
                e.amount,
                e.expense_date,
                e.description,
                u.full_name AS recorded_by_name
            FROM expenses e
            INNER JOIN flats f
                ON f.project_id = e.project_id
            LEFT JOIN projects p
                ON e.project_id = p.project_id
            LEFT JOIN budget_heads bh
                ON e.budget_head_id = bh.budget_head_id
            LEFT JOIN users u
                ON e.recorded_by = u.user_id
            WHERE f.client_id = %s
            ORDER BY e.expense_date DESC, e.expense_id DESC
        """, (session["user_id"],))
    else:
        cursor.execute("""
            SELECT
                e.expense_id,
                e.project_id,
                p.project_name,
                e.budget_head_id,
                bh.head_name,
                e.amount,
                e.expense_date,
                e.description,
                u.full_name AS recorded_by_name
            FROM expenses e
            LEFT JOIN projects p
                ON e.project_id = p.project_id
            LEFT JOIN budget_heads bh
                ON e.budget_head_id = bh.budget_head_id
            LEFT JOIN users u
                ON e.recorded_by = u.user_id
            ORDER BY e.expense_date DESC, e.expense_id DESC
        """)

    expenses_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "expenses/expenses.html",
        expenses=expenses_list,
        projects=projects_summary,
        total_budget=total_budget,
        total_expenses=total_expenses,
        remaining_budget=remaining_budget
    )


# ============================================================
# ADD EXPENSE
# ============================================================

@app.route("/expenses/add", methods=["GET", "POST"])
def add_expense():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in ["Admin", "Project Manager"]:
        flash("Access denied.", "danger")
        return redirect(url_for("expenses"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if request.method == "POST":

        project_id = request.form.get("project_id")
        budget_head_id = request.form.get("budget_head_id")
        amount = request.form.get("amount", 0)
        expense_date = normalize_date_input(request.form.get("expense_date"))
        description = request.form.get("description", "").strip()

        cursor.execute("""
            INSERT INTO expenses
            (
                project_id,
                budget_head_id,
                amount,
                expense_date,
                description,
                recorded_by
            )
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (
            project_id,
            budget_head_id if budget_head_id else None,
            amount,
            expense_date,
            description,
            session["user_id"]
        ))

        connection.commit()
        cursor.close()
        connection.close()

        flash("Expense added successfully.", "success")
        return redirect(url_for("expenses"))

    cursor.execute("""
        SELECT project_id, project_name
        FROM projects
        ORDER BY project_name
    """)
    projects_list = cursor.fetchall()

    cursor.execute("""
        SELECT
            budget_head_id,
            project_id,
            head_name,
            allocated_amount
        FROM budget_heads
        ORDER BY head_name
    """)
    budget_heads_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "expenses/add_expense.html",
        projects=projects_list,
        budget_heads=budget_heads_list
    )


# ============================================================
# EDIT EXPENSE
# ============================================================

@app.route(
    "/expenses/edit/<int:expense_id>",
    methods=["GET", "POST"]
)
def edit_expense(expense_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in [
        "Admin",
        "Project Manager"
    ]:
        flash("Access denied.", "danger")
        return redirect(url_for("expenses"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if request.method == "POST":
        project_id = request.form.get("project_id")
        budget_head_id = request.form.get("budget_head_id") or None
        amount = request.form.get("amount", 0)
        expense_date = normalize_date_input(request.form.get("expense_date"))
        description = request.form.get("description", "").strip()

        if not project_id or not amount or not expense_date:
            cursor.close()
            connection.close()
            flash("Project, amount and expense date are required.", "danger")
            return redirect(url_for("edit_expense", expense_id=expense_id))

        cursor.execute(
            """
            UPDATE expenses
            SET
                project_id = %s,
                budget_head_id = %s,
                amount = %s,
                expense_date = %s,
                description = %s
            WHERE expense_id = %s
            """,
            (
                project_id,
                budget_head_id,
                amount,
                expense_date,
                description,
                expense_id
            )
        )

        connection.commit()
        cursor.close()
        connection.close()

        flash("Expense updated successfully.", "success")
        return redirect(url_for("expenses"))

    cursor.execute(
        """
        SELECT *
        FROM expenses
        WHERE expense_id = %s
        """,
        (expense_id,)
    )
    expense = cursor.fetchone()

    cursor.execute(
        """
        SELECT project_id, project_name
        FROM projects
        ORDER BY project_name
        """
    )
    projects_list = cursor.fetchall()

    cursor.execute(
        """
        SELECT
            budget_head_id,
            project_id,
            head_name,
            allocated_amount
        FROM budget_heads
        ORDER BY head_name
        """
    )
    budget_heads_list = cursor.fetchall()

    cursor.close()
    connection.close()

    if not expense:
        flash("Expense not found.", "danger")
        return redirect(url_for("expenses"))

    return render_template(
        "expenses/edit_expense.html",
        expense=expense,
        projects=projects_list,
        budget_heads=budget_heads_list
    )


# ============================================================
# DELETE EXPENSE
# ============================================================

@app.route("/expenses/delete/<int:expense_id>", methods=["POST", "GET"])
def delete_expense(expense_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in ["Admin", "Project Manager"]:
        flash("Access denied.", "danger")
        return redirect(url_for("expenses"))

    connection = get_db_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            DELETE FROM expenses
            WHERE expense_id = %s
        """, (expense_id,))

        connection.commit()
        flash("Expense deleted successfully.", "success")

    except Exception as error:
        connection.rollback()
        flash(f"Unable to delete expense: {error}", "danger")

    cursor.close()
    connection.close()

    return redirect(url_for("expenses"))


# ============================================================
# BUDGET HEADS
# ============================================================

@app.route("/budget-heads")
def budget_heads():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            bh.budget_head_id,
            bh.project_id,
            bh.head_name,
            bh.allocated_amount,
            p.project_name,
            COALESCE(SUM(e.amount), 0) AS spent_amount
        FROM budget_heads bh
        LEFT JOIN projects p
            ON bh.project_id = p.project_id
        LEFT JOIN expenses e
            ON bh.budget_head_id = e.budget_head_id
        GROUP BY
            bh.budget_head_id,
            bh.project_id,
            bh.head_name,
            bh.allocated_amount,
            p.project_name
        ORDER BY bh.budget_head_id DESC
    """)

    budget_heads_list = cursor.fetchall()

    cursor.close()
    connection.close()

    total_allocated = sum(float(row["allocated_amount"] or 0) for row in budget_heads_list)
    total_spent = sum(float(row["spent_amount"] or 0) for row in budget_heads_list)
    total_remaining = total_allocated - total_spent

    return render_template(
        "budget_heads/budget_heads.html",
        budget_heads=budget_heads_list,
        total_allocated=total_allocated,
        total_spent=total_spent,
        total_remaining=total_remaining
    )


# ============================================================
# ADD BUDGET HEAD
# ============================================================

@app.route("/budget-heads/add", methods=["GET", "POST"])
def add_budget_head():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in ["Admin", "Project Manager"]:
        flash("Access denied.", "danger")
        return redirect(url_for("budget_heads"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if request.method == "POST":

        project_id = request.form.get("project_id")
        head_name = request.form.get("head_name", "").strip()
        allocated_amount = request.form.get("allocated_amount", 0)

        if not head_name:
            flash("Budget head name is required.", "danger")
            cursor.close()
            connection.close()
            return redirect(url_for("add_budget_head"))

        cursor.execute("""
            INSERT INTO budget_heads
            (
                project_id,
                head_name,
                allocated_amount
            )
            VALUES (%s, %s, %s)
        """, (
            project_id,
            head_name,
            allocated_amount
        ))

        connection.commit()
        cursor.close()
        connection.close()

        flash("Budget head added successfully.", "success")
        return redirect(url_for("budget_heads"))

    cursor.execute("""
        SELECT project_id, project_name
        FROM projects
        ORDER BY project_name
    """)

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "budget_heads/add_budget_head.html",
        projects=projects_list
    )


# ============================================================
# DELETE BUDGET HEAD
# ============================================================

@app.route("/budget-heads/delete/<int:budget_head_id>", methods=["POST", "GET"])
def delete_budget_head(budget_head_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in ["Admin", "Project Manager"]:
        flash("Access denied.", "danger")
        return redirect(url_for("budget_heads"))

    connection = get_db_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            DELETE FROM budget_heads
            WHERE budget_head_id = %s
        """, (budget_head_id,))

        connection.commit()
        flash("Budget head deleted successfully.", "success")

    except Exception as error:
        connection.rollback()
        flash(f"Unable to delete budget head: {error}", "danger")

    cursor.close()
    connection.close()

    return redirect(url_for("budget_heads"))


# ============================================================
# FLATS
# ============================================================

@app.route("/flats")
def flats():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            f.*,
            p.project_name,
            u.full_name AS client_name,
            u.email AS client_email
        FROM flats f
        INNER JOIN projects p
            ON f.project_id = p.project_id
        LEFT JOIN users u
            ON f.client_id = u.user_id
        ORDER BY f.flat_id DESC
    """)

    flats_list = cursor.fetchall()

    cursor.execute("""
        SELECT
            user_id,
            full_name,
            email
        FROM users
        WHERE role = 'Client'
        AND status = 'Active'
        ORDER BY full_name
    """)

    clients = cursor.fetchall()

    cursor.execute("""
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
    """)

    projects_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "projects/add_project.html",
        flats=flats_list,
        clients=clients,
        projects=projects_list
    )


# ============================================================
# ADD FLAT
# ============================================================

@app.route("/flats/add", methods=["GET", "POST"])
def add_flat():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in ["Admin", "Project Manager"]:
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if request.method == "POST":

        project_id = request.form.get("project_id")
        client_id = request.form.get("client_id")

        flat_number = request.form.get(
            "flat_number",
            ""
        ).strip()

        block_name = request.form.get(
            "block_name",
            ""
        ).strip()

        floor_number = request.form.get("floor_number")
        flat_type = request.form.get("flat_type", "").strip()
        area_sqft = request.form.get("area_sqft", 0)
        facing = request.form.get("facing", "").strip()
        flat_price = request.form.get("flat_price", 0)

        booking_status = request.form.get(
            "booking_status",
            "Available"
        )

        construction_status = request.form.get(
            "construction_status",
            "Not Started"
        )

        booking_date = normalize_date_input(request.form.get("booking_date"))
        expected_handover_date = normalize_date_input(request.form.get("expected_handover_date"))

        cursor.execute("""
            INSERT INTO flats
            (
                project_id,
                client_id,
                flat_number,
                block_name,
                floor_number,
                flat_type,
                area_sqft,
                facing,
                flat_price,
                booking_status,
                construction_status,
                booking_date,
                expected_handover_date
            )
            VALUES
            (
                %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s
            )
        """, (
            project_id,
            client_id if client_id else None,
            flat_number,
            block_name,
            floor_number if floor_number else None,
            flat_type,
            area_sqft,
            facing,
            flat_price,
            booking_status,
            construction_status,
            booking_date if booking_date else None,
            expected_handover_date
            if expected_handover_date else None
        ))

        connection.commit()
        cursor.close()
        connection.close()

        flash("Flat added successfully.", "success")
        return redirect(url_for("flats"))

    cursor.execute("""
        SELECT
            project_id,
            project_name
        FROM projects
        ORDER BY project_name
    """)

    projects_list = cursor.fetchall()

    cursor.execute("""
        SELECT
            user_id,
            full_name,
            email
        FROM users
        WHERE role = 'Client'
        AND status = 'Active'
        ORDER BY full_name
    """)

    clients = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "projects/add_project.html",
        projects=projects_list,
        clients=clients,
        flats=[]
    )


# ============================================================
# UPDATE FLAT
# ============================================================

@app.route("/flats/update/<int:flat_id>", methods=["POST"])
def update_flat(flat_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") not in ["Admin", "Project Manager"]:
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    booking_status = request.form.get("booking_status")
    construction_status = request.form.get("construction_status")
    client_id = request.form.get("client_id")

    connection = get_db_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            UPDATE flats
            SET
                client_id = %s,
                booking_status = %s,
                construction_status = %s
            WHERE flat_id = %s
        """, (
            client_id if client_id else None,
            booking_status,
            construction_status,
            flat_id
        ))

        connection.commit()
        flash("Flat updated successfully.", "success")

    except Exception as error:
        connection.rollback()
        flash(f"Unable to update flat: {error}", "danger")

    cursor.close()
    connection.close()

    return redirect(url_for("flats"))


# ============================================================
# DELETE FLAT
# ============================================================

@app.route("/flats/delete/<int:flat_id>", methods=["POST"])
def delete_flat(flat_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "Admin":
        flash("Only Admin can delete flats.", "danger")
        return redirect(url_for("flats"))

    connection = get_db_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            DELETE FROM flats
            WHERE flat_id = %s
        """, (flat_id,))

        connection.commit()
        flash("Flat deleted successfully.", "success")

    except Exception as error:
        connection.rollback()
        flash(f"Unable to delete flat: {error}", "danger")

    cursor.close()
    connection.close()

    return redirect(url_for("flats"))


# ============================================================
# NOTIFICATIONS
# ============================================================

@app.route("/notifications")
def notifications():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    if generate_all_notifications:
        try:
            generate_all_notifications(connection)
        except Exception:
            pass

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            n.notification_id,
            n.title,
            n.message,
            n.notification_type,
            n.is_read,
            n.created_at,
            n.project_id,
            p.project_name
        FROM notifications n
        LEFT JOIN projects p
            ON n.project_id = p.project_id
        WHERE n.user_id = %s
        ORDER BY n.created_at DESC
    """, (session["user_id"],))

    notifications_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "notifications/notifications.html",
        notifications=notifications_list
    )


# ============================================================
# MARK NOTIFICATION AS READ
# ============================================================

@app.route("/notifications/read/<int:notification_id>")
def mark_notification_read(notification_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE notification_id = %s
        AND user_id = %s
    """, (
        notification_id,
        session["user_id"]
    ))

    connection.commit()

    cursor.close()
    connection.close()

    return redirect(url_for("notifications"))


# ============================================================
# MARK ALL NOTIFICATIONS AS READ
# ============================================================

@app.route("/notifications/read-all")
def mark_all_notifications_read():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE user_id = %s
    """, (session["user_id"],))

    connection.commit()

    cursor.close()
    connection.close()

    flash(
        "All notifications marked as read.",
        "success"
    )

    return redirect(url_for("notifications"))


# ============================================================
# REPORTS & ANALYTICS
# ============================================================

@app.route("/reports")
def reports():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    role = session.get("role")
    user_id = session.get("user_id")

    # ========================================================
    # CLIENT REPORT - ONLY ASSIGNED PROJECT INFORMATION
    # ========================================================
    # Clients must NOT see budget, expenses, labour, material
    # stock, or reports belonging to other projects.
    if role == "Client":

        cursor.execute(
            """
            SELECT DISTINCT
                p.project_id,
                p.project_name,
                p.location,
                p.start_date,
                p.end_date,
                p.status,
                COALESCE(
                    (
                        SELECT AVG(m.completion_percentage)
                        FROM milestones m
                        WHERE m.project_id = p.project_id
                    ),
                    0
                ) AS progress_percentage
            FROM projects p
            INNER JOIN flats f
                ON f.project_id = p.project_id
            WHERE f.client_id = %s
            ORDER BY p.project_id DESC
            """,
            (user_id,)
        )
        client_projects = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                m.milestone_id,
                m.milestone_name,
                m.completion_percentage,
                m.status,
                m.planned_end_date,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON p.project_id = m.project_id
            INNER JOIN flats f
                ON f.project_id = m.project_id
            WHERE f.client_id = %s
            ORDER BY m.planned_end_date ASC, m.milestone_id ASC
            """,
            (user_id,)
        )
        client_milestones = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                dp.progress_id,
                dp.progress_date,
                dp.work_description,
                dp.completion_percentage,
                dp.remarks,
                p.project_name
            FROM daily_progress dp
            INNER JOIN projects p
                ON p.project_id = dp.project_id
            INNER JOIN flats f
                ON f.project_id = dp.project_id
            WHERE f.client_id = %s
            ORDER BY dp.progress_date DESC, dp.progress_id DESC
            LIMIT 50
            """,
            (user_id,)
        )
        client_progress = cursor.fetchall()

        cursor.close()
        connection.close()

        return render_template(
            "reports/client_reports.html",
            client_projects=client_projects,
            client_milestones=client_milestones,
            client_progress=client_progress
        )

    # --------------------------------------------------------
    # ADMIN / PROJECT MANAGER REPORT SCOPE
    # --------------------------------------------------------
    # A Client must see reports only for projects assigned to
    # that client through the flats table.
    client_project_filter = ""
    client_project_params = ()

    if role == "Client":
        client_project_filter = """
            WHERE p.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
        """
        client_project_params = (user_id,)

    # ========================================================
    # PROJECT REPORT
    # ========================================================

    cursor.execute(
        f"""
        SELECT
            p.project_id,
            p.project_name,
            p.location,
            p.budget,
            p.start_date,
            p.end_date,
            p.status,

            COALESCE(
                (
                    SELECT AVG(m.completion_percentage)
                    FROM milestones m
                    WHERE m.project_id = p.project_id
                ),
                0
            ) AS progress_percentage,

            COALESCE(
                (
                    SELECT SUM(e.amount)
                    FROM expenses e
                    WHERE e.project_id = p.project_id
                ),
                0
            ) AS total_expenses

        FROM projects p

        {client_project_filter}

        ORDER BY p.project_id DESC
        """,
        client_project_params
    )

    project_reports = cursor.fetchall()

    # ========================================================
    # TOTAL PROJECTS
    # ========================================================

    total_projects = len(project_reports)

    # ========================================================
    # TOTAL BUDGET
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(p.budget), 0) AS total_budget
            FROM projects p
            WHERE p.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(budget), 0) AS total_budget
            FROM projects
            """
        )

    total_budget = cursor.fetchone()["total_budget"] or 0

    # ========================================================
    # TOTAL EXPENSES
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(e.amount), 0) AS total_expenses
            FROM expenses e
            WHERE e.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(amount), 0) AS total_expenses
            FROM expenses
            """
        )

    total_expenses = cursor.fetchone()["total_expenses"] or 0

    # ========================================================
    # REMAINING BUDGET
    # ========================================================

    remaining_budget = (
        float(total_budget)
        - float(total_expenses)
    )

    # ========================================================
    # OVERALL PROJECT PROGRESS
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                COALESCE(
                    AVG(m.completion_percentage),
                    0
                ) AS overall_progress
            FROM milestones m
            WHERE m.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                COALESCE(
                    AVG(completion_percentage),
                    0
                ) AS overall_progress
            FROM milestones
            """
        )

    overall_progress = (
        cursor.fetchone()["overall_progress"]
        or 0
    )

    # ========================================================
    # MATERIAL REPORT
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                m.material_id,
                m.material_name,
                m.unit,
                m.current_quantity,
                m.minimum_quantity
            FROM materials m
            WHERE m.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            ORDER BY m.material_name
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                material_id,
                material_name,
                unit,
                current_quantity,
                minimum_quantity
            FROM materials
            ORDER BY material_name
            """
        )

    material_reports = cursor.fetchall()

    # ========================================================
    # LOW STOCK MATERIALS
    # ========================================================

    low_stock_count = 0

    for material in material_reports:

        current_quantity = float(
            material["current_quantity"] or 0
        )

        minimum_quantity = float(
            material["minimum_quantity"] or 0
        )

        if current_quantity <= minimum_quantity:
            low_stock_count += 1

    # ========================================================
    # LABOUR REPORT
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_workers
            FROM workers w
            WHERE w.status = 'ACTIVE'
              AND w.project_id IN (
                  SELECT DISTINCT f.project_id
                  FROM flats f
                  WHERE f.client_id = %s
                    AND f.project_id IS NOT NULL
              )
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_workers
            FROM workers
            WHERE status = 'ACTIVE'
            """
        )

    total_workers = (
        cursor.fetchone()["total_workers"]
        or 0
    )

    # ========================================================
    # PRESENT WORKERS TODAY
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                COUNT(*) AS present_workers
            FROM labour_attendance a
            INNER JOIN workers w
                ON a.worker_id = w.worker_id
            WHERE a.attendance_date = CURDATE()
              AND a.attendance_status = 'PRESENT'
              AND w.project_id IN (
                  SELECT DISTINCT f.project_id
                  FROM flats f
                  WHERE f.client_id = %s
                    AND f.project_id IS NOT NULL
              )
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                COUNT(*) AS present_workers
            FROM labour_attendance
            WHERE attendance_date = CURDATE()
            AND attendance_status = 'PRESENT'
            """
        )

    present_workers = (
        cursor.fetchone()["present_workers"]
        or 0
    )

    # ========================================================
    # ABSENT WORKERS TODAY
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                COUNT(*) AS absent_workers
            FROM labour_attendance a
            INNER JOIN workers w
                ON a.worker_id = w.worker_id
            WHERE a.attendance_date = CURDATE()
              AND a.attendance_status = 'ABSENT'
              AND w.project_id IN (
                  SELECT DISTINCT f.project_id
                  FROM flats f
                  WHERE f.client_id = %s
                    AND f.project_id IS NOT NULL
              )
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                COUNT(*) AS absent_workers
            FROM labour_attendance
            WHERE attendance_date = CURDATE()
            AND attendance_status = 'ABSENT'
            """
        )

    absent_workers = (
        cursor.fetchone()["absent_workers"]
        or 0
    )

    # ========================================================
    # MILESTONE REPORT
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                m.milestone_id,
                m.milestone_name,
                m.completion_percentage,
                m.status,
                m.planned_start_date,
                m.planned_end_date,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON m.project_id = p.project_id
            WHERE m.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            ORDER BY m.planned_end_date ASC
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                m.milestone_id,
                m.milestone_name,
                m.completion_percentage,
                m.status,
                m.planned_start_date,
                m.planned_end_date,
                p.project_name
            FROM milestones m
            INNER JOIN projects p
                ON m.project_id = p.project_id
            ORDER BY m.planned_end_date ASC
            """
        )

    milestone_reports = cursor.fetchall()

    # ========================================================
    # MILESTONE COUNTS
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                m.status,
                COUNT(*) AS total
            FROM milestones m
            WHERE m.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            GROUP BY m.status
            ORDER BY m.status
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                status,
                COUNT(*) AS total
            FROM milestones
            GROUP BY status
            ORDER BY status
            """
        )

    milestone_status_rows = cursor.fetchall()

    milestone_status_labels = [
        row["status"] or "Unknown"
        for row in milestone_status_rows
    ]

    milestone_status_values = [
        int(row["total"] or 0)
        for row in milestone_status_rows
    ]

    # ========================================================
    # PROJECT PROGRESS CHART
    # ========================================================

    project_progress_labels = [
        row["project_name"]
        for row in project_reports
    ]

    project_progress_values = [
        round(
            float(
                row["progress_percentage"] or 0
            ),
            2
        )
        for row in project_reports
    ]

    # ========================================================
    # PROJECT STATUS CHART
    # ========================================================

    if role == "Client":
        cursor.execute(
            """
            SELECT
                p.status,
                COUNT(*) AS total
            FROM projects p
            WHERE p.project_id IN (
                SELECT DISTINCT f.project_id
                FROM flats f
                WHERE f.client_id = %s
                  AND f.project_id IS NOT NULL
            )
            GROUP BY p.status
            ORDER BY p.status
            """,
            (user_id,)
        )
    else:
        cursor.execute(
            """
            SELECT
                status,
                COUNT(*) AS total
            FROM projects
            GROUP BY status
            ORDER BY status
            """
        )

    project_status_rows = cursor.fetchall()

    project_status_labels = [
        row["status"] or "Unknown"
        for row in project_status_rows
    ]

    project_status_values = [
        int(row["total"] or 0)
        for row in project_status_rows
    ]

    # ========================================================
    # BUDGET CHART
    # ========================================================

    budget_labels = [
        "Total Budget",
        "Expenses",
        "Remaining"
    ]

    budget_values = [
        round(float(total_budget), 2),
        round(float(total_expenses), 2),
        round(float(remaining_budget), 2)
    ]

    # ========================================================
    # MATERIAL CHART
    # ========================================================

    material_labels = [
        row["material_name"]
        for row in material_reports
    ]

    material_values = [
        round(
            float(
                row["current_quantity"] or 0
            ),
            2
        )
        for row in material_reports
    ]

    # ========================================================
    # BUDGET UTILIZATION
    # ========================================================

    if float(total_budget) > 0:

        budget_utilization = (
            float(total_expenses)
            /
            float(total_budget)
        ) * 100

    else:

        budget_utilization = 0

    budget_utilization = round(
        budget_utilization,
        2
    )

    cursor.close()
    connection.close()

    # ========================================================
    # SEND DATA TO REPORTS PAGE
    # ========================================================

    return render_template(
        "reports/reports.html",
        project_reports=project_reports,
        material_reports=material_reports,
        milestone_reports=milestone_reports,
        total_projects=total_projects,
        total_budget=total_budget,
        total_expenses=total_expenses,
        remaining_budget=remaining_budget,
        overall_progress=round(
            float(overall_progress),
            2
        ),
        total_workers=total_workers,
        present_workers=present_workers,
        absent_workers=absent_workers,
        low_stock_count=low_stock_count,
        budget_utilization=budget_utilization,
        project_progress_labels=project_progress_labels,
        project_progress_values=project_progress_values,
        project_status_labels=project_status_labels,
        project_status_values=project_status_values,
        budget_labels=budget_labels,
        budget_values=budget_values,
        material_labels=material_labels,
        material_values=material_values,
        milestone_status_labels=milestone_status_labels,
        milestone_status_values=milestone_status_values
    )


@app.route("/reports/pdf")
def reports_pdf():

    if "user_id" not in session:
        return redirect(url_for("login"))

    try:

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
        from flask import send_file
        import os
        from datetime import datetime


        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # ====================================================
        # CLIENT PDF - PROGRESS ONLY
        # ====================================================
        if session.get("role") == "Client":

            user_id = session.get("user_id")

            cursor.execute(
                """
                SELECT DISTINCT
                    p.project_id,
                    p.project_name,
                    p.location,
                    p.start_date,
                    p.end_date,
                    p.status,
                    COALESCE(
                        (
                            SELECT AVG(m.completion_percentage)
                            FROM milestones m
                            WHERE m.project_id = p.project_id
                        ),
                        0
                    ) AS progress
                FROM projects p
                INNER JOIN flats f
                    ON f.project_id = p.project_id
                WHERE f.client_id = %s
                ORDER BY p.project_id DESC
                """,
                (user_id,)
            )
            projects = cursor.fetchall()

            cursor.execute(
                """
                SELECT
                    m.milestone_name,
                    m.completion_percentage,
                    m.status,
                    m.planned_end_date,
                    p.project_name
                FROM milestones m
                INNER JOIN projects p
                    ON p.project_id = m.project_id
                INNER JOIN flats f
                    ON f.project_id = m.project_id
                WHERE f.client_id = %s
                ORDER BY m.planned_end_date ASC, m.milestone_id ASC
                """,
                (user_id,)
            )
            milestones = cursor.fetchall()

            cursor.execute(
                """
                SELECT
                    dp.progress_date,
                    dp.work_description,
                    dp.completion_percentage,
                    dp.remarks,
                    p.project_name
                FROM daily_progress dp
                INNER JOIN projects p
                    ON p.project_id = dp.project_id
                INNER JOIN flats f
                    ON f.project_id = dp.project_id
                WHERE f.client_id = %s
                ORDER BY dp.progress_date DESC, dp.progress_id DESC
                LIMIT 50
                """,
                (user_id,)
            )
            progress_rows = cursor.fetchall()

            cursor.close()
            connection.close()

            reports_folder = os.path.join(os.getcwd(), "reports")
            os.makedirs(reports_folder, exist_ok=True)
            file_path = os.path.join(reports_folder, "client_project_report.pdf")

            document = SimpleDocTemplate(
                file_path,
                pagesize=landscape(A4),
                rightMargin=15 * mm,
                leftMargin=15 * mm,
                topMargin=15 * mm,
                bottomMargin=15 * mm
            )

            styles = getSampleStyleSheet()
            story = [
                Paragraph("My Project Report", styles["Title"]),
                Paragraph(
                    "Project progress, milestones and site updates",
                    styles["Heading2"]
                ),
                Paragraph(
                    "Generated on: " + datetime.now().strftime("%d-%m-%Y %H:%M"),
                    styles["Normal"]
                ),
                Spacer(1, 15)
            ]

            story.append(Paragraph("Project Overview", styles["Heading2"]))
            project_data = [[
                "Project", "Location", "Start Date", "Expected End",
                "Progress", "Status"
            ]]
            for p in projects:
                project_data.append([
                    p["project_name"],
                    p["location"] or "-",
                    str(p["start_date"] or "-"),
                    str(p["end_date"] or "-"),
                    f"{float(p['progress'] or 0):.1f}%",
                    p["status"] or "-"
                ])
            story.append(Table(project_data, repeatRows=1))
            story.append(Spacer(1, 15))

            story.append(Paragraph("Milestone Progress", styles["Heading2"]))
            milestone_data = [[
                "Project", "Milestone", "Progress", "Status", "Planned End"
            ]]
            for m in milestones:
                milestone_data.append([
                    m["project_name"],
                    m["milestone_name"],
                    f"{float(m['completion_percentage'] or 0):.1f}%",
                    m["status"] or "-",
                    str(m["planned_end_date"] or "-")
                ])
            story.append(Table(milestone_data, repeatRows=1))
            story.append(Spacer(1, 15))

            story.append(Paragraph("Recent Site Progress", styles["Heading2"]))
            progress_data = [[
                "Date", "Project", "Work Update", "Progress", "Remarks"
            ]]
            for row in progress_rows:
                progress_data.append([
                    str(row["progress_date"] or "-"),
                    row["project_name"],
                    row["work_description"] or "-",
                    f"{float(row['completion_percentage'] or 0):.1f}%",
                    row["remarks"] or "-"
                ])
            story.append(Table(progress_data, repeatRows=1))

            document.build(story)
            return send_file(
                file_path,
                as_attachment=True,
                download_name="client_project_report.pdf"
            )


        # ----------------------------------------------------
        # ADMIN / PROJECT MANAGER PDF
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                p.project_name,
                p.location,
                p.budget,
                p.status,

                COALESCE(
                    (
                        SELECT AVG(
                            m.completion_percentage
                        )

                        FROM milestones m

                        WHERE m.project_id =
                            p.project_id
                    ),
                    0
                ) AS progress,

                COALESCE(
                    (
                        SELECT SUM(e.amount)

                        FROM expenses e

                        WHERE e.project_id =
                            p.project_id
                    ),
                    0
                ) AS expenses

            FROM projects p

            ORDER BY p.project_id DESC
            """
        )

        projects = cursor.fetchall()


        # ----------------------------------------------------
        # MATERIAL DATA
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                material_name,
                unit,
                current_quantity,
                minimum_quantity

            FROM materials

            ORDER BY material_name
            """
        )

        materials = cursor.fetchall()


        # ----------------------------------------------------
        # LABOUR
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_workers

            FROM workers

            WHERE status = 'ACTIVE'
            """
        )

        labour = cursor.fetchone()

        total_workers = (
            labour["total_workers"]
            or 0
        )


        # ----------------------------------------------------
        # TOTALS
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                COALESCE(
                    SUM(budget),
                    0
                ) AS total_budget

            FROM projects
            """
        )

        total_budget = (
            cursor.fetchone()["total_budget"]
            or 0
        )


        cursor.execute(
            """
            SELECT
                COALESCE(
                    SUM(amount),
                    0
                ) AS total_expenses

            FROM expenses
            """
        )

        total_expenses = (
            cursor.fetchone()["total_expenses"]
            or 0
        )


        remaining_budget = (
            float(total_budget)
            -
            float(total_expenses)
        )


        cursor.close()
        connection.close()


        # ----------------------------------------------------
        # CREATE PDF
        # ----------------------------------------------------

        reports_folder = os.path.join(
            os.getcwd(),
            "reports"
        )

        os.makedirs(
            reports_folder,
            exist_ok=True
        )


        file_path = os.path.join(
            reports_folder,
            "construction_project_report.pdf"
        )


        document = SimpleDocTemplate(
            file_path,
            pagesize=landscape(A4),
            rightMargin=15 * mm,
            leftMargin=15 * mm,
            topMargin=15 * mm,
            bottomMargin=15 * mm
        )


        styles = getSampleStyleSheet()

        story = []


        # ----------------------------------------------------
        # TITLE
        # ----------------------------------------------------

        story.append(
            Paragraph(
                "Construction Project Monitoring System",
                styles["Title"]
            )
        )

        story.append(
            Paragraph(
                "Reports & Analytics",
                styles["Heading2"]
            )
        )

        story.append(
            Paragraph(
                "Generated on: "
                + datetime.now().strftime(
                    "%d-%m-%Y %H:%M"
                ),
                styles["Normal"]
            )
        )

        story.append(
            Spacer(
                1,
                15
            )
        )


        # ----------------------------------------------------
        # SUMMARY
        # ----------------------------------------------------

        summary_data = [
            [
                "Total Budget",
                "Total Expenses",
                "Remaining Budget",
                "Active Labour"
            ],

            [
                f"Rs. {float(total_budget):,.2f}",
                f"Rs. {float(total_expenses):,.2f}",
                f"Rs. {float(remaining_budget):,.2f}",
                str(total_workers)
            ]
        ]


        summary_table = Table(
            summary_data,
            colWidths=[
                60 * mm,
                60 * mm,
                60 * mm,
                45 * mm
            ]
        )


        summary_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor(
                            "#173b63"
                        )
                    ),

                    (
                        "TEXTCOLOR",
                        (0, 0),
                        (-1, 0),
                        colors.white
                    ),

                    (
                        "FONTNAME",
                        (0, 0),
                        (-1, 0),
                        "Helvetica-Bold"
                    ),

                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.5,
                        colors.grey
                    ),

                    (
                        "ALIGN",
                        (0, 0),
                        (-1, -1),
                        "CENTER"
                    ),

                    (
                        "PADDING",
                        (0, 0),
                        (-1, -1),
                        8
                    )
                ]
            )
        )


        story.append(
            summary_table
        )

        story.append(
            Spacer(
                1,
                20
            )
        )


        # ----------------------------------------------------
        # PROJECT TABLE
        # ----------------------------------------------------

        story.append(
            Paragraph(
                "Project Progress",
                styles["Heading2"]
            )
        )


        project_table_data = [
            [
                "Project",
                "Location",
                "Budget",
                "Expenses",
                "Progress",
                "Status"
            ]
        ]


        for project in projects:

            project_table_data.append(
                [
                    project["project_name"],
                    project["location"] or "-",
                    f"Rs. {float(project['budget'] or 0):,.2f}",
                    f"Rs. {float(project['expenses'] or 0):,.2f}",
                    f"{float(project['progress'] or 0):.1f}%",
                    project["status"] or "-"
                ]
            )


        project_table = Table(
            project_table_data,
            repeatRows=1
        )


        project_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor(
                            "#2563a6"
                        )
                    ),

                    (
                        "TEXTCOLOR",
                        (0, 0),
                        (-1, 0),
                        colors.white
                    ),

                    (
                        "FONTNAME",
                        (0, 0),
                        (-1, 0),
                        "Helvetica-Bold"
                    ),

                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.5,
                        colors.grey
                    ),

                    (
                        "PADDING",
                        (0, 0),
                        (-1, -1),
                        6
                    )
                ]
            )
        )


        story.append(
            project_table
        )

        story.append(
            Spacer(
                1,
                20
            )
        )


        # ----------------------------------------------------
        # MATERIAL TABLE
        # ----------------------------------------------------

        story.append(
            Paragraph(
                "Material Stock",
                styles["Heading2"]
            )
        )


        material_table_data = [
            [
                "Material",
                "Unit",
                "Current Quantity",
                "Minimum Quantity",
                "Stock Status"
            ]
        ]


        for material in materials:

            current = float(
                material["current_quantity"]
                or 0
            )

            minimum = float(
                material["minimum_quantity"]
                or 0
            )

            if current <= minimum:

                stock_status = "LOW STOCK"

            else:

                stock_status = "AVAILABLE"


            material_table_data.append(
                [
                    material["material_name"],
                    material["unit"],
                    f"{current:.2f}",
                    f"{minimum:.2f}",
                    stock_status
                ]
            )


        material_table = Table(
            material_table_data,
            repeatRows=1
        )


        material_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor(
                            "#198754"
                        )
                    ),

                    (
                        "TEXTCOLOR",
                        (0, 0),
                        (-1, 0),
                        colors.white
                    ),

                    (
                        "FONTNAME",
                        (0, 0),
                        (-1, 0),
                        "Helvetica-Bold"
                    ),

                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.5,
                        colors.grey
                    ),

                    (
                        "PADDING",
                        (0, 0),
                        (-1, -1),
                        6
                    )
                ]
            )
        )


        story.append(
            material_table
        )


        document.build(
            story
        )


        return send_file(
            file_path,
            as_attachment=True,
            download_name="construction_project_report.pdf"
        )


    except Exception as e:

        return (
            "PDF report generation failed: "
            + str(e)
        )


# ============================================================
# DOWNLOAD COMPLETE REPORT - EXCEL
# ============================================================

@app.route("/reports/excel")
def reports_excel():

    if "user_id" not in session:
        return redirect(url_for("login"))

    try:

        from openpyxl import Workbook
        from openpyxl.styles import Font
        from openpyxl.styles import PatternFill
        from openpyxl.utils import get_column_letter
        from flask import send_file
        import os


        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # ====================================================
        # CLIENT EXCEL - PROGRESS ONLY
        # ====================================================
        if session.get("role") == "Client":

            user_id = session.get("user_id")

            cursor.execute(
                """
                SELECT DISTINCT
                    p.project_id,
                    p.project_name,
                    p.location,
                    p.start_date,
                    p.end_date,
                    p.status,
                    COALESCE(
                        (
                            SELECT AVG(m.completion_percentage)
                            FROM milestones m
                            WHERE m.project_id = p.project_id
                        ),
                        0
                    ) AS progress
                FROM projects p
                INNER JOIN flats f
                    ON f.project_id = p.project_id
                WHERE f.client_id = %s
                ORDER BY p.project_id DESC
                """,
                (user_id,)
            )
            projects = cursor.fetchall()

            cursor.execute(
                """
                SELECT
                    p.project_name,
                    m.milestone_name,
                    m.planned_start_date,
                    m.planned_end_date,
                    m.completion_percentage,
                    m.status
                FROM milestones m
                INNER JOIN projects p
                    ON p.project_id = m.project_id
                INNER JOIN flats f
                    ON f.project_id = m.project_id
                WHERE f.client_id = %s
                ORDER BY m.planned_end_date ASC, m.milestone_id ASC
                """,
                (user_id,)
            )
            milestones = cursor.fetchall()

            cursor.execute(
                """
                SELECT
                    dp.progress_date,
                    p.project_name,
                    dp.work_description,
                    dp.completion_percentage,
                    dp.remarks
                FROM daily_progress dp
                INNER JOIN projects p
                    ON p.project_id = dp.project_id
                INNER JOIN flats f
                    ON f.project_id = dp.project_id
                WHERE f.client_id = %s
                ORDER BY dp.progress_date DESC, dp.progress_id DESC
                LIMIT 50
                """,
                (user_id,)
            )
            progress_rows = cursor.fetchall()

            cursor.close()
            connection.close()

            workbook = Workbook()

            project_sheet = workbook.active
            project_sheet.title = "Project Progress"
            project_sheet.append([
                "Project", "Location", "Start Date", "Expected End",
                "Progress %", "Status"
            ])
            for cell in project_sheet[1]:
                cell.font = Font(bold=True)
            for p in projects:
                project_sheet.append([
                    p["project_name"],
                    p["location"],
                    p["start_date"],
                    p["end_date"],
                    round(float(p["progress"] or 0), 2),
                    p["status"]
                ])

            milestone_sheet = workbook.create_sheet("Milestones")
            milestone_sheet.append([
                "Project", "Milestone", "Planned Start", "Planned End",
                "Completion %", "Status"
            ])
            for cell in milestone_sheet[1]:
                cell.font = Font(bold=True)
            for m in milestones:
                milestone_sheet.append([
                    m["project_name"],
                    m["milestone_name"],
                    m["planned_start_date"],
                    m["planned_end_date"],
                    float(m["completion_percentage"] or 0),
                    m["status"]
                ])

            progress_sheet = workbook.create_sheet("Daily Progress")
            progress_sheet.append([
                "Date", "Project", "Work Update", "Progress %", "Remarks"
            ])
            for cell in progress_sheet[1]:
                cell.font = Font(bold=True)
            for row in progress_rows:
                progress_sheet.append([
                    row["progress_date"],
                    row["project_name"],
                    row["work_description"],
                    float(row["completion_percentage"] or 0),
                    row["remarks"]
                ])

            for sheet in workbook.worksheets:
                for column_cells in sheet.columns:
                    max_length = 0
                    column_letter = get_column_letter(column_cells[0].column)
                    for cell in column_cells:
                        max_length = max(max_length, len(str(cell.value or "")))
                    sheet.column_dimensions[column_letter].width = min(max_length + 3, 50)

            reports_folder = os.path.join(os.getcwd(), "reports")
            os.makedirs(reports_folder, exist_ok=True)
            file_path = os.path.join(reports_folder, "client_project_report.xlsx")
            workbook.save(file_path)

            return send_file(
                file_path,
                as_attachment=True,
                download_name="client_project_report.xlsx"
            )


        # ====================================================
        # ADMIN / PROJECT MANAGER EXCEL
        # ====================================================

        cursor.execute(
            """
            SELECT
                p.project_id,
                p.project_name,
                p.location,
                p.budget,
                p.start_date,
                p.end_date,
                p.status,

                COALESCE(
                    (
                        SELECT AVG(
                            m.completion_percentage
                        )

                        FROM milestones m

                        WHERE m.project_id =
                            p.project_id
                    ),
                    0
                ) AS progress,

                COALESCE(
                    (
                        SELECT SUM(e.amount)

                        FROM expenses e

                        WHERE e.project_id =
                            p.project_id
                    ),
                    0
                ) AS expenses

            FROM projects p

            ORDER BY p.project_id DESC
            """
        )

        projects = cursor.fetchall()


        # ====================================================
        # MATERIALS
        # ====================================================

        cursor.execute(
            """
            SELECT
                material_id,
                material_name,
                unit,
                current_quantity,
                minimum_quantity

            FROM materials

            ORDER BY material_name
            """
        )

        materials = cursor.fetchall()


        # ====================================================
        # LABOUR
        # ====================================================

        cursor.execute(
            """
            SELECT
                worker_id,
                worker_name,
                worker_role,
                phone,
                daily_wage,
                joining_date,
                status

            FROM workers

            ORDER BY worker_name
            """
        )

        workers = cursor.fetchall()


        # ====================================================
        # MILESTONES
        # ====================================================

        cursor.execute(
            """
            SELECT
                m.milestone_id,
                p.project_name,
                m.milestone_name,
                m.planned_start_date,
                m.planned_end_date,
                m.actual_start_date,
                m.actual_end_date,
                m.completion_percentage,
                m.status

            FROM milestones m

            INNER JOIN projects p
                ON m.project_id =
                   p.project_id

            ORDER BY
                p.project_name,
                m.planned_end_date
            """
        )

        milestones = cursor.fetchall()


        # ====================================================
        # EXPENSES
        # ====================================================

        cursor.execute(
            """
            SELECT
                e.expense_id,
                p.project_name,
                bh.head_name,
                e.amount,
                e.expense_date,
                e.description

            FROM expenses e

            INNER JOIN projects p
                ON e.project_id =
                   p.project_id

            LEFT JOIN budget_heads bh
                ON e.budget_head_id =
                   bh.budget_head_id

            ORDER BY e.expense_date DESC
            """
        )

        expenses = cursor.fetchall()


        cursor.close()
        connection.close()


        # ====================================================
        # CREATE EXCEL WORKBOOK
        # ====================================================

        workbook = Workbook()


        # ====================================================
        # PROJECT SHEET
        # ====================================================

        project_sheet = workbook.active

        project_sheet.title = "Project Progress"


        project_headers = [
            "Project ID",
            "Project Name",
            "Location",
            "Budget",
            "Expenses",
            "Remaining Budget",
            "Progress %",
            "Start Date",
            "End Date",
            "Status"
        ]


        project_sheet.append(
            project_headers
        )


        for cell in project_sheet[1]:

            cell.font = Font(
                bold=True
            )


        for project in projects:

            budget = float(
                project["budget"]
                or 0
            )

            expense = float(
                project["expenses"]
                or 0
            )

            project_sheet.append(
                [
                    project["project_id"],
                    project["project_name"],
                    project["location"],
                    budget,
                    expense,
                    budget - expense,
                    round(
                        float(
                            project["progress"]
                            or 0
                        ),
                        2
                    ),
                    project["start_date"],
                    project["end_date"],
                    project["status"]
                ]
            )


        # ====================================================
        # MATERIAL SHEET
        # ====================================================

        material_sheet = workbook.create_sheet(
            "Materials"
        )


        material_headers = [
            "Material ID",
            "Material Name",
            "Unit",
            "Current Quantity",
            "Minimum Quantity",
            "Stock Status"
        ]


        material_sheet.append(
            material_headers
        )


        for cell in material_sheet[1]:

            cell.font = Font(
                bold=True
            )


        for material in materials:

            current = float(
                material["current_quantity"]
                or 0
            )

            minimum = float(
                material["minimum_quantity"]
                or 0
            )

            stock_status = (
                "LOW STOCK"
                if current <= minimum
                else "AVAILABLE"
            )


            material_sheet.append(
                [
                    material["material_id"],
                    material["material_name"],
                    material["unit"],
                    current,
                    minimum,
                    stock_status
                ]
            )


        # ====================================================
        # LABOUR SHEET
        # ====================================================

        labour_sheet = workbook.create_sheet(
            "Labour"
        )


        labour_headers = [
            "Worker ID",
            "Worker Name",
            "Role",
            "Phone",
            "Daily Wage",
            "Joining Date",
            "Status"
        ]


        labour_sheet.append(
            labour_headers
        )


        for cell in labour_sheet[1]:

            cell.font = Font(
                bold=True
            )


        for worker in workers:

            labour_sheet.append(
                [
                    worker["worker_id"],
                    worker["worker_name"],
                    worker["worker_role"],
                    worker["phone"],
                    float(
                        worker["daily_wage"]
                        or 0
                    ),
                    worker["joining_date"],
                    worker["status"]
                ]
            )


        # ====================================================
        # MILESTONE SHEET
        # ====================================================

        milestone_sheet = workbook.create_sheet(
            "Milestones"
        )


        milestone_headers = [
            "Milestone ID",
            "Project",
            "Milestone",
            "Planned Start",
            "Planned End",
            "Actual Start",
            "Actual End",
            "Completion %",
            "Status"
        ]


        milestone_sheet.append(
            milestone_headers
        )


        for cell in milestone_sheet[1]:

            cell.font = Font(
                bold=True
            )


        for milestone in milestones:

            milestone_sheet.append(
                [
                    milestone["milestone_id"],
                    milestone["project_name"],
                    milestone["milestone_name"],
                    milestone["planned_start_date"],
                    milestone["planned_end_date"],
                    milestone["actual_start_date"],
                    milestone["actual_end_date"],
                    float(
                        milestone[
                            "completion_percentage"
                        ]
                        or 0
                    ),
                    milestone["status"]
                ]
            )


        # ====================================================
        # EXPENSE SHEET
        # ====================================================

        expense_sheet = workbook.create_sheet(
            "Expenses"
        )


        expense_headers = [
            "Expense ID",
            "Project",
            "Budget Head",
            "Amount",
            "Expense Date",
            "Description"
        ]


        expense_sheet.append(
            expense_headers
        )


        for cell in expense_sheet[1]:

            cell.font = Font(
                bold=True
            )


        for expense in expenses:

            expense_sheet.append(
                [
                    expense["expense_id"],
                    expense["project_name"],
                    expense["head_name"],
                    float(
                        expense["amount"]
                        or 0
                    ),
                    expense["expense_date"],
                    expense["description"]
                ]
            )


        # ====================================================
        # AUTO COLUMN WIDTH
        # ====================================================

        for sheet in workbook.worksheets:

            for column_cells in sheet.columns:

                max_length = 0

                column_letter = get_column_letter(
                    column_cells[0].column
                )

                for cell in column_cells:

                    try:

                        cell_length = len(
                            str(cell.value)
                        )

                        if cell_length > max_length:

                            max_length = cell_length

                    except Exception:

                        pass


                sheet.column_dimensions[
                    column_letter
                ].width = min(
                    max_length + 3,
                    40
                )


        # ====================================================
        # SAVE EXCEL
        # ====================================================

        reports_folder = os.path.join(
            os.getcwd(),
            "reports"
        )

        os.makedirs(
            reports_folder,
            exist_ok=True
        )


        file_path = os.path.join(
            reports_folder,
            "construction_project_report.xlsx"
        )


        workbook.save(
            file_path
        )


        return send_file(
            file_path,
            as_attachment=True,
            download_name="construction_project_report.xlsx"
        )


    except Exception as e:

        return (
            "Excel report generation failed: "
            + str(e)
        )

# ============================================================
# PROJECT PROGRESS API
# ============================================================

@app.route("/api/project/<int:project_id>/progress")
def project_progress_api(project_id):

    if "user_id" not in session:
        return {
            "success": False,
            "message": "Login required"
        }, 401

    allowed_roles = ["Admin", "Project Manager"]

    if session.get("role") not in allowed_roles:
        return {
            "success": False,
            "message": "Access denied"
        }, 403

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            COALESCE(
                AVG(completion_percentage),
                0
            ) AS progress_percentage
        FROM milestones
        WHERE project_id = %s
    """, (project_id,))

    result = cursor.fetchone()

    cursor.close()
    connection.close()

    return {
        "success": True,
        "project_id": project_id,
        "progress_percentage": float(
            result["progress_percentage"] or 0
        )
    }


# ============================================================
# PROJECT EXPENSE API
# ============================================================

@app.route("/api/project/<int:project_id>/expenses")
def project_expense_api(project_id):

    if "user_id" not in session:
        return {
            "success": False,
            "message": "Login required"
        }, 401

    allowed_roles = ["Admin", "Project Manager"]

    if session.get("role") not in allowed_roles:
        return {
            "success": False,
            "message": "Access denied"
        }, 403

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            COALESCE(SUM(amount), 0) AS total_expenses
        FROM expenses
        WHERE project_id = %s
    """, (project_id,))

    result = cursor.fetchone()

    cursor.execute("""
        SELECT budget
        FROM projects
        WHERE project_id = %s
    """, (project_id,))

    project = cursor.fetchone()

    cursor.close()
    connection.close()

    total_expenses = float(
        result["total_expenses"] or 0
    )

    budget = float(
        project["budget"] or 0
    ) if project else 0

    return {
        "success": True,
        "project_id": project_id,
        "budget": budget,
        "total_expenses": total_expenses,
        "remaining_budget": budget - total_expenses
    }


# ============================================================
# PROJECT MILESTONE API
# ============================================================

@app.route("/api/project/<int:project_id>/milestones")
def project_milestones_api(project_id):

    if "user_id" not in session:
        return {
            "success": False,
            "message": "Login required"
        }, 401

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    if session.get("role") == "Client" and not client_has_project_access(
        cursor, session["user_id"], project_id
    ):
        cursor.close()
        connection.close()
        return {
            "success": False,
            "message": "Access denied"
        }, 403

    cursor.execute("""
        SELECT
            milestone_id,
            milestone_name,
            completion_percentage,
            status,
            planned_start_date,
            planned_end_date,
            actual_start_date,
            actual_end_date
        FROM milestones
        WHERE project_id = %s
        ORDER BY planned_start_date
    """, (project_id,))

    milestones_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return {
        "success": True,
        "project_id": project_id,
        "milestones": milestones_list
    }


# ============================================================
# MATERIAL API
# ============================================================

@app.route("/api/materials")
def materials_api():

    if "user_id" not in session:
        return {
            "success": False,
            "message": "Login required"
        }, 401

    allowed_roles = ["Admin", "Project Manager", "Site Engineer"]

    if session.get("role") not in allowed_roles:
        return {
            "success": False,
            "message": "Access denied"
        }, 403

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            material_id,
            material_name,
            unit,
            current_quantity,
            minimum_quantity
        FROM materials
        ORDER BY material_name
    """)

    materials_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return {
        "success": True,
        "materials": materials_list
    }


# ============================================================
# LABOUR API
# ============================================================

@app.route("/api/labour")
def labour_api():

    if "user_id" not in session:
        return {
            "success": False,
            "message": "Login required"
        }, 401

    allowed_roles = ["Admin", "Project Manager", "Site Engineer"]

    if session.get("role") not in allowed_roles:
        return {
            "success": False,
            "message": "Access denied"
        }, 403

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            w.worker_id,
            w.worker_name,
            w.worker_role,
            w.phone,
            w.daily_wage,
            w.joining_date,
            w.status,
            p.project_name
        FROM workers w
        LEFT JOIN projects p
            ON w.project_id = p.project_id
        ORDER BY w.worker_name
    """)

    workers_list = cursor.fetchall()

    cursor.close()
    connection.close()

    return {
        "success": True,
        "workers": workers_list
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route("/health")
def health():

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("SELECT 1")
        cursor.fetchone()

        cursor.close()
        connection.close()

        return {
            "status": "OK",
            "database": "Connected"
        }

    except Exception as error:

        return {
            "status": "ERROR",
            "database": "Disconnected",
            "message": str(error)
        }, 500


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def page_not_found(error):

    return render_template("404.html"), 404


@app.errorhandler(500)
def internal_server_error(error):

    return render_template("500.html"), 500


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )