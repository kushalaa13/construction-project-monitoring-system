def create_notification(
    connection,
    user_id,
    title,
    message,
    notification_type="INFO",
    project_id=None
):
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO notifications
        (
            user_id,
            project_id,
            title,
            message,
            notification_type
        )
        VALUES (%s, %s, %s, %s, %s)
    """, (
        user_id,
        project_id,
        title,
        message,
        notification_type
    ))

    connection.commit()
    cursor.close()


def notification_exists(
    connection,
    user_id,
    project_id,
    title
):
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT notification_id
        FROM notifications
        WHERE user_id = %s
          AND project_id = %s
          AND title = %s
        LIMIT 1
    """, (
        user_id,
        project_id,
        title
    ))

    result = cursor.fetchone()
    cursor.close()

    return result is not None


def get_management_users(connection):
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT user_id
        FROM users
        WHERE role IN ('Admin', 'Project Manager')
          AND status = 'Active'
    """)

    users = cursor.fetchall()
    cursor.close()

    return users


def get_project_team_users(connection):
    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT user_id
        FROM users
        WHERE role IN (
            'Admin',
            'Project Manager',
            'Site Engineer'
        )
        AND status = 'Active'
    """)

    users = cursor.fetchall()
    cursor.close()

    return users


def generate_milestone_notifications(connection):

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            m.milestone_id,
            m.project_id,
            m.milestone_name,
            m.planned_end_date,
            m.status,
            p.project_name
        FROM milestones m
        JOIN projects p
            ON m.project_id = p.project_id
        WHERE UPPER(m.status) != 'COMPLETED'
          AND m.planned_end_date < CURDATE()
    """)

    delayed_milestones = cursor.fetchall()
    cursor.close()

    users = get_management_users(connection)

    for milestone in delayed_milestones:

        title = f"Delayed Milestone: {milestone['milestone_name']}"

        message = (
            f"Milestone '{milestone['milestone_name']}' "
            f"in project '{milestone['project_name']}' "
            f"has passed its planned completion date."
        )

        for user in users:

            if not notification_exists(
                connection,
                user["user_id"],
                milestone["project_id"],
                title
            ):
                create_notification(
                    connection,
                    user["user_id"],
                    title,
                    message,
                    "ALERT",
                    milestone["project_id"]
                )


def generate_budget_notifications(connection):

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            p.project_id,
            p.project_name,
            p.budget,
            COALESCE(SUM(e.amount), 0) AS total_expenses
        FROM projects p
        LEFT JOIN expenses e
            ON p.project_id = e.project_id
        GROUP BY
            p.project_id,
            p.project_name,
            p.budget
    """)

    projects = cursor.fetchall()
    cursor.close()

    users = get_management_users(connection)

    for project in projects:

        budget = float(project["budget"] or 0)
        expenses = float(project["total_expenses"] or 0)

        if budget <= 0:
            continue

        utilization = (expenses / budget) * 100

        if expenses > budget:

            title = f"Budget Overrun: {project['project_name']}"

            message = (
                f"Project '{project['project_name']}' has exceeded "
                f"its allocated budget. "
                f"Budget: ₹{budget:,.2f}. "
                f"Actual expenses: ₹{expenses:,.2f}."
            )

            notification_type = "ALERT"

        elif utilization >= 80:

            title = f"Budget Warning: {project['project_name']}"

            message = (
                f"Project '{project['project_name']}' has used "
                f"{utilization:.1f}% of its allocated budget."
            )

            notification_type = "WARNING"

        else:
            continue

        for user in users:

            if not notification_exists(
                connection,
                user["user_id"],
                project["project_id"],
                title
            ):
                create_notification(
                    connection,
                    user["user_id"],
                    title,
                    message,
                    notification_type,
                    project["project_id"]
                )


def generate_low_stock_notifications(connection):

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            m.material_id,
            m.material_name,
            m.current_quantity,
            m.minimum_quantity,
            m.project_id,
            p.project_name
        FROM materials m
        JOIN projects p
            ON m.project_id = p.project_id
        WHERE m.current_quantity <= m.minimum_quantity
    """)

    materials = cursor.fetchall()
    cursor.close()

    users = get_project_team_users(connection)

    for material in materials:

        current_quantity = float(
            material["current_quantity"] or 0
        )

        minimum_quantity = float(
            material["minimum_quantity"] or 0
        )

        title = (
            f"Low Material Stock: "
            f"{material['material_name']}"
        )

        message = (
            f"Material '{material['material_name']}' "
            f"in project '{material['project_name']}' "
            f"has low stock. "
            f"Current quantity: {current_quantity:.2f}. "
            f"Minimum quantity: {minimum_quantity:.2f}."
        )

        for user in users:

            if not notification_exists(
                connection,
                user["user_id"],
                material["project_id"],
                title
            ):
                create_notification(
                    connection,
                    user["user_id"],
                    title,
                    message,
                    "WARNING",
                    material["project_id"]
                )


def generate_upcoming_deadline_notifications(connection):

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            m.milestone_id,
            m.project_id,
            m.milestone_name,
            m.planned_end_date,
            m.status,
            p.project_name
        FROM milestones m
        JOIN projects p
            ON m.project_id = p.project_id
        WHERE UPPER(m.status) != 'COMPLETED'
          AND m.planned_end_date IS NOT NULL
          AND m.planned_end_date BETWEEN CURDATE()
              AND DATE_ADD(CURDATE(), INTERVAL 3 DAY)
    """)

    upcoming_milestones = cursor.fetchall()
    cursor.close()

    users = get_management_users(connection)

    for milestone in upcoming_milestones:

        title = (
            f"Upcoming Deadline: "
            f"{milestone['milestone_name']}"
        )

        message = (
            f"Milestone '{milestone['milestone_name']}' "
            f"in project '{milestone['project_name']}' "
            f"is due on "
            f"{milestone['planned_end_date']}."
        )

        for user in users:

            if not notification_exists(
                connection,
                user["user_id"],
                milestone["project_id"],
                title
            ):
                create_notification(
                    connection,
                    user["user_id"],
                    title,
                    message,
                    "INFO",
                    milestone["project_id"]
                )


def generate_all_notifications(connection):

    generate_milestone_notifications(connection)

    generate_budget_notifications(connection)

    generate_low_stock_notifications(connection)

    generate_upcoming_deadline_notifications(connection)