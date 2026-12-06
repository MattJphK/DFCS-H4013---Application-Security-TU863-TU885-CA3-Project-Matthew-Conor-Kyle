
from database import get_db_connection

conn = get_db_connection()

wheelchairs = [
    ("Standard Manual Wheelchair", "Manual", 10),
    ("Lightweight Wheelchair", "Manual", 5),
    ("Electric Wheelchair", "Electric", 3)
]

for model, wheelchair_type, quantity in wheelchairs:
    existing = conn.execute(
        "SELECT wheelchair_id FROM wheelchairs WHERE model = ?",
        (model,)
    ).fetchone()

    if existing is None:
        conn.execute(
            """
            INSERT INTO wheelchairs (model, type, quantity)
            VALUES (?, ?, ?)
            """,
            (model, wheelchair_type, quantity)
        )

conn.commit()
conn.close()

print("Wheelchairs added successfully!")
