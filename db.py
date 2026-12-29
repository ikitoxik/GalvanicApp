import configparser
import psycopg2


def get_connection():
    """Читает настройки из config.ini и возвращает активное соединение с PostgreSQL."""
    config = configparser.ConfigParser()
    config.read("config.ini", encoding="utf-8")
    db = config["database"]

    return psycopg2.connect(
        host=db["host"],
        port=db["port"],
        dbname=db["dbname"],
        user=db["user"],
        password=db["password"]
    )


def log_action(user_id, action_text):
    """Записывает любое действие пользователя в таблицу audit_logs."""
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO audit_logs (user_id, action) VALUES (%s, %s)",
                (user_id, action_text)
            )
            # Явно фиксируем изменения в базе (в PostgreSQL это называется COMMIT)
            conn.commit()


def authenticate_user(username, password):
    """
    Проверяет логин и пароль.
    Если пользователь найден — записывает вход в лог и возвращает словарь с его данными.
    Если не найден — возвращает None.
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            query = """
                SELECT id, username, role, full_name
                FROM users
                WHERE username = %s AND password = %s
            """
            cur.execute(query, (username, password))
            row = cur.fetchone()

            if row:
                user_data = {
                    "id": row[0],
                    "username": row[1],
                    "role": row[2],
                    "full_name": row[3]
                }
                # Сразу фиксируем факт входа в журнал аудита
                log_action(user_data["id"], f"Вход в систему ({user_data['username']})")
                return user_data

            return None


# Этот блок сработает ТОЛЬКО если запустить сам файл db.py напрямую (для быстрой проверки)
if __name__ == "__main__":
    print("Проверка неверного пароля:", authenticate_user("admin", "0000"))
    print("Проверка верного пароля:", authenticate_user("admin", "1234"))