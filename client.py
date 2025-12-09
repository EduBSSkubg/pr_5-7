import requests
import json
import os
import getpass
import time

BASE_URL = os.environ.get("SERVER_URL", "https://192.168.56.10:8443")
CERT_PATH = os.environ.get("SERVER_CERT", "server.crt")
VERIFY_TLS = True

token = None

def get_verify_param():
    if BASE_URL.startswith("https"):
        if VERIFY_TLS:
            return CERT_PATH
        return False
    return False

def pretty_print(obj):
    try:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    except Exception:
        print(obj)

def do_ping():
    url = f"{BASE_URL}/ping"
    r = requests.get(url, verify=get_verify_param())
    pretty_print(r.json())

def do_echo():
    msg = input("Введіть повідомлення для /echo: ")
    url = f"{BASE_URL}/echo"
    payload = {"message": msg}
    r = requests.post(url, json=payload, verify=get_verify_param())
    pretty_print(r.json())

def do_login():
    global token
    username = input("Логін: ")
    password = getpass.getpass("Пароль: ")
    otp = input("OTP (якщо MFA увімкнено, інакше Enter): ").strip() or None
    url = f"{BASE_URL}/login"
    payload = {"username": username, "password": password, "otp": otp}
    start = time.perf_counter()
    r = requests.post(url, json=payload, verify=get_verify_param())
    elapsed = time.perf_counter() - start
    if r.status_code != 200:
        print(f"Помилка входу: {r.status_code} {r.text}")
        return
    data = r.json()
    token = data["access_token"]
    print("Успішний вхід.")
    print(f"Час обробки логіну: {elapsed:.6f} с")
    pretty_print(data)

def do_me():
    if not token:
        print("Спочатку виконайте вхід")
        return
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{BASE_URL}/me"
    r = requests.get(url, headers=headers, verify=get_verify_param())
    pretty_print(r.json())

def do_admin():
    if not token:
        print("Спочатку виконайте вхід")
        return
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{BASE_URL}/admin/dashboard"
    r = requests.get(url, headers=headers, verify=get_verify_param())
    pretty_print(r.json())

def do_mfa_setup():
    if not token:
        print("Спочатку виконайте вхід")
        return
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{BASE_URL}/mfa/setup"
    r = requests.post(url, headers=headers, verify=get_verify_param())
    pretty_print(r.json())

def do_secure_data():
    if not token:
        print("Спочатку виконайте вхід")
        return
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{BASE_URL}/secure-data"
    r = requests.get(url, headers=headers, verify=get_verify_param())
    pretty_print(r.json())

def main_menu():
    while True:
        print()
        print("Клієнт PR_5-7")
        print("1) Перевірити /ping")
        print("2) Викликати /echo")
        print("3) Вхід (login)")
        print("4) Переглянути /me")
        print("5) Адмін-панель /admin/dashboard")
        print("6) Налаштувати MFA (/mfa/setup)")
        print("7) Отримати захищені дані (/secure-data)")
        print("8) Вихід")
        choice = input("Оберіть пункт: ").strip()
        try:
            if choice == "1":
                do_ping()
            elif choice == "2":
                do_echo()
            elif choice == "3":
                do_login()
            elif choice == "4":
                do_me()
            elif choice == "5":
                do_admin()
            elif choice == "6":
                do_mfa_setup()
            elif choice == "7":
                do_secure_data()
            elif choice == "8":
                print("Вихід з клієнта")
                break
            else:
                print("Невідомий пункт меню")
        except KeyboardInterrupt:
            print()
            print("Перервано користувачем")
            break
        except Exception as e:
            print(f"Помилка виконання запиту: {e}")

if __name__ == "__main__":
    main_menu()
