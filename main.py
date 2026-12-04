import threading
import time
import webbrowser
import uvicorn
from app.database import init_db
from app.kev_sync import sync_kev
from app.startup import refresh_worker


def open_browser():
    time.sleep(2)
    webbrowser.open("http://127.0.0.1:8000/docs")


if __name__ == "__main__":
    init_db()
    try:
        count = sync_kev()
        print(f"Synced {count} CISA KEV entries.")
    except Exception as exc:
        print(f"Initial KEV sync skipped/failed: {exc}")
    threading.Thread(target=refresh_worker, daemon=True).start()
    threading.Thread(target=open_browser, daemon=True).start()
    uvicorn.run("app.api:app", host="127.0.0.1", port=8000)
