import time

from app.kev_sync import sync_kev


def refresh_worker():
    while True:
        try:
            sync_kev()
        except Exception as exc:
            print(f"KEV refresh failed: {exc}")

        time.sleep(21600)
