# run_app.py
from app_ui import main_ui
import sys
import asyncio

# Apply asyncio policy fixes if they were at the top of scanner_functions before
if sys.platform.startswith("win"):
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

import nest_asyncio

nest_asyncio.apply()  # Apply globally for any nested loops

if __name__ == "__main__":
    main_ui()
