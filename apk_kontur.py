"""APK Контур — локальная проверка ссылок в Android-приложениях."""

from pathlib import Path
import sys

# Закрытая сборка запускается в изолированном режиме Python (-I).
sys.path.append(str(Path(__file__).resolve().parent))
from backend.server import run


if __name__ == "__main__":
    run()
