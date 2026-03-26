"""Entry point: python -m anonym2"""

import logging
import sys
import webbrowser
from threading import Timer

import uvicorn

from .config import settings


def main() -> None:
    logging.basicConfig(
        level=logging.DEBUG if settings.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("anonym2")

    logger.info("Starting Anonym2 v2.0.0")
    logger.info("Open http://%s:%s in your browser", settings.host, settings.port)

    if settings.open_browser:
        url = f"http://localhost:{settings.port}"
        Timer(1.5, webbrowser.open, args=[url]).start()

    uvicorn.run(
        "anonym2.server:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        log_level="debug" if settings.debug else "info",
    )


if __name__ == "__main__":
    main()
