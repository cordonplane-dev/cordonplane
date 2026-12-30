"""Check admin API identity and the browser origin."""

from .common import admin, run

if __name__ == "__main__":
    raise SystemExit(run(admin))
