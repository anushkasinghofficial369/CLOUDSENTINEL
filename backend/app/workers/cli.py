"""CLI helper to run migrations and seed the local demo workspace."""

from __future__ import annotations

import argparse
import json

from app.core.database import Base, get_engine, get_session_factory
from app.workers.seed import seed_development_demo


def main() -> None:
    parser = argparse.ArgumentParser(description="CloudSentinel management CLI")
    parser.add_argument(
        "command",
        choices=["seed-demo", "init-db"],
        help="Management action to execute",
    )
    parser.add_argument(
        "--empty-telemetry",
        action="store_true",
        help="Seed users and workspaces without preloading synthetic events",
    )
    args = parser.parse_args()

    engine = get_engine()
    Base.metadata.create_all(bind=engine)

    if args.command == "seed-demo":
        with get_session_factory()() as db:
            res = seed_development_demo(
                db, load_sample_telemetry=not args.empty_telemetry
            )
            print(json.dumps(res, indent=2))
    elif args.command == "init-db":
        print(json.dumps({"status": "database_initialized"}))


if __name__ == "__main__":
    main()
