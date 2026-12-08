from __future__ import annotations

import argparse
import sys

import keystore


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="license_admin",
        description="Issue and revoke VibeGuard license keys stored in SQLite.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    issue = sub.add_parser("issue", help="Create a new license key")
    issue.add_argument("--tier", choices=["pro", "team"], default="pro")
    issue.add_argument("--email", default=None)

    revoke = sub.add_parser("revoke", help="Revoke a license key")
    revoke.add_argument("key")

    sub.add_parser("list", help="List issued keys")

    args = parser.parse_args()
    if args.command == "issue":
        key = keystore.issue_key(args.tier, args.email)
        print(f"{key}  tier={args.tier}  email={args.email or '-'}")
    elif args.command == "revoke":
        ok = keystore.revoke_key(args.key)
        print("revoked" if ok else "key not found")
        return 0 if ok else 1
    else:
        rows = keystore.list_keys()
        if not rows:
            print("no keys issued")
            return 0
        for row in rows:
            status = "revoked" if row["revoked"] else "active"
            print(f"{row['key']}  tier={row['tier']}  email={row['email'] or '-'}  {status}  {row['created_at']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
