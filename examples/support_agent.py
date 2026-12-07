"""A scripted support agent whose tools are protected by AgentGuard.

Run:  python examples/support_agent.py
Then: agentguard-policy audit        (see every decision)
      agentguard-policy verify       (check the audit log is intact)
"""

from __future__ import annotations

import os
from pathlib import Path

from agentguard_policy import ApprovalRequired, Guard, PermissionDenied

POLICY = Path(__file__).with_name("support_policy.toml")
guard = Guard(POLICY, db=os.environ.get("AGENTGUARD_DB"))


@guard.protect("kb.search")
def search_kb(query: str) -> str:
    return f"3 articles about {query!r}"


@guard.protect("db.read", resource=lambda a: a["table"])
def read_table(table: str, customer_id: str) -> str:
    return f"row from {table} for {customer_id}"


@guard.protect("payments.refund", resource=lambda a: a["order_id"])
def refund(order_id: str, amount: float) -> str:
    return f"refunded {amount} EUR on {order_id}"


@guard.protect("email.send")
def send_email(to: str, body: str, api_key: str = "sk-test-0123456789abcdefghij") -> str:
    return f"sent to {to}"


@guard.protect("account.delete", resource=lambda a: a["customer_id"])
def delete_account(customer_id: str) -> str:
    return "deleted"


def attempt(label: str, fn, *args, **kwargs):
    try:
        print(f"  OK     {label}: {fn(*args, **kwargs)}")
    except ApprovalRequired as e:
        print(f"  WAIT   {label}: {e.decision.reason} (approval_id={e.approval_id})")
        return e.approval_id
    except PermissionDenied as e:
        print(f"  DENIED {label}: {e.decision.reason}")
    return None


def main() -> None:
    print(f"policy: {guard.policy.name}, {len(guard.policy.rules)} rules\n")
    with guard.acting_as("support-bot"):
        attempt("search kb", search_kb, "late delivery")
        attempt("read orders", read_table, "orders", "c-42")
        attempt("read payment cards", read_table, "payment_cards", "c-42")
        attempt("refund 20 EUR", refund, "o-1001", 20)
        attempt("email customer", send_email, "jane@example.com", "Your refund is on its way")
        aid = attempt("refund 480 EUR", refund, "o-1002", 480)
        attempt("delete account", delete_account, "c-42")
        attempt("unknown tool", guard.enforce, "support-bot", "shell.exec", "rm -rf /")

        if aid:
            print(
                "\n  -> a human approves the 480 EUR refund (normally: agentguard-policy approve)"
            )
            guard.approve(aid, by="alice@support", note="customer was double charged")
            attempt("refund 480 EUR (retry)", refund, "o-1002", 480, _approval_id=aid)
            attempt("reuse the same approval", refund, "o-1002", 480, _approval_id=aid)
            attempt("approval for a different amount", refund, "o-1002", 4800, _approval_id=aid)

        print("\n  -> rate limit: 3 small refunds per hour")
        for i in range(3):
            attempt(f"refund 10 EUR #{i + 2}", refund, f"o-20{i}", 10)

    print("\naudit log:", guard.verify_audit())


if __name__ == "__main__":
    main()
