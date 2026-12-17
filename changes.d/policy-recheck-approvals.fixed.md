- A policy change now decides the pending approvals again, as if their
  calls arrived now: a call the policy no longer asks an approval for runs
  or is refused at once, and its approval leaves the inbox, the approval
  page and the webhooks (`resolved` with `"reason": "policy"`), audited as
  decided by the policy with its revision; an approval the policy still
  asks for stays and reaches the approvers it names now. Before, held
  calls waited for a person or the timeout, and the approvals of agents
  of MCP 2026-07-28 stayed pending until they expired (#600).
