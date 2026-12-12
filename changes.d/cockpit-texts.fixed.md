- Approval mail without a link to the approval page told approvers to
  decide in Cockpit, also where the gateway's Cockpit page is not
  installed, as on SLES 15, which has no Cockpit. It now names the
  `mcp-gateway-admin approvals approve` line there (#531).
- The hint agents see on tools that need an `oob` approval named
  Cockpit, desktop notifications and mail, which are not the channels
  of every host. It now says "out of band, by an approver outside this
  session" (#532).
