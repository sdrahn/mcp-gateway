- The policy input names a local client's label with its security
  module: `input.principal.security_label`, `{"module": "selinux",
  "label": "<context>"}` or, on a host with AppArmor,
  `{"module": "apparmor", "label": "<profile> (<mode>)"}`. It is also
  in the approvals, reviews and events of the control API.
  `input.principal.selinux` stays, but only on a host with SELinux: on
  one with AppArmor it was the AppArmor label, and is now empty
  (D26, #496).
