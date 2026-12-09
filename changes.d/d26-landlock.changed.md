- On a host with AppArmor, where Landlock keeps the instances of a
  server apart, an instance of a definition with `landlock` does not
  start on a kernel without Landlock (`required` or not; a kernel that
  applies part of the rules is enough). `mcp-gateway-admin doctor`'s
  `landlock` check fails for such definitions there, and warns about a
  kernel without Landlock even when no definition asks for it. Hosts
  with SELinux are unchanged (D26, #496).
