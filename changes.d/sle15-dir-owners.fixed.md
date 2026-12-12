- SLES 15 SP7: the packages did not build on OBS, whose file list check
  found no owner for `/etc/apparmor.d` (with `abstractions/` and
  `local/`) and `/usr/libexec`. The build now requires
  `apparmor-abstractions`, which owns the former, and the packages that
  install into `/usr/libexec` own it on SLE 15, which has none. CI runs
  the same check (`tools/check-dir-owners`) (#518).
