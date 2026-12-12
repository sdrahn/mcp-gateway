package supervisor

import (
	"fmt"
	"log/slog"

	"github.com/sdrahn/mcp-gateway/internal/config"
)

// NewLauncher returns the launcher for the configured supervisor mode.
func NewLauncher(log *slog.Logger, s config.Supervisor) (Launcher, error) {
	switch s.Mode {
	case "exec":
		log.Warn("supervisor mode exec: backends run as child processes without systemd's sandbox and SELinux, under their landlock only (development only)")
		return &Exec{Log: log}, nil
	case "systemd":
		var module Module
		switch name := ChooseModule(s.SELinux, DetectModule()); name {
		case ModuleSELinux:
			lo, hi, err := s.MCSCategories()
			if err != nil {
				return nil, err
			}
			mcs := NewMCSAllocator(lo, hi)
			if s.MCSAvoid == "auto" {
				// Skip pairs of running containers and virtual machines.
				mcs.Foreign = func() map[[2]int]ForeignProc { return ScanMCS("/proc").Pairs }
			}
			module = &SELinux{MCS: mcs}
			log.Info("supervisor mode systemd", "security_module", name, "mcs_range", s.MCSRange, "mcs_avoid", s.MCSAvoid)
		case ModuleAppArmor:
			ok, err := AppArmorProfilesLoaded()
			if ok {
				module = AppArmor{}
				log.Info("supervisor mode systemd", "security_module", name)
				break
			}
			module = Unconfined{Module: name}
			privileged := "privileged servers do not start (supervisor.allow_unconfined_privileged)"
			if s.AllowUnconfinedPrivileged {
				privileged = "privileged servers run as root in it (supervisor.allow_unconfined_privileged)"
			}
			log.Warn("supervisor mode systemd: AppArmor without the gateway's profiles; instances run in systemd's sandbox only, "+
				privileged+": install mcp-gateway-apparmor", "security_module", name, "err", err)
		default:
			module = Unconfined{Module: name}
			log.Info("supervisor mode systemd", "security_module", name)
		}
		return &Systemd{Log: log, Module: module, AllowUnconfinedPrivileged: s.AllowUnconfinedPrivileged}, nil
	}
	return nil, fmt.Errorf("unknown supervisor mode %q", s.Mode)
}
