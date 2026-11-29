package adminbgservice

import (
	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

var adminBgServiceRunning = false

func ActivateAdminBgService(opt *AdminBgStartRequest) error {
	adminBgServiceRunning = true
	if opt == nil {
		opt = &AdminBgStartRequest{}
	}
	return rustbridge.ActivateAdminBgService(rustbridge.AdminBgStartParams{
		ConfigContent:          opt.ConfigContent,
		ConfigName:             opt.ConfigName,
		SettingsJSON:           opt.SettingsJson,
		Resources:              opt.Resources,
		IPv6:                   opt.Ipv6,
		ServerPort:             opt.ServerPort,
		ServerUsername:         opt.ServerUsername,
		ServerPassword:         opt.ServerPassword,
		StrictRoute:            opt.StrictRoute,
		EndpointIndependentNat: opt.EndpointIndependentNat,
		Stack:                  opt.Stack,
		DisableMemoryLimit:     opt.DisableMemoryLimit,
		OwnerPID:               opt.OwnerPid,
		ProxyOnly:              opt.ProxyOnly,
	})
}

func DeactivateAdminBgServiceForce() error {
	return rustbridge.DeactivateAdminBgService()
}

func DeactivateAdminBgService() error {
	err := rustbridge.DeactivateAdminBgService()
	if err != nil {
		adminBgServiceRunning = false
	}
	return err
}

func ExitAdminBgService() (bool, error) {
	return rustbridge.ExitAdminBgService()
}
