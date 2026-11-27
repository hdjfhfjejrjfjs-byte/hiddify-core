//go:build with_dev_tools

package hcore

import (
	"github.com/hiddify/hiddify-core/v2/ezytel"
	"google.golang.org/grpc"
)

func registerDevGrpcServices(server *grpc.Server) {
	ezytel.RegisterEzytelServer(server, ezytel.NewEzytelService(""))
}

func registerDevNamedGrpcService(server *grpc.Server, service string) {
	if service == "ezytel" {
		ezytel.RegisterEzytelServer(server, ezytel.NewEzytelService(""))
	}
}
