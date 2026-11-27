//go:build !with_dev_tools

package hcore

import "google.golang.org/grpc"

func registerDevGrpcServices(_ *grpc.Server) {}

func registerDevNamedGrpcService(_ *grpc.Server, _ string) {}
