package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/batch"
	"github.com/sagernet/sing/service"
)

func ensureSingboxContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if service.FromContext[option.OutboundOptionsRegistry](ctx) == nil {
		ctx = include.Context(ctx)
	}
	return ctx
}

func ReadContent(ctx context.Context, opt *ReadOptions) ([]byte, error) {
	if opt.Content == "" {
		contentBytes, err := os.ReadFile(opt.Path)
		if err != nil {
			return nil, err
		}
		opt.Content = string(contentBytes)
	}
	return []byte(opt.Content), nil
}

func ParseConfig(ctx context.Context, opt *ReadOptions, debug bool, configOpt *HiddifyOptions, fullConfig bool) (*option.Options, error) {
	content, err := ReadContent(ctx, opt)
	if err != nil {
		return nil, err
	}
	return parseConfigContent(ctx, content, debug, nil, false)
}

func ParseConfigBytes(ctx context.Context, opt *ReadOptions, debug bool, configOpt *HiddifyOptions, fullConfig bool) ([]byte, error) {
	ctx = ensureSingboxContext(ctx)
	options, err := ParseConfig(ctx, opt, debug, configOpt, fullConfig)
	if err != nil {
		return nil, err
	}
	return options.MarshalJSONContext(ctx)
}

func parseConfigContent(ctx context.Context, content []byte, debug bool, configOpt *HiddifyOptions, fullConfig bool) (*option.Options, error) {
	if configOpt == nil {
		configOpt = DefaultHiddifyOptions()
	}

	// Single-pass format detection & conversion in Rust (`hiddify-config-conv::parse_profile`):
	// strips JSON comments, parses JSON/YAML, detects Sing-box / Clash / Xray / share links,
	// and returns ordered sing-box JSON candidates for Go's `option.Options` & `libbox` validation.
	enableFull := fullConfig || configOpt.EnableFullConfig
	plan, err := rustbridge.ParseProfile(content, configOpt.UseXrayCoreWhenPossible, enableFull)
	if err != nil {
		return nil, err
	}
	if plan.FatalError != "" {
		return nil, errors.New(plan.FatalError)
	}

	var singboxErr error
	if plan.SingboxError != "" {
		singboxErr = errors.New(plan.SingboxError)
	}

	for _, cand := range plan.Candidates {
		switch cand.Parser {
		case "SingboxParser":
			fmt.Printf("Convert using singbox\n")
		case "ClashParser":
			fmt.Printf("Convert using clash\n")
		case "XrayJsonParser":
			fmt.Printf("Convert using xray json\n")
		}
		if cand.Error != "" {
			if cand.Terminal {
				return nil, errors.New(cand.Error)
			}
			if cand.Parser == "SingboxParser" && singboxErr == nil {
				singboxErr = errors.New(cand.Error)
			}
			continue
		}
		options, parseErr := patchConfigStr(ctx, cand.SingboxJSON, cand.Parser, configOpt)
		if parseErr == nil {
			return options, nil
		}
		if cand.Terminal {
			return nil, parseErr
		}
		if cand.Parser == "SingboxParser" && singboxErr == nil {
			singboxErr = parseErr
		}
	}

	if singboxErr != nil {
		return nil, singboxErr
	}
	return nil, errors.New("unable to determine config format")
}

func patchConfigStr(ctx context.Context, content []byte, name string, configOpt *HiddifyOptions) (*option.Options, error) {
	ctx = ensureSingboxContext(ctx)
	options := option.Options{}
	err := options.UnmarshalJSONContext(ctx, content)
	if err != nil {
		return nil, fmt.Errorf("[SingboxParser] unmarshal error: %w", err)
	}
	return patchConfigOptions(ctx, &options, name, configOpt)
}

func patchConfigOptions(ctx context.Context, options *option.Options, name string, configOpt *HiddifyOptions) (*option.Options, error) {
	// dns outbounds were removed in sing-box 1.13; drop them instead of keeping invalid placeholders
	options.Outbounds = slices.DeleteFunc(options.Outbounds, isDNSOutbound)
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[*option.Endpoint](2))
	for _, base := range options.Endpoints {
		out := base
		b.Go(base.Tag, func() (*option.Endpoint, error) {
			err := patchWarp(&out, configOpt, false, nil)
			if err != nil {
				return nil, fmt.Errorf("[Warp] patch warp error: %w", err)
			}
			return &out, nil
		})
	}
	if res, err := b.WaitAndGetResult(); err != nil {
		return nil, err
	} else {
		for i, base := range options.Endpoints {
			options.Endpoints[i] = *res[base.Tag].Value
		}
	}
	return validateResult(ctx, options, name)
}

func validateResult(ctx context.Context, options *option.Options, name string) (*option.Options, error) {
	err := libbox.CheckConfigOptions(options)
	if err != nil {
		return nil, fmt.Errorf("[%s] invalid sing-box config: %w", name, err)
	}
	return options, nil
}
