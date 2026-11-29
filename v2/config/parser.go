package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/batch"
	SJ "github.com/sagernet/sing/common/json"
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

	// The content is JSON, YAML or text. JSON and YAML are read as sing-box / hiddify-core first, then as Clash,
	// then as Xray; text is share links.
	var structured any
	isStructured := json.NewDecoder(SJ.NewCommentFilter(bytes.NewReader(content))).Decode(&structured) == nil
	if !isStructured {
		if yamlValue, ok := rustbridge.ParseYAMLConfig(content); ok {
			structured, isStructured = yamlValue, true
		}
	}
	if !isStructured {
		return parseShareLinks(ctx, content, configOpt)
	}

	options, singboxErr := parseSingboxContent(ctx, structured, configOpt, fullConfig)
	if singboxErr == nil {
		return options, nil
	}
	if options, isClash, err := parseClashContent(ctx, content, configOpt); isClash {
		return options, err
	}
	if singboxJSON, ok, err := rustbridge.XrayJSONToSingboxJSON(structured, configOpt.UseXrayCoreWhenPossible); ok {
		fmt.Printf("Convert using xray json\n")
		if err != nil {
			return nil, fmt.Errorf("[XrayJsonParser] %w", err)
		}
		return patchConfigStr(ctx, singboxJSON, "XrayJsonParser", configOpt)
	}
	if options, err := parseShareLinks(ctx, content, configOpt); err == nil {
		return options, nil
	}
	return nil, singboxErr
}

func parseShareLinks(ctx context.Context, content []byte, configOpt *HiddifyOptions) (*option.Options, error) {
	singboxJSON, err := rustbridge.RayToSingboxJSON(string(content), configOpt.UseXrayCoreWhenPossible)
	if err != nil {
		return nil, fmt.Errorf("unable to determine config format")
	}
	return patchConfigStr(ctx, singboxJSON, "V2rayParser", configOpt)
}

// parseSingboxContent reads a decoded sing-box / hiddify-core config via hiddify-config-conv (Rust):
// a config, one outbound or a list of them, with legacy WireGuard migration, AWG normalization,
// and duplicate tag numbering.
func parseSingboxContent(ctx context.Context, structured any, configOpt *HiddifyOptions, fullConfig bool) (*option.Options, error) {
	fmt.Printf("Convert using singbox\n")
	enableFull := fullConfig || (configOpt != nil && configOpt.EnableFullConfig)
	newContent, err := rustbridge.NormalizeSingboxJSON(structured, enableFull)
	if err != nil {
		return nil, err
	}
	return patchConfigStr(ctx, newContent, "SingboxParser", configOpt)
}

// parseClashContent reads a Clash config via hiddify-config-conv (Rust); isClash is false when content has no Clash proxies.
func parseClashContent(ctx context.Context, content []byte, configOpt *HiddifyOptions) (options *option.Options, isClash bool, err error) {
	output, isClash, err := rustbridge.ClashYAMLToSingboxJSON(content)
	if !isClash {
		return nil, false, nil
	}
	fmt.Printf("Convert using clash\n")
	if err != nil {
		return nil, true, err
	}
	options, err = patchConfigStr(ctx, output, "ClashParser", configOpt)
	return options, true, err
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
