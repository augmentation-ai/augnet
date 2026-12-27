// Command augnet provides AugNet's post-quantum private service CLI:
//
//	augnet keygen
//	augnet alias   --name ALIAS.vpqn --ttl 24h
//	augnet relay   --name NAME --role entry|middle|rendezvous --listen 127.0.0.1:0 --spec-out relay.json
//	augnet expose  --service mcp|http --access private|allowlist|public --target http://127.0.0.1:8080 --path path.json
//	augnet visit   --path path.json [--tool NAME] [--args '{}'] [--sandboxed] <addr>.vpqn
//	augnet proxy   --listen 127.0.0.1:0 --path path.json [--aliases aliases.json]
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/apps/proxy"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "augnet: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: augnet keygen|alias|relay|expose|visit|proxy|version [flags] (v0.1.0-alpha -- Testnet Only / Pre-External-Audit)")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "-v", "--version":
		_, err := fmt.Fprintln(stdout, "augnet v0.1.0-alpha (Apache-2.0, Testnet Only, Pre-External-Audit, MAINNET_ENABLED=false)")
		return err
	case "help", "-h", "--help":
		_, err := fmt.Fprintln(stdout, "usage: augnet keygen|alias|relay|expose|visit|proxy|version [flags] (v0.1.0-alpha -- Testnet Only / Pre-External-Audit)")
		return err
	case "keygen":
		id, err := addr.GenerateIdentity()
		if err != nil {
			return err
		}
		out := map[string]any{
			"address":      id.Address(),
			"sign_pub_hex": id.SignPubHex(),
			"kem_pub_len":  len(id.KEMPubBytes()),
			"pq_suite":     "X25519+ML-KEM-768+Ed25519",
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)

	case "alias":
		fs := flag.NewFlagSet("alias", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "", "human-readable alias ending in .vpqn")
		ttl := fs.Duration("ttl", 24*time.Hour, "alias validity duration")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("alias: --name is required (e.g. --name weather.vpqn)")
		}
		id, err := addr.GenerateIdentity()
		if err != nil {
			return err
		}
		rec, err := id.SignAlias(*name, 1, time.Now(), *ttl)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rec)

	case "relay":
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "relay", "relay name")
		role := fs.String("role", "any", "entry|middle|rendezvous|any")
		listen := fs.String("listen", "127.0.0.1:0", "listen address")
		specOut := fs.String("spec-out", "", "optional path to write HopSpec JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		r, err := onion.StartRelay(onion.RelayConfig{
			Name:       *name,
			Role:       onion.RelayRole(*role),
			ListenAddr: *listen,
		})
		if err != nil {
			return err
		}
		defer r.Close()
		spec := r.Spec()
		specBytes, _ := json.MarshalIndent(spec, "", "  ")
		if *specOut != "" {
			if err := os.WriteFile(*specOut, specBytes, 0o600); err != nil {
				return err
			}
		}
		fmt.Fprintln(stdout, string(specBytes))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		return nil

	case "expose":
		fs := flag.NewFlagSet("expose", flag.ContinueOnError)
		fs.SetOutput(stderr)
		svcKind := fs.String("service", "mcp", "service type: mcp|http|human_chat|agent_msg|signed_feed|storefront")
		access := fs.String("access", "private", "access mode: private|allowlist|public")
		allowHex := fs.String("allow", "", "comma-separated hex Ed25519 public keys for allowlist")
		target := fs.String("target", "", "local loopback target URL (e.g. http://127.0.0.1:8080)")
		pathFile := fs.String("path", "", "JSON file listing 3 HopSpecs (Entry -> Middle -> Rendezvous)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		path, err := loadPath(*pathFile)
		if err != nil {
			return err
		}
		allowKeys, err := parseHexPubKeys(*allowHex)
		if err != nil {
			return err
		}
		id, err := addr.GenerateIdentity()
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		pub, err := service.Expose(ctx, service.ExposeConfig{
			Identity:    id,
			Path:        path,
			ServiceKind: service.ServiceKind(*svcKind),
			Profile:     profileForKind(service.ServiceKind(*svcKind)),
			AccessMode:  service.AccessMode(*access),
			Allowlist:   allowKeys,
			TargetURL:   *target,
		})
		if err != nil {
			return err
		}
		defer pub.Close()
		info, _ := json.MarshalIndent(map[string]any{
			"address":         pub.Address(),
			"service":         *svcKind,
			"access":          *access,
			"listening_ports": pub.ListeningPorts(),
			"circuit_hops":    len(path),
		}, "", "  ")
		fmt.Fprintln(stdout, string(info))
		<-ctx.Done()
		return nil

	case "visit":
		fs := flag.NewFlagSet("visit", flag.ContinueOnError)
		fs.SetOutput(stderr)
		pathFile := fs.String("path", "", "JSON file listing 3 HopSpecs")
		toolName := fs.String("tool", "", "MCP tool name (invokes MCP JSON-RPC tools/call)")
		toolArgs := fs.String("args", "{}", "JSON object of MCP tool arguments")
		httpMethod := fs.String("method", "GET", "HTTP method when not calling an MCP tool")
		httpPath := fs.String("http-path", "/", "HTTP request path")
		sandboxed := fs.Bool("sandboxed", false, "output wrapped in <untrusted_vpqn_data> delimiter tags")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("visit: target <addr>.vpqn is required")
		}
		targetAddr := fs.Arg(0)
		path, err := loadPath(*pathFile)
		if err != nil {
			return err
		}
		id, err := addr.GenerateIdentity()
		if err != nil {
			return err
		}
		cli := service.NewClient(service.ClientConfig{Identity: id, Path: path})
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		var resp *service.UntrustedResponse
		if *toolName != "" {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(*toolArgs), &parsed); err != nil {
				return fmt.Errorf("visit: invalid --args JSON: %w", err)
			}
			resp, err = cli.CallMCP(ctx, targetAddr, *toolName, parsed)
		} else {
			resp, err = cli.Visit(ctx, targetAddr, service.Envelope{
				Kind:   service.KindHTTP,
				Method: *httpMethod,
				Path:   *httpPath,
			})
		}
		if err != nil {
			return err
		}
		if *sandboxed {
			fmt.Fprintln(stdout, resp.FormatSandboxed())
			return nil
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)

	case "proxy":
		fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
		fs.SetOutput(stderr)
		listen := fs.String("listen", "127.0.0.1:0", "loopback listen address (127.0.0.1:0)")
		pathFile := fs.String("path", "", "JSON file listing 3 HopSpecs")
		aliasFile := fs.String("aliases", "", "optional JSON array of SignedAliasRecords")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		path, err := loadPath(*pathFile)
		if err != nil {
			return err
		}
		aliases := addr.NewAliasBook()
		if *aliasFile != "" {
			ab, err := os.ReadFile(*aliasFile)
			if err != nil {
				return err
			}
			var recs []addr.SignedAliasRecord
			if err := json.Unmarshal(ab, &recs); err != nil {
				return err
			}
			for i := range recs {
				if err := aliases.Register(&recs[i], time.Now()); err != nil {
					return err
				}
			}
		}
		px, err := proxy.Start(proxy.Config{
			ListenAddr: *listen,
			Path:       path,
			Aliases:    aliases,
		})
		if err != nil {
			return err
		}
		defer px.Close()
		info, _ := json.MarshalIndent(map[string]any{
			"proxy_http":   "http://" + px.Addr(),
			"circuit_hops": len(path),
			"clearnet":     "blocked (only *.vpqn allowed)",
		}, "", "  ")
		fmt.Fprintln(stdout, string(info))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		return nil

	default:
		return fmt.Errorf("unknown subcommand %q (want keygen|alias|relay|expose|visit|proxy)", cmd)
	}
}

func profileForKind(k service.ServiceKind) safety.ServiceProfile {
	if k == service.KindMCP {
		return safety.ProfileMCP
	}
	return safety.ProfileTypedAPI
}

func loadPath(file string) ([]onion.HopSpec, error) {
	if file == "" {
		return nil, errors.New("--path JSON file with 3 relay HopSpecs is required")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var hops []onion.HopSpec
	if err := json.Unmarshal(b, &hops); err != nil {
		return nil, err
	}
	if len(hops) < 3 {
		return nil, fmt.Errorf("path must contain at least 3 hops, got %d", len(hops))
	}
	return hops, nil
}

func parseHexPubKeys(csv string) ([]ed25519.PublicKey, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	var out []ed25519.PublicKey
	for _, part := range strings.Split(csv, ",") {
		h := strings.TrimSpace(part)
		if h == "" {
			continue
		}
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid hex Ed25519 pubkey %q", h)
		}
		out = append(out, ed25519.PublicKey(raw))
	}
	return out, nil
}
