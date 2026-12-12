// Command caller-scope prints the CLIProxyAPI caller scope for client API keys.
//
// CLIProxyAPI never passes client API keys to plugins. It passes an
// irreversible caller scope instead: sha256("cli-proxy-api:caller-scope:v1\x00" + key),
// hex encoded (sdk/cliproxy/session.CallerScope). Use the printed value in
// the request-guard "callers" map.
//
// Usage:
//
//	go run ./cmd/caller-scope            # reads one key per line from stdin
//	echo "$KEY" | go run ./cmd/caller-scope
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "caller-scope reads API keys from stdin so they do not end up in shell history.")
		os.Exit(2)
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		key := strings.TrimSpace(sc.Text())
		if key == "" {
			continue
		}
		sum := sha256.Sum256([]byte("cli-proxy-api:caller-scope:v1\x00" + key))
		fmt.Println(hex.EncodeToString(sum[:]))
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
