package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nulifyer/coalmine/internal/guard"
)

// adminHandler serves the ban commands. It must listen on loopback only, so
// that using it takes a shell in the container.
func adminHandler(engine *guard.Engine, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bans", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(engine.Bans(time.Now()))
	})
	mux.HandleFunc("POST /unban", func(w http.ResponseWriter, r *http.Request) {
		addr, err := parseSource(r.URL.Query().Get("ip"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		key, found := engine.Unban(addr)
		if !found {
			http.Error(w, key+" has no ban, points or offences", http.StatusNotFound)
			return
		}
		client := key
		if addr.Is4() {
			client = addr.String()
		}
		logger.Warn("unban", "action", "unban", "mode", engine.Rules().Mode, "client_ip", client, "key", key)
		fmt.Fprintf(w, "%s is unbanned and its history is cleared\n", key)
	})
	return mux
}

// parseSource accepts an address, or the prefix that the ban list shows.
func parseSource(text string) (netip.Addr, error) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Addr().Unmap(), nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not an IP address", text)
	}
	return addr.Unmap().WithZone(""), nil
}

const usage = `usage: coalmine [command]

  serve            answer ForwardAuth requests (default)
  bans             list active bans
  unban <ip>       lift a ban and forget the source's history
  validate <file>  check a rules file
  healthcheck      exit 0 when the service answers
`

// command runs a subcommand against the running service.
func command(args []string, cfg settings, out io.Writer) error {
	client := &http.Client{Timeout: 5 * time.Second}
	switch {
	case args[0] == "bans" && len(args) == 1:
		resp, err := client.Get("http://" + cfg.adminAddr + "/bans")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var bans []guard.ActiveBan
		if err := json.NewDecoder(resp.Body).Decode(&bans); err != nil {
			return err
		}
		table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(table, "SOURCE\tMODE\tREASON\tOFFENCES\tENDS IN")
		for _, ban := range bans {
			fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", ban.Key, ban.Mode, ban.Reason, ban.Offences, time.Until(ban.Until).Round(time.Second))
		}
		return table.Flush()
	case args[0] == "unban" && len(args) == 2:
		return request(client, http.MethodPost, "http://"+cfg.adminAddr+"/unban?ip="+url.QueryEscape(args[1]), out)
	case args[0] == "healthcheck" && len(args) == 1:
		return request(client, http.MethodGet, "http://127.0.0.1"+cfg.listenAddr[strings.LastIndexByte(cfg.listenAddr, ':'):]+"/healthz", io.Discard)
	case args[0] == "validate" && len(args) == 2:
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		rules, err := guard.ParseRules(data)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "ok: %d rules, mode %s\n", rules.RuleCount(), rules.Mode)
		return nil
	}
	return errors.New(usage)
}

func request(client *http.Client, method, address string, out io.Writer) error {
	req, err := http.NewRequest(method, address, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", strings.TrimSpace(string(body)))
	}
	_, err = out.Write(body)
	return err
}
