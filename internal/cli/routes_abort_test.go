package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/api"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// failingWriter lets the first budget bytes of a response through, then
// fails every write, as a connection that broke mid-answer does.
type failingWriter struct {
	http.ResponseWriter
	budget int
}

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.budget <= 0 {
		return 0, errors.New("injected write failure")
	}
	f.budget -= len(p)
	return f.ResponseWriter.Write(p)
}

func (f *failingWriter) Unwrap() http.ResponseWriter { return f.ResponseWriter }

// When the daemon's /api/v1/routes handler fails after the answer has
// started, raven routes fails too, in every format, rather than printing
// the routes it got as if they were all of them.
func TestRoutesFailsOnAbortedAPIAnswer(t *testing.T) {
	table := routetable.New()
	for i := range 2000 {
		table.Insert(&types.Route{
			PeerAddr:        netip.MustParseAddr("192.0.2.1"),
			Prefix:          netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)),
			ASPath:          []uint32{64500, 64501},
			RIBType:         types.LocRIB,
			SecurityPosture: types.PostureOriginOnly,
		})
	}
	s := api.NewServer(table, nil, store.NewVRPStore(), slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Mux().ServeHTTP(&failingWriter{ResponseWriter: w, budget: 64 << 10}, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { routesCmd.Flags().Set("format", "table") })

	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	for _, format := range []string{"json", "table"} {
		stdout := os.Stdout
		os.Stdout = devNull
		rootCmd.SetArgs([]string{"routes", "--format", format, "--address", strings.TrimPrefix(srv.URL, "http://")})
		err := rootCmd.Execute()
		os.Stdout = stdout
		rootCmd.SetArgs(nil)
		if err == nil || !strings.Contains(err.Error(), "unexpected EOF") {
			t.Errorf("--format %s: error %v, want unexpected EOF", format, err)
		}
	}
}
