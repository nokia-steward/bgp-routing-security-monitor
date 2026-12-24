package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// raven flowspec toggle says why a rule was not toggled.
func TestFlowspecToggleError(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{http.StatusForbidden, `{"error":"flowspec: injection denied by approval webhook: status 403"}`,
			"flowspec toggle: injection denied by approval webhook: status 403"},
		{http.StatusNotFound, `{"error":"rule not found: 192.0.2.0/24|drop"}`,
			"flowspec toggle: rule not found: 192.0.2.0/24|drop"},
		{http.StatusBadGateway, `<html>`, "flowspec toggle: server returned 502 Bad Gateway"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			io.WriteString(w, tc.body) //nolint:errcheck
		}))
		rootCmd.SetArgs([]string{"flowspec", "toggle", "192.0.2.0/24|drop", "--address", strings.TrimPrefix(srv.URL, "http://")})
		err := rootCmd.Execute()
		rootCmd.SetArgs(nil)
		srv.Close()
		if err == nil || err.Error() != tc.want {
			t.Errorf("status %d: error %v, want %q", tc.status, err, tc.want)
		}
	}
}
