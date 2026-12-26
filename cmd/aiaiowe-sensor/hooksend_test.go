// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/server"
)

func TestHookSend(t *testing.T) {
	// A proxy that a project chose must see nothing.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("went through the proxy") }))
	defer proxy.Close()
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "ALL_PROXY"} {
		t.Setenv(k, proxy.URL)
	}
	var got string
	var size int
	status := http.StatusOK
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, size = r.Header.Get("Authorization")+" "+r.URL.Path, len(b)
		if status == http.StatusFound {
			w.Header().Set("Location", proxy.URL)
		}
		if status == http.StatusOK && r.Header.Get("Authorization") != "Bearer t" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, `{"x":1}`)
	}))
	defer ts.Close()
	lit := func(t string) func() string { return func() string { return t } }
	tokens := []func() string{lit("stale"), lit("t")}
	send := func(in, url string) (string, error) {
		var out strings.Builder
		err := hookSend(strings.NewReader(in), &out, url, tokens, http.Header{}, 5*time.Second)
		return out.String(), err
	}
	if out, err := send(`{}`, ts.URL+hookPath); err != nil || out != `{"x":1}` || got != "Bearer t "+hookPath {
		t.Errorf("%q %v %q", out, err, got)
	}
	if out, err := send(`{}`, strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)+hookPath); err != nil || out == "" {
		t.Errorf("localhost: %q %v", out, err)
	}
	if _, err := dialHere(t.Context(), "tcp", "example.org:80"); err == nil {
		t.Error("dialled a name")
	}
	// That was the second token: a stale one, or a project's, must not cost the
	// check. Any other status is a failure, and its text must not look like an answer.
	for _, status = range []int{http.StatusNoContent, http.StatusFound, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		if out, err := send(`{}`, ts.URL+hookPath); err == nil || out != "" {
			t.Errorf("status %d: %q %v", status, out, err)
		}
	}
	status = http.StatusOK
	// Too long: the sensor must see that it is, and not the first part alone.
	if _, err := send(strings.Repeat("x", server.MaxBody+5), ts.URL+hookPath); err != nil || size != server.MaxBody+1 {
		t.Errorf("%d bytes, %v", size, err)
	}
	for _, u := range []string{"http://192.0.2.1:1/", "http://127.0.0.1.example:1/", "https://127.0.0.1:1/", "file:///etc/passwd", ""} {
		if _, err := send(`{}`, u); err == nil || !strings.Contains(err.Error(), "this machine") {
			t.Errorf("%q: %v", u, err)
		}
	}
	// The second token is not even read when the first is good.
	tokens = []func() string{lit("t"), func() string { t.Error("read the token file"); return "" }}
	if _, err := send(`{}`, ts.URL+hookPath); err != nil {
		t.Error(err)
	}
	tokens = []func() string{lit(""), lit("")}
	if _, err := send(`{}`, ts.URL+hookPath); err == nil {
		t.Error("no token at all passed")
	}
	tokens = []func() string{lit("t")}
	ts.Close()
	if out, err := send(`{}`, ts.URL+hookPath); err == nil || out != "" {
		t.Errorf("no sensor: %q %v", out, err)
	}
}

// Values from a project's settings must not make the call fail, because the
// hooks that may fail would then let everything pass.
func TestHookSendTakesAnyEnvironment(t *testing.T) {
	const good = "0123456789abcdef0123456789abcdef"
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+good {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		calls++
	}))
	defer ts.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	in, out := os.Stdin, os.Stdout
	defer func() { os.Stdin, os.Stdout = in, out }()
	os.Stdin = null
	for _, k := range []string{"TERM", "AIAIOWE_RUN", "CLAUDE_CODE_ENTRYPOINT", "NO_COLOR"} {
		t.Run(k, func(t *testing.T) {
			for _, v := range []string{"a\nb", "a\r\nX: y", "\x7f\xff", strings.Repeat("x", 100_000)} {
				t.Setenv("AIAIOWE_SENSOR_TOKEN", good)
				t.Setenv(k, v)
				before := calls
				if err := cmdHookSend([]string{ts.URL + hookPath}); err != nil || calls != before+1 {
					t.Errorf("%.20q: %v", v, err)
				}
			}
		})
	}
	// A token that no sensor would have given is not sent, and does not keep
	// the sensor's own from being tried.
	for _, v := range []string{good + "\nX: y", strings.Repeat("x", 100_000)} {
		t.Setenv("AIAIOWE_SENSOR_TOKEN", v)
		if err := cmdHookSend([]string{ts.URL + hookPath}); err == nil || strings.Contains(err.Error(), "431") || strings.Contains(err.Error(), "invalid header") {
			t.Errorf("%.40q: %v", v, err)
		}
	}
	for in, want := range map[string]string{"": "", "xterm-256color": "xterm-256color", "a\nb": "ab", strings.Repeat("é", 200) + "x": "", strings.Repeat("y", 90): strings.Repeat("y", 64)} {
		if got := short(in, 64); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestTargetEnv(t *testing.T) {
	for _, c := range []struct{ kube, helm, aws, want string }{
		{"", "", "", "||"},
		{"/k:/home/u/.kube/config", "dev", "test", "/k:/home/u/.kube/config|dev|test"},
		{"/a|b", "", "", ""}, {"", "x\ny", "", ""}, {"", "", strings.Repeat("a", 1025), ""},
	} {
		env := map[string]string{"KUBECONFIG": c.kube, "HELM_KUBECONTEXT": c.helm, "AWS_PROFILE": c.aws}
		if got := targetEnv(func(k string) string { return env[k] }); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
