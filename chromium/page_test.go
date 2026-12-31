package chromium_test

import (
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/saucesteals/mimic/v2/chromium"
)

//go:embed testdata/chrome159-page.json
var chrome159Page []byte

// TestPageRequests compares requests that scripts made with fetch, down to the
// compressed header bytes, and headers that Chrome's cache added.
func TestPageRequests(t *testing.T) {
	var want struct{ Requests, Cached []recordedRequest }
	if err := json.Unmarshal(chrome159Page, &want); err != nil {
		t.Fatal(err)
	}
	for _, requests := range [][]recordedRequest{want.Requests, want.Cached} {
		server := newRecorder(t)
		client := newClient(t, latest, chromium.Linux, server.listener.Addr().String())
		for _, recorded := range requests {
			get(t, client, replay(t, recorded))
		}
		server.mu.Lock()
		if len(server.got.Requests) != len(requests) {
			t.Fatalf("got %d requests, want %d", len(server.got.Requests), len(requests))
		}
		for i, recorded := range requests {
			got := server.got.Requests[i]
			if !slices.Equal(got.Headers, recorded.Headers) {
				t.Errorf("request %d:\n got %q\nwant %q", i, got.Headers, recorded.Headers)
			} else if recorded.Block != "" && got.Block != recorded.Block {
				t.Errorf("request %d header block:\n got %s\nwant %s", i, got.Block, recorded.Block)
			}
			if got.Weight != recorded.Weight {
				t.Errorf("request %d: weight %d, want %d", i, got.Weight, recorded.Weight)
			}
		}
		server.mu.Unlock()
	}
}

func get(t *testing.T, client *http.Client, req *http.Request) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func fetch(t *testing.T, path, priority string, body io.Reader) *http.Request {
	t.Helper()
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, "https://cap.test"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Priority", priority)

	return req
}

// TestStreams checks stream dependencies, cancellation and upload frame sizes.
func TestStreams(t *testing.T) {
	server := newRecorder(t)
	client := newClient(t, latest, chromium.Windows, server.listener.Addr().String())
	hold := func(priority string) *http.Response {
		resp, err := client.Do(fetch(t, "/hold", priority, nil))
		if err != nil {
			t.Fatal(err)
		}

		return resp
	}
	defer hold("u=1, i").Body.Close() // 1
	defer hold("i").Body.Close()      // 3
	aborted := hold("u=1, i")         // 5
	defer hold("i").Body.Close()      // 7
	aborted.Body.Close()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := client.Do(fetch(t, "/silent", "i", nil).WithContext(ctx)); err == nil { // 9
		t.Fatal("cancelled request succeeded")
	}
	get(t, client, fetch(t, "/", "u=1, i", nil))                                      // 11
	get(t, client, fetch(t, "/", "i", strings.NewReader(strings.Repeat("x", 40000)))) // 13
	get(t, client, fetch(t, "/", "u=0, i", nil))                                      // 15

	server.mu.Lock()
	defer server.mu.Unlock()
	var parents []uint32
	for _, request := range server.got.Requests {
		parents = append(parents, request.parent)
	}
	if want := []uint32{0, 1, 1, 3, 7, 1, 7, 0}; !slices.Equal(parents, want) {
		t.Errorf("stream dependencies %v, want %v", parents, want)
	}
	want := []string{"RST_STREAM 5 CANCEL", "RST_STREAM 9 CANCEL", "DATA 16375", "DATA 16375", "DATA 7250"}
	if got := slices.DeleteFunc(server.frames, func(f string) bool { return f == "DATA 0" }); !slices.Equal(got, want) {
		t.Errorf("frames %v, want %v", got, want)
	}
}
