package chromium

import (
	"slices"
	"testing"
)

// TestTableOrder uses orders observed in Chrome 159 for arbitrary script headers.
func TestTableOrder(t *testing.T) {
	added := []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "user-agent"}
	for _, want := range [][]string{
		{"sec-ch-ua-platform", "accept-language", "sec-ch-ua", "content-type", "sec-ch-ua-mobile", "user-agent"},
		{"sec-ch-ua-platform", "next-url", "accept-language", "sec-ch-ua", "x-twitter-client-language", "sec-ch-ua-mobile", "user-agent"},
		{"sec-ch-ua-platform", "next-url", "accept-language", "sec-ch-ua", "x-twitter-client-language", "sec-ch-ua-mobile", "user-agent"},
		{"x-request-id", "sec-ch-ua-platform", "user-agent", "b", "sec-ch-ua", "sec-ch-ua-mobile", "apollo-require-preflight"},
		{"x-twitter-active-user", "sec-ch-ua-platform", "x-discord-locale", "b", "sec-ch-ua", "user-agent", "sec-ch-ua-mobile"},
		{"x-this-is-a-very-long-custom-header-name-that-exceeds-ninety-six-bytes", "sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile"},
		{"x-this-is-a-very-long-custom-header-name-that-exceeds-ninety-six-bytes", "sec-ch-ua-platform", "x-twitter-auth-type", "user-agent", "device-memory", "sec-ch-ua", "sec-ch-ua-mobile"},
		{"sec-ch-ua", "sec-ch-ua-mobile", "x-datadog-trace-id", "traceparent", "x-youtube-client-version", "x-amz-date", "x-kpsdk-cd", "adrum", "tracestate", "x-c", "x-debug-options", "accept-language", "x-instana-t", "x-twitter-client-language", "newrelic", "apollo-require-preflight", "x-nextjs-data", "x-newrelic-id", "x-amz-user-agent", "sec-ch-ua-platform", "b", "x-one", "next-router-state-tree", "x-kpsdk-v", "x-fb-lsd", "x-requested-with", "x-sec-clge-req-type", "x-datadog-origin", "c", "x-twitter-auth-type", "user-agent", "if-modified-since", "x-px-cookies", "x-datadog-sampling-priority"},
	} {
		names := slices.DeleteFunc(slices.Sorted(slices.Values(want)), func(name string) bool {
			return slices.Contains(added, name)
		})
		if got := tableOrder(append(names, added...), nameHash, 0); !slices.Equal(got, want) {
			t.Errorf("\n got %q\nwant %q", got, want)
		}
	}
}
