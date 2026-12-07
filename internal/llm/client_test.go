package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"nlsh/internal/command"
	"nlsh/internal/sysctx"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type errReader struct {
	prefix string
	sent   bool
	err    error
}

func (r *errReader) Read(p []byte) (int, error) {
	if !r.sent && r.prefix != "" {
		r.sent = true
		n := copy(p, r.prefix)
		return n, nil
	}
	return 0, r.err
}

func (r *errReader) Close() error { return nil }

// TestClientGenerateNonStreaming verifies HTTP requests, JSON parsing, error sanitization, and timeouts.
func TestClientGenerateNonStreaming(t *testing.T) {
	const secretKey = "sk-client-test-secret"

	tests := []struct {
		name      string
		timeout   time.Duration
		maxBytes  int64
		cancelCtx bool
		handler   func(t *testing.T, r *http.Request) (*http.Response, error)
		want      command.Proposal
		wantErr   string
	}{
		{
			name: "sends auth header and parses structured completion",
			handler: func(t *testing.T, r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost {
					t.Fatalf("Method = %s, want POST", r.Method)
				}
				if r.URL.Path != "/v1/chat/completions" {
					t.Fatalf("Path = %s, want /v1/chat/completions", r.URL.Path)
				}
				if gotAuth := r.Header.Get("Authorization"); gotAuth != "Bearer "+secretKey {
					t.Fatalf("Authorization = %q, want Bearer %s", gotAuth, secretKey)
				}

				bodyBytes, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				var reqPayload chatRequest
				if err := json.Unmarshal(bodyBytes, &reqPayload); err != nil {
					t.Fatal(err)
				}
				if reqPayload.Model != "gpt-4o-mini" || len(reqPayload.Messages) != 2 || reqPayload.Stream {
					t.Fatalf("unexpected request payload: %+v", reqPayload)
				}

				respBody := `{"choices":[{"message":{"content":"{\"command\":\"df -h\",\"explanation\":\"show disk usage\",\"risk_level\":\"safe\",\"warnings\":[]}"},"finish_reason":"stop"}]}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(respBody)),
				}, nil
			},
			want: command.Proposal{
				Command:     "df -h",
				Explanation: "show disk usage",
				RiskLevel:   command.RiskSafe,
				Warnings:    []string{},
			},
		},
		{
			name: "non-2xx API error is sanitized and never exposes API key",
			handler: func(_ *testing.T, _ *http.Request) (*http.Response, error) {
				msg := `{"error":{"message":"invalid token ` + secretKey + ` rejected ` + strings.Repeat("x", 250) + `"}}`
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(msg)),
				}, nil
			},
			wantErr: "status 401",
		},
		{
			name:     "response exceeding MaxResponseBytes is rejected",
			maxBytes: 64,
			handler: func(_ *testing.T, _ *http.Request) (*http.Response, error) {
				big := `{"choices":[{"message":{"content":"` + strings.Repeat("a", 128) + `"}}]}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(big)),
				}, nil
			},
			wantErr: "exceeds limit",
		},
		{
			name: "empty choices returns error",
			handler: func(_ *testing.T, _ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"choices":[]}`)),
				}, nil
			},
			wantErr: "contained no choices",
		},
		{
			name:    "request timeout returns deadline exceeded",
			timeout: 25 * time.Millisecond,
			handler: func(_ *testing.T, r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, r.Context().Err()
			},
			wantErr: context.DeadlineExceeded.Error(),
		},
		{
			name:      "cancelled context aborts before transport call",
			cancelCtx: true,
			handler: func(t *testing.T, _ *http.Request) (*http.Response, error) {
				t.Fatal("transport should not be called when context is already cancelled")
				return nil, nil
			},
			wantErr: context.Canceled.Error(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := NewClient(Options{
				APIKey:           secretKey,
				BaseURL:          "https://llm.local/v1/",
				Model:            "gpt-4o-mini",
				Timeout:          tt.timeout,
				MaxResponseBytes: tt.maxBytes,
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						return tt.handler(t, r)
					}),
				},
			})

			ctx := context.Background()
			if tt.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got, err := client.Generate(ctx, command.Request{
				Prompt: "check disk usage",
				System: sysctx.Snapshot{OS: "linux", Shell: "/bin/bash", Cwd: "/tmp"},
			})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Generate() error = %v, want containing %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), secretKey) {
					t.Fatalf("Generate() error leaked API key: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Generate() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Generate() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestClientGenerateSSE verifies SSE incremental collection, [DONE], interruptions, and size limits.
func TestClientGenerateSSE(t *testing.T) {
	const secretKey = "sk-sse-test-secret"

	tests := []struct {
		name       string
		maxBytes   int64
		streamBody string
		readErr    error
		want       command.Proposal
		wantChunks []string
		wantErr    string
	}{
		{
			name: "collects split SSE chunks until DONE and emits progress deltas",
			streamBody: strings.Join([]string{
				": keep-alive\r",
				"\r",
				`data: {"choices":[{"delta":{"content":"{\"command\":\"find . -name '*.log'\","},"finish_reason":null}]}` + "\r",
				"\r",
				`data: {"choices":[{"delta":{"content":"\"explanation\":\"find logs\",\"risk_level\":\"safe\",\"warnings\":[]}"},"finish_reason":"stop"}]}` + "\n",
				"\n",
				"data: [DONE]\n",
				"\n",
			}, "\n"),
			want: command.Proposal{
				Command:     "find . -name '*.log'",
				Explanation: "find logs",
				RiskLevel:   command.RiskSafe,
				Warnings:    []string{},
			},
			wantChunks: []string{
				`{"command":"find . -name '*.log'",`,
				`"explanation":"find logs","risk_level":"safe","warnings":[]}`,
			},
		},
		{
			name:       "accepts finish_reason stop even if DONE marker is omitted",
			streamBody: `data: {"choices":[{"delta":{"content":"{\"command\":\"pwd\",\"explanation\":\"print cwd\",\"risk_level\":\"safe\",\"warnings\":[]}"},"finish_reason":"stop"}]}` + "\n\n",
			want: command.Proposal{
				Command:     "pwd",
				Explanation: "print cwd",
				RiskLevel:   command.RiskSafe,
				Warnings:    []string{},
			},
			wantChunks: []string{
				`{"command":"pwd","explanation":"print cwd","risk_level":"safe","warnings":[]}`,
			},
		},
		{
			name:       "premature EOF without DONE or finish_reason fails as stream interruption",
			streamBody: `data: {"choices":[{"delta":{"content":"{\"command\":\"ls"},"finish_reason":null}]}` + "\n\n",
			wantErr:    "interrupted before completion",
		},
		{
			name:       "SSE error event is sanitized and returned",
			streamBody: `data: {"error":{"message":"bad key ` + secretKey + `"}}` + "\n\n",
			wantErr:    "llm stream error",
		},
		{
			name:       "SSE exceeding MaxResponseBytes is rejected",
			maxBytes:   48,
			streamBody: `data: {"choices":[{"delta":{"content":"` + strings.Repeat("x", 100) + `"},"finish_reason":"stop"}]}` + "\n\n",
			wantErr:    "exceeds limit",
		},
		{
			name:       "underlying stream read error fails cleanly",
			streamBody: `data: {"choices":[{"delta":{"content":"{\"command\":\"ls\""}}]}` + "\n\n",
			readErr:    errors.New("connection reset by peer"),
			wantErr:    "llm stream interrupted",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotChunks []string
			client := NewClient(Options{
				APIKey:           secretKey,
				BaseURL:          "https://llm.local/v1",
				Model:            "gpt-4o-mini",
				Stream:           true,
				MaxResponseBytes: tt.maxBytes,
				OnProgress: func(delta string) {
					gotChunks = append(gotChunks, delta)
				},
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						var body io.ReadCloser
						if tt.readErr != nil {
							body = &errReader{prefix: tt.streamBody, err: tt.readErr}
						} else {
							body = io.NopCloser(strings.NewReader(tt.streamBody))
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
							Body:       body,
						}, nil
					}),
				},
			})

			got, err := client.Generate(context.Background(), command.Request{Prompt: "test"})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Generate() error = %v, want containing %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), secretKey) {
					t.Fatalf("Generate() error leaked API key: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Generate() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Generate() = %+v, want %+v", got, tt.want)
			}
			if !reflect.DeepEqual(gotChunks, tt.wantChunks) {
				t.Fatalf("OnProgress chunks = %v, want %v", gotChunks, tt.wantChunks)
			}
		})
	}
}

// TestClientLocalServerStreaming verifies real HTTP chunk flushing and client cancellation over loopback.
func TestClientLocalServerStreaming(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("expected http.Flusher")
		}

		// Send first partial chunk (split across writes) and flush.
		if _, err := io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"command\\\":\\\"ls\\\"\"}}]}\n\n"); err != nil {
			return
		}
		flusher.Flush()

		// Cancel context from test after first delta is received; wait for disconnect.
		<-r.Context().Done()
	}))
	defer srv.Close()

	client := NewClient(Options{
		APIKey:  "sk-loopback",
		BaseURL: srv.URL,
		Model:   "gpt-4o-mini",
		Stream:  true,
		OnProgress: func(_ string) {
			cancel()
		},
	})

	_, err := client.Generate(ctx, command.Request{Prompt: "list directory"})
	if err == nil || !strings.Contains(err.Error(), context.Canceled.Error()) {
		t.Fatalf("Generate() error = %v, want containing %q", err, context.Canceled.Error())
	}
}
