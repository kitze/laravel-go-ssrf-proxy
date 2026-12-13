package ssrfproxy_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kitze/laravel-go-ssrf-proxy"
)

type chunkedErrReader struct {
	chunks [][]byte
	idx    int
	err    error
}

func (r *chunkedErrReader) Read(p []byte) (int, error) {
	if r.idx < len(r.chunks) {
		c := r.chunks[r.idx]
		r.idx++
		n := copy(p, c)
		return n, nil
	}
	return 0, r.err
}

type zeroThenReader struct {
	steps []struct {
		data []byte
		err  error
	}
	idx int
}

func (z *zeroThenReader) Read(p []byte) (int, error) {
	if z.idx >= len(z.steps) {
		return 0, io.EOF
	}
	s := z.steps[z.idx]
	z.idx++
	n := copy(p, s.data)
	return n, s.err
}

func TestStreamingMidStreamErrorsAndOverflowAbortDownstream(t *testing.T) {
	t.Parallel()

	t.Run("uncapped stream error aborts HTTP response and invokes OnError once", func(t *testing.T) {
		t.Parallel()
		var errCount atomic.Int32
		var gotErr atomic.Value

		p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
			OnError: func(_ *http.Request, err error) {
				errCount.Add(1)
				gotErr.Store(err)
			},
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: -1,
					Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
					Body: io.NopCloser(&chunkedErrReader{
						chunks: [][]byte{bytes.Repeat([]byte("a"), 8192), bytes.Repeat([]byte("b"), 8192)},
						err:    io.ErrUnexpectedEOF,
					}),
				}, nil
			}),
		})

		srv := httptest.NewServer(p)
		defer srv.Close()

		resp, err := srv.Client().Get(srv.URL + "/proxy?url=https://upstream.example/stream")
		if err != nil {
			t.Fatalf("GET failed before headers: %v", err)
		}
		defer resp.Body.Close()

		_, readErr := io.ReadAll(resp.Body)
		if readErr == nil {
			t.Fatal("expected downstream client to observe an incomplete transfer error, got nil")
		}
		if errCount.Load() != 1 {
			t.Fatalf("expected OnError called once, got %d", errCount.Load())
		}
		if e, _ := gotErr.Load().(error); !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatalf("OnError got %v, want io.ErrUnexpectedEOF", e)
		}
	})

	t.Run("mid-stream MaxResponseBytes overflow aborts HTTP response", func(t *testing.T) {
		t.Parallel()
		var gotErr atomic.Value

		p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
			MaxResponseBytes: 40 * 1024,
			OnError: func(_ *http.Request, err error) {
				gotErr.Store(err)
			},
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: -1,
					Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
					Body:          io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("X"), 80*1024))),
				}, nil
			}),
		})

		srv := httptest.NewServer(p)
		defer srv.Close()

		resp, err := srv.Client().Get(srv.URL + "/proxy?url=https://upstream.example/big")
		if err != nil {
			t.Fatalf("GET failed before headers: %v", err)
		}
		defer resp.Body.Close()

		body, readErr := io.ReadAll(resp.Body)
		if readErr == nil {
			t.Fatalf("expected downstream read error on mid-stream overflow, got clean EOF with %d bytes", len(body))
		}
		if len(body) > 40*1024 {
			t.Fatalf("downstream received %d bytes > cap %d", len(body), 40*1024)
		}
		if e, _ := gotErr.Load().(error); !errors.Is(e, ssrfproxy.ErrResponseTooLarge) {
			t.Fatalf("OnError got %v, want ErrResponseTooLarge", e)
		}
	})
}

func TestContentEncodingHandlingAndGzipValidation(t *testing.T) {
	t.Parallel()

	var validGZ bytes.Buffer
	gw := gzip.NewWriter(&validGZ)
	_, _ = gw.Write([]byte("decoded-gzip-payload"))
	_ = gw.Close()

	// Corrupted checksum gzip (flip last byte of CRC/ISIZE trailer)
	badCRCGZ := append([]byte(nil), validGZ.Bytes()...)
	badCRCGZ[len(badCRCGZ)-1] ^= 0xff

	// Truncated gzip body (header intact, stream cut short)
	truncBodyGZ := validGZ.Bytes()[:len(validGZ.Bytes())-6]

	t.Run("encoding matrix", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name       string
			ceHeaders  []string
			body       []byte
			wantStatus int
			wantBody   string
			wantCE     string
		}{
			{
				name:       "identity",
				ceHeaders:  []string{"identity"},
				body:       []byte("plain"),
				wantStatus: http.StatusOK,
				wantBody:   "plain",
				wantCE:     "identity",
			},
			{
				name:       "single gzip decoded",
				ceHeaders:  []string{"gzip"},
				body:       validGZ.Bytes(),
				wantStatus: http.StatusOK,
				wantBody:   "decoded-gzip-payload",
				wantCE:     "identity",
			},
			{
				name:       "brotli rejected",
				ceHeaders:  []string{"br"},
				body:       []byte("raw-brotli-bytes"),
				wantStatus: http.StatusBadGateway,
			},
			{
				name:       "deflate rejected",
				ceHeaders:  []string{"deflate"},
				body:       []byte("raw-deflate-bytes"),
				wantStatus: http.StatusBadGateway,
			},
			{
				name:       "stacked gzip, br rejected",
				ceHeaders:  []string{"gzip, br"},
				body:       validGZ.Bytes(),
				wantStatus: http.StatusBadGateway,
			},
			{
				name:       "multiple Content-Encoding header lines rejected",
				ceHeaders:  []string{"gzip", "br"},
				body:       validGZ.Bytes(),
				wantStatus: http.StatusBadGateway,
			},
			{
				name:       "invalid gzip header (non-gzip bytes) rejected",
				ceHeaders:  []string{"gzip"},
				body:       []byte("not actually gzipped"),
				wantStatus: http.StatusBadGateway,
			},
			{
				name:       "truncated gzip header rejected",
				ceHeaders:  []string{"gzip"},
				body:       []byte{0x1f, 0x8b, 0x08},
				wantStatus: http.StatusBadGateway,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						hdr := http.Header{"Content-Type": []string{"text/plain"}}
						for _, v := range tc.ceHeaders {
							hdr.Add("Content-Encoding", v)
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     hdr,
							Body:       io.NopCloser(bytes.NewReader(tc.body)),
						}, nil
					}),
				})
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/x", nil))
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.wantStatus, rec.Body.String())
				}
				if tc.wantStatus == http.StatusOK {
					if rec.Body.String() != tc.wantBody {
						t.Fatalf("body = %q, want %q", rec.Body.String(), tc.wantBody)
					}
					if rec.Header().Get("Content-Encoding") != tc.wantCE {
						t.Fatalf("Content-Encoding = %q, want %q", rec.Header().Get("Content-Encoding"), tc.wantCE)
					}
				}
			})
		}
	})

	t.Run("incomplete gzip stream and failed checksum are never presented as success", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			body []byte
		}{
			{"truncated compressed stream", truncBodyGZ},
			{"failed checksum", badCRCGZ},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				// With MaxResponseBytes > 0, probe reads the entire small stream before committing headers -> 502.
				pCapped := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
					MaxResponseBytes: 1024,
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Encoding": []string{"gzip"}},
							Body:       io.NopCloser(bytes.NewReader(tc.body)),
						}, nil
					}),
				})
				rec := httptest.NewRecorder()
				pCapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/gz", nil))
				if rec.Code != http.StatusBadGateway {
					t.Fatalf("capped %s: status=%d, want 502", tc.name, rec.Code)
				}

				// Without MaxResponseBytes, streaming aborts via ErrAbortHandler so client sees an error.
				pUncapped := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Encoding": []string{"gzip"}},
							Body:       io.NopCloser(bytes.NewReader(tc.body)),
						}, nil
					}),
				})
				srv := httptest.NewServer(pUncapped)
				defer srv.Close()
				resp, err := srv.Client().Get(srv.URL + "/proxy?url=https://upstream.example/gz")
				if err == nil {
					defer resp.Body.Close()
					_, readErr := io.ReadAll(resp.Body)
					if readErr == nil && resp.StatusCode == http.StatusOK {
						t.Fatalf("uncapped %s: expected transport/read failure, got 200 clean EOF", tc.name)
					}
				}
			})
		}
	})

	t.Run("ScrubResponseHeaders preserves non-identity Content-Encoding when not uncompressed", func(t *testing.T) {
		t.Parallel()
		hdr := http.Header{
			"Content-Encoding": []string{"br"},
			"Content-Length":   []string{"123"},
		}
		scrubbed := ssrfproxy.ScrubResponseHeaders(hdr, false, ssrfproxy.DefaultHeaderScrubConfig())
		if scrubbed.Get("Content-Encoding") != "br" {
			t.Fatalf("Content-Encoding = %q, want br", scrubbed.Get("Content-Encoding"))
		}
		if scrubbed.Get("Content-Length") != "123" {
			t.Fatalf("Content-Length = %q, want 123", scrubbed.Get("Content-Length"))
		}
	})
}

func TestSSEServerSentEventsStreamWithoutProbeStall(t *testing.T) {
	t.Parallel()

	releaseUpstream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: hello-sse\n\n")
		http.NewResponseController(w).Flush()
		<-releaseUpstream
	}))
	defer upstream.Close()
	defer close(releaseUpstream)

	p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		Policy:           ssrfproxy.Policy{AllowPrivateNetworks: true, AllowInsecureHTTP: true},
		MaxResponseBytes: 1024 * 1024, // Would previously stall for 32 KiB!
	})
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	resp, err := proxySrv.Client().Get(proxySrv.URL + "/proxy?url=" + upstream.URL)
	if err != nil {
		t.Fatalf("SSE GET failed: %v", err)
	}
	defer resp.Body.Close()

	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		if sc.Scan() {
			lineCh <- sc.Text()
		}
	}()

	select {
	case line := <-lineCh:
		if line != "data: hello-sse" {
			t.Fatalf("unexpected SSE event: %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("SSE event stalled waiting for probe buffer or upstream close")
	}
}

func TestHeadAnd304PreserveStatusBeyondMaxResponseBytes(t *testing.T) {
	t.Parallel()

	p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		MaxResponseBytes: 100,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodHead {
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: 10_000_000,
					Header:        http.Header{"Content-Length": []string{"10000000"}},
					Body:          http.NoBody,
				}, nil
			}
			return &http.Response{
				StatusCode:    http.StatusNotModified,
				ContentLength: 10_000_000,
				Header:        http.Header{"Content-Length": []string{"10000000"}},
				Body:          http.NoBody,
			}, nil
		}),
	})

	recHead := httptest.NewRecorder()
	p.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "/proxy?url=https://upstream.example/large.bin", nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD got status=%d bodyLen=%d, want 200 len=0", recHead.Code, recHead.Body.Len())
	}

	rec304 := httptest.NewRecorder()
	p.ServeHTTP(rec304, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/large.bin", nil))
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("304 got status=%d bodyLen=%d, want 304 len=0", rec304.Code, rec304.Body.Len())
	}
}

func TestTransformedHTMLStripsValidatorsAndHandlesPartialContent(t *testing.T) {
	t.Parallel()

	htmlWithRefresh := `<html><head><meta http-equiv="refresh" content="0; url=http://127.0.0.1/"></head><body>hi</body></html>`

	t.Run("rewritten HTML strips ETag and digest headers", func(t *testing.T) {
		t.Parallel()
		p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
			MetaRefresh: ssrfproxy.MetaRefreshStrip,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Request:    r,
					Header: http.Header{
						"Content-Type":   []string{"text/html"},
						"ETag":           []string{`"strong-etag-1"`},
						"Content-MD5":    []string{"abc=="},
						"Digest":         []string{"sha-256=xyz"},
						"Content-Digest": []string{"sha-256=:xyz:"},
						"Repr-Digest":    []string{"sha-256=:xyz:"},
					},
					Body: io.NopCloser(strings.NewReader(htmlWithRefresh)),
				}, nil
			}),
		})

		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/proxy?url=https://docs.example/page", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "127.0.0.1") {
			t.Fatalf("meta-refresh not stripped: %s", rec.Body.String())
		}
		for _, h := range []string{"ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"} {
			if rec.Header().Get(h) != "" {
				t.Errorf("stale representation header %q was emitted: %q", h, rec.Header().Get(h))
			}
		}
	})

	t.Run("206 Partial Content HTML with Range re-fetches full response", func(t *testing.T) {
		t.Parallel()
		var reqCount atomic.Int32
		p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
			MetaRefresh: ssrfproxy.MetaRefreshStrip,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				reqCount.Add(1)
				if r.Header.Get("Range") != "" {
					return &http.Response{
						StatusCode: http.StatusPartialContent,
						Request:    r,
						Header: http.Header{
							"Content-Type":  []string{"text/html"},
							"Content-Range": []string{"bytes 0-10/100"},
						},
						Body: io.NopCloser(strings.NewReader(htmlWithRefresh[:11])),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Request:    r,
					Header:     http.Header{"Content-Type": []string{"text/html"}},
					Body:       io.NopCloser(strings.NewReader(htmlWithRefresh)),
				}, nil
			}),
		})

		req := httptest.NewRequest(http.MethodGet, "/proxy?url=https://docs.example/page", nil)
		req.Header.Set("Range", "bytes=0-10")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Range") != "" {
			t.Fatalf("expected full 200 without Content-Range, got status=%d cr=%q", rec.Code, rec.Header().Get("Content-Range"))
		}
		if reqCount.Load() != 2 {
			t.Fatalf("expected re-fetch without Range, got %d requests", reqCount.Load())
		}
		if strings.Contains(rec.Body.String(), "127.0.0.1") {
			t.Fatalf("meta-refresh not stripped on re-fetched HTML: %s", rec.Body.String())
		}
	})
}

func TestSubPathAndPrefixProxyQueryAndEscapedPathHandling(t *testing.T) {
	t.Parallel()

	subCases := []struct {
		name     string
		base     string
		subpath  string
		reqURL   string
		wantDest string
	}{
		{
			name:     "base query merged with incoming query",
			base:     "https://api.example/v1?lang=en",
			subpath:  "/items",
			reqURL:   "/proxy?page=2",
			wantDest: "https://api.example/v1/items?lang=en&page=2",
		},
		{
			name:     "base query preserved when incoming has no query",
			base:     "https://api.example/v1?lang=en",
			subpath:  "/items",
			reqURL:   "/proxy",
			wantDest: "https://api.example/v1/items?lang=en",
		},
		{
			name:     "deduplicates existing subpath with trailing slash and base query",
			base:     "https://api.example/v1/items/?lang=en",
			subpath:  "/items",
			reqURL:   "/proxy?page=3",
			wantDest: "https://api.example/v1/items?lang=en&page=3",
		},
		{
			name:     "preserves escaped path components",
			base:     "https://api.example/v1/a%2Fb?lang=en",
			subpath:  "/items",
			reqURL:   "/proxy?k=v",
			wantDest: "https://api.example/v1/a%2Fb/items?lang=en&k=v",
		},
	}

	for _, tc := range subCases {
		t.Run("subpath/"+tc.name, func(t *testing.T) {
			t.Parallel()
			var gotURL string
			p, err := ssrfproxy.NewSubPathProxy(tc.base, tc.subpath, ssrfproxy.ProxyConfig{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					gotURL = r.URL.String()
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
				}),
			})
			if err != nil {
				t.Fatalf("NewSubPathProxy: %v", err)
			}
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.reqURL, nil))
			if rec.Code != 200 || gotURL != tc.wantDest {
				t.Fatalf("got code=%d url=%q, want 200 %q", rec.Code, gotURL, tc.wantDest)
			}
		})
	}

	prefixCases := []struct {
		name     string
		reqURL   string
		wantDest string
	}{
		{
			name:     "preserves base query with empty incoming query",
			reqURL:   "/api/users",
			wantDest: "https://upstream.example/v1/users?tenant=acme",
		},
		{
			name:     "merges base query with incoming query",
			reqURL:   "/api/users?page=2",
			wantDest: "https://upstream.example/v1/users?tenant=acme&page=2",
		},
	}
	for _, tc := range prefixCases {
		t.Run("prefix/"+tc.name, func(t *testing.T) {
			t.Parallel()
			var gotURL string
			p, err := ssrfproxy.NewPrefixProxy("/api", "https://upstream.example/v1?tenant=acme", ssrfproxy.ProxyConfig{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					gotURL = r.URL.String()
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
				}),
			})
			if err != nil {
				t.Fatalf("NewPrefixProxy: %v", err)
			}
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.reqURL, nil))
			if rec.Code != 200 || gotURL != tc.wantDest {
				t.Fatalf("got code=%d url=%q, want 200 %q", rec.Code, gotURL, tc.wantDest)
			}
		})
	}
}

func TestResponseBodyTimeoutsReturn504(t *testing.T) {
	t.Parallel()

	blockingBody := func(ctx context.Context) io.ReadCloser {
		pr, pw := io.Pipe()
		go func() {
			<-ctx.Done()
			_ = pw.CloseWithError(ctx.Err())
		}()
		return pr
	}

	for _, tc := range []struct {
		name        string
		metaRefresh ssrfproxy.MetaRefreshMode
		contentType string
	}{
		{"buffered HTML timeout", ssrfproxy.MetaRefreshStrip, "text/html"},
		{"probed stream timeout", ssrfproxy.MetaRefreshPassthrough, "application/octet-stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
				RequestTimeout:   30 * time.Millisecond,
				MaxResponseBytes: 4096,
				MetaRefresh:      tc.metaRefresh,
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Request:    r,
						Header:     http.Header{"Content-Type": []string{tc.contentType}},
						Body:       blockingBody(r.Context()),
					}, nil
				}),
			})
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/proxy?url=https://slow.example/body", nil))
			if rec.Code != http.StatusGatewayTimeout {
				t.Fatalf("%s: got status %d, want 504", tc.name, rec.Code)
			}
		})
	}
}

func TestExactBoundaryReadErrorsAndZeroByteReads(t *testing.T) {
	t.Parallel()

	t.Run("non-EOF error at exact boundary returns 502 instead of 200", func(t *testing.T) {
		t.Parallel()
		p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
			MaxResponseBytes: 10,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body: io.NopCloser(&zeroThenReader{
						steps: []struct {
							data []byte
							err  error
						}{
							{data: []byte("0123456789"), err: nil},
							{data: nil, err: io.ErrUnexpectedEOF},
						},
					}),
				}, nil
			}),
		})
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/exact-err", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status=%d, want 502 on exact-boundary read error", rec.Code)
		}
	})

	t.Run("(0, nil) read before overflow byte still detects overflow", func(t *testing.T) {
		t.Parallel()
		p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
			MaxResponseBytes: 10,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body: io.NopCloser(&zeroThenReader{
						steps: []struct {
							data []byte
							err  error
						}{
							{data: []byte("0123456789"), err: nil},
							{data: nil, err: nil}, // valid zero-byte non-EOF read!
							{data: []byte("X"), err: io.EOF},
						},
					}),
				}, nil
			}),
		})
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/zero-nil", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status=%d, want 502 when (0, nil) precedes overflow byte", rec.Code)
		}
	})
}

func TestCORSMiddlewareInformational103AndFlushError(t *testing.T) {
	t.Parallel()

	t.Run("103 Early Hints followed by 201 Created preserves 201 and CORS headers", func(t *testing.T) {
		t.Parallel()
		h := ssrfproxy.CORSMiddleware(ssrfproxy.CORSConfig{
			AllowedOrigins: []string{"https://app.example.com"},
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Link", "</style.css>; rel=preload; as=style")
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("created"))
		}))

		srv := httptest.NewServer(h)
		defer srv.Close()

		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/resource", nil)
		req.Header.Set("Origin", "https://app.example.com")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("final status = %d, want 201", resp.StatusCode)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
			t.Fatalf("missing ACAO header: %+v", resp.Header)
		}
	})

	t.Run("FlushError preserves ErrNotSupported and underlying FlushError sentinel", func(t *testing.T) {
		t.Parallel()
		cfg := ssrfproxy.CORSConfig{AllowedOrigins: []string{"https://app.example.com"}}

		// Non-flushing writer -> ErrNotSupported
		var nonFlushErr error
		h1 := ssrfproxy.CORSMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nonFlushErr = http.NewResponseController(w).Flush()
		}))
		h1.ServeHTTP(&minimalResponseWriter{hdr: make(http.Header)}, httptest.NewRequest(http.MethodGet, "/", nil))
		if !errors.Is(nonFlushErr, http.ErrNotSupported) {
			t.Fatalf("non-flusher Flush() = %v, want http.ErrNotSupported", nonFlushErr)
		}

		// Underlying FlushError sentinel -> preserved
		sentinel := errors.New("flush boom")
		var sentinelErr error
		h2 := ssrfproxy.CORSMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sentinelErr = http.NewResponseController(w).Flush()
		}))
		h2.ServeHTTP(&flushErrResponseWriter{hdr: make(http.Header), err: sentinel}, httptest.NewRequest(http.MethodGet, "/", nil))
		if !errors.Is(sentinelErr, sentinel) {
			t.Fatalf("FlushError() = %v, want %v", sentinelErr, sentinel)
		}
	})
}

type minimalResponseWriter struct {
	hdr  http.Header
	code int
}

func (w *minimalResponseWriter) Header() http.Header         { return w.hdr }
func (w *minimalResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *minimalResponseWriter) WriteHeader(code int)        { w.code = code }

type flushErrResponseWriter struct {
	hdr http.Header
	err error
}

func (w *flushErrResponseWriter) Header() http.Header         { return w.hdr }
func (w *flushErrResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *flushErrResponseWriter) WriteHeader(int)             {}
func (w *flushErrResponseWriter) FlushError() error           { return w.err }

type failingResponseWriter struct {
	hdr      http.Header
	code     int
	writeN   int
	writeErr error
}

func (w *failingResponseWriter) Header() http.Header  { return w.hdr }
func (w *failingResponseWriter) WriteHeader(code int) { w.code = code }
func (w *failingResponseWriter) Write(p []byte) (int, error) {
	return w.writeN, w.writeErr
}

func TestMaxRedirectsCountsFollowedHops(t *testing.T) {
	t.Parallel()

	makeChainRT := func(redirectCount int) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var step int
			_, _ = fmt.Sscanf(r.URL.Path, "/step/%d", &step)
			if step < redirectCount {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{fmt.Sprintf("https://public.example/step/%d", step+1)}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("done")),
			}, nil
		})
	}

	// MaxRedirects: 1 allows 1 redirect hop, blocks 2 redirect hops.
	c1 := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{MaxRedirects: 1}, makeChainRT(1))
	resp, err := c1.Get("https://public.example/step/0")
	if err != nil {
		t.Fatalf("1-redirect chain with MaxRedirects=1 failed: %v", err)
	}
	resp.Body.Close()

	c1TooMany := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{MaxRedirects: 1}, makeChainRT(2))
	if _, err := c1TooMany.Get("https://public.example/step/0"); !errors.Is(err, ssrfproxy.ErrTooManyRedirects) {
		t.Fatalf("2-redirect chain with MaxRedirects=1 got %v, want ErrTooManyRedirects", err)
	}

	// MaxRedirects: 3 allows 3 redirect hops exactly.
	c3Exact := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{MaxRedirects: 3}, makeChainRT(3))
	resp3, err := c3Exact.Get("https://public.example/step/0")
	if err != nil {
		t.Fatalf("3-redirect chain with MaxRedirects=3 failed: %v", err)
	}
	resp3.Body.Close()
}

func TestBufferedAndProbedWriteFailuresReportToOnError(t *testing.T) {
	t.Parallel()

	writeBoom := errors.New("downstream broken pipe")

	for _, tc := range []struct {
		name             string
		metaRefresh      ssrfproxy.MetaRefreshMode
		maxResponseBytes int64
		body             string
		writeN           int
		writeErr         error
		wantErr          error
	}{
		{
			name:        "buffered HTML write error",
			metaRefresh: ssrfproxy.MetaRefreshStrip,
			body:        `<html><body>hello</body></html>`,
			writeN:      4,
			writeErr:    writeBoom,
			wantErr:     writeBoom,
		},
		{
			name:             "exact-boundary probed short write",
			metaRefresh:      ssrfproxy.MetaRefreshPassthrough,
			maxResponseBytes: 5,
			body:             "12345",
			writeN:           2,
			writeErr:         nil,
			wantErr:          io.ErrShortWrite,
		},
		{
			name:             "probed response write error",
			metaRefresh:      ssrfproxy.MetaRefreshPassthrough,
			maxResponseBytes: 100,
			body:             "12345",
			writeN:           0,
			writeErr:         writeBoom,
			wantErr:          writeBoom,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var reported []error

			p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
				MetaRefresh:      tc.metaRefresh,
				MaxResponseBytes: tc.maxResponseBytes,
				OnError: func(_ *http.Request, err error) {
					mu.Lock()
					reported = append(reported, err)
					mu.Unlock()
				},
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Request:    r,
						Header:     http.Header{"Content-Type": []string{"text/html"}},
						Body:       io.NopCloser(strings.NewReader(tc.body)),
					}, nil
				}),
			})

			fw := &failingResponseWriter{
				hdr:      make(http.Header),
				writeN:   tc.writeN,
				writeErr: tc.writeErr,
			}
			p.ServeHTTP(fw, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/x", nil))

			mu.Lock()
			defer mu.Unlock()
			if len(reported) != 1 || !errors.Is(reported[0], tc.wantErr) {
				t.Fatalf("reported errors = %v, want single %v", reported, tc.wantErr)
			}
		})
	}
}
