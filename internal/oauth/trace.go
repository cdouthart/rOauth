package oauth

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPTrace captures wire-level request/response details for debugging.
type HTTPTrace struct {
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	RequestHeaders  map[string][]string `json:"request_headers,omitempty"`
	RequestBody     string              `json:"request_body,omitempty"`
	StatusCode      int                 `json:"status_code"`
	Status          string              `json:"status"`
	ResponseHeaders map[string][]string `json:"response_headers,omitempty"`
	ResponseBody    string              `json:"response_body,omitempty"`
	ResponseJSON    any                 `json:"response_json,omitempty"`
	DurationMs      int64               `json:"duration_ms"`
	Curl            string              `json:"curl"`
	Error           string              `json:"error,omitempty"`
}

// NewHTTPClient returns an http.Client with a sensible timeout and optional TLS skip-verify.
func NewHTTPClient(insecure bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit user option for local/self-signed testing
	}
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
	}
}

// DoTraced executes an http.Request and returns the HTTPTrace and raw response body.
func DoTraced(client *http.Client, req *http.Request, bodyBytes []byte) (*HTTPTrace, []byte, error) {
	trace := &HTTPTrace{
		Method:         req.Method,
		URL:            req.URL.String(),
		RequestHeaders: cloneHeaders(req.Header),
		RequestBody:    string(bodyBytes),
		Curl:           buildCurl(req, bodyBytes),
	}

	start := time.Now()
	resp, err := client.Do(req)
	trace.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		trace.Error = err.Error()
		return trace, nil, err
	}
	defer resp.Body.Close()

	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	trace.StatusCode = resp.StatusCode
	trace.Status = resp.Status
	trace.ResponseHeaders = cloneHeaders(resp.Header)
	trace.ResponseBody = string(respBytes)

	var parsed any
	if len(respBytes) > 0 && json.Unmarshal(respBytes, &parsed) == nil {
		trace.ResponseJSON = parsed
	}
	if readErr != nil {
		trace.Error = readErr.Error()
		return trace, respBytes, readErr
	}
	return trace, respBytes, nil
}

func cloneHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

func buildCurl(req *http.Request, body []byte) string {
	var b strings.Builder
	b.WriteString("curl -i -X ")
	b.WriteString(req.Method)
	b.WriteString(" '")
	b.WriteString(strings.ReplaceAll(req.URL.String(), "'", "'\\''"))
	b.WriteString("'")
	for k, vals := range req.Header {
		for _, v := range vals {
			b.WriteString(fmt.Sprintf(" \\\n  -H '%s: %s'", k, strings.ReplaceAll(v, "'", "'\\''")))
		}
	}
	if len(body) > 0 {
		b.WriteString(fmt.Sprintf(" \\\n  --data-raw '%s'", strings.ReplaceAll(string(body), "'", "'\\''")))
	}
	return b.String()
}

// NewFormRequest creates a POST x-www-form-urlencoded request.
func NewFormRequest(targetURL string, body string, extraHeaders map[string]string) (*http.Request, []byte, error) {
	b := []byte(body)
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for k, v := range extraHeaders {
		if k != "" {
			req.Header.Set(k, v)
		}
	}
	return req, b, nil
}
