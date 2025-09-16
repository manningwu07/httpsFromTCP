package httpmini

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// Non-chunked HTTP/1.1 parser and responder

type Request struct {
	Method  string
	Path    string
	Proto   string
	Headers map[string]string
	Body    []byte
}

func ParseRequest(raw []byte) (*Request, error) {
	reader := bufio.NewReader(bytes.NewReader(raw))
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read req line: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("bad request line")
	}
	headers := map[string]string{}
	for {
		h, err := reader.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read header: %w", err)
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		i := strings.Index(h, ":")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(h[:i])
		v := strings.TrimSpace(h[i+1:])
		headers[strings.ToLower(k)] = v
	}
	var body []byte
	if cl, ok := headers["content-length"]; ok {
		n, _ := strconv.Atoi(cl)
		if n > 0 {
			body = make([]byte, n)
			if _, err := reader.Read(body); err != nil {
				return nil, fmt.Errorf("read body: %w", err)
			}
		}
	}
	fmt.Printf("[http] parsed %s %s with %d headers\n", parts[0], parts[1], len(headers))
	return &Request{
		Method:  parts[0],
		Path:    parts[1],
		Proto:   parts[2],
		Headers: headers,
		Body:    body,
	}, nil
}

func BuildResponse(status int, headers map[string]string, body []byte) []byte {
	if headers == nil {
		headers = map[string]string{}
	}
	statusText := "OK"
	if status != 200 {
		statusText = "X"
	}
	// ensure required headers
	headers["Content-Length"] = fmt.Sprintf("%d", len(body))
	if _, ok := headers["Content-Type"]; !ok {
		headers["Content-Type"] = "text/plain"
	}
	lines := []string{fmt.Sprintf("HTTP/1.1 %d %s", status, statusText)}
	for k, v := range headers {
		lines = append(lines, fmt.Sprintf("%s: %s", k, v))
	}
	lines = append(lines, "") // blank
	resp := strings.Join(lines, "\r\n")
	return append([]byte(resp+"\r\n"), body...)
}