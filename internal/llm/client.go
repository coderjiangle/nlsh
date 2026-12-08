package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"nlsh/internal/command"
)

const (
	// DefaultTimeout bounds LLM HTTP requests when no shorter context deadline is set.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxResponseBytes caps the size of non-streaming and streaming LLM payloads.
	DefaultMaxResponseBytes int64 = 1 << 20

	errorBodyPreviewLimit = 4096
	errorMessageMaxRunes  = 200
)

// ProgressFunc receives incremental text deltas while streaming; it must not execute commands.
type ProgressFunc func(delta string)

// Options configures an OpenAI-compatible chat completions client.
type Options struct {
	APIKey           string
	BaseURL          string
	Model            string
	Timeout          time.Duration
	MaxResponseBytes int64
	HTTPClient       *http.Client
	Stream           bool
	OnProgress       ProgressFunc
}

// Client calls an OpenAI-compatible /chat/completions endpoint and parses structured proposals.
type Client struct {
	apiKey           string
	baseURL          string
	model            string
	timeout          time.Duration
	maxResponseBytes int64
	stream           bool
	onProgress       ProgressFunc

	clientOnce sync.Once
	httpClient *http.Client
}

// chatRequest is the JSON request body sent to an OpenAI-compatible /chat/completions endpoint.
type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	Stream   bool          `json:"stream,omitempty"`
}

// chatMessage represents one role/content entry in a chat completions request.
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// apiErrorEnvelope decodes standard OpenAI-compatible error payloads from non-2xx responses.
type apiErrorEnvelope struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// chatCompletionResponse decodes a non-streaming /chat/completions JSON response.
type chatCompletionResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
}

// chatStreamChunk decodes one incremental SSE data frame from a streaming completion response.
type chatStreamChunk struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Choices []struct {
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
}

// NewClient stores client configuration without initializing network transport until first use.
func NewClient(opts Options) *Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	return &Client{
		apiKey:           strings.TrimSpace(opts.APIKey),
		baseURL:          strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/"),
		model:            strings.TrimSpace(opts.Model),
		timeout:          timeout,
		maxResponseBytes: maxBytes,
		stream:           opts.Stream,
		onProgress:       opts.OnProgress,
		httpClient:       opts.HTTPClient,
	}
}

// getHTTPClient lazily initializes the underlying HTTP client on first request.
func (c *Client) getHTTPClient() *http.Client {
	c.clientOnce.Do(func() {
		if c.httpClient == nil {
			c.httpClient = &http.Client{Timeout: c.timeout}
		}
	})
	return c.httpClient
}

// Generate sends a structured completion request and returns a validated proposal without executing it.
func (c *Client) Generate(ctx context.Context, req command.Request) (command.Proposal, error) {
	if ctx == nil {
		return command.Proposal{}, errors.New("llm request requires non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return command.Proposal{}, fmt.Errorf("llm request aborted: %w", err)
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return command.Proposal{}, errors.New("llm request requires non-empty prompt")
	}
	if c.apiKey == "" {
		return command.Proposal{}, errors.New("llm client missing API key")
	}
	if c.baseURL == "" {
		return command.Proposal{}, errors.New("llm client missing base URL")
	}
	if c.model == "" {
		return command.Proposal{}, errors.New("llm client missing model")
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	payload := chatRequest{
		Model: c.model,
		Messages: []chatMessage{
			{Role: "system", Content: BuildSystemPrompt()},
			{Role: "user", Content: BuildUserPrompt(req)},
		},
		Stream: c.stream,
	}

	reqBody, err := json.Marshal(payload)
	if err != nil {
		return command.Proposal{}, fmt.Errorf("marshal llm request: %w", err)
	}

	endpoint := c.baseURL + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return command.Proposal{}, fmt.Errorf("create llm request: %s", sanitizeText(err.Error(), c.apiKey))
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	if c.stream {
		httpReq.Header.Set("Accept", "text/event-stream")
	} else {
		httpReq.Header.Set("Accept", "application/json")
	}

	resp, err := c.getHTTPClient().Do(httpReq)
	if err != nil {
		if ctxErr := reqCtx.Err(); ctxErr != nil {
			return command.Proposal{}, fmt.Errorf("llm request failed: %w", ctxErr)
		}
		return command.Proposal{}, fmt.Errorf("llm request failed: %s", sanitizeText(err.Error(), c.apiKey))
	}

	proposal, readErr := c.handleResponse(reqCtx, resp)
	closeErr := resp.Body.Close()
	if readErr != nil {
		return command.Proposal{}, readErr
	}
	if closeErr != nil {
		return command.Proposal{}, fmt.Errorf("close llm response body: %w", closeErr)
	}
	return proposal, nil
}

// handleResponse routes non-2xx errors, SSE streams, and standard JSON completion responses.
func (c *Client) handleResponse(ctx context.Context, resp *http.Response) (command.Proposal, error) {
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return command.Proposal{}, c.readHTTPError(resp.StatusCode, resp.Body)
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(contentType, "text/event-stream") || (c.stream && !strings.Contains(contentType, "application/json")) {
		return c.readSSEResponse(ctx, resp.Body)
	}
	return c.readJSONResponse(resp.Body)
}

// readHTTPError extracts a bounded, sanitized summary from a non-2xx response without leaking secrets.
func (c *Client) readHTTPError(statusCode int, body io.Reader) error {
	preview, err := io.ReadAll(io.LimitReader(body, errorBodyPreviewLimit))
	if err != nil {
		return fmt.Errorf("llm request failed with status %d", statusCode)
	}

	var envelope apiErrorEnvelope
	if json.Unmarshal(preview, &envelope) == nil && envelope.Error != nil && strings.TrimSpace(envelope.Error.Message) != "" {
		return fmt.Errorf("llm request failed with status %d: %s", statusCode, sanitizeErrorSnippet(envelope.Error.Message, c.apiKey))
	}

	snippet := sanitizeErrorSnippet(string(preview), c.apiKey)
	if snippet == "" {
		return fmt.Errorf("llm request failed with status %d", statusCode)
	}
	return fmt.Errorf("llm request failed with status %d: %s", statusCode, snippet)
}

// readJSONResponse parses a non-streaming chat completion payload.
func (c *Client) readJSONResponse(body io.Reader) (command.Proposal, error) {
	data, err := io.ReadAll(io.LimitReader(body, c.maxResponseBytes+1))
	if err != nil {
		return command.Proposal{}, fmt.Errorf("read llm response: %w", err)
	}
	if int64(len(data)) > c.maxResponseBytes {
		return command.Proposal{}, fmt.Errorf("llm response exceeds limit of %d bytes", c.maxResponseBytes)
	}

	var completion chatCompletionResponse
	if err := json.Unmarshal(data, &completion); err != nil {
		return command.Proposal{}, fmt.Errorf("decode llm completion response: %w", err)
	}
	if len(completion.Choices) == 0 {
		return command.Proposal{}, errors.New("llm response contained no choices")
	}

	content := completion.Choices[0].Message.Content
	if strings.TrimSpace(content) == "" {
		return command.Proposal{}, errors.New("llm response contained empty content")
	}
	return ParseProposal(content)
}

// readSSEResponse collects incremental SSE deltas until [DONE] or finish_reason, rejecting premature EOF.
func (c *Client) readSSEResponse(ctx context.Context, body io.Reader) (command.Proposal, error) {
	br := bufio.NewReader(io.LimitReader(body, c.maxResponseBytes+1))

	var eventData strings.Builder
	var content strings.Builder
	var totalBytes int64
	var sawDone, sawFinish bool

	for {
		if err := ctx.Err(); err != nil {
			return command.Proposal{}, fmt.Errorf("llm stream aborted: %w", err)
		}

		line, readErr := br.ReadString('\n')
		totalBytes += int64(len(line))
		if totalBytes > c.maxResponseBytes {
			return command.Proposal{}, fmt.Errorf("llm stream exceeds limit of %d bytes", c.maxResponseBytes)
		}

		trimmedLine := strings.TrimRight(line, "\r\n")
		if trimmedLine == "" {
			if eventData.Len() > 0 {
				if err := c.dispatchSSEEvent(eventData.String(), &content, &sawDone, &sawFinish); err != nil {
					return command.Proposal{}, err
				}
				eventData.Reset()
			}
		} else if !strings.HasPrefix(trimmedLine, ":") {
			if val, ok := strings.CutPrefix(trimmedLine, "data:"); ok {
				val = strings.TrimPrefix(val, " ")
				if eventData.Len() > 0 {
					eventData.WriteByte('\n')
				}
				eventData.WriteString(val)
			}
		}

		if sawDone {
			break
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				if eventData.Len() > 0 {
					if err := c.dispatchSSEEvent(eventData.String(), &content, &sawDone, &sawFinish); err != nil {
						return command.Proposal{}, err
					}
					eventData.Reset()
				}
				break
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return command.Proposal{}, fmt.Errorf("llm stream aborted: %w", ctxErr)
			}
			return command.Proposal{}, fmt.Errorf("llm stream interrupted: %w", readErr)
		}
	}

	if !sawDone && !sawFinish {
		return command.Proposal{}, errors.New("llm stream interrupted before completion")
	}
	if strings.TrimSpace(content.String()) == "" {
		return command.Proposal{}, errors.New("llm stream contained empty content")
	}

	return ParseProposal(content.String())
}

// dispatchSSEEvent decodes one complete SSE data payload and updates assembled response state.
func (c *Client) dispatchSSEEvent(payload string, content *strings.Builder, sawDone, sawFinish *bool) error {
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return nil
	}
	if trimmed == "[DONE]" {
		*sawDone = true
		return nil
	}

	var chunk chatStreamChunk
	if err := json.Unmarshal([]byte(trimmed), &chunk); err != nil {
		return fmt.Errorf("decode llm stream chunk: %w", err)
	}
	if chunk.Error != nil && strings.TrimSpace(chunk.Error.Message) != "" {
		return fmt.Errorf("llm stream error: %s", sanitizeErrorSnippet(chunk.Error.Message, c.apiKey))
	}
	if len(chunk.Choices) == 0 {
		return nil
	}

	choice := chunk.Choices[0]
	if choice.FinishReason != nil && strings.TrimSpace(*choice.FinishReason) != "" {
		*sawFinish = true
	}
	if choice.Delta.Content != "" {
		content.WriteString(choice.Delta.Content)
		if int64(content.Len()) > c.maxResponseBytes {
			return fmt.Errorf("llm stream content exceeds limit of %d bytes", c.maxResponseBytes)
		}
		if c.onProgress != nil {
			c.onProgress(choice.Delta.Content)
		}
	}
	return nil
}

// sanitizeErrorSnippet scrubs the API key, collapses whitespace, and caps snippet length.
func sanitizeErrorSnippet(raw, apiKey string) string {
	clean := strings.Join(strings.Fields(sanitizeText(raw, apiKey)), " ")
	runes := []rune(clean)
	if len(runes) > errorMessageMaxRunes {
		return string(runes[:errorMessageMaxRunes]) + "..."
	}
	return clean
}

// sanitizeText removes any accidental occurrence of the API key from error strings.
func sanitizeText(raw, apiKey string) string {
	if apiKey == "" {
		return raw
	}
	return strings.ReplaceAll(raw, apiKey, "[REDACTED]")
}
