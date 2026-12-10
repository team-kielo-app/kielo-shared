package middleware

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/labstack/echo/v4"
)

func TestLegacyErrorEnvelopeRewriter_UpdatesStaleContentLength(t *testing.T) {
	e := echo.New()
	e.Use(LegacyErrorEnvelopeRewriter())
	e.GET("/legacy-err", func(c echo.Context) error {
		legacy := `{"error":"bad input"}`
		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		c.Response().Header().Set(echo.HeaderContentLength, strconv.Itoa(len(legacy)))
		c.Response().WriteHeader(http.StatusBadRequest)
		_, err := c.Response().Write([]byte(legacy))
		return err
	})

	srv := httptest.NewServer(e)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/legacy-err")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if len(body) == 0 {
		t.Fatalf("body truncated to 0 bytes due to stale Content-Length")
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal %q: %v", string(body), err)
	}
	if env.Error.Code != "BAD_REQUEST" || env.Error.Message != "bad input" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestSingletonEnvelopeWrapper_NoEmptyContentLengthOnHTTP2AndRestoresWriter(t *testing.T) {
	e := echo.New()
	var afterWriter http.ResponseWriter
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			before := c.Response().Writer
			err := next(c)
			afterWriter = c.Response().Writer
			if afterWriter != before {
				t.Errorf("ResponseWriter leaked after SingletonEnvelopeWrapper returned")
			}
			return err
		}
	})
	e.Use(SingletonEnvelopeWrapper())
	e.GET("/item", func(c echo.Context) error {
		raw := `{"id":"abc"}`
		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		c.Response().Header().Set(echo.HeaderContentLength, strconv.Itoa(len(raw)))
		c.Response().WriteHeader(http.StatusOK)
		_, err := c.Response().Write([]byte(raw))
		return err
	})

	srv := httptest.NewUnstartedServer(e)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	client := srv.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test loopback self-signed cert
	client.Transport = tr

	resp, err := client.Get(srv.URL + "/item")
	if err != nil {
		t.Fatalf("HTTP/2 GET failed (empty Content-Length causes PROTOCOL_ERROR): %v", err)
	}
	defer resp.Body.Close()

	if vals, ok := resp.Header["Content-Length"]; ok {
		for _, v := range vals {
			if v == "" {
				t.Fatalf("emitted invalid empty Content-Length header")
			}
		}
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	var env struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal %q: %v", string(body), err)
	}
	if env.Data.ID != "abc" {
		t.Fatalf("got data.id = %q, want abc", env.Data.ID)
	}
}
