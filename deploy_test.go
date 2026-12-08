package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCertificateReplacementReleasesSessionOnFailureAndSuccess(t *testing.T) {
	payload := fixture(t)
	var allowReplacement atomic.Bool
	var replacements, logouts atomic.Int32
	const (
		root         = "/redfish/v1/"
		sessions     = "/redfish/v1/SessionService/Sessions"
		manager      = "/redfish/v1/Managers/BMC"
		network      = manager + "/NetworkProtocol"
		certificates = network + "/HTTPS/Certificates"
		service      = "/redfish/v1/CertificateService"
		replace      = service + "/Actions/CertificateService.ReplaceCertificate"
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != root && r.URL.Path != sessions && r.Header.Get("X-Auth-Token") != "fixture-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case root:
			_, _ = io.WriteString(w, `{"Links":{"Sessions":{"@odata.id":"`+sessions+`"}},"Managers":{"@odata.id":"/redfish/v1/Managers"},"CertificateService":{"@odata.id":"`+service+`"}}`)
		case sessions:
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("X-Auth-Token", "fixture-token")
			w.Header().Set("Location", sessions+"/1")
			w.WriteHeader(http.StatusCreated)
		case sessions + "/1":
			if r.Method != http.MethodDelete {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			logouts.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case "/redfish/v1/Managers":
			_, _ = io.WriteString(w, `{"Members":[{"@odata.id":"`+manager+`"}]}`)
		case manager:
			_, _ = io.WriteString(w, `{"NetworkProtocol":{"@odata.id":"`+network+`"}}`)
		case network:
			_, _ = io.WriteString(w, `{"HTTPS":{"Certificates":{"@odata.id":"`+certificates+`"}}}`)
		case certificates:
			_, _ = io.WriteString(w, `{"Members":[{"@odata.id":"`+certificates+`/1"}]}`)
		case service:
			_, _ = io.WriteString(w, `{"Actions":{"#CertificateService.ReplaceCertificate":{"target":"`+replace+`","CertificateType@Redfish.AllowableValues":["PEMchain"]}}}`)
		case replace:
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var body struct {
				Material string `json:"CertificateString"`
				Type     string `json:"CertificateType"`
				Target   struct {
					ID string `json:"@odata.id"`
				} `json:"CertificateUri"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body.Type != "PEMchain" || body.Target.ID != certificates+"/1" || !strings.HasPrefix(body.Material, "-----BEGIN PRIVATE KEY-----") {
				t.Error("unexpected Redfish replacement format or resource")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, err := tls.X509KeyPair([]byte(body.Material), []byte(body.Material)); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !allowReplacement.Load() {
				http.Error(w, "unsafe response body", http.StatusForbidden)
				return
			}
			replacements.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	request := fixtureRequest(t, &payload, map[string]any{"serverUrl": server.URL, "username": "operator", "password": "secret"}, "{}")
	_, err := (&deployer{}).Process(t.Context(), request, nil)
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "unsafe response body") || logouts.Load() != 1 {
		t.Fatalf("failed replacement did not produce a safe error and close its session: %v, logouts %d", err, logouts.Load())
	}
	allowReplacement.Store(true)
	res, err := (&deployer{}).Process(t.Context(), request, nil)
	if err != nil || res == nil || res.Deploy == nil || replacements.Load() != 1 || logouts.Load() != 2 {
		t.Fatalf("successful retry didn't publish and close its session: error=%v, replacements=%d, logouts=%d", err, replacements.Load(), logouts.Load())
	}
}
