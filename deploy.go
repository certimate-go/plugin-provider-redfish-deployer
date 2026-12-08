package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

import "github.com/certimate-go/certimate/pkg/plugin"

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Username                 string `json:"username"`
	Password                 string `json:"password"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
	BasicAuth                bool   `json:"basicAuth"`
}
type deployConfig struct {
	ManagerURI     string `json:"managerUri"`
	CertificateURI string `json:"certificateUri"`
	Reboot         bool   `json:"reboot"`
}
type link struct {
	ID string `json:"@odata.id"`
}
type action struct {
	Target           string   `json:"target"`
	Info             string   `json:"@Redfish.ActionInfo"`
	CertificateTypes []string `json:"CertificateType@Redfish.AllowableValues"`
	ResetTypes       []string `json:"ResetType@Redfish.AllowableValues"`
}
type resource struct {
	link
	Managers        link `json:"Managers"`
	NetworkProtocol link `json:"NetworkProtocol"`
	HTTPS           struct {
		Certificates link `json:"Certificates"`
	} `json:"HTTPS"`
	CertificateService link `json:"CertificateService"`
	SessionService     link `json:"SessionService"`
	Sessions           link `json:"Sessions"`
	Links              struct {
		Sessions link `json:"Sessions"`
	} `json:"Links"`
	Members      []link            `json:"Members"`
	MembersCount *int              `json:"Members@odata.count"`
	NextLink     string            `json:"Members@odata.nextLink"`
	Actions      map[string]action `json:"Actions"`
	Parameters   []struct {
		Name            string   `json:"Name"`
		AllowableValues []string `json:"AllowableValues"`
	} `json:"Parameters"`
}
type redfishClient struct {
	client      *http.Client
	endpoint    *url.URL
	credentials accessConfig
	token       string
}

func deploy(ctx context.Context, client *http.Client, endpoint *url.URL, credentials accessConfig, options deployConfig, cert tls.Certificate, payload plugin.DeployPayload, logger *slog.Logger) error {
	if credentials.Username == "" || credentials.Password == "" {
		return errors.New("Redfish username and password are required")
	}
	c := redfishClient{client: client, endpoint: endpoint, credentials: credentials}
	root, err := c.get(ctx, "/redfish/v1/")
	if err != nil {
		return fmt.Errorf("read Redfish service root: %w", err)
	}
	if !credentials.BasicAuth {
		session, err := c.login(ctx, root)
		if err != nil {
			return err
		}
		defer func() {
			logoutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if _, _, err := c.request(logoutCtx, http.MethodDelete, session, nil, nil); err != nil && logger != nil {
				logger.Warn("could not close Redfish session")
			}
		}()
		root, err = c.get(ctx, "/redfish/v1/")
		if err != nil {
			return fmt.Errorf("read authenticated Redfish service root: %w", err)
		}
	}

	if root.CertificateService.ID == "" {
		return errors.New("Redfish Certificate Service is unavailable")
	}
	certificateService, err := c.get(ctx, root.CertificateService.ID)
	if err != nil {
		return fmt.Errorf("read Redfish Certificate Service: %w", err)
	}
	replace := certificateService.Actions["#CertificateService.ReplaceCertificate"]
	if replace.Target == "" {
		return errors.New("Redfish ReplaceCertificate action is unavailable")
	}
	allowed, err := c.allowableValues(ctx, replace.Info, "CertificateType", replace.CertificateTypes)
	if err != nil {
		return err
	}
	if len(allowed) > 0 && !slices.Contains(allowed, "PEMchain") {
		return errors.New("Redfish device does not accept PEMchain certificate uploads")
	}

	managerURI, certificateURI := options.ManagerURI, options.CertificateURI
	if managerURI == "" && (certificateURI == "" || options.Reboot) {
		managerURI, err = c.singleMember(ctx, root.Managers.ID)
		if err != nil {
			return fmt.Errorf("select Redfish manager: %w", err)
		}
	}
	if certificateURI == "" {
		manager, err := c.get(ctx, managerURI)
		if err != nil {
			return fmt.Errorf("read Redfish manager: %w", err)
		}
		protocol, err := c.get(ctx, manager.NetworkProtocol.ID)
		if err != nil {
			return fmt.Errorf("read Redfish manager network protocol: %w", err)
		}
		collection := protocol.HTTPS.Certificates.ID
		if collection == "" {
			collection = strings.TrimSuffix(manager.NetworkProtocol.ID, "/") + "/HTTPS/Certificates"
		}
		certificateURI, err = c.singleMember(ctx, collection)
		if err != nil {
			return fmt.Errorf("select Redfish HTTPS certificate: %w", err)
		}
	}
	if _, err := c.resolve(certificateURI); err != nil {
		return fmt.Errorf("invalid certificate resource URI: %w", err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return errors.New("could not encode a PKCS#8 private key")
	}
	material := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})) + payload.CertificatePEM
	if err := c.callAction(ctx, replace.Target, map[string]any{"CertificateString": material, "CertificateType": "PEMchain", "CertificateUri": link{certificateURI}}); err != nil {
		return fmt.Errorf("replace Redfish HTTPS certificate: %w", err)
	}
	if options.Reboot {
		if err := c.gracefulRestart(ctx, managerURI); err != nil {
			return fmt.Errorf("certificate uploaded but graceful Redfish restart was not confirmed: %w", err)
		}
	}
	return nil
}

func (c *redfishClient) gracefulRestart(ctx context.Context, managerURI string) error {
	manager, err := c.get(ctx, managerURI)
	if err != nil {
		return err
	}
	reset := manager.Actions["#Manager.Reset"]
	if reset.Target == "" {
		return errors.New("Redfish Manager.Reset action is unavailable")
	}
	allowed, err := c.allowableValues(ctx, reset.Info, "ResetType", reset.ResetTypes)
	if err != nil {
		return err
	}
	if !slices.Contains(allowed, "GracefulRestart") {
		return errors.New("Redfish manager does not advertise GracefulRestart")
	}
	return c.callAction(ctx, reset.Target, map[string]string{"ResetType": "GracefulRestart"})
}

func (c *redfishClient) callAction(ctx context.Context, address string, payload any) error {
	headers, status, err := c.request(ctx, http.MethodPost, address, payload, nil)
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return nil
	}
	monitor := headers.Get("Location")
	if monitor == "" {
		return errors.New("Redfish accepted the action without a task monitor")
	}
	taskContext, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		timer := time.NewTimer(time.Second)
		select {
		case <-taskContext.Done():
			timer.Stop()
			return taskContext.Err()
		case <-timer.C:
		}
		_, status, err = c.request(taskContext, http.MethodGet, monitor, nil, nil)
		if err != nil {
			return err
		}
		if status != http.StatusAccepted {
			return nil
		}
	}
}

func (c *redfishClient) singleMember(ctx context.Context, uri string) (string, error) {
	list, err := c.get(ctx, uri)
	if err != nil {
		return "", err
	}
	if len(list.Members) != 1 || (list.MembersCount != nil && *list.MembersCount != 1) || list.NextLink != "" || list.Members[0].ID == "" {
		return "", errors.New("collection does not have exactly one member; configure its resource URI explicitly")
	}
	return list.Members[0].ID, nil
}

func (c *redfishClient) allowableValues(ctx context.Context, uri, parameter string, inline []string) ([]string, error) {
	if len(inline) > 0 || uri == "" {
		return inline, nil
	}
	info, err := c.get(ctx, uri)
	if err != nil {
		return nil, fmt.Errorf("read Redfish action parameters: %w", err)
	}
	for _, item := range info.Parameters {
		if item.Name == parameter {
			return item.AllowableValues, nil
		}
	}
	return nil, nil
}

func (c *redfishClient) login(ctx context.Context, root resource) (string, error) {
	sessionCollection := root.Links.Sessions.ID
	if sessionCollection == "" && root.SessionService.ID != "" {
		service, err := c.get(ctx, root.SessionService.ID)
		if err != nil {
			return "", fmt.Errorf("read Redfish Session Service: %w", err)
		}
		sessionCollection = service.Sessions.ID
	}
	if sessionCollection == "" {
		sessionCollection = "/redfish/v1/SessionService/Sessions"
	}

	payload := map[string]string{"UserName": c.credentials.Username, "Password": c.credentials.Password}
	header, status, err := c.request(ctx, http.MethodPost, sessionCollection, payload, nil)
	if err != nil {
		return "", fmt.Errorf("create Redfish session: %w", err)
	}
	c.token = header.Get("X-Auth-Token")
	session := header.Get("Location")
	if status != http.StatusCreated || c.token == "" || session == "" {
		return "", errors.New("Redfish session response is missing its token or location")
	}
	if _, err := c.resolve(session); err != nil {
		return "", err
	}
	return session, nil
}

func (c *redfishClient) get(ctx context.Context, address string) (resource, error) {
	var document resource
	_, _, err := c.request(ctx, http.MethodGet, address, nil, &document)
	return document, err
}

func (c *redfishClient) resolve(reference string) (*url.URL, error) {
	u, err := url.Parse(reference)
	if err != nil || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid Redfish resource URI")
	}
	target := c.endpoint.ResolveReference(u)
	if target.Scheme != c.endpoint.Scheme || !strings.EqualFold(target.Host, c.endpoint.Host) ||
		(path.Clean(target.Path) != "/redfish/v1" && !strings.HasPrefix(path.Clean(target.Path), "/redfish/v1/")) {
		return nil, errors.New("Redfish resource URI points outside the configured API")
	}
	return target, nil
}

func (c *redfishClient) request(ctx context.Context, method, address string, payload any, out *resource) (http.Header, int, error) {
	target, err := c.resolve(address)
	if err != nil {
		return nil, 0, err
	}
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, errors.New("could not encode Redfish request")
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, 0, errors.New("could not create Redfish request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OData-Version", "4.0")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.credentials.BasicAuth {
		req.SetBasicAuth(c.credentials.Username, c.credentials.Password)
	}
	if c.token != "" {
		req.Header.Set("X-Auth-Token", c.token)
	}
	response, err := c.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("Redfish %s request failed: %w", method, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, response.StatusCode, fmt.Errorf("Redfish %s rejected (HTTP %d)", method, response.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(out); err != nil {
			return nil, 0, errors.New("invalid Redfish resource response")
		}
	}
	return response.Header, response.StatusCode, nil
}
